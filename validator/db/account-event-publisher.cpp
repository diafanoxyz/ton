/*
    This file is part of TON Blockchain Library.

    TON Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TON Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TON Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "account-event-publisher.hpp"

#include <algorithm>
#include <optional>

#include "auto/tl/ton_api.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "td/utils/Timer.h"
#include "td/utils/port/signals.h"
#include "tl-utils/tl-utils.hpp"
#include "ton/ton-tl.hpp"
#include "vm/boc.h"
#include "vm/cells/CellBuilder.h"
#include "vm/dict.h"

namespace ton::validator {

namespace {
// Blocks waiting for their bytes. Each one holds a reference to its shard state.
constexpr size_t kMaxPendingBlocks = 256;
constexpr size_t kMaxOutputBytes = 64 << 20;
// Values of db.accountEvent.accountState.commitment.
constexpr td::int32 kCommitmentCandidate = 1;
constexpr td::int32 kCommitmentSigned = 2;
constexpr td::int32 kCommitmentApplied = 3;
// Candidate and signed blocks remembered per stage to drop repeats.
constexpr size_t kSeenSize = 1024;
// A block whose events take longer than this to build is logged, with its size.
constexpr double kSlowBuildSeconds = 0.2;

// Hash of the account's code cell, or zero when it has none (uninit, frozen). Cells keep their hash, so
// nothing is hashed here.
td::Result<td::Bits256> account_code_hash(td::Ref<vm::CellSlice> shard_account) {
  block::gen::ShardAccount::Record shard_record;
  if (!tlb::csr_unpack(std::move(shard_account), shard_record)) {
    return td::Status::Error("cannot unpack ShardAccount");
  }
  auto account = vm::load_cell_slice(shard_record.account);
  if (block::gen::t_Account.get_tag(account) != block::gen::Account::account) {
    return td::Bits256::zero();
  }

  block::gen::Account::Record_account account_record;
  block::gen::AccountStorage::Record storage;
  if (!(tlb::unpack_exact(account, account_record) && tlb::csr_unpack(account_record.storage, storage))) {
    return td::Status::Error("cannot unpack Account");
  }
  if (block::gen::t_AccountState.get_tag(*storage.state) != block::gen::AccountState::account_active) {
    return td::Bits256::zero();
  }

  // account_active$1 _:StateInit: skip the tag bit, then read the StateInit.
  auto state_slice = storage.state.write();
  block::gen::StateInit::Record state_init;
  if (!(state_slice.advance(1) && tlb::unpack_exact(state_slice, state_init))) {
    return td::Status::Error("cannot unpack StateInit");
  }
  auto code = state_init.code->prefetch_ref();
  if (code.is_null()) {
    return td::Bits256::zero();
  }

  return td::Bits256{code->get_hash().bits()};
}

// Root of the block's new state as its state update carries it: the cells the block changed, the rest
// pruned with their hashes kept.
td::Result<td::Ref<vm::Cell>> updated_state_root(td::Ref<vm::Cell> state_update) {
  vm::CellSlice update{vm::NoVm(), std::move(state_update)};
  if (update.special_type() != vm::Cell::SpecialType::MerkleUpdate || update.size_refs() != 2) {
    return td::Status::Error("state_update is not a Merkle update");
  }

  return update.prefetch_ref(1)->virtualize(0);
}

// Fills accounts with the accounts dictionary of the block's new state; left empty when the update
// cannot give it.
void updated_accounts(const BlockIdExt &block_id, td::Ref<vm::Cell> state_update,
                      std::optional<vm::AugmentedDictionary> &accounts) {
  auto root = updated_state_root(std::move(state_update));
  block::gen::ShardStateUnsplit::Record state;
  try {
    if (root.is_ok() && tlb::unpack_cell(root.move_as_ok(), state)) {
      accounts.emplace(vm::load_cell_slice_ref(state.accounts), 256, block::tlb::aug_ShardAccounts);
    }
  } catch (vm::VmVirtError &) {
  } catch (vm::VmError &) {
  } catch (vm::CellSlice::CellReadError &) {
  }
  if (!accounts) {
    LOG(WARNING) << "Account events: no new state in block " << block_id.to_str() << ", code hashes left zero";
  }
}

// Code hash of an account in the block's new state; zero when that side lacks it (gone or pruned).
td::Bits256 updated_code_hash(std::optional<vm::AugmentedDictionary> &accounts, const td::Bits256 &address) {
  if (!accounts) {
    return td::Bits256::zero();
  }
  try {
    auto shard_account = accounts->lookup(address.bits(), 256);
    if (shard_account.is_null()) {
      return td::Bits256::zero();
    }
    auto hash = account_code_hash(std::move(shard_account));

    return hash.is_ok() ? hash.move_as_ok() : td::Bits256::zero();
  } catch (vm::VmVirtError &) {
    return td::Bits256::zero();
  } catch (vm::VmError &) {
    return td::Bits256::zero();
  } catch (vm::CellSlice::CellReadError &) {
    return td::Bits256::zero();
  }
}

// Builds one serialized db.accountEvent.accountState per account in the block's account_blocks. With a
// null state_root the events carry no state, and the code hashes come from the block's state update.
td::Result<std::vector<td::BufferSlice>> build_account_events(const BlockIdExt &block_id, td::int32 commitment,
                                                              td::Ref<vm::Cell> block_root,
                                                              td::Ref<vm::Cell> state_root) {
  block::gen::Block::Record block;
  block::gen::BlockExtra::Record extra;
  if (!(tlb::unpack_cell(std::move(block_root), block) && tlb::unpack_cell(block.extra, extra))) {
    return td::Status::Error("cannot unpack block extra");
  }
  bool with_state = state_root.not_null();
  std::optional<vm::AugmentedDictionary> accounts;
  if (!with_state) {
    updated_accounts(block_id, block.state_update, accounts);
  } else {
    block::gen::ShardStateUnsplit::Record state;
    if (!tlb::unpack_cell(std::move(state_root), state)) {
      return td::Status::Error("cannot unpack shard state");
    }
    accounts.emplace(vm::load_cell_slice_ref(state.accounts), 256, block::tlb::aug_ShardAccounts);
  }
  vm::AugmentedDictionary account_blocks{vm::load_cell_slice_ref(extra.account_blocks), 256,
                                         block::tlb::aug_ShardAccountBlocks};

  std::vector<td::BufferSlice> events;
  td::Status error;
  vm::AugmentedDictionary::foreach_extra_func_t visit_account =
      [&](td::Ref<vm::CellSlice> value, td::Ref<vm::CellSlice>, td::ConstBitPtr key, int) -> bool {
    td::Bits256 address;
    address.bits().copy_from(key, 256);
    block::gen::AccountBlock::Record account_block;
    if (!(tlb::csr_unpack(std::move(value), account_block) && account_block.account_addr == address)) {
      error = td::Status::Error(PSLICE() << "cannot unpack AccountBlock of " << address.to_hex());
      return false;
    }

    std::vector<td::BufferSlice> transactions;
    vm::AugmentedDictionary transactions_dict{vm::DictNonEmpty(), account_block.transactions, 64,
                                              block::tlb::aug_AccountTransactions};
    vm::AugmentedDictionary::foreach_extra_func_t visit_transaction =
        [&](td::Ref<vm::CellSlice> transaction, td::Ref<vm::CellSlice>, td::ConstBitPtr, int) -> bool {
      auto boc = vm::std_boc_serialize(transaction->prefetch_ref());
      if (boc.is_error()) {
        error = boc.move_as_error_prefix(PSLICE() << "cannot serialize a transaction of " << address.to_hex() << ": ");
        return false;
      }
      transactions.push_back(boc.move_as_ok());
      return true;
    };
    if (!transactions_dict.check_for_each_extra(visit_transaction)) {
      if (error.is_ok()) {
        error = td::Status::Error(PSLICE() << "cannot walk the transactions of " << address.to_hex());
      }
      return false;
    }

    // ShardAccount is stored inline in the accounts dictionary; it becomes the root cell of the state BoC.
    td::BufferSlice state_boc;
    td::Bits256 code_hash = td::Bits256::zero();
    if (!with_state) {
      code_hash = updated_code_hash(accounts, address);
    }
    auto shard_account = with_state ? accounts->lookup(address.bits(), 256) : td::Ref<vm::CellSlice>{};
    if (shard_account.not_null()) {
      vm::CellBuilder builder;
      if (!builder.append_cellslice_bool(shard_account)) {
        error = td::Status::Error(PSLICE() << "cannot copy ShardAccount of " << address.to_hex());
        return false;
      }
      auto boc = vm::std_boc_serialize(builder.finalize());
      if (boc.is_error()) {
        error = boc.move_as_error_prefix(PSLICE() << "cannot serialize the state of " << address.to_hex() << ": ");
        return false;
      }
      state_boc = boc.move_as_ok();

      auto hash = account_code_hash(shard_account);
      if (hash.is_error()) {
        error = hash.move_as_error_prefix(PSLICE() << "code hash of " << address.to_hex() << ": ");
        return false;
      }
      code_hash = hash.move_as_ok();
    }

    auto event = create_tl_object<ton_api::db_accountEvent_accountState>(
        create_tl_block_id(block_id), commitment, address, code_hash, std::move(state_boc),
        std::move(transactions));
    events.push_back(serialize_tl_object(event, true));
    return true;
  };
  if (!account_blocks.check_for_each_extra(visit_account)) {
    if (error.is_ok()) {
      error = td::Status::Error("cannot walk account_blocks");
    }
    return std::move(error);
  }
  return std::move(events);
}

td::Result<std::vector<td::BufferSlice>> build_account_events_try(const BlockIdExt &block_id, td::int32 commitment,
                                                                  td::Ref<vm::Cell> block_root,
                                                                  td::Ref<vm::Cell> state_root) {
  try {
    return build_account_events(block_id, commitment, std::move(block_root), std::move(state_root));
  } catch (vm::VmError &err) {
    return td::Status::Error(PSLICE() << "error while decoding block or state: " << err.get_msg());
  } catch (vm::VmVirtError &err) {
    return td::Status::Error(PSLICE() << "virtualization error while decoding block or state: " << err.get_msg());
  } catch (vm::CellSlice::CellReadError &) {
    return td::Status::Error("cell read error while decoding block or state");
  } catch (vm::CellBuilder::CellWriteError &) {
    return td::Status::Error("cell write error while copying an account");
  }
}
// Builds the events of one block on its own actor, then stops. The block comes as a root cell or, for a signed
// block, as its BoC. A null state builds events without state.
class AccountEventBuilder : public td::actor::Actor {
 public:
  AccountEventBuilder(BlockIdExt block_id, td::int32 commitment, td::Ref<vm::Cell> block_root,
                      td::BufferSlice block_boc, td::Ref<ShardState> state,
                      td::Promise<std::vector<td::BufferSlice>> promise)
      : block_id_(block_id)
      , commitment_(commitment)
      , block_root_(std::move(block_root))
      , block_boc_(std::move(block_boc))
      , state_(std::move(state))
      , promise_(std::move(promise)) {
  }

  void start_up() override {
    td::Timer timer;
    auto events = build();
    log_if_slow(events, timer.elapsed());
    promise_.set_result(std::move(events));
    stop();
  }

 private:
  BlockIdExt block_id_;
  td::int32 commitment_;
  td::Ref<vm::Cell> block_root_;
  td::BufferSlice block_boc_;
  td::Ref<ShardState> state_;
  td::Promise<std::vector<td::BufferSlice>> promise_;

  td::Result<std::vector<td::BufferSlice>> build() {
    if (block_root_.is_null()) {
      auto root = vm::std_boc_deserialize(block_boc_);
      if (root.is_error()) {
        return root.move_as_error_prefix("bad BoC: ");
      }
      block_root_ = root.move_as_ok();
    }
    td::Ref<vm::Cell> state_root = state_.not_null() ? state_->root_cell() : td::Ref<vm::Cell>{};

    return build_account_events_try(block_id_, commitment_, block_root_, std::move(state_root));
  }

  void log_if_slow(const td::Result<std::vector<td::BufferSlice>> &events, double seconds) const {
    if (seconds < kSlowBuildSeconds || events.is_error()) {
      return;
    }
    size_t total_bytes = 0;
    size_t largest_bytes = 0;
    for (const auto &event : events.ok()) {
      total_bytes += event.size();
      largest_bytes = std::max(largest_bytes, event.size());
    }
    LOG(WARNING) << "Account events: block " << block_id_.to_str() << " (commitment " << commitment_ << ") took "
                 << seconds << " s for " << events.ok().size() << " accounts, " << total_bytes
                 << " bytes, largest event " << largest_bytes << " bytes";
  }
};

void build_in_worker(BlockIdExt block_id, td::int32 commitment, td::Ref<vm::Cell> block_root,
                     td::BufferSlice block_boc, td::Ref<ShardState> state,
                     td::Promise<std::vector<td::BufferSlice>> promise) {
  td::actor::create_actor<AccountEventBuilder>("accountevents.build", block_id, commitment, std::move(block_root),
                                               std::move(block_boc), std::move(state), std::move(promise))
      .release();
}
}  // namespace

AccountEventPublisher::AccountEventPublisher(std::string fifo_path,
                                             td::actor::ActorId<ValidatorManagerInterface> manager)
    : manager_(std::move(manager)), writer_(std::move(fifo_path), "Account events", kMaxOutputBytes) {
}

void AccountEventPublisher::start_up() {
  // A write to a FIFO whose reader has gone away raises SIGPIPE, which would kill the node.
  // With SIGPIPE ignored the write fails with EPIPE instead, which the writer handles.
  td::ignore_signal(td::SignalType::Pipe).ignore();
}

void AccountEventPublisher::tear_down() {
  writer_.close();
}

void AccountEventPublisher::alarm() {
  write_output();
}

void AccountEventPublisher::publish_applied(BlockIdExt block_id, td::Ref<ShardState> state) {
  if (writer_.disabled()) {
    return;
  }
  if (pending_.size() >= kMaxPendingBlocks) {
    // Counted as one dropped event although the block may have touched many accounts.
    writer_.drop_events(1, "pending block queue is full, a whole block was dropped");
    return;
  }
  td::uint64 seq = next_seq_++;
  pending_.push_back(PendingBlock{seq, block_id, kCommitmentApplied, std::move(state), false, {}});
  td::actor::send_closure(manager_, &ValidatorManagerInterface::get_block_data_from_db_short, block_id,
                          [SelfId = actor_id(this), seq](td::Result<td::Ref<BlockData>> result) {
                            td::actor::send_closure(SelfId, &AccountEventPublisher::got_block_data, seq,
                                                    std::move(result));
                          });
}

bool AccountEventPublisher::SeenBlocks::first(const BlockIdExt &block_id, size_t limit) {
  if (!blocks.insert(block_id).second) {
    return false;
  }
  order.push_back(block_id);
  if (order.size() > limit) {
    blocks.erase(order.front());
    order.pop_front();
  }

  return true;
}

void AccountEventPublisher::publish_signed(BlockIdExt block_id, td::BufferSlice data) {
  if (writer_.disabled() || !signed_seen_.first(block_id, kSeenSize)) {
    return;
  }
  publish_unapplied(block_id, kCommitmentSigned, std::move(data));
}

void AccountEventPublisher::publish_candidate(BlockIdExt block_id, td::BufferSlice data) {
  if (writer_.disabled() || !candidate_seen_.first(block_id, kSeenSize)) {
    return;
  }
  publish_unapplied(block_id, kCommitmentCandidate, std::move(data));
}

void AccountEventPublisher::publish_unapplied(BlockIdExt block_id, td::int32 commitment, td::BufferSlice data) {
  if (unapplied_pending_.size() >= kMaxPendingBlocks) {
    writer_.drop_events(1, "pending candidate/signed block queue is full, a whole block was dropped");
    return;
  }
  // These blocks need nothing loaded; they keep the order they arrived in, apart from the applied ones.
  td::uint64 seq = next_unapplied_seq_++;
  unapplied_pending_.push_back(PendingBlock{seq, block_id, commitment, {}, false, {}});
  auto promise = [SelfId = actor_id(this), seq](td::Result<std::vector<td::BufferSlice>> result) {
    td::actor::send_closure(SelfId, &AccountEventPublisher::got_unapplied_events, seq, std::move(result));
  };
  build_in_worker(block_id, commitment, {}, std::move(data), {}, std::move(promise));
}

void AccountEventPublisher::got_unapplied_events(td::uint64 seq, td::Result<std::vector<td::BufferSlice>> result) {
  PendingBlock *entry = find_pending(unapplied_pending_, seq);
  if (entry == nullptr) {
    return;
  }
  if (result.is_error()) {
    LOG(ERROR) << "Account events: failed to decode block " << entry->block_id.to_str() << " (commitment "
               << entry->commitment << "): " << result.error();
  } else {
    entry->events = result.move_as_ok();
  }
  entry->ready = true;
  flush(unapplied_pending_);
}

AccountEventPublisher::PendingBlock *AccountEventPublisher::find_pending(std::deque<PendingBlock> &queue,
                                                                         td::uint64 seq) {
  if (queue.empty() || seq < queue.front().seq || seq - queue.front().seq >= queue.size()) {
    return nullptr;
  }

  return &queue[seq - queue.front().seq];
}

void AccountEventPublisher::got_block_data(td::uint64 seq, td::Result<td::Ref<BlockData>> result) {
  PendingBlock *entry = find_pending(pending_, seq);
  if (entry == nullptr) {
    return;
  }
  if (result.is_error()) {
    LOG(ERROR) << "Account events: failed to load data of applied block " << entry->block_id.to_str() << ": "
               << result.error();
    entry->state = {};
    entry->ready = true;
    flush(pending_);
    return;
  }

  // The worker holds the state until it is done; the entry keeps its place in apply order.
  auto promise = [SelfId = actor_id(this), seq](td::Result<std::vector<td::BufferSlice>> events) {
    td::actor::send_closure(SelfId, &AccountEventPublisher::got_applied_events, seq, std::move(events));
  };
  build_in_worker(entry->block_id, kCommitmentApplied, result.ok()->root_cell(), {}, std::move(entry->state),
                  std::move(promise));
}

void AccountEventPublisher::got_applied_events(td::uint64 seq, td::Result<std::vector<td::BufferSlice>> result) {
  PendingBlock *entry = find_pending(pending_, seq);
  if (entry == nullptr) {
    return;
  }
  if (result.is_error()) {
    LOG(ERROR) << "Account events: failed to decode applied block " << entry->block_id.to_str() << ": "
               << result.error();
  } else {
    entry->events = result.move_as_ok();
  }
  entry->ready = true;
  flush(pending_);
}

void AccountEventPublisher::flush(std::deque<PendingBlock> &queue) {
  while (!queue.empty() && queue.front().ready) {
    for (auto &event : queue.front().events) {
      writer_.push(event.as_slice());
    }
    queue.pop_front();
  }
  write_output();
}

void AccountEventPublisher::write_output() {
  alarm_timestamp() = writer_.write();
}

}  // namespace ton::validator
