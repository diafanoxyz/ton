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

#include <optional>

#include "auto/tl/ton_api.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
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
constexpr td::int32 kCommitmentSigned = 2;
constexpr td::int32 kCommitmentApplied = 3;
// Signed blocks remembered to drop repeats.
constexpr size_t kSignedSeenSize = 1024;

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

// Builds one serialized db.accountEvent.accountState per account in the block's account_blocks. With a
// null state_root the events carry no state.
td::Result<std::vector<td::BufferSlice>> build_account_events(const BlockIdExt &block_id, td::int32 commitment,
                                                              td::Ref<vm::Cell> block_root,
                                                              td::Ref<vm::Cell> state_root) {
  block::gen::Block::Record block;
  block::gen::BlockExtra::Record extra;
  if (!(tlb::unpack_cell(std::move(block_root), block) && tlb::unpack_cell(block.extra, extra))) {
    return td::Status::Error("cannot unpack block extra");
  }
  std::optional<vm::AugmentedDictionary> accounts;
  if (state_root.not_null()) {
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
    auto shard_account = accounts ? accounts->lookup(address.bits(), 256) : td::Ref<vm::CellSlice>{};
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
  pending_.push_back(PendingBlock{seq, block_id, std::move(state), false, {}});
  td::actor::send_closure(manager_, &ValidatorManagerInterface::get_block_data_from_db_short, block_id,
                          [SelfId = actor_id(this), seq](td::Result<td::Ref<BlockData>> result) {
                            td::actor::send_closure(SelfId, &AccountEventPublisher::got_block_data, seq,
                                                    std::move(result));
                          });
}

void AccountEventPublisher::publish_signed(BlockIdExt block_id, td::BufferSlice data) {
  if (writer_.disabled() || !signed_seen_.insert(block_id).second) {
    return;
  }
  signed_order_.push_back(block_id);
  if (signed_order_.size() > kSignedSeenSize) {
    signed_seen_.erase(signed_order_.front());
    signed_order_.pop_front();
  }

  auto root = vm::std_boc_deserialize(data);
  if (root.is_error()) {
    LOG(ERROR) << "Account events: bad BoC of signed block " << block_id.to_str() << ": " << root.error();
    return;
  }
  auto events = build_account_events_try(block_id, kCommitmentSigned, root.move_as_ok(), {});
  if (events.is_error()) {
    LOG(ERROR) << "Account events: failed to decode signed block " << block_id.to_str() << ": " << events.error();
    return;
  }
  // Signed events skip pending_: they need nothing loaded, and only the applied ones must keep apply order.
  for (auto &event : events.ok()) {
    writer_.push(event.as_slice());
  }
  write_output();
}

void AccountEventPublisher::got_block_data(td::uint64 seq, td::Result<td::Ref<BlockData>> result) {
  if (pending_.empty() || seq < pending_.front().seq || seq - pending_.front().seq >= pending_.size()) {
    return;
  }
  PendingBlock &entry = pending_[seq - pending_.front().seq];
  if (result.is_error()) {
    LOG(ERROR) << "Account events: failed to load data of applied block " << entry.block_id.to_str() << ": "
               << result.error();
  } else {
    auto events = build_account_events_try(entry.block_id, kCommitmentApplied, result.ok()->root_cell(),
                                           entry.state->root_cell());
    if (events.is_error()) {
      LOG(ERROR) << "Account events: failed to decode applied block " << entry.block_id.to_str() << ": "
                 << events.error();
    } else {
      entry.events = events.move_as_ok();
    }
  }
  entry.state = {};
  entry.ready = true;
  flush_pending();
}

void AccountEventPublisher::flush_pending() {
  while (!pending_.empty() && pending_.front().ready) {
    for (auto &event : pending_.front().events) {
      writer_.push(event.as_slice());
    }
    pending_.pop_front();
  }
  write_output();
}

void AccountEventPublisher::write_output() {
  alarm_timestamp() = writer_.write();
}

}  // namespace ton::validator
