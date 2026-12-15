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

#pragma once
#include <deque>
#include <set>
#include <string>
#include <vector>

#include "td/actor/actor.h"
#include "validator.h"

#include "fifo-frame-writer.hpp"

namespace ton::validator {

// Publishes account events to a FIFO (--account-event-fifo).
//
// For every applied block, one db.accountEvent.accountState per account the block touched: the account's
// state after the block and its transactions in the block, commitment applied (3). For every candidate
// and signed shardchain block, the same per account with commitment candidate (1) or signed (2), no state
// and the code hash from the block's state update. Events are framed like the DB events FIFO with data
// (FifoFrameWriter). Applied blocks leave in the order they were applied, candidate and signed ones as
// they arrive, and the accounts of one block in address order.
//
// The block bytes are loaded from the DB, and each block is decoded in a short-lived worker actor of its own,
// never in the validator manager or this actor: a block with large account states can take seconds, and the
// other blocks' events must not wait behind it.
// The node is never blocked: whole events are dropped when a queue is full or there is no reader.
class AccountEventPublisher : public td::actor::Actor {
 public:
  AccountEventPublisher(std::string fifo_path, td::actor::ActorId<ValidatorManagerInterface> manager);
  void start_up() override;
  void tear_down() override;
  void alarm() override;

  // `state` is the shard state right after block `block_id`.
  void publish_applied(BlockIdExt block_id, td::Ref<ShardState> state);
  // `data` is the BoC of a shardchain block whose signatures were checked. The node delivers each signed
  // block more than once; only the first is published.
  void publish_signed(BlockIdExt block_id, td::BufferSlice data);
  // `data` is the BoC of a shardchain block candidate; only the first copy of a block is published.
  void publish_candidate(BlockIdExt block_id, td::BufferSlice data);

 private:
  td::actor::ActorId<ValidatorManagerInterface> manager_;
  FifoFrameWriter writer_;

  // Applied blocks wait in pending_ until their bytes are loaded and decoded, candidate and signed ones in
  // unapplied_pending_ until decoded; then their events move to writer_ in the order the blocks came.
  struct PendingBlock {
    td::uint64 seq;
    BlockIdExt block_id;
    td::int32 commitment;
    td::Ref<ShardState> state;
    bool ready;
    std::vector<td::BufferSlice> events;
  };
  std::deque<PendingBlock> pending_;
  td::uint64 next_seq_ = 0;
  std::deque<PendingBlock> unapplied_pending_;
  td::uint64 next_unapplied_seq_ = 0;

  // Recently published blocks of one stage, oldest first, to drop repeats.
  struct SeenBlocks {
    std::set<BlockIdExt> blocks;
    std::deque<BlockIdExt> order;
    // True the first time block_id is offered.
    bool first(const BlockIdExt &block_id, size_t limit);
  };
  SeenBlocks candidate_seen_;
  SeenBlocks signed_seen_;

  void publish_unapplied(BlockIdExt block_id, td::int32 commitment, td::BufferSlice data);

  void got_block_data(td::uint64 seq, td::Result<td::Ref<BlockData>> result);
  void got_applied_events(td::uint64 seq, td::Result<std::vector<td::BufferSlice>> result);
  void got_unapplied_events(td::uint64 seq, td::Result<std::vector<td::BufferSlice>> result);
  // The block with this seq in queue, or nullptr when it is no longer there.
  static PendingBlock *find_pending(std::deque<PendingBlock> &queue, td::uint64 seq);
  // Moves the events of the ready blocks at the front of queue to writer_.
  void flush(std::deque<PendingBlock> &queue);
  void write_output();
};

}  // namespace ton::validator
