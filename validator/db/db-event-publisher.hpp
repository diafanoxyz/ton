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
#include <string>

#include "auto/tl/ton_api.h"
#include "td/actor/actor.h"
#include "td/actor/coro_utils.h"
#include "tl/TlObject.h"
#include "validator.h"

#include "fifo-frame-writer.hpp"

namespace ton::validator {

// Publishes DB events to a FIFO.
//
// Without data (default): each event is a boxed TL db.Event carrying only a block id, written with a
// single non-blocking write; it is dropped if there is no reader or the pipe is full.
//
// With data (--db-event-fifo-with-data): blockApplied and blockCandidateReceived are replaced by
// blockAppliedData and blockCandidateReceivedData, which also carry the block bytes. Each event is
// framed as a 4-byte little-endian length followed by the boxed TL object and written by
// FifoFrameWriter, which keeps events whole and in order. Whole events are dropped when a queue is full
// or there is no reader. The node is never blocked.
class DbEventPublisher : public td::actor::Actor {
 public:
  DbEventPublisher(std::string fifo_path, bool with_data, td::actor::ActorId<ValidatorManagerInterface> manager);
  void start_up() override;
  void tear_down() override;
  void alarm() override;

  void publish(tl_object_ptr<ton_api::db_Event> event);
  void publish_candidate(BlockIdExt block_id, td::BufferSlice data);

 private:
  std::string fifo_path_;
  bool with_data_ = false;
  td::actor::ActorId<ValidatorManagerInterface> manager_;
  bool fifo_ready_ = false;
  bool disabled_ = false;
  bool ready_error_logged_ = false;
  bool write_error_logged_ = false;
  bool no_reader_logged_ = false;
  bool temp_error_logged_ = false;
  bool unsupported_logged_ = false;

  // Data mode. Events wait in pending_ until their block bytes are loaded, then move in order to
  // writer_ as framed bytes.
  struct PendingEvent {
    td::uint64 seq;
    tl_object_ptr<ton_api::db_Event> event;
    bool ready;
  };
  std::deque<PendingEvent> pending_;
  td::uint64 next_seq_ = 0;
  FifoFrameWriter writer_;

  void enqueue(tl_object_ptr<ton_api::db_Event> event, bool ready);
  void got_block_data(td::uint64 seq, BlockIdExt block_id, td::Result<td::Ref<BlockData>> result);
  void flush_pending();
  void write_output();
  void publish_legacy(tl_object_ptr<ton_api::db_Event> event);

#if TD_PORT_POSIX
  enum class WriteStatus { Ok, NoReader, TemporaryError, FatalError };
  td::Status ensure_ready();
  WriteStatus write_once(td::Slice data);
#endif
};

}  // namespace ton::validator
