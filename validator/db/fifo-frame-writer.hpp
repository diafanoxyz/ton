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

#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/Time.h"
#include "td/utils/buffer.h"
#include "td/utils/common.h"

namespace ton::validator {

// Creates the FIFO at `path` if it does not exist. Fails if the path exists and is not a FIFO.
td::Status ensure_fifo(td::CSlice path);

// Writes length-framed events to a FIFO without ever blocking the caller.
//
// Each event is framed as a 4-byte little-endian length followed by the body. Events leave in the order
// they were pushed. Once the first byte of an event is written, the rest of it is always written (retried
// when the pipe is full), so a reader never sees a partial event. Whole events are dropped when the queue
// is full or there is no reader. Any unexpected error disables the writer for good.
//
// The owner is an actor: it calls write() after push() and from alarm(), and sets its alarm to the time
// write() returns.
class FifoFrameWriter {
 public:
  FifoFrameWriter(std::string fifo_path, std::string name, size_t max_output_bytes);
  ~FifoFrameWriter();
  FifoFrameWriter(const FifoFrameWriter &) = delete;
  FifoFrameWriter &operator=(const FifoFrameWriter &) = delete;

  bool disabled() const {
    return disabled_;
  }
  // Queues one event. Drops it if the queue would exceed max_output_bytes.
  void push(td::Slice body);
  // Writes as much as the pipe takes. Returns when to call again, or Timestamp::never() if there is nothing
  // to retry.
  td::Timestamp write();
  // Counts and logs (rate limited) events dropped before they reached the writer.
  void drop_events(td::uint64 count, td::Slice reason);
  void close();

 private:
  std::string fifo_path_;
  std::string name_;
  size_t max_output_bytes_;
  bool disabled_ = false;
  std::deque<td::BufferSlice> output_;
  size_t output_bytes_ = 0;
  size_t front_written_ = 0;
  int fd_ = -1;
  td::uint64 dropped_events_ = 0;
  td::Timestamp next_drop_log_;

  void drop_output(td::Slice reason);
#if TD_PORT_POSIX
  // Returns false if the FIFO is not open yet; `retry_at` is set when it is worth trying again soon.
  bool open_writer(td::Timestamp &retry_at);
#endif
};

}  // namespace ton::validator
