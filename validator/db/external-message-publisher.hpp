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

#include "interfaces/external-message.h"
#include "td/actor/actor.h"

#include "fifo-frame-writer.hpp"

namespace ton::validator {

// Publishes each external message the node receives to a FIFO (--external-message-fifo), before any check:
// one db.externalMessage.received per message, framed like the other event FIFOs. A message that arrives
// again is published once. The node is never blocked: events are dropped when the queue is full or there is
// no reader.
class ExternalMessagePublisher : public td::actor::Actor {
 public:
  explicit ExternalMessagePublisher(std::string fifo_path);
  void start_up() override;
  void tear_down() override;
  void alarm() override;

  // `received_at_ms` is when the node received the message, unix ms; `data` is the message bag of cells.
  void publish(td::int64 received_at_ms, td::BufferSlice data);

 private:
  FifoFrameWriter writer_;

  // Recently published message hashes, oldest first, to drop repeats.
  std::set<ExtMessage::Hash> seen_;
  std::deque<ExtMessage::Hash> seen_order_;

  void write_output();
};

}  // namespace ton::validator
