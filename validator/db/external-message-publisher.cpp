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

#include "external-message-publisher.hpp"

#include "auto/tl/ton_api.h"
#include "td/utils/port/signals.h"
#include "tl-utils/tl-utils.hpp"

namespace ton::validator {

namespace {
constexpr size_t kMaxOutputBytes = 64 << 20;
// Message hashes remembered to drop repeats: a few seconds of mainnet traffic.
constexpr size_t kSeenSize = 16384;
}  // namespace

ExternalMessagePublisher::ExternalMessagePublisher(std::string fifo_path)
    : writer_(std::move(fifo_path), "External messages", kMaxOutputBytes) {
}

void ExternalMessagePublisher::start_up() {
  // A write to a FIFO whose reader has gone away raises SIGPIPE, which would kill the node.
  td::ignore_signal(td::SignalType::Pipe).ignore();
}

void ExternalMessagePublisher::tear_down() {
  writer_.close();
}

void ExternalMessagePublisher::alarm() {
  write_output();
}

void ExternalMessagePublisher::publish(td::int64 received_at_ms, td::Ref<ExtMessage> message) {
  if (writer_.disabled() || !seen_.insert(message->hash()).second) {
    return;
  }
  seen_order_.push_back(message->hash());
  if (seen_order_.size() > kSeenSize) {
    seen_.erase(seen_order_.front());
    seen_order_.pop_front();
  }

  auto event = create_tl_object<ton_api::db_externalMessage_received>(
      received_at_ms, message->hash(), message->wc(), message->addr(), message->data().clone());
  writer_.push(serialize_tl_object(event, true).as_slice());
  write_output();
}

void ExternalMessagePublisher::write_output() {
  alarm_timestamp() = writer_.write();
}

}  // namespace ton::validator
