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
#include "td/utils/port/signals.h"
#include "tl-utils/common-utils.hpp"
#include "tl-utils/tl-utils.hpp"
#include "ton/ton-tl.hpp"

#include "db-event-publisher.hpp"

#if TD_PORT_POSIX
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace ton::validator {

namespace {
// Data mode limits. Events waiting for block bytes, and framed bytes waiting for the reader.
constexpr size_t kMaxPendingEvents = 1024;
constexpr size_t kMaxOutputBytes = 64 << 20;
}  // namespace

DbEventPublisher::DbEventPublisher(std::string fifo_path, bool with_data,
                                   td::actor::ActorId<ValidatorManagerInterface> manager)
    : fifo_path_(std::move(fifo_path))
    , with_data_(with_data)
    , manager_(std::move(manager))
    , writer_(fifo_path_, "DB events", kMaxOutputBytes) {
}

void DbEventPublisher::start_up() {
  // A write to a FIFO whose reader has gone away raises SIGPIPE, which would kill the node.
  // With SIGPIPE ignored the write fails with EPIPE instead, which is handled below.
  td::ignore_signal(td::SignalType::Pipe).ignore();
}

void DbEventPublisher::tear_down() {
  writer_.close();
}

void DbEventPublisher::publish(tl_object_ptr<ton_api::db_Event> event) {
  if (!with_data_) {
    publish_legacy(std::move(event));
    return;
  }
  if (writer_.disabled()) {
    return;
  }
  if (event->get_id() == ton_api::db_event_blockApplied::ID) {
    enqueue(std::move(event), false);
  } else {
    enqueue(std::move(event), true);
  }
}

void DbEventPublisher::publish_candidate(BlockIdExt block_id, td::BufferSlice data) {
  if (!with_data_) {
    publish_legacy(create_tl_object<ton_api::db_event_blockCandidateReceived>(create_tl_block_id(block_id)));
    return;
  }
  if (writer_.disabled()) {
    return;
  }
  enqueue(create_tl_object<ton_api::db_event_blockCandidateReceivedData>(create_tl_block_id(block_id), std::move(data)),
          true);
}

void DbEventPublisher::enqueue(tl_object_ptr<ton_api::db_Event> event, bool ready) {
  if (pending_.size() >= kMaxPendingEvents) {
    writer_.drop_events(1, "pending queue is full");
    return;
  }
  td::uint64 seq = next_seq_++;
  if (!ready) {
    auto &applied = static_cast<ton_api::db_event_blockApplied &>(*event);
    BlockIdExt block_id = create_block_id(applied.block_id_);
    td::actor::send_closure(
        manager_, &ValidatorManagerInterface::get_block_data_from_db_short, block_id,
        [SelfId = actor_id(this), seq, block_id](td::Result<td::Ref<BlockData>> result) {
          td::actor::send_closure(SelfId, &DbEventPublisher::got_block_data, seq, block_id, std::move(result));
        });
  }
  pending_.push_back(PendingEvent{seq, std::move(event), ready});
  flush_pending();
}

void DbEventPublisher::got_block_data(td::uint64 seq, BlockIdExt block_id, td::Result<td::Ref<BlockData>> result) {
  if (pending_.empty() || seq < pending_.front().seq || seq - pending_.front().seq >= pending_.size()) {
    return;
  }
  PendingEvent &entry = pending_[seq - pending_.front().seq];
  if (result.is_ok()) {
    entry.event =
        create_tl_object<ton_api::db_event_blockAppliedData>(create_tl_block_id(block_id), result.ok()->data());
  } else {
    // Keep the id-only blockApplied event so the reader still learns that the block was applied.
    LOG(WARNING) << "DB events: failed to load data of applied block " << block_id.to_str() << ": "
                 << result.error();
  }
  entry.ready = true;
  flush_pending();
}

void DbEventPublisher::flush_pending() {
  while (!pending_.empty() && pending_.front().ready) {
    td::BufferSlice body = serialize_tl_object(pending_.front().event, true);
    pending_.pop_front();
    writer_.push(body.as_slice());
  }
  write_output();
}

void DbEventPublisher::write_output() {
  alarm_timestamp() = writer_.write();
}

void DbEventPublisher::alarm() {
  write_output();
}

void DbEventPublisher::publish_legacy(tl_object_ptr<ton_api::db_Event> event) {
#if !TD_PORT_POSIX
  if (!unsupported_logged_) {
    LOG(WARNING) << "DB events FIFO is not supported on this platform";
    unsupported_logged_ = true;
  }
  return;
#else
  if (disabled_) {
    return;
  }
  auto status = ensure_ready();
  if (status.is_error()) {
    if (!ready_error_logged_) {
      LOG(ERROR) << "Failed to prepare DB events FIFO '" << fifo_path_ << "': " << status;
      ready_error_logged_ = true;
    }
    disabled_ = true;
    return;
  }
  td::BufferSlice data = serialize_tl_object(event, true);
  switch (write_once(data)) {
    case WriteStatus::Ok:
      no_reader_logged_ = false;
      temp_error_logged_ = false;
      break;
    case WriteStatus::NoReader:
      if (!no_reader_logged_) {
        LOG(INFO) << "DB events FIFO '" << fifo_path_ << "' has no reader. Dropping event";
        no_reader_logged_ = true;
      }
      break;
    case WriteStatus::TemporaryError:
      if (!temp_error_logged_) {
        LOG(WARNING) << "DB events FIFO '" << fifo_path_ << "' is temporarily unavailable. Dropping event";
        temp_error_logged_ = true;
      }
      break;
    case WriteStatus::FatalError:
      if (!write_error_logged_) {
        LOG(ERROR) << "Failed to publish DB event to '" << fifo_path_ << "', disabling events";
        write_error_logged_ = true;
      }
      disabled_ = true;
      break;
  }
#endif
}

#if TD_PORT_POSIX
td::Status DbEventPublisher::ensure_ready() {
  if (fifo_ready_) {
    return td::Status::OK();
  }
  TRY_STATUS(ensure_fifo(fifo_path_));
  fifo_ready_ = true;
  return td::Status::OK();
}

DbEventPublisher::WriteStatus DbEventPublisher::write_once(td::Slice data) {
  td::int32 flags = O_WRONLY | O_NONBLOCK | O_CLOEXEC;
  int fd = open(fifo_path_.c_str(), flags);
  if (fd < 0) {
    if (errno == ENXIO || errno == EPIPE) {
      return WriteStatus::NoReader;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return WriteStatus::TemporaryError;
    }
    return WriteStatus::FatalError;
  }
  auto guard = td::ScopeExit() + [&] {
    while (close(fd) != 0) {
      if (errno != EINTR) {
        break;
      }
    }
  };
  while (!data.empty()) {
    auto written = write(fd, data.data(), data.size());
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return WriteStatus::TemporaryError;
      }
      if (errno == EPIPE) {
        return WriteStatus::NoReader;
      }
      return WriteStatus::FatalError;
    }
    data.remove_prefix(static_cast<size_t>(written));
  }
  return WriteStatus::Ok;
}

#endif

}  // namespace ton::validator
