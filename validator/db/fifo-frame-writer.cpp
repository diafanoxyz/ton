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

#include "fifo-frame-writer.hpp"

#include "td/utils/logging.h"

#if TD_PORT_POSIX
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace ton::validator {

namespace {
// Requested pipe capacity; the kernel may cap it (fs.pipe-max-size, 1 MiB by default for non-root).
constexpr int kPipeSizeBytes = 16 << 20;
constexpr double kRetryDelaySeconds = 0.001;
constexpr double kDropLogIntervalSeconds = 10.0;
constexpr size_t kFrameHeaderBytes = 4;
}  // namespace

td::Status ensure_fifo(td::CSlice path) {
#if TD_PORT_POSIX
  struct stat st;
  if (lstat(path.c_str(), &st) == 0) {
    if (!S_ISFIFO(st.st_mode)) {
      return td::Status::Error(PSLICE() << "path '" << path << "' exists and is not a FIFO");
    }
    return td::Status::OK();
  }
  if (errno != ENOENT) {
    return td::Status::PosixError(errno, PSLICE() << "stat failed for '" << path << "'");
  }
  if (mkfifo(path.c_str(), 0660) != 0 && errno != EEXIST) {
    return td::Status::PosixError(errno, PSLICE() << "mkfifo failed for '" << path << "'");
  }
  return td::Status::OK();
#else
  return td::Status::Error("FIFO is not supported on this platform");
#endif
}

FifoFrameWriter::FifoFrameWriter(std::string fifo_path, std::string name, size_t max_output_bytes)
    : fifo_path_(std::move(fifo_path)), name_(std::move(name)), max_output_bytes_(max_output_bytes) {
}

FifoFrameWriter::~FifoFrameWriter() {
  close();
}

void FifoFrameWriter::push(td::Slice body) {
  if (disabled_) {
    return;
  }
  size_t frame_size = kFrameHeaderBytes + body.size();
  if (output_bytes_ + frame_size > max_output_bytes_) {
    drop_events(1, "output queue is full");
    return;
  }
  td::BufferSlice frame(frame_size);
  auto length = static_cast<td::uint32>(body.size());
  auto *bytes = frame.as_slice().ubegin();
  bytes[0] = static_cast<unsigned char>(length & 0xff);
  bytes[1] = static_cast<unsigned char>((length >> 8) & 0xff);
  bytes[2] = static_cast<unsigned char>((length >> 16) & 0xff);
  bytes[3] = static_cast<unsigned char>((length >> 24) & 0xff);
  frame.as_slice().substr(kFrameHeaderBytes).copy_from(body);
  output_bytes_ += frame_size;
  output_.push_back(std::move(frame));
}

void FifoFrameWriter::drop_events(td::uint64 count, td::Slice reason) {
  if (count == 0) {
    return;
  }
  dropped_events_ += count;
  if (next_drop_log_.is_in_past()) {
    LOG(WARNING) << name_ << " FIFO '" << fifo_path_ << "': dropping events (" << reason
                 << "), dropped so far: " << dropped_events_;
    next_drop_log_ = td::Timestamp::in(kDropLogIntervalSeconds);
  }
}

void FifoFrameWriter::drop_output(td::Slice reason) {
  drop_events(output_.size(), reason);
  output_.clear();
  output_bytes_ = 0;
  front_written_ = 0;
}

#if !TD_PORT_POSIX
td::Timestamp FifoFrameWriter::write() {
  drop_output("FIFO is not supported on this platform");
  return td::Timestamp::never();
}

void FifoFrameWriter::close() {
}
#else
bool FifoFrameWriter::open_writer(td::Timestamp &retry_at) {
  auto status = ensure_fifo(fifo_path_);
  if (status.is_error()) {
    LOG(ERROR) << "Failed to prepare " << name_ << " FIFO '" << fifo_path_ << "': " << status << ", disabling events";
    disabled_ = true;
    drop_output("FIFO is unusable");
    return false;
  }
  int fd = open(fifo_path_.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (errno == ENXIO) {
      drop_output("no reader");
      return false;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
      retry_at = td::Timestamp::in(kRetryDelaySeconds);
      return false;
    }
    LOG(ERROR) << "Failed to open " << name_ << " FIFO '" << fifo_path_
               << "': " << td::Status::PosixError(errno, "open") << ", disabling events";
    disabled_ = true;
    drop_output("FIFO is unusable");
    return false;
  }
#ifdef F_SETPIPE_SZ
  // Best effort: a larger pipe absorbs bursts of large events. On failure the default size is kept.
  fcntl(fd, F_SETPIPE_SZ, kPipeSizeBytes);
#endif
  LOG(INFO) << name_ << " FIFO '" << fifo_path_ << "': reader connected";
  fd_ = fd;
  return true;
}

void FifoFrameWriter::close() {
  if (fd_ < 0) {
    return;
  }
  while (::close(fd_) != 0) {
    if (errno != EINTR) {
      break;
    }
  }
  fd_ = -1;
}

td::Timestamp FifoFrameWriter::write() {
  td::Timestamp retry_at = td::Timestamp::never();
  if (disabled_ || output_.empty()) {
    return retry_at;
  }
  if (fd_ < 0 && !open_writer(retry_at)) {
    return retry_at;
  }
  while (!output_.empty()) {
    td::Slice remaining = output_.front().as_slice().substr(front_written_);
    auto written = ::write(fd_, remaining.data(), remaining.size());
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        // Pipe is full. Keep the queue (including a partly written event) and retry shortly.
        return td::Timestamp::in(kRetryDelaySeconds);
      }
      if (errno == EPIPE) {
        // The reader went away. A partly written event went to that reader; the next reader starts
        // at an event boundary because everything still queued is dropped here.
        LOG(INFO) << name_ << " FIFO '" << fifo_path_ << "': reader disconnected";
        close();
        drop_output("reader disconnected");
        return retry_at;
      }
      LOG(ERROR) << "Failed to write to " << name_ << " FIFO '" << fifo_path_
                 << "': " << td::Status::PosixError(errno, "write") << ", disabling events";
      close();
      disabled_ = true;
      drop_output("FIFO is unusable");
      return retry_at;
    }
    front_written_ += static_cast<size_t>(written);
    if (front_written_ == output_.front().size()) {
      output_bytes_ -= output_.front().size();
      output_.pop_front();
      front_written_ = 0;
    }
  }
  return retry_at;
}
#endif

}  // namespace ton::validator
