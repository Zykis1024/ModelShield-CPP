#pragma once

#include "file.hpp"

#include <cerrno>
#include <cstddef>
#include <unistd.h>
#include <utility>

namespace modelshield::detail {

// Own a POSIX descriptor until a successful fdopen/fdopendir transfer.
class Descriptor final {
public:
    explicit Descriptor(int fd) noexcept : fd_(fd) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&& other) noexcept : fd_(other.release()) {}
    ~Descriptor() {
        if (fd_ >= 0) ::close(fd_);
    }
    [[nodiscard]] int get() const noexcept { return fd_; }
    int release() noexcept { return std::exchange(fd_, -1); }
    [[nodiscard]] InputFile stream(const char* mode) noexcept {
        InputFile result{fd_ >= 0 ? ::fdopen(fd_, mode) : nullptr};
        if (result) release();
        return result;
    }

private:
    int fd_;
};

// POSIX short transfers are legal. Only retry a failed syscall on EINTR.
// Zero progress (including premature EOF) must never spin or publish partial data.
template<class Operation>
bool transfer_exact(std::size_t size, Operation operation) {
    std::size_t offset = 0;
    while (offset < size) {
        const auto n = operation(offset, size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || static_cast<std::size_t>(n) > size - offset) return false;
        offset += static_cast<std::size_t>(n);
    }
    return true;
}
}  // namespace modelshield::detail
