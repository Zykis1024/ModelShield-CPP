#include "modelshield/version.hpp"
#include "file.hpp"

#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <string_view>
#include <type_traits>
#include <utility>

using modelshield::detail::InputFile;

static_assert(!std::is_copy_constructible_v<InputFile>);
static_assert(std::is_nothrow_move_constructible_v<InputFile>);

namespace {
bool check_move() {
    InputFile original{std::tmpfile()};
    if (!original) {
        return false;
    }
    auto* handle = original.get();
    InputFile owner = std::move(original);
    return !original && owner.get() == handle && std::fgetc(owner.get()) == EOF &&
           std::feof(owner.get());
}

int read_empty_file() {
    InputFile file{std::tmpfile()};
    if (!file) {
        return -1;
    }
    const int descriptor = fileno(file.get());
    if (std::fgetc(file.get()) == EOF && std::feof(file.get())) {
        return descriptor;
    }
    return -1;
}

bool check_early_return() {
    // No intervening opens in this single-threaded test can reuse the descriptor.
    const int fd = read_empty_file();
    return fd >= 0 && fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        return 2;
    }
    const std::string_view test{argv[1]};
    if (test == "version" && argc == 3) {
        if (modelshield::version() == argv[2]) {
            return 0;
        }
        std::cerr << "Expected " << argv[2] << ", got " << modelshield::version() << '\n';
        return 1;
    }
    if (test == "move") {
        return check_move() ? 0 : 1;
    }
    if (test == "early") {
        return check_early_return() ? 0 : 1;
    }
    return 2;
}
