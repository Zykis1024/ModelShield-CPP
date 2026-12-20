#include "verified_input.hpp"
#include "descriptor.hpp"

#include <fcntl.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>

namespace modelshield::detail {
namespace {
std::string unique_name() {
    std::array<unsigned char, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
        throw PackageError("scratch_create_failed");
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string name = ".modelshield-";
    for (const auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return name;
}
}  // namespace

InputFile private_scratch(const std::filesystem::path& directory) {
    if (directory.empty() || directory.native().find('\0') != std::string::npos) {
        throw PackageError("invalid_scratch_directory");
    }
    Descriptor dir(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct stat st{};
    if (dir.get() < 0 || fstat(dir.get(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) {
        throw PackageError("invalid_scratch_directory");
    }
    const auto name = unique_name();
    Descriptor fd(openat(dir.get(), name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (fd.get() < 0) {
        throw PackageError("scratch_create_failed");
    }
    // No plaintext is written while a directory entry exists. Both operations
    // are relative to the same pinned directory, even if its path changes.
    if (unlinkat(dir.get(), name.c_str(), 0) != 0 || fstat(fd.get(), &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_nlink != 0 || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600) {
        throw PackageError("scratch_isolation_failed");
    }
    auto file = fd.stream("w+b");
    if (!file) {
        throw PackageError("scratch_create_failed");
    }
    return file;
}

void VerifiedInput::close_checked() {
    if (file_ && std::fclose(file_.release()) != 0) {
        throw PackageError("scratch_close_failed");
    }
}
}  // namespace modelshield::detail
