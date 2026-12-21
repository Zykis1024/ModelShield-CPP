#include "verified_input.hpp"
#include "descriptor.hpp"

#include <fcntl.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#ifdef __linux__
#include <sys/mman.h>
#endif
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

InputFile private_scratch(const LoadPolicy& policy, std::uint64_t plaintext) {
    const auto& directory = policy.scratch_directory;
    if (policy.scratch_mode == ScratchMode::sealed_memfd) {
        if (!directory.empty() || policy.scratch_reserve_bytes) throw PackageError("invalid_scratch_policy");
#ifdef __linux__
        Descriptor fd(memfd_create("modelshield", MFD_CLOEXEC | MFD_ALLOW_SEALING));
        if (fd.get() < 0 || fchmod(fd.get(), 0600) != 0) throw PackageError("memfd_unavailable");
        auto file = fd.stream("w+b");
        if (!file || std::setvbuf(file.get(), nullptr, _IONBF, 0) != 0) {
            throw PackageError("scratch_create_failed");
        }
        return file;
#else
        throw PackageError("memfd_unavailable");
#endif
    }
    if (policy.scratch_mode != ScratchMode::private_file) throw PackageError("invalid_scratch_policy");
    if (directory.empty() || directory.native().find('\0') != std::string::npos) {
        throw PackageError("invalid_scratch_directory");
    }
    Descriptor dir(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct stat st{};
    if (dir.get() < 0 || fstat(dir.get(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) {
        throw PackageError("invalid_scratch_directory");
    }
    if (policy.scratch_reserve_bytes) {
        struct statvfs info{};
        if (::fstatvfs(dir.get(), &info) != 0 ||
            !scratch_fits(info.f_bavail, info.f_frsize, plaintext, policy.scratch_reserve_bytes))
            throw PackageError("scratch_capacity");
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

void seal_scratch(std::FILE* file, ScratchMode mode) {
    if (mode == ScratchMode::private_file) return;
#ifdef __linux__
    constexpr int required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    const int fd = fileno(file);
    if (mode == ScratchMode::sealed_memfd && fcntl(fd, F_ADD_SEALS, required) == 0) {
        const int actual = fcntl(fd, F_GET_SEALS);
        if (actual >= 0 && (actual & required) == required) return;
    }
#else
    (void)file;
#endif
    throw PackageError("scratch_seal_failed");
}

void VerifiedInput::close_checked() {
    if (file_ && std::fclose(file_.release()) != 0) {
        throw PackageError("scratch_close_failed");
    }
}
}  // namespace modelshield::detail
