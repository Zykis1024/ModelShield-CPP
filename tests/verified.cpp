#include "verified_input.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string_view>

namespace {
using namespace modelshield;
namespace fs = std::filesystem;

void require(bool ok, const char* reason) {
    if (!ok) throw std::runtime_error(reason);
}

struct Temp {
    fs::path root;
    Temp() {
        auto pattern = (fs::temp_directory_path() / "verified-XXXXXXXX").string();
        require(mkdtemp(pattern.data()) != nullptr, "mkdtemp");
        root = pattern;
    }
    ~Temp() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }
};

void test(std::string_view scenario) {
    static_assert(detail::scratch_fits(3, 4096, 4097, 4096));
    static_assert(!detail::scratch_fits(2, 4096, 4097, 1));
    static_assert(!detail::scratch_fits(UINT64_MAX, 1, UINT64_MAX, 1));
    static_assert(!detail::scratch_fits(1, 0, 1, 1));
    Temp temp;
    const auto& root = temp.root;
    const auto package = root / "release";
    const auto scratch = root / "scratch";
    fs::create_directory(scratch);
    fs::permissions(scratch, fs::perms::owner_all);
    const auto keys = root / "keys";
    LoadPolicy policy{keys / "publisher.pub.pem", root / "data.key", scratch, {"demo", "v1"}};
    generate_publisher_keys(keys);
    generate_data_key(policy.data_key);
    policy.pipeline_reads = scenario == "pipeline";
    const std::string original(sealed_chunk_bytes * (policy.pipeline_reads ? 25 : 2) + 3, 'x');
    std::ofstream(root / "input", std::ios::binary) << original;
    const auto pkg = pack_sealed(root / "input", package, "demo", "v1",
                                 keys / "publisher.pem", policy.data_key);
    policy.max_plaintext_bytes = original.size();
    policy.payload_sha256 = pkg.payload.sha256;
    const auto open = [&] { return detail::VerifiedInput::open(package, policy); };
    const auto rejects = [&](std::string_view reason) {
        try {
            (void)open();
        } catch (const PackageError& e) {
            require(e.what() == reason, e.what());
            require(fs::is_empty(scratch), "residue");
            return;
        }
        throw std::runtime_error("accepted invalid policy");
    };
    policy.scratch_reserve_bytes = UINT64_MAX;
    rejects("scratch_capacity");
    policy.scratch_reserve_bytes = 1;
    (void)open();
    policy.scratch_reserve_bytes = 0;
    if (scenario == "pipeline") {
        auto input = open();
        std::string result(original.size(), ' ');
        require(std::fread(result.data(), 1, result.size(), input.borrow()) == result.size()
                && result == original, "pipeline handoff");
        input.close_checked();
        std::fstream wire(package / "weights.bin", std::ios::in | std::ios::out | std::ios::binary);
        wire.seekg(35);
        const int byte = wire.get();
        wire.seekp(35);
        wire.put(static_cast<char>(byte ^ 1));
        wire.close();
        rejects("authentication_failed");
    } else if (scenario == "memfd") {
        policy.scratch_mode = static_cast<ScratchMode>(99);
        rejects("invalid_scratch_policy");
        policy.scratch_mode = ScratchMode::sealed_memfd;
        rejects("invalid_scratch_policy");
        policy.scratch_directory.clear();
#ifdef __linux__
        auto input = open();
        const int fd = fileno(input.borrow());
        const int flags = fcntl(fd, F_GETFD);
        require(flags >= 0 && (flags & FD_CLOEXEC), "inheritable handle");
        require(pwrite(fd, "y", 1, 0) == -1 && errno == EPERM, "mutable");
        require(ftruncate(fd, 0) == -1 && errno == EPERM, "shrink");
        require(ftruncate(fd, static_cast<off_t>(original.size() + 1)) == -1 && errno == EPERM, "grow");
        std::string bytes(original.size(), '\0');
        require(std::fread(bytes.data(), 1, bytes.size(), input.borrow()) == bytes.size() &&
                bytes == original, "changed bytes");
        input.close_checked();
        policy.max_plaintext_bytes--;
        rejects("plaintext_limit");
#else
        rejects("memfd_unavailable");
#endif
    } else if (scenario == "handoff") {
        auto input = open();
        auto* file = input.borrow();
        const int fd = fileno(file);
        struct stat st{};
        const int flags = fcntl(fd, F_GETFD);
        require(flags >= 0 && (flags & FD_CLOEXEC), "inheritable handle");
        require(fstat(fd, &st) == 0 && st.st_nlink == 0 && (st.st_mode & 0777) == 0600 &&
                st.st_uid == geteuid() && std::ftell(file) == 0, "bad scratch state");
        require(fs::is_empty(scratch), "named plaintext");
        // Remove both original and delivery inputs before reading the verified handle.
        fs::remove(root / "input");
        fs::rename(package, root / "old");
        std::ofstream(package) << "replacement";
        std::string bytes(original.size(), '\0');
        require(std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size() &&
                std::fgetc(file) == EOF && !std::ferror(file) && bytes == original, "changed bytes");
        input.close_checked();
        require(fcntl(fd, F_GETFD) < 0 && !input.borrow(), "not closed");
    } else if (scenario == "policy") {
        const auto valid = policy;
        policy.max_plaintext_bytes--;
        rejects("plaintext_limit");
        policy = valid;
        policy.payload_sha256 = std::string(64, '0');
        rejects("payload_pin_mismatch");
        policy = valid;
        policy.expected.model_id = "";
        rejects("invalid_load_policy");
        policy = valid;
        policy.expected.model_version = "v0";
        rejects("release_mismatch");
        policy = valid;
        fs::create_directory_symlink(scratch, root / "alias");
        policy.scratch_directory = root / "alias";
        rejects("invalid_scratch_directory");
        policy = valid;
        fs::permissions(scratch, fs::perms::group_read, fs::perm_options::add);
        rejects("invalid_scratch_directory");
    } else if (scenario == "abrupt_exit") {
        const auto pid = fork();
        require(pid >= 0, "fork");
        if (pid == 0) {
            try {
                auto input = open();
                _exit(input.borrow() && fs::is_empty(scratch) ? 0 : 2);  // skip destructors
            } catch (...) {
                _exit(3);
            }
        }
        int status = 0;
        require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                WEXITSTATUS(status) == 0 && fs::is_empty(scratch), "abrupt exit");
    } else {
        throw std::runtime_error("unknown scenario");
    }
}
}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 2) return 2;
        test(argv[1]);
    } catch (const std::exception& err) {
        std::cerr << err.what() << '\n';
        return 1;
    }
}
