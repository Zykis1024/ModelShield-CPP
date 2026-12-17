#include "modelshield/package.hpp"
#include "manifest.hpp"
#include "file.hpp"

#include <openssl/evp.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <utility>

namespace modelshield {
namespace {
namespace fs = std::filesystem;
using detail::InputFile;
constexpr char manifest_name[] = "manifest.json";
constexpr char payload_name[] = "weights.bin";

void check_path(const fs::path& path) {
    if (path.empty() || path.native().find('\0') != std::string::npos) {
        throw PackageError("invalid_path");
    }
}

InputFile stream(int fd, const char* mode) {
    if (fd < 0) {
        throw PackageError("open_failed");
    }
    InputFile file{fdopen(fd, mode)};
    if (!file) {
        close(fd);
        throw PackageError("open_failed");
    }
    return file;
}

struct Reader {
    InputFile file;
    std::uint64_t size;
};

Reader open_input(int dir, const fs::path& path) {
    check_path(path);
    const int fd = openat(dir, path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    auto file = stream(fd, "rb");
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        throw PackageError("invalid_file");
    }
    return {std::move(file), static_cast<std::uint64_t>(st.st_size)};
}

InputFile open_output(const fs::path& path) {
    return stream(open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600), "wb");
}

void finish(InputFile& file) {
    if (std::fclose(file.release()) != 0) {
        throw PackageError("write_failed");
    }
}

void write_all(std::FILE* out, const void* data, std::size_t n) {
    if (std::fwrite(data, 1, n, out) != n) {
        throw PackageError("write_failed");
    }
}

void check_end(std::FILE* in) {
    if (std::fgetc(in) != EOF || std::ferror(in)) {
        throw PackageError("read_failed");
    }
}

// Hash and optionally copy exactly the bytes from one open handle.
FileInfo transfer(Reader& input, std::FILE* output = nullptr) {
    if (!input.size || input.size > max_payload_bytes) {
        throw PackageError("invalid_size");
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw PackageError("hash_failed");
    }
    std::array<unsigned char, 65536> buffer;
    auto remaining = input.size;
    while (remaining > 0) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buffer.size()));
        if (std::fread(buffer.data(), 1, n, input.file.get()) != n) {
            throw PackageError("read_failed");
        }
        if (EVP_DigestUpdate(ctx.get(), buffer.data(), n) != 1) {
            throw PackageError("hash_failed");
        }
        if (output) {
            write_all(output, buffer.data(), n);
        }
        remaining -= n;
    }
    check_end(input.file.get());
    std::array<unsigned char, 32> digest{};
    unsigned int length{};
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &length) != 1 || length != digest.size()) {
        throw PackageError("hash_failed");
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string hash;
    hash.reserve(64);
    for (const auto byte : digest) {
        hash += hex[byte >> 4];
        hash += hex[byte & 15];
    }
    return {input.size, std::move(hash)};
}

// Destination parents are trusted local directories. Exclusive rename is
// essential even after the early existence check (another publisher may win).
class Stage {
public:
    explicit Stage(const fs::path& output) : destination_(output) {
        check_path(output);
        const auto leaf = output.filename();
        if (leaf.empty() || leaf == "." || leaf == "..") {
            throw PackageError("invalid_path");
        }
        struct stat st{};
        if (lstat(output.c_str(), &st) == 0) {
            throw PackageError("destination_exists");
        }
        if (errno != ENOENT) {
            throw PackageError("open_failed");
        }
        auto pattern = (output.parent_path() / ".modelshield-XXXXXX").string();
        if (!mkdtemp(pattern.data())) {
            throw PackageError("open_failed");
        }
        directory_ = std::move(pattern);
    }
    Stage(const Stage&) = delete;
    Stage& operator=(const Stage&) = delete;
    ~Stage() {
        if (!directory_.empty()) {
            std::error_code ignored;
            fs::remove(directory_ / payload_name, ignored);
            fs::remove(directory_ / manifest_name, ignored);
            fs::remove(directory_, ignored);
        }
    }
    fs::path path(const char* name) const { return directory_ / name; }

    void publish(bool single_file) {
        const auto source = single_file ? path(payload_name) : directory_;
#ifdef __APPLE__
        const int result = renamex_np(source.c_str(), destination_.c_str(), RENAME_EXCL);
#else
        const int result = renameat2(AT_FDCWD, source.c_str(), AT_FDCWD,
                                     destination_.c_str(), RENAME_NOREPLACE);
#endif
        if (result != 0) {
            throw PackageError(errno == EEXIST ? "destination_exists" : "publish_failed");
        }
        if (!single_file) {
            directory_.clear();
        }
    }

private:
    fs::path destination_;
    fs::path directory_;
};

struct CloseDir {
    void operator()(DIR* dir) const noexcept { closedir(dir); }
};

PlainPackage read_package(fs::path root, std::FILE* output) {
    check_path(root);
    if (!root.has_filename()) {
        root = root.parent_path();
    }
    const int fd = open(root.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        throw PackageError("invalid_directory");
    }
    std::unique_ptr<DIR, CloseDir> dir(fdopendir(fd));
    if (!dir) {
        close(fd);
        throw PackageError("invalid_directory");
    }
    bool manifest = false;
    bool weights = false;
    for (;;) {
        errno = 0;
        const auto* entry = readdir(dir.get());
        if (!entry) {
            if (errno != 0) {
                throw PackageError("read_failed");
            }
            break;
        }
        const std::string_view name{entry->d_name};
        if (name == manifest_name) {
            manifest = true;
        } else if (name == payload_name) {
            weights = true;
        } else if (name != "." && name != "..") {
            throw PackageError("unexpected_entry");
        }
    }
    if (!manifest || !weights) {
        throw PackageError("missing_entry");
    }

    auto input = open_input(dirfd(dir.get()), manifest_name);
    if (!input.size || input.size > max_manifest_bytes) {
        throw PackageError("invalid_manifest_size");
    }
    std::string bytes(static_cast<std::size_t>(input.size), '\0');
    if (std::fread(bytes.data(), 1, bytes.size(), input.file.get()) != bytes.size()) {
        throw PackageError("read_failed");
    }
    check_end(input.file.get());
    auto pkg = parse_plain_manifest(bytes);
    auto payload = open_input(dirfd(dir.get()), payload_name);
    if (payload.size != pkg.payload.bytes) {
        throw PackageError("size_mismatch");
    }
    if (transfer(payload, output).sha256 != pkg.payload.sha256) {
        throw PackageError("digest_mismatch");
    }
    return pkg;
}
}  // namespace

FileInfo inspect_file(const fs::path& input) {
    auto reader = open_input(AT_FDCWD, input);
    return transfer(reader);
}

PlainPackage pack_plain(const fs::path& input, const fs::path& destination,
                        std::string model_id, std::string model_version) {
    detail::validate_metadata(model_id, model_version);
    auto reader = open_input(AT_FDCWD, input);
    Stage stage(destination);
    auto weights = open_output(stage.path(payload_name));
    PlainPackage pkg{std::move(model_id), std::move(model_version), transfer(reader, weights.get())};
    finish(weights);
    const auto text = pkg.manifest();
    auto manifest = open_output(stage.path(manifest_name));
    write_all(manifest.get(), text.data(), text.size());
    finish(manifest);
    stage.publish(false);
    return pkg;
}

PlainPackage inspect_plain(const fs::path& package) {
    return read_package(package, nullptr);
}

PlainPackage extract_plain(const fs::path& package, const fs::path& destination) {
    Stage stage(destination);
    auto out = open_output(stage.path(payload_name));
    auto pkg = read_package(package, out.get());
    finish(out);
    stage.publish(true);
    return pkg;
}
}  // namespace modelshield
