#include "modelshield/package.hpp"
#include "manifest.hpp"
#include "signature.hpp"
#include "sealed_stream.hpp"
#include "descriptor.hpp"
#include "verified_input.hpp"
#include "trust.hpp"

#include <openssl/evp.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <utility>

namespace modelshield {
namespace {
namespace fs = std::filesystem;
using detail::InputFile;
constexpr char manifest_name[] = "manifest.json";
constexpr char signature_name[] = "manifest.sig";
constexpr char private_name[] = "publisher.pem";
constexpr char public_name[] = "publisher.pub.pem";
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
    auto file = detail::Descriptor(fd).stream(mode);
    if (!file) {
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
            fs::remove(directory_ / signature_name, ignored);
            fs::remove(directory_ / private_name, ignored);
            fs::remove(directory_ / public_name, ignored);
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

using Directory = std::unique_ptr<DIR, CloseDir>;
enum class Layout { plain, authenticated };

Directory open_package(fs::path root, Layout layout) {
    check_path(root);
    if (!root.has_filename()) {
        root = root.parent_path();
    }
    detail::Descriptor fd(open(root.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (fd.get() < 0) {
        throw PackageError("invalid_directory");
    }
    Directory dir(fdopendir(fd.get()));
    if (!dir) {
        throw PackageError("invalid_directory");
    }
    fd.release();
    bool manifest = false;
    bool weights = false;
    bool signature = false;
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
        } else if (layout == Layout::authenticated && name == signature_name) {
            signature = true;
        } else if (name != "." && name != "..") {
            throw PackageError("unexpected_entry");
        }
    }
    if (!manifest || !weights || (layout == Layout::authenticated && !signature)) {
        throw PackageError("missing_entry");
    }

    return dir;
}

std::string read_manifest(int fd) {
    auto input = open_input(fd, manifest_name);
    if (!input.size || input.size > max_manifest_bytes) {
        throw PackageError("invalid_manifest_size");
    }
    std::string bytes(static_cast<std::size_t>(input.size), '\0');
    if (std::fread(bytes.data(), 1, bytes.size(), input.file.get()) != bytes.size()) {
        throw PackageError("read_failed");
    }
    check_end(input.file.get());
    return bytes;
}

void check_payload(int fd, const FileInfo& expected, std::FILE* output) {
    auto payload = open_input(fd, payload_name);
    if (payload.size != expected.bytes) {
        throw PackageError("size_mismatch");
    }
    if (transfer(payload, output).sha256 != expected.sha256) {
        throw PackageError("digest_mismatch");
    }
}

PlainPackage read_package(const fs::path& root, std::FILE* output) {
    auto dir = open_package(root, Layout::plain);
    const int fd = dirfd(dir.get());
    auto pkg = parse_plain_manifest(read_manifest(fd));
    check_payload(fd, pkg.payload, output);
    return pkg;
}

FileInfo copy_weights(const Stage& stage, Reader& input) {
    auto weights = open_output(stage.path(payload_name));
    auto info = transfer(input, weights.get());
    finish(weights);
    return info;
}

void write_member(const Stage& stage, const char* name, const auto& bytes) {
    auto file = open_output(stage.path(name));
    write_all(file.get(), bytes.data(), bytes.size());
    finish(file);
}

struct stat file_status(const Reader& reader) {
    struct stat st{};
    if (fstat(fileno(reader.file.get()), &st) != 0) {
        throw PackageError("invalid_file");
    }
    return st;
}

bool same_file(const struct stat& a, const struct stat& b) {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

detail::Key publisher_key(const fs::path& path, const Reader& weights) {
    auto file = open_input(AT_FDCWD, path);
    const auto st = file_status(file);
    if (st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        throw PackageError("private_key_permissions");
    }
    if (same_file(st, file_status(weights))) {
        throw PackageError("key_is_payload");
    }
    return detail::read_key(file.file.get(), file.size, detail::KeyRole::publisher);
}

void reject_member_key(const Reader& file, int fd) {
    const auto st = file_status(file);
    for (const char* name : {manifest_name, signature_name, payload_name}) {
        struct stat member{};
        if (fstatat(fd, name, &member, AT_SYMLINK_NOFOLLOW) != 0) {
            throw PackageError("missing_entry");
        }
        if (same_file(st, member)) {
            throw PackageError("key_in_package");
        }
    }
}

detail::Key verifier_key(const fs::path& path, int fd) {
    auto file = open_input(AT_FDCWD, path);
    reject_member_key(file, fd);
    return detail::read_key(file.file.get(), file.size, detail::KeyRole::verifier);
}

std::string authenticated_manifest(int fd, const fs::path& trusted_public_key,
                                   std::string* key_id = nullptr) {
    const auto bytes = read_manifest(fd);
    auto input = open_input(fd, signature_name);
    detail::Signature signature{};
    if (input.size != signature.size()) {
        throw PackageError("invalid_signature_size");
    }
    if (std::fread(signature.data(), 1, signature.size(), input.file.get()) != signature.size()) {
        throw PackageError("read_failed");
    }
    check_end(input.file.get());
    const auto key = verifier_key(trusted_public_key, fd);
    // Authenticate the exact buffer we parse, before interpreting any fields.
    detail::verify(key.get(), bytes, signature);
    if (key_id) *key_id = detail::key_id(key.get());
    return bytes;
}

void check_release(const auto& pkg, const std::optional<ExpectedRelease>& expected) {
    if (expected && (pkg.model_id != expected->model_id ||
                     pkg.model_version != expected->model_version)) {
        throw PackageError("release_mismatch");
    }
}

SignedPackage read_signed(const fs::path& root, const fs::path& trusted_public_key,
                          const std::optional<ExpectedRelease>& expected, std::FILE* output) {
    auto dir = open_package(root, Layout::authenticated);
    const int fd = dirfd(dir.get());
    const auto pkg = detail::parse_signed_manifest(authenticated_manifest(fd, trusted_public_key));
    check_release(pkg, expected);
    check_payload(fd, pkg.payload, output);
    return pkg;
}

Reader open_data_key(const fs::path& path) {
    auto file = open_input(AT_FDCWD, path);
    const auto st = file_status(file);
    if (st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        throw PackageError("data_key_permissions");
    }
    if (file.size != detail::data_key_bytes) {
        throw PackageError("invalid_data_key");
    }
    // Avoid leaving a second buffered copy of the raw key inside stdio.
    if (std::setvbuf(file.file.get(), nullptr, _IONBF, 0) != 0) {
        throw PackageError("key_read_failed");
    }
    return file;
}

SealedPackage read_sealed(const fs::path& root, const fs::path& trusted_public_key,
                          const fs::path& data_key, const std::optional<ExpectedRelease>& expected,
                          const auto& open_destination, detail::VerificationTimes* times = nullptr) {
    using Clock = std::chrono::steady_clock;
    using Millis = std::chrono::duration<double, std::milli>;
    auto dir = open_package(root, Layout::authenticated);
    const int fd = dirfd(dir.get());
    const auto begin = Clock::now();
    std::string fingerprint;
    const auto bytes = authenticated_manifest(fd, trusted_public_key, &fingerprint);
    if (times) times->manifest_ms = Millis(Clock::now() - begin).count();
    const auto pkg = detail::parse_sealed_manifest(bytes);
    if (pkg.publication && pkg.publication->key_id != fingerprint) {
        throw PackageError("key_id_mismatch");
    }
    check_release(pkg, expected);
    auto payload = open_input(fd, payload_name);
    if (payload.size != pkg.payload.bytes) {
        throw PackageError("size_mismatch");
    }
    auto secret = open_data_key(data_key);
    reject_member_key(secret, fd);
    auto* destination = open_destination(pkg);
    const auto start = Clock::now();
    detail::decrypt_stream(payload.file.get(), destination, secret.file.get(), pkg);
    if (times) times->stream_ms = Millis(Clock::now() - start).count();
    return pkg;
}

void sign_and_publish(Stage& stage, EVP_PKEY* key, const std::string& bytes) {
    const auto signature = detail::sign(key, bytes);
    write_member(stage, manifest_name, bytes);
    write_member(stage, signature_name, signature);
    stage.publish(false);
}
}  // namespace

detail::Key detail::administrative_key(const fs::path& path, KeyRole role) {
    auto file = open_input(AT_FDCWD, path);
    const auto st = file_status(file);
    if (role == KeyRole::publisher && (st.st_uid != geteuid() || (st.st_mode & 0077) != 0)) {
        throw PackageError("private_key_permissions");
    }
    return read_key(file.file.get(), file.size, role);
}

SealedPackage admit_release(const fs::path& package, const LoadPolicy& policy) {
    if (!policy.trust_store) throw PackageError("trust_required");
    auto input = detail::VerifiedInput::open(package, policy);
    input.close_checked();
    return input.metadata();
}

detail::VerifiedInput detail::VerifiedInput::open(const fs::path& package, const LoadPolicy& policy,
                                                  detail::VerificationTimes* times) {
    if (policy.expected.model_id.empty() || policy.expected.model_version.empty() ||
        !policy.max_plaintext_bytes || policy.max_plaintext_bytes > max_payload_bytes) {
        throw PackageError("invalid_load_policy");
    }
    InputFile file;
    auto pkg = read_sealed(package, policy.trusted_public_key, policy.data_key, policy.expected,
        [&](const SealedPackage& release) {
            if (release.plaintext_bytes > policy.max_plaintext_bytes) {
                throw PackageError("plaintext_limit");
            }
            if (policy.payload_sha256 && *policy.payload_sha256 != release.payload.sha256) {
                throw PackageError("payload_pin_mismatch");
            }
            check_trust(policy, release, false);
            file = private_scratch(policy.scratch_directory);
            return file.get();
        }, times);
    // The signed ciphertext digest, final tag and EOF have all been checked.
    struct stat st{};
    if (std::fflush(file.get()) != 0 || std::ferror(file.get()) ||
        fstat(fileno(file.get()), &st) != 0 || st.st_nlink != 0 || st.st_size < 0 ||
        static_cast<std::uint64_t>(st.st_size) != pkg.plaintext_bytes) {
        throw PackageError("write_failed");
    }
    if (std::fseek(file.get(), 0, SEEK_SET) != 0 || std::ftell(file.get()) != 0) {
        throw PackageError("scratch_rewind_failed");
    }
    // Re-read under the store lock. A key or floor can change during decryption.
    check_trust(policy, pkg, true);
    return VerifiedInput(std::move(file), std::move(pkg));
}

FileInfo inspect_file(const fs::path& input) {
    auto reader = open_input(AT_FDCWD, input);
    return transfer(reader);
}

PlainPackage pack_plain(const fs::path& input, const fs::path& destination,
                        std::string model_id, std::string model_version) {
    detail::validate_metadata(model_id, model_version);
    auto reader = open_input(AT_FDCWD, input);
    Stage stage(destination);
    PlainPackage pkg{std::move(model_id), std::move(model_version), copy_weights(stage, reader)};
    write_member(stage, manifest_name, pkg.manifest());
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

void generate_publisher_keys(const fs::path& directory) {
    Stage stage(directory);
    auto secret = open_output(stage.path(private_name));
    auto public_key = open_output(stage.path(public_name));
    detail::generate_keys(secret.get(), public_key.get());
    finish(secret);
    finish(public_key);
    stage.publish(false);
}

SignedPackage pack_signed(const fs::path& input, const fs::path& destination,
                          std::string model_id, std::string model_version,
                          const fs::path& private_key) {
    detail::validate_metadata(model_id, model_version);
    auto reader = open_input(AT_FDCWD, input);
    auto key = publisher_key(private_key, reader);
    Stage stage(destination);
    SignedPackage pkg{std::move(model_id), std::move(model_version), copy_weights(stage, reader)};
    sign_and_publish(stage, key.get(), pkg.manifest());
    return pkg;
}

SignedPackage verify_signed(const fs::path& package, const fs::path& trusted_public_key,
                            std::optional<ExpectedRelease> expected) {
    return read_signed(package, trusted_public_key, expected, nullptr);
}

SignedPackage extract_signed(const fs::path& package, const fs::path& destination,
                             const fs::path& trusted_public_key,
                             std::optional<ExpectedRelease> expected) {
    Stage stage(destination);
    auto out = open_output(stage.path(payload_name));
    auto pkg = read_signed(package, trusted_public_key, expected, out.get());
    finish(out);
    stage.publish(true);
    return pkg;
}

void generate_data_key(const fs::path& destination) {
    Stage stage(destination);
    auto key = open_output(stage.path(payload_name));
    if (std::setvbuf(key.get(), nullptr, _IONBF, 0) != 0) {
        throw PackageError("write_failed");
    }
    detail::write_data_key(key.get());
    finish(key);
    stage.publish(true);
}

static SealedPackage pack_encrypted(const fs::path& input, const fs::path& destination,
    std::string model_id, std::string model_version, const fs::path& private_key,
    const fs::path& data_key, std::optional<Publication> publication) {
    detail::validate_metadata(model_id, model_version);
    auto reader = open_input(AT_FDCWD, input);
    auto signer = publisher_key(private_key, reader);
    auto secret = open_data_key(data_key);
    if (same_file(file_status(secret), file_status(reader))) {
        throw PackageError("key_is_payload");
    }
    Stage stage(destination);
    auto out = open_output(stage.path(payload_name));
    SealedPackage pkg{std::move(model_id), std::move(model_version), {}, reader.size};
    if (publication) {
        detail::validate_metadata(publication->publisher, "v2");
        if (!publication->sequence) throw PackageError("invalid_sequence");
        publication->key_id = detail::key_id(signer.get());
        pkg.publication = std::move(publication);
    }
    pkg.payload = detail::encrypt_stream(reader.file.get(), out.get(), secret.file.get(), pkg);
    finish(out);
    sign_and_publish(stage, signer.get(), pkg.manifest());
    return pkg;
}

SealedPackage pack_sealed(const fs::path& input, const fs::path& destination,
                          std::string model_id, std::string model_version,
                          const fs::path& private_key, const fs::path& data_key) {
    return pack_encrypted(input, destination, std::move(model_id), std::move(model_version),
                          private_key, data_key, std::nullopt);
}

SealedPackage pack_release(const fs::path& input, const fs::path& destination,
    std::string model_id, std::string model_version, const fs::path& private_key,
    const fs::path& data_key, std::string publisher, std::uint64_t sequence) {
    return pack_encrypted(input, destination, std::move(model_id), std::move(model_version),
                          private_key, data_key, Publication{std::move(publisher), sequence, {}});
}

SealedPackage verify_sealed(const fs::path& package, const fs::path& trusted_public_key,
                            const fs::path& data_key, std::optional<ExpectedRelease> expected) {
    return read_sealed(package, trusted_public_key, data_key, expected,
                       [](const auto&) -> std::FILE* { return nullptr; });
}

SealedPackage extract_sealed(const fs::path& package, const fs::path& destination,
                             const fs::path& trusted_public_key, const fs::path& data_key,
                             std::optional<ExpectedRelease> expected) {
    Stage stage(destination);
    auto out = open_output(stage.path(payload_name));
    const auto pkg = read_sealed(package, trusted_public_key, data_key, expected,
                                 [&](const auto&) { return out.get(); });
    finish(out);
    stage.publish(true);
    return pkg;
}
}  // namespace modelshield
