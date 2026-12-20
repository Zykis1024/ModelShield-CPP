#include "sealed_stream.hpp"

#include <sodium.h>
#ifdef MODELSHIELD_LOCK_KEYS
#include <sys/mman.h>
#include <span>
#endif

#include <algorithm>
#include <array>
#include <memory>

namespace modelshield::detail {
namespace {
constexpr auto header_bytes = crypto_secretstream_xchacha20poly1305_HEADERBYTES;
constexpr auto overhead = crypto_secretstream_xchacha20poly1305_ABYTES;
static_assert(data_key_bytes == crypto_secretstream_xchacha20poly1305_KEYBYTES);
static_assert(header_bytes == 24 && overhead == 17);

void initialize() {
    if (sodium_init() < 0) {
        throw PackageError("crypto_init_failed");
    }
}

void read_exact(std::FILE* file, unsigned char* bytes, std::size_t n) {
    if (std::fread(bytes, 1, n, file) != n) {
        throw PackageError("read_failed");
    }
}

void write_exact(std::FILE* file, const unsigned char* bytes, std::size_t n) {
    if (std::fwrite(bytes, 1, n, file) != n) {
        throw PackageError("write_failed");
    }
}

void require_eof(std::FILE* file) {
    if (std::fgetc(file) != EOF || std::ferror(file)) {
        throw PackageError("read_failed");
    }
}

struct Secret {
#ifdef MODELSHIELD_LOCK_KEYS
    // Never lock/unlock a stack page shared with unrelated secrets.
    static unsigned char* allocate() {
        void* page = mmap(nullptr, data_key_bytes, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) throw PackageError("key_memory_failed");
        if (madvise(page, data_key_bytes, MADV_DONTDUMP) || sodium_mlock(page, data_key_bytes)) {
            munmap(page, data_key_bytes);
            throw PackageError("key_memory_failed");
        }
        return static_cast<unsigned char*>(page);
    }
    std::span<unsigned char, data_key_bytes> bytes{allocate(), data_key_bytes};
    ~Secret() {
        sodium_memzero(bytes.data(), bytes.size());
        sodium_munlock(bytes.data(), bytes.size());
        munmap(bytes.data(), bytes.size());
    }
#else
    std::array<unsigned char, data_key_bytes> bytes{};
    ~Secret() { sodium_memzero(bytes.data(), bytes.size()); }
#endif
    Secret() = default;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
};

// One state and two fixed buffers per stream, regardless of payload size.
struct Stream {
    crypto_secretstream_xchacha20poly1305_state state{};
    std::array<unsigned char, sealed_chunk_bytes> plain{};
    std::array<unsigned char, sealed_chunk_bytes + overhead> cipher{};
    ~Stream() {
        sodium_memzero(&state, sizeof state);
        sodium_memzero(plain.data(), plain.size());
    }
};

using Header = std::array<unsigned char, header_bytes>;

void start(Stream& stream, Header& header, std::FILE* file, bool encrypt) {
    Secret key;
    read_exact(file, key.bytes.data(), key.bytes.size());
    require_eof(file);
    const int status = encrypt
        ? crypto_secretstream_xchacha20poly1305_init_push(&stream.state, header.data(), key.bytes.data())
        : crypto_secretstream_xchacha20poly1305_init_pull(&stream.state, header.data(), key.bytes.data());
    if (status != 0) {
        throw PackageError("stream_init_failed");
    }
}

struct Digest {
    crypto_hash_sha256_state state{};
    Digest() {
        if (crypto_hash_sha256_init(&state) != 0) {
            throw PackageError("hash_failed");
        }
    }
    void add(const unsigned char* data, std::size_t n) {
        if (crypto_hash_sha256_update(&state, data, n) != 0) {
            throw PackageError("hash_failed");
        }
    }
    std::string finish() {
        std::array<unsigned char, crypto_hash_sha256_BYTES> digest{};
        std::array<char, 2 * crypto_hash_sha256_BYTES + 1> hex{};
        if (crypto_hash_sha256_final(&state, digest.data()) != 0 ||
            !sodium_bin2hex(hex.data(), hex.size(), digest.data(), digest.size())) {
            throw PackageError("hash_failed");
        }
        return hex.data();
    }
};

// IDs are validated ASCII labels without LF. Bind each block to its release.
std::string associated_data(const SealedPackage& pkg) {
    if (pkg.publication) {
        const auto& p = *pkg.publication;
        return "modelshield-sealed/v2\n" + p.publisher + "\n" + p.key_id + "\n" +
               std::to_string(p.sequence) + "\n" + pkg.model_id + "\n" +
               pkg.model_version + "\n" + std::to_string(pkg.plaintext_bytes) + "\n";
    }
    return "modelshield-sealed/v1\n" + pkg.model_id + "\n" + pkg.model_version +
           "\n" + std::to_string(pkg.plaintext_bytes) + "\n";
}

unsigned char tag_for(std::uint64_t remaining) {
    return remaining <= sealed_chunk_bytes ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
                                          : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
}
}  // namespace

std::uint64_t sealed_size(std::uint64_t size) {
    if (!size || size > max_payload_bytes) {
        throw PackageError("invalid_size");
    }
    const auto chunks = 1 + (size - 1) / sealed_chunk_bytes;
    return header_bytes + size + chunks * overhead;
}

void write_data_key(std::FILE* output) {
    initialize();
    Secret key;
    crypto_secretstream_xchacha20poly1305_keygen(key.bytes.data());
    write_exact(output, key.bytes.data(), key.bytes.size());
}

FileInfo encrypt_stream(std::FILE* input, std::FILE* output, std::FILE* key,
                        const SealedPackage& pkg) {
    initialize();
    const auto size = sealed_size(pkg.plaintext_bytes);
    auto stream = std::make_unique<Stream>();
    Header header{};
    start(*stream, header, key, true);
    Digest hash;
    hash.add(header.data(), header.size());
    write_exact(output, header.data(), header.size());
    const auto ad = associated_data(pkg);
    auto left = pkg.plaintext_bytes;
    while (left) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, sealed_chunk_bytes));
        read_exact(input, stream->plain.data(), n);
        unsigned long long written = 0;
        if (crypto_secretstream_xchacha20poly1305_push(
                &stream->state, stream->cipher.data(), &written, stream->plain.data(), n,
                reinterpret_cast<const unsigned char*>(ad.data()), ad.size(), tag_for(left)) != 0 ||
            written != n + overhead) {
            throw PackageError("encrypt_failed");
        }
        write_exact(output, stream->cipher.data(), n + overhead);
        hash.add(stream->cipher.data(), n + overhead);
        left -= n;
    }
    require_eof(input);
    return {size, hash.finish()};
}

void decrypt_stream(std::FILE* input, std::FILE* output, std::FILE* key,
                    const SealedPackage& pkg) {
    initialize();
    auto stream = std::make_unique<Stream>();
    Header header{};
    read_exact(input, header.data(), header.size());
    start(*stream, header, key, false);
    Digest hash;
    hash.add(header.data(), header.size());
    const auto ad = associated_data(pkg);
    auto left = pkg.plaintext_bytes;
    while (left) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, sealed_chunk_bytes));
        read_exact(input, stream->cipher.data(), n + overhead);
        hash.add(stream->cipher.data(), n + overhead);
        unsigned long long written = 0;
        unsigned char tag = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(
                &stream->state, stream->plain.data(), &written, &tag, stream->cipher.data(),
                n + overhead, reinterpret_cast<const unsigned char*>(ad.data()), ad.size()) != 0) {
            throw PackageError("authentication_failed");
        }
        if (tag != tag_for(left) || written != n) {
            throw PackageError("invalid_stream");
        }
        if (output) {
            write_exact(output, stream->plain.data(), n);
        }
        left -= n;
    }
    require_eof(input);
    if (hash.finish() != pkg.payload.sha256) {
        throw PackageError("digest_mismatch");
    }
}
}  // namespace modelshield::detail
