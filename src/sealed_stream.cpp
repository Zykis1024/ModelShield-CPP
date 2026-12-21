#include "sealed_stream.hpp"
#include "digest.hpp"

#include <sodium.h>
#ifdef MODELSHIELD_LOCK_KEYS
#include <sys/mman.h>
#include <span>
#endif

#include <algorithm>
#include <array>
#include <memory>
#include <condition_variable>
#include <exception>
#include <mutex>
#include <thread>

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
    PayloadDigest hash;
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
        sodium_memzero(stream->plain.data(), n);
        left -= n;
    }
    require_eof(input);
    return {size, hash.finish()};
}

// Only the producer reads and hashes ciphertext. The consumer checks each
// authenticated record in wire order and retains exclusive use of the key state.
static void read_ahead(std::FILE* input, PayloadDigest& hash, std::uint64_t bytes,
                       const auto& consume) {
    constexpr auto record = sealed_chunk_bytes + overhead;
    constexpr auto batch = 8 * record;
    struct Slot { std::array<unsigned char, batch> data; bool ready = false; };
    auto slots = std::make_unique<Slot[]>(2);
    std::mutex mutex;
    std::condition_variable changed;
    std::exception_ptr failure;
    bool stopped = false;
    std::thread producer([&] {
        try {
            auto left = bytes;
            for (unsigned i = 0; left; i ^= 1) {
                auto& slot = slots[i];
                std::unique_lock lock(mutex);
                changed.wait(lock, [&] { return stopped || !slot.ready; });
                if (stopped) return;
                lock.unlock();
                const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, batch));
                read_exact(input, slot.data.data(), n);
                hash.add(slot.data.data(), n);
                left -= n;
                lock.lock();
                slot.ready = true;
                changed.notify_one();
            }
        } catch (...) {
            std::lock_guard lock(mutex);
            failure = std::current_exception();
            changed.notify_one();
        }
    });
    try {
        auto left = bytes;
        for (unsigned i = 0; left; i ^= 1) {
            auto& slot = slots[i];
            std::unique_lock lock(mutex);
            changed.wait(lock, [&] { return failure || slot.ready; });
            if (failure) std::rethrow_exception(failure);
            lock.unlock();
            const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, batch));
            for (std::size_t offset = 0; offset < n; offset += record)
                consume(slot.data.data() + offset);
            left -= n;
            lock.lock();
            slot.ready = false;
            changed.notify_one();
        }
    } catch (...) {
        {
            std::lock_guard lock(mutex);
            stopped = true;
            changed.notify_one();
        }
        producer.join();
        throw;
    }
    producer.join();
}

void decrypt_stream(std::FILE* input, std::FILE* output, std::FILE* key,
                    const SealedPackage& pkg, bool pipeline) {
    initialize();
    auto stream = std::make_unique<Stream>();
    Header header{};
    read_exact(input, header.data(), header.size());
    start(*stream, header, key, false);
    PayloadDigest hash;
    hash.add(header.data(), header.size());
    const auto ad = associated_data(pkg);
    auto left = pkg.plaintext_bytes;
    const auto consume = [&](const unsigned char* cipher) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, sealed_chunk_bytes));
        unsigned long long written = 0;
        unsigned char tag = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(
                &stream->state, stream->plain.data(), &written, &tag, cipher,
                n + overhead, reinterpret_cast<const unsigned char*>(ad.data()), ad.size()) != 0) {
            throw PackageError("authentication_failed");
        }
        if (tag != tag_for(left) || written != n) {
            throw PackageError("invalid_stream");
        }
        if (output) {
            write_exact(output, stream->plain.data(), n);
        }
        sodium_memzero(stream->plain.data(), n);
        left -= n;
    };
    if (pipeline) {
        read_ahead(input, hash, sealed_size(left) - header_bytes, consume);
    } else {
        while (left) {
            const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, sealed_chunk_bytes));
            read_exact(input, stream->cipher.data(), n + overhead);
            hash.add(stream->cipher.data(), n + overhead);
            consume(stream->cipher.data());
        }
    }
    require_eof(input);
    if (hash.finish() != pkg.payload.sha256) {
        throw PackageError("digest_mismatch");
    }
}
}  // namespace modelshield::detail
