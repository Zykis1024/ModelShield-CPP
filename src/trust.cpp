#include "trust.hpp"
#include "manifest.hpp"
#include "descriptor.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <sodium.h>

#include <array>
#include <cerrno>
#include <deque>
#include <limits>
#include <map>
#include <sstream>

namespace modelshield {
namespace {
namespace fs = std::filesystem;
using detail::KeyRole;
using Bytes = std::array<unsigned char, 32>;
constexpr std::size_t max_keys = 128;
constexpr char filename[] = "trust.state";
constexpr char pending[] = ".trust.pending";

std::string hex(const auto& bytes) {
    std::string text(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(text.data(), text.size(), bytes.data(), bytes.size());
    text.pop_back();
    return text;
}

template <std::size_t N>
std::array<unsigned char, N> decode(const std::string& s) {
    std::array<unsigned char, N> out{};
    if (s.size() != N * 2 || s.find_first_not_of("0123456789abcdef") != std::string::npos ||
        sodium_hex2bin(out.data(), N, s.data(), s.size(), nullptr, nullptr, nullptr) != 0) {
        throw PackageError("invalid_hex");
    }
    return out;
}

std::string digest(std::string_view text) {
    Bytes bytes{};
    if (sodium_init() < 0 || crypto_hash_sha256(bytes.data(),
        reinterpret_cast<const unsigned char*>(text.data()), text.size()) != 0) {
        throw PackageError("hash_failed");
    }
    return hex(bytes);
}

Bytes raw(EVP_PKEY* key) {
    Bytes bytes{};
    auto size = bytes.size();
    if (EVP_PKEY_get_raw_public_key(key, bytes.data(), &size) != 1 || size != bytes.size()) {
        throw PackageError("invalid_key");
    }
    return bytes;
}

std::string fingerprint(const Bytes& bytes) {
    return digest({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
}

void validate_path(const fs::path& path) {
    if (path.empty() || path.native().find('\0') != std::string::npos) {
        throw PackageError("invalid_trust_path");
    }
}

std::string read_file(int dir, const fs::path& path, bool state) {
    validate_path(path);
    detail::Descriptor file(openat(dir, path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat st{};
    if (file.get() < 0 || fstat(file.get(), &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_size <= 0 || st.st_size > (state ? 32768 : 512) ||
        (state && (st.st_uid != geteuid() || (st.st_mode & 0777) != 0600))) {
        throw PackageError(state ? "trust_state_invalid" : "recovery_invalid");
    }
    std::string buffer(static_cast<std::size_t>(st.st_size), '\0');
    char extra;
    if (!detail::transfer_exact(buffer.size(), [&](std::size_t offset, std::size_t left) {
            return ::read(file.get(), buffer.data() + offset, left);
        })) throw PackageError("trust_read_failed");
    ssize_t count;
    do {
        count = ::read(file.get(), &extra, 1);
    } while (count < 0 && errno == EINTR);
    if (count != 0) throw PackageError("trust_read_failed");
    return buffer;
}

struct Entry {
    std::string publisher;
    bool revoked;
};

struct Receipt {
    std::uint64_t revision;
    std::string ticket, source, target;
};

constexpr std::size_t max_receipts = 16;

struct State {
    std::string instance, model, recovery;
    std::uint64_t minimum = 0, highest = 0, revision = 0;
    std::string accepted = "-";
    std::deque<Receipt> history;
    std::map<std::string, Entry> keys;

    std::string encode() const {
        std::ostringstream out;
        out.imbue(std::locale::classic());
        out << "MS-TRUST-1 " << instance << ' ' << model << ' ' << recovery << ' '
            << minimum << ' ' << highest << ' ' << accepted << ' ' << revision << ' '
            << history.size() << '\n';
        for (const auto& r : history) {
            out << r.revision << ' ' << r.ticket << ' ' << r.source << ' ' << r.target << '\n';
        }
        for (const auto& [id, entry] : keys) {
            out << id << ' ' << entry.publisher << ' ' << entry.revoked << '\n';
        }
        return out.str();
    }

    static State parse(const std::string& bytes) {
        State s;
        std::istringstream in(bytes);
        in.imbue(std::locale::classic());
        std::string format, id;
        std::size_t count = 0;
        if (!(in >> format >> s.instance >> s.model >> s.recovery >> s.minimum >> s.highest >>
              s.accepted >> s.revision >> count) || format != "MS-TRUST-1" ||
            !s.minimum || !s.revision || (s.highest && s.highest < s.minimum) ||
            (s.accepted == "-") != (s.highest == 0) || count > max_receipts) {
            throw PackageError("trust_state_invalid");
        }
        decode<32>(s.instance);
        decode<32>(s.recovery);
        detail::validate_metadata(s.model, "store");
        if (s.highest) decode<32>(s.accepted);
        for (std::size_t i = 0; i < count; ++i) {
            Receipt r{};
            if (!(in >> r.revision >> r.ticket >> r.source >> r.target) ||
                !s.highest || !r.revision || r.revision > s.revision ||
                (i && s.history.back().revision >= r.revision)) {
                throw PackageError("trust_state_invalid");
            }
            detail::validate_metadata(r.ticket, "ticket");
            decode<32>(r.source);
            decode<32>(r.target);
            s.history.push_back(r);
        }
        while (in >> id && id != "checksum") {
            Entry entry{};
            if (!(in >> entry.publisher >> entry.revoked) || !s.keys.emplace(id, entry).second ||
                s.keys.size() > max_keys) throw PackageError("trust_state_invalid");
            decode<32>(id);
            detail::validate_metadata(entry.publisher, "publisher");
        }
        const auto body = s.encode();
        if (s.keys.empty() || bytes != body + "checksum " + digest(body) + "\n") {
            throw PackageError("trust_state_invalid");
        }
        return s;
    }

    void enroll(const std::string& publisher, const fs::path& key) {
        detail::validate_metadata(publisher, "publisher");
        const auto id = detail::key_id(detail::administrative_key(key, KeyRole::verifier).get());
        if (id == fingerprint(decode<32>(recovery))) throw PackageError("key_role_conflict");
        if (keys.size() >= max_keys) throw PackageError("trust_store_full");
        if (!keys.emplace(id, Entry{publisher, false}).second) throw PackageError("key_exists");
    }
};

// Lock the stable directory inode, never the snapshot that rename replaces.
// All decisions observe one generation. No lock is held across stream I/O.
class Store {
    detail::Descriptor dir_;
public:
    explicit Store(const fs::path& path, bool frozen = false) : dir_([&] {
        validate_path(path);
        return open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    }()) {
        struct stat st{};
        struct statvfs mount{};
        if (dir_.get() < 0 || fstat(dir_.get(), &st) || st.st_uid != geteuid() ||
            (st.st_mode & 0777) != 0700 ||
            (frozen ? (fstatvfs(dir_.get(), &mount) || !(mount.f_flag & ST_RDONLY))
                    : flock(dir_.get(), LOCK_EX) != 0)) {
            throw PackageError("trust_store_unavailable");
        }
    }

    State read() const {
        return State::parse(read_file(dir_.get(), filename, true));
    }

    void save(State& state) const {
        if (state.revision == std::numeric_limits<std::uint64_t>::max()) {
            throw PackageError("revision_exhausted");
        }
        ++state.revision;
        const auto body = state.encode();
        const auto data = body + "checksum " + digest(body) + "\n";
        const int d = dir_.get();
        // A crashed writer may have left an uncommitted temporary file.
        if (unlinkat(d, pending, 0) && errno != ENOENT) throw PackageError("trust_write_failed");
        detail::Descriptor tmp(openat(d, pending, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (tmp.get() < 0 || fchmod(tmp.get(), 0600) ||
            !detail::transfer_exact(data.size(), [&](std::size_t offset, std::size_t left) {
                return ::write(tmp.get(), data.data() + offset, left);
            }) ||
            fsync(tmp.get()) || renameat(d, pending, d, filename) || fsync(d)) {
            throw PackageError("trust_write_failed");
        }
    }
};

std::string request(const std::string& state, const std::string& target, const std::string& ticket) {
    decode<32>(state);
    decode<32>(target);
    detail::validate_metadata(ticket, "ticket");
    return "MS-RECOVERY-1 " + state + " " + target + " " + ticket + "\n";
}

void recover(State& state, const std::string& target, const fs::path& path) {
    const auto data = read_file(AT_FDCWD, path, false);
    std::istringstream in(data);
    std::string tag, snapshot, manifest, ticket, signature;
    if (!(in >> tag >> snapshot >> manifest >> ticket >> signature)) {
        throw PackageError("recovery_invalid");
    }
    const auto body = request(digest(state.encode()), target, ticket);
    if (data != body + signature + "\n") throw PackageError("recovery_mismatch");
    const auto bytes = decode<32>(state.recovery);
    detail::Key key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, bytes.data(),
                                                bytes.size()), EVP_PKEY_free);
    if (!key) throw PackageError("invalid_key");
    detail::verify(key.get(), body, decode<64>(signature));
    if (state.history.size() == max_receipts) state.history.pop_front();
    // The receipt and spent permit are persisted in the same snapshot.
    state.history.push_back({state.revision + 1, ticket, state.accepted, target});
}
}  // namespace

std::string detail::key_id(EVP_PKEY* key) {
    return fingerprint(raw(key));
}

void initialize_trust(const fs::path& store, const std::string& model,
                      const std::string& publisher, const fs::path& public_key,
                      const fs::path& recovery_key, std::uint64_t minimum) {
    validate_path(store);
    detail::validate_metadata(model, publisher);
    if (!minimum) throw PackageError("invalid_sequence");
    State state;
    state.model = model;
    state.minimum = minimum;
    state.recovery = hex(raw(detail::administrative_key(recovery_key, KeyRole::verifier).get()));
    state.enroll(publisher, public_key);
    Bytes id{};
    randombytes_buf(id.data(), id.size());
    state.instance = hex(id);
    if (mkdir(store.c_str(), 0700)) throw PackageError("trust_create_failed");
    Store(store).save(state);
}

void enroll_key(const fs::path& store, const std::string& publisher, const fs::path& public_key) {
    Store db(store);
    auto state = db.read();
    state.enroll(publisher, public_key);
    db.save(state);
}

void revoke_key(const fs::path& store, const std::string& key_id) {
    Store db(store);
    auto state = db.read();
    const auto it = state.keys.find(key_id);
    if (it == state.keys.end()) throw PackageError("key_unknown");
    if (it->second.revoked) throw PackageError("key_revoked");
    it->second.revoked = true;
    db.save(state);
}

void cancel_recovery(const fs::path& store) {
    Store db(store);
    auto state = db.read();
    db.save(state);  // Increment the revision, invalidating all outstanding permits.
}

std::string trust_status(const fs::path& store) {
    const auto s = Store(store).read();
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "{\"model_id\":\"" << s.model << "\",\"minimum\":" << s.minimum
        << ",\"highest\":" << s.highest << ",\"manifest_sha256\":\"" << s.accepted
        << "\",\"revision\":" << s.revision << ",\"state_sha256\":\"" << digest(s.encode())
        << "\",\"recovery_key_id\":\"" << fingerprint(decode<32>(s.recovery))
        << "\",\"recoveries\":[";
    for (std::size_t i = 0; i < s.history.size(); ++i) {
        const auto& r = s.history[i];
        if (i) out << ',';
        out << "{\"revision\":" << r.revision << ",\"ticket\":\"" << r.ticket
            << "\",\"source\":\"" << r.source << "\",\"target\":\"" << r.target << "\"}";
    }
    out << "],\"keys\":[";
    bool first = true;
    for (const auto& [id, entry] : s.keys) {
        if (!first) out << ',';
        first = false;
        out << "{\"publisher\":\"" << entry.publisher << "\",\"key_id\":\"" << id
            << "\",\"revoked\":" << (entry.revoked ? "true" : "false") << '}';
    }
    return out.str() + "]}\n";
}

std::string sign_recovery(const fs::path& private_key, const std::string& state_sha256,
                          const std::string& manifest_sha256, const std::string& ticket) {
    const auto body = request(state_sha256, manifest_sha256, ticket);
    auto key = detail::administrative_key(private_key, KeyRole::publisher);
    return body + hex(detail::sign(key.get(), body)) + "\n";
}

std::string manifest_digest(const SealedPackage& package) {
    return digest(package.manifest());
}

void detail::check_trust(const LoadPolicy& policy, const SealedPackage& pkg, bool commit) {
    const bool promoting = policy.expected_state.has_value();
    if (promoting != policy.expected_manifest.has_value() ||
        ((policy.frozen_trust || promoting) && (!policy.trust_store || policy.recovery_file)) ||
        (policy.frozen_trust && promoting)) throw PackageError("invalid_load_policy");
    if (!policy.trust_store) {
        if (pkg.publication || policy.recovery_file) throw PackageError("trust_required");
        return;
    }
    if (!pkg.publication) throw PackageError("publication_required");
    const auto& release = *pkg.publication;
    Store db(*policy.trust_store, policy.frozen_trust);
    auto state = db.read();
    if (state.model != pkg.model_id) throw PackageError("trust_model_mismatch");
    const auto it = state.keys.find(release.key_id);
    if (it == state.keys.end()) throw PackageError("key_unknown");
    if (it->second.revoked) throw PackageError("key_revoked");
    if (it->second.publisher != release.publisher) throw PackageError("publisher_mismatch");
    if (release.sequence < state.minimum) throw PackageError("below_minimum");
    const auto target = manifest_digest(pkg);
    if (policy.frozen_trust) {
        if (release.sequence != state.highest || target != state.accepted)
            throw PackageError("snapshot_mismatch");
        return;  // Never take the writer path in a sealed replica.
    }
    if (promoting) {
        if (target != *policy.expected_manifest) throw PackageError("candidate_changed");
        if (digest(state.encode()) != *policy.expected_state) throw PackageError("stale_promotion");
        if (release.sequence <= state.highest) throw PackageError("promotion_not_newer");
    }
    if (release.sequence < state.highest) {
        if (!policy.recovery_file) throw PackageError("rollback_denied");
        recover(state, target, *policy.recovery_file);
    } else {
        if (policy.recovery_file) throw PackageError("recovery_not_needed");
        if (release.sequence == state.highest) {
            if (target != state.accepted) throw PackageError("sequence_conflict");
            return;  // Exact restart. No write and no permit invalidation.
        }
        state.highest = release.sequence;
        state.accepted = target;
    }
    if (commit) db.save(state);
}
}  // namespace modelshield
