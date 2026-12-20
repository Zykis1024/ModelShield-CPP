#include "modelshield/package.hpp"
#include "manifest.hpp"
#include "signature.hpp"
#include "sealed_stream.hpp"

#include <algorithm>
#include <charconv>
#include <type_traits>
#include <utility>

namespace modelshield {
namespace {
bool alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

bool label(std::string_view value) {
    return !value.empty() && value.size() <= 64 && alnum(value.front()) &&
           std::all_of(value.begin(), value.end(), [](char c) {
               return alnum(c) || c == '.' || c == '_' || c == '-';
           });
}

void validate(const auto& pkg) {
    detail::validate_metadata(pkg.model_id, pkg.model_version);
    if constexpr (std::is_same_v<std::remove_cvref_t<decltype(pkg)>, SealedPackage>) {
        if (pkg.publication) {
            const auto& p = *pkg.publication;
            if (!label(p.publisher) || !p.sequence || p.key_id.size() != 64 ||
                p.key_id.find_first_not_of("0123456789abcdef") != std::string::npos) {
                throw PackageError("invalid_publication");
            }
        }
        if (pkg.payload.bytes != detail::sealed_size(pkg.plaintext_bytes)) {
            throw PackageError("invalid_size");
        }
    } else if (!pkg.payload.bytes || pkg.payload.bytes > max_payload_bytes) {
        throw PackageError("invalid_size");
    }
    const auto& hash = pkg.payload.sha256;
    if (hash.size() != 64 || hash.find_first_not_of("0123456789abcdef") != std::string::npos) {
        throw PackageError("invalid_digest");
    }
}

// Each version has a single canonical JSON byte layout. Values cannot contain escapes.
// Reading literals in sequence rejects duplicate fields and undocumented extensions.
class Cursor {
public:
    explicit Cursor(std::string_view input) : rest_(input) {}

    void expect(std::string_view literal) {
        if (!rest_.starts_with(literal)) {
            throw PackageError("invalid_manifest");
        }
        rest_.remove_prefix(literal.size());
    }

    std::string quoted() {
        expect("\"");
        const auto end = rest_.find('"');
        if (end == std::string_view::npos) {
            throw PackageError("invalid_manifest");
        }
        std::string value(rest_.substr(0, end));
        rest_.remove_prefix(end + 1);
        return value;
    }

    std::uint64_t number() {
        std::uint64_t value{};
        const auto [end, error] = std::from_chars(rest_.data(), rest_.data() + rest_.size(), value);
        if (error != std::errc{} || (rest_.front() == '0' && end != rest_.data() + 1)) {
            throw PackageError("invalid_manifest");
        }
        rest_.remove_prefix(static_cast<std::size_t>(end - rest_.data()));
        return value;
    }

    [[nodiscard]] bool empty() const { return rest_.empty(); }

private:
    std::string_view rest_;
};
}  // namespace

void detail::validate_metadata(std::string_view id, std::string_view version) {
    if (!label(id) || !label(version)) {
        throw PackageError("invalid_metadata");
    }
}

namespace {
std::string encode(const auto& pkg, std::string prefix) {
    validate(pkg);
    return prefix + ",\"model_id\":\"" + pkg.model_id +
           "\",\"model_version\":\"" + pkg.model_version +
           "\",\"payload\":\"weights.bin\",\"bytes\":" + std::to_string(pkg.payload.bytes) +
           ",\"sha256\":\"" + pkg.payload.sha256 + "\"}\n";
}

template <class Package>
Package parse(std::string_view bytes) {
    if (bytes.empty() || bytes.size() > max_manifest_bytes) {
        throw PackageError("invalid_manifest_size");
    }
    Cursor cursor(bytes);
    cursor.expect("{\"format\":");
    constexpr bool sealed = std::is_same_v<Package, SealedPackage>;
    constexpr bool is_signed = sealed || std::is_same_v<Package, SignedPackage>;
    constexpr auto format = sealed ? "modelshield-sealed" :
                            is_signed ? "modelshield-signed" : "modelshield-plain";
    if (cursor.quoted() != format) {
        throw PackageError("unsupported_format");
    }
    cursor.expect(",\"version\":");
    const auto version = cursor.number();
    if (version != 1 && !(sealed && version == 2)) {
        throw PackageError("unsupported_version");
    }
    if constexpr (is_signed) {
        cursor.expect(",\"signature\":");
        if (cursor.quoted() != "Ed25519") {
            throw PackageError("unsupported_signature");
        }
    }
    Package pkg{};
    if constexpr (sealed) {
        cursor.expect(",\"cipher\":");
        if (cursor.quoted() != "secretstream-xchacha20poly1305") {
            throw PackageError("unsupported_cipher");
        }
        cursor.expect(",\"chunk_bytes\":");
        if (cursor.number() != sealed_chunk_bytes) {
            throw PackageError("unsupported_chunk_size");
        }
        cursor.expect(",\"plaintext_bytes\":");
        pkg.plaintext_bytes = cursor.number();
        if (version == 2) {
            cursor.expect(",\"publisher\":");
            auto publisher = cursor.quoted();
            cursor.expect(",\"sequence\":");
            const auto sequence = cursor.number();
            cursor.expect(",\"key_id\":");
            pkg.publication = Publication{std::move(publisher), sequence, cursor.quoted()};
        }
    }
    cursor.expect(",\"model_id\":");
    pkg.model_id = cursor.quoted();
    cursor.expect(",\"model_version\":");
    pkg.model_version = cursor.quoted();
    cursor.expect(",\"payload\":\"weights.bin\",\"bytes\":");
    pkg.payload.bytes = cursor.number();
    cursor.expect(",\"sha256\":");
    pkg.payload.sha256 = cursor.quoted();
    cursor.expect("}\n");
    if (!cursor.empty()) {
        throw PackageError("invalid_manifest");
    }
    validate(pkg);
    return pkg;
}
}  // namespace

std::string PlainPackage::manifest() const {
    return encode(*this, R"({"format":"modelshield-plain","version":1)");
}

std::string SignedPackage::manifest() const {
    return encode(*this, R"({"format":"modelshield-signed","version":1,"signature":"Ed25519")");
}

PlainPackage parse_plain_manifest(std::string_view bytes) {
    return parse<PlainPackage>(bytes);
}

SignedPackage detail::parse_signed_manifest(std::string_view bytes) {
    return parse<SignedPackage>(bytes);
}

std::string SealedPackage::manifest() const {
    std::string fields;
    if (publication) {
        fields = ",\"publisher\":\"" + publication->publisher + "\",\"sequence\":" +
                 std::to_string(publication->sequence) + ",\"key_id\":\"" + publication->key_id + "\"";
    }
    return encode(*this,
        std::string(R"({"format":"modelshield-sealed","version":)") + (publication ? "2" : "1") +
        R"(,"signature":"Ed25519",)"
        R"("cipher":"secretstream-xchacha20poly1305","chunk_bytes":)" +
        std::to_string(sealed_chunk_bytes) + ",\"plaintext_bytes\":" +
        std::to_string(plaintext_bytes) + fields);
}

SealedPackage detail::parse_sealed_manifest(std::string_view bytes) {
    return parse<SealedPackage>(bytes);
}
}  // namespace modelshield
