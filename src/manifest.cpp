#include "modelshield/package.hpp"
#include "manifest.hpp"
#include "signature.hpp"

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
    if (!pkg.payload.bytes || pkg.payload.bytes > max_payload_bytes) {
        throw PackageError("invalid_size");
    }
    const auto& hash = pkg.payload.sha256;
    if (hash.size() != 64 || hash.find_first_not_of("0123456789abcdef") != std::string::npos) {
        throw PackageError("invalid_digest");
    }
}

// v1 is a single canonical JSON byte layout. Values cannot contain escapes.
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
    constexpr bool is_signed = std::is_same_v<Package, SignedPackage>;
    if (cursor.quoted() != (is_signed ? "modelshield-signed" : "modelshield-plain")) {
        throw PackageError("unsupported_format");
    }
    cursor.expect(",\"version\":");
    if (cursor.number() != 1) {
        throw PackageError("unsupported_version");
    }
    if constexpr (is_signed) {
        cursor.expect(",\"signature\":");
        if (cursor.quoted() != "Ed25519") {
            throw PackageError("unsupported_signature");
        }
    }
    cursor.expect(",\"model_id\":");
    auto id = cursor.quoted();
    cursor.expect(",\"model_version\":");
    auto version = cursor.quoted();
    cursor.expect(",\"payload\":\"weights.bin\",\"bytes\":");
    const auto size = cursor.number();
    cursor.expect(",\"sha256\":");
    auto digest = cursor.quoted();
    cursor.expect("}\n");
    if (!cursor.empty()) {
        throw PackageError("invalid_manifest");
    }
    Package pkg{std::move(id), std::move(version), {size, std::move(digest)}};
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
}  // namespace modelshield
