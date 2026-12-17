#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>

namespace modelshield {
inline constexpr std::uint64_t max_payload_bytes = 64ULL << 30;
inline constexpr std::size_t max_manifest_bytes = 4096;

struct FileInfo {
    std::uint64_t bytes;
    std::string sha256;
};

// This type represents an unsigned development package, never a trusted model.
struct PlainPackage {
    std::string model_id;
    std::string model_version;
    FileInfo payload;
    [[nodiscard]] std::string manifest() const;
};

class PackageError final : public std::runtime_error {
public:
    // what() carries a stable, path-free code for CLI and SDK callers.
    explicit PackageError(const char* code) : std::runtime_error(code) {}
};

[[nodiscard]] PlainPackage parse_plain_manifest(std::string_view bytes);
[[nodiscard]] FileInfo inspect_file(const std::filesystem::path& input);
[[nodiscard]] PlainPackage pack_plain(const std::filesystem::path& input,
                                      const std::filesystem::path& destination,
                                      std::string model_id, std::string model_version);
[[nodiscard]] PlainPackage inspect_plain(const std::filesystem::path& package);
[[nodiscard]] PlainPackage extract_plain(const std::filesystem::path& package,
                                         const std::filesystem::path& destination);
}  // namespace modelshield
