#pragma once

#include "modelshield/package.hpp"

#include <optional>

namespace modelshield {
// Descriptive metadata, not an authorization token. Only verify_signed and
// extract_signed check an existing package against the caller's trust anchor.
struct SignedPackage {
    std::string model_id;
    std::string model_version;
    FileInfo payload;
    [[nodiscard]] std::string manifest() const;
};

struct ExpectedRelease {
    std::string model_id;
    std::string model_version;
};

// Creates a new private directory containing publisher.pem and publisher.pub.pem.
void generate_publisher_keys(const std::filesystem::path& directory);

[[nodiscard]] SignedPackage pack_signed(const std::filesystem::path& input,
                                        const std::filesystem::path& destination,
                                        std::string model_id, std::string model_version,
                                        const std::filesystem::path& private_key);

[[nodiscard]] SignedPackage verify_signed(const std::filesystem::path& package,
                                          const std::filesystem::path& trusted_public_key,
                                          std::optional<ExpectedRelease> expected = std::nullopt);

[[nodiscard]] SignedPackage extract_signed(const std::filesystem::path& package,
                                           const std::filesystem::path& destination,
                                           const std::filesystem::path& trusted_public_key,
                                           std::optional<ExpectedRelease> expected = std::nullopt);
}  // namespace modelshield
