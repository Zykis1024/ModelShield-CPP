#pragma once

#include "modelshield/signing.hpp"

namespace modelshield {
inline constexpr std::size_t sealed_chunk_bytes = 65536;

// Metadata describes the package, not a grant to load an unchecked file.
struct Publication {
    std::string publisher;
    std::uint64_t sequence;
    std::string key_id;  // SHA-256 of the raw Ed25519 public key.
};

struct SealedPackage {
    std::string model_id;
    std::string model_version;
    FileInfo payload;  // SHA-256 and byte count include the stream header.
    std::uint64_t plaintext_bytes;
    std::optional<Publication> publication = std::nullopt;
    [[nodiscard]] std::string manifest() const;
};

// All destination paths must be new. The raw 32-byte key stays outside the package.
void generate_data_key(const std::filesystem::path& destination);

[[nodiscard]] SealedPackage pack_sealed(const std::filesystem::path& input,
                                        const std::filesystem::path& destination,
                                        std::string model_id, std::string model_version,
                                        const std::filesystem::path& private_key,
                                        const std::filesystem::path& data_key);

// v2 binds the publisher and sequence to the signing key and ciphertext.
[[nodiscard]] SealedPackage pack_release(const std::filesystem::path& input,
    const std::filesystem::path& destination, std::string model_id, std::string model_version,
    const std::filesystem::path& private_key, const std::filesystem::path& data_key,
    std::string publisher, std::uint64_t sequence);

// Verifies both the signed release and every encrypted block. No plaintext file.
[[nodiscard]] SealedPackage verify_sealed(const std::filesystem::path& package,
                                          const std::filesystem::path& trusted_public_key,
                                          const std::filesystem::path& data_key,
                                          std::optional<ExpectedRelease> expected = std::nullopt);

[[nodiscard]] SealedPackage extract_sealed(const std::filesystem::path& package,
                                           const std::filesystem::path& destination,
                                           const std::filesystem::path& trusted_public_key,
                                           const std::filesystem::path& data_key,
                                           std::optional<ExpectedRelease> expected = std::nullopt);
}  // namespace modelshield
