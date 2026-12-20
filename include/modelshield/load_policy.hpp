#pragma once

#include "modelshield/sealed.hpp"

namespace modelshield {
// Supplied by deployment configuration, never taken from a package or prompt.
struct LoadPolicy {
    std::filesystem::path trusted_public_key;
    std::filesystem::path data_key;
    std::filesystem::path scratch_directory;
    ExpectedRelease expected;
    std::uint64_t max_plaintext_bytes = 1ULL << 30;
    std::optional<std::string> payload_sha256 = std::nullopt;
    // Presence requires v2. A v2 load can never fall back to stateless v1.
    std::optional<std::filesystem::path> trust_store = std::nullopt;
    std::optional<std::filesystem::path> recovery_file = std::nullopt;
};
}  // namespace modelshield
