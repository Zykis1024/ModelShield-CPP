#pragma once

#include "modelshield/sealed.hpp"

namespace modelshield {
enum class ScratchMode { private_file, sealed_memfd };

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
    // A staged replica can load only the exact release in a read-only snapshot.
    bool frozen_trust = false;
    // Promotion compares both pins twice, including under the final store lock.
    std::optional<std::string> expected_state = std::nullopt;
    std::optional<std::string> expected_manifest = std::nullopt;
    ScratchMode scratch_mode = ScratchMode::private_file;
    // Optional free-space headroom after staging. Zero disables the advisory check.
    std::uint64_t scratch_reserve_bytes = 0;
    bool pipeline_reads = false;
};
}  // namespace modelshield
