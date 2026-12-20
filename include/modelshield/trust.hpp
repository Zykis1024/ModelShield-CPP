#pragma once

#include "modelshield/load_policy.hpp"

namespace modelshield {
[[nodiscard]] std::string manifest_digest(const SealedPackage& package);

// Administrative commands. One private directory per model and deployment.
void initialize_trust(const std::filesystem::path& store, const std::string& model,
                      const std::string& publisher, const std::filesystem::path& public_key,
                      const std::filesystem::path& recovery_key, std::uint64_t minimum);
void enroll_key(const std::filesystem::path& store, const std::string& publisher,
                const std::filesystem::path& public_key);
void revoke_key(const std::filesystem::path& store, const std::string& key_id);
void cancel_recovery(const std::filesystem::path& store);
[[nodiscard]] std::string trust_status(const std::filesystem::path& store);

// Offline operation. The recovery signer needs no package or store access.
[[nodiscard]] std::string sign_recovery(const std::filesystem::path& private_key,
    const std::string& state_sha256, const std::string& manifest_sha256, const std::string& ticket);

// Executes the SDK's admission transaction, including durable state changes,
// then discards the plaintext without starting an inference engine.
[[nodiscard]] SealedPackage admit_release(const std::filesystem::path& package,
                                          const LoadPolicy& policy);
}  // namespace modelshield
