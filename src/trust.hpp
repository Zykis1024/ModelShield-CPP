#pragma once

#include "modelshield/trust.hpp"
#include "signature.hpp"

namespace modelshield::detail {
Key administrative_key(const std::filesystem::path& path, KeyRole role);
std::string key_id(EVP_PKEY* key);
void check_trust(const LoadPolicy& policy, const SealedPackage& package, bool commit);
}  // namespace modelshield::detail
