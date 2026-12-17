#pragma once

#include "modelshield/signing.hpp"

#include <openssl/evp.h>

#include <array>
#include <cstdio>
#include <memory>

namespace modelshield::detail {
using Signature = std::array<unsigned char, 64>;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
enum class KeyRole { publisher, verifier };

void generate_keys(std::FILE* secret, std::FILE* public_key);
Key read_key(std::FILE* file, std::uint64_t size, KeyRole role);
Signature sign(EVP_PKEY* key, std::string_view bytes);
void verify(EVP_PKEY* key, std::string_view bytes, const Signature& signature);
SignedPackage parse_signed_manifest(std::string_view bytes);
}  // namespace modelshield::detail
