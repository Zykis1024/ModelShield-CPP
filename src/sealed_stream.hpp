#pragma once

#include "modelshield/sealed.hpp"

#include <cstdio>

namespace modelshield::detail {
inline constexpr std::size_t data_key_bytes = 32;
std::uint64_t sealed_size(std::uint64_t plaintext_bytes);
SealedPackage parse_sealed_manifest(std::string_view bytes);
void write_data_key(std::FILE* output);
FileInfo encrypt_stream(std::FILE* input, std::FILE* output, std::FILE* key,
                        const SealedPackage& metadata);
void decrypt_stream(std::FILE* input, std::FILE* output, std::FILE* key,
                    const SealedPackage& metadata, bool pipeline = false);
}  // namespace modelshield::detail
