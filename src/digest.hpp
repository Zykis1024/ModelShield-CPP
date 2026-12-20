#pragma once

#include "modelshield/package.hpp"

#include <openssl/evp.h>
#include <array>
#include <memory>
#include <utility>

namespace modelshield::detail {

// Use the same provider-selected SHA-256 for plain and encrypted payloads.
// The input is the exact sequence of wire bytes, including header and tags.
class PayloadDigest final {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context_{
        EVP_MD_CTX_new(), EVP_MD_CTX_free};

public:
    PayloadDigest() {
        if (!context_ || EVP_DigestInit_ex(context_.get(), EVP_sha256(), nullptr) != 1)
            throw PackageError("hash_failed");
    }

    void add(const unsigned char* data, std::size_t n) {
        if (!context_ || EVP_DigestUpdate(context_.get(), data, n) != 1)
            throw PackageError("hash_failed");
    }

    [[nodiscard]] std::string finish() {
        std::array<unsigned char, 32> bytes{};
        unsigned int length{};
        auto context = std::move(context_);
        if (!context || EVP_DigestFinal_ex(context.get(), bytes.data(), &length) != 1 ||
            length != bytes.size())
            throw PackageError("hash_failed");
        constexpr char hex[] = "0123456789abcdef";
        std::string result;
        result.reserve(bytes.size() * 2);
        for (const auto byte : bytes) {
            result += hex[byte >> 4];
            result += hex[byte & 15];
        }
        return result;
    }
};
}  // namespace modelshield::detail
