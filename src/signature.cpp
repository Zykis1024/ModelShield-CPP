#include "signature.hpp"

#include <openssl/crypto.h>
#include <openssl/pem.h>

namespace modelshield::detail {
namespace {
using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

struct KeyBuffer {
    std::array<char, 4096> bytes{};
    ~KeyBuffer() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

int no_password_prompt(char*, int, int, void*) { return -1; }

const unsigned char* data(std::string_view bytes) {
    return reinterpret_cast<const unsigned char*>(bytes.data());
}
}  // namespace

void generate_keys(std::FILE* secret, std::FILE* public_key) {
    Key key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
    if (!key || PEM_write_PrivateKey(secret, key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
        PEM_write_PUBKEY(public_key, key.get()) != 1) {
        throw PackageError("keygen_failed");
    }
}

Key read_key(std::FILE* file, std::uint64_t size, KeyRole role) {
    KeyBuffer buffer;
    if (!size || size > buffer.bytes.size()) {
        throw PackageError("invalid_key");
    }
    const auto n = static_cast<std::size_t>(size);
    if (std::fread(buffer.bytes.data(), 1, n, file) != n ||
        std::fgetc(file) != EOF || std::ferror(file)) {
        throw PackageError("key_read_failed");
    }

    // Accept one unencrypted PKCS#8 private key or one SPKI public key.
    // Refuse to search for a usable key in a bundle or prompt for a passphrase.
    const bool secret = role == KeyRole::publisher;
    const std::string_view text(buffer.bytes.data(), n);
    const auto begin = secret ? "-----BEGIN PRIVATE KEY-----" : "-----BEGIN PUBLIC KEY-----";
    const auto end = secret ? "-----END PRIVATE KEY-----" : "-----END PUBLIC KEY-----";
    auto body = text;
    while (!body.empty() && (body.back() == '\r' || body.back() == '\n')) {
        body.remove_suffix(1);
    }
    if (!body.starts_with(begin) || !body.ends_with(end) ||
        body.find("-----BEGIN ", 1) != std::string_view::npos ||
        body.find("-----END ") != body.size() - std::string_view(end).size() ||
        text.find('\0') != std::string_view::npos) {
        throw PackageError("invalid_key");
    }
    std::unique_ptr<BIO, decltype(&BIO_free)> input(
        BIO_new_mem_buf(text.data(), static_cast<int>(n)), BIO_free);
    if (!input) {
        throw PackageError("key_read_failed");
    }
    Key key(secret ? PEM_read_bio_PrivateKey(input.get(), nullptr, no_password_prompt, nullptr)
                   : PEM_read_bio_PUBKEY(input.get(), nullptr, no_password_prompt, nullptr),
            EVP_PKEY_free);
    if (!key || EVP_PKEY_is_a(key.get(), "ED25519") != 1) {
        throw PackageError("invalid_key");
    }
    return key;
}

Signature sign(EVP_PKEY* key, std::string_view bytes) {
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    Signature signature{};
    auto size = signature.size();
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key) != 1 ||
        EVP_DigestSign(ctx.get(), signature.data(), &size, data(bytes), bytes.size()) != 1 ||
        size != signature.size()) {
        throw PackageError("sign_failed");
    }
    return signature;
}

void verify(EVP_PKEY* key, std::string_view bytes, const Signature& signature) {
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key) != 1) {
        throw PackageError("verify_failed");
    }
    if (EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                         data(bytes), bytes.size()) != 1) {
        throw PackageError("signature_invalid");
    }
}
}  // namespace modelshield::detail
