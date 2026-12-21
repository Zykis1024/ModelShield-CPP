// Independently create authenticated messages to exercise strict tag handling.
// All keys are generated for this process only.
#include "sealed_stream.hpp"
#include "file.hpp"
#include "digest.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace ms = modelshield;
namespace {
constexpr std::size_t chunk = 65536;
using File = ms::detail::InputFile;

bool check_digest() {
    std::array<unsigned char, 32> reference{};
    std::array<char, 65> hex{};
    std::vector<unsigned char> wire(chunk * 3 + 17);
    randombytes_buf(wire.data(), wire.size());
    for (const auto n : {std::size_t{0}, chunk - 1, chunk, chunk + 1, wire.size()}) {
        if (crypto_hash_sha256(reference.data(), wire.data(), n) != 0) return false;
        sodium_bin2hex(hex.data(), hex.size(), reference.data(), reference.size());
        ms::detail::PayloadDigest digest;
        for (std::size_t pos = 0; pos < n; pos += 4093) {
            digest.add(wire.data() + pos, std::min<std::size_t>(4093, n - pos));
        }
        if (digest.finish() != hex.data()) return false;
        try {
            (void)digest.finish();
            return false;
        } catch (const ms::PackageError& e) {
            if (std::string_view(e.what()) != "hash_failed") return false;
        }
    }
    return true;
}

bool test_tags(unsigned char first, unsigned char last, bool valid, bool pipeline, bool truncated = false) {
    const std::string ad = "modelshield-sealed/v1\ndemo\nv1\n65537\n";
    std::array<unsigned char, 32> key{};
    crypto_secretstream_xchacha20poly1305_keygen(key.data());
    File secret{std::tmpfile()}, data{std::tmpfile()}, out{std::tmpfile()};
    if (!secret || !data || !out || std::fwrite(key.data(), 1, key.size(), secret.get()) != key.size()) {
        return false;
    }
    std::vector<unsigned char> wire(24 + chunk + 1 + 2 * 17);
    crypto_secretstream_xchacha20poly1305_state state{};
    if (crypto_secretstream_xchacha20poly1305_init_push(&state, wire.data(), key.data()) != 0) {
        return false;
    }
    sodium_memzero(key.data(), key.size());
    const std::vector<unsigned char> plain(chunk + 1, 0x5a);
    auto push = [&](std::size_t offset, std::size_t size, unsigned char tag) {
        return crypto_secretstream_xchacha20poly1305_push(
            &state, wire.data() + offset, nullptr, plain.data(), size,
            reinterpret_cast<const unsigned char*>(ad.data()), ad.size(), tag);
    };
    if (push(24, chunk, first) != 0 || push(24 + chunk + 17, 1, last) != 0) {
        return false;
    }
    sodium_memzero(&state, sizeof state);
    std::array<unsigned char, 32> digest{};
    std::array<char, 65> hex{};
    crypto_hash_sha256(digest.data(), wire.data(), wire.size());
    sodium_bin2hex(hex.data(), hex.size(), digest.data(), digest.size());
    const auto written = wire.size() - static_cast<std::size_t>(truncated);
    if (std::fwrite(wire.data(), 1, written, data.get()) != written) {
        return false;
    }
    std::rewind(data.get());
    std::rewind(secret.get());
    ms::SealedPackage pkg{"demo", "v1", {wire.size(), hex.data()}, plain.size()};
    try {
        ms::detail::decrypt_stream(data.get(), out.get(), secret.get(), pkg, pipeline);
    } catch (const ms::PackageError& error) {
        return !valid && std::string_view(error.what()) == (truncated ? "read_failed" : "invalid_stream");
    }
    std::rewind(out.get());
    std::vector<unsigned char> actual(plain.size());
    return valid && std::fread(actual.data(), 1, actual.size(), out.get()) == actual.size() &&
           actual == plain && std::fgetc(out.get()) == EOF;
}
}  // namespace

int main() {
    if (sodium_init() < 0 || !check_digest()) {
        return 1;
    }
    constexpr auto message = crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
    constexpr auto final = crypto_secretstream_xchacha20poly1305_TAG_FINAL;
    constexpr auto push = crypto_secretstream_xchacha20poly1305_TAG_PUSH;
    for (const auto pipeline : {false, true}) {
        if (!test_tags(message, final, true, pipeline) || !test_tags(message, message, false, pipeline) ||
            !test_tags(final, final, false, pipeline) || !test_tags(push, final, false, pipeline) ||
            !test_tags(message, final, false, pipeline, true)) {
            std::cerr << "Authenticated tag sequence was not handled as specified\n";
            return 1;
        }
    }
    constexpr auto wire_max = ms::max_payload_bytes + 24 + 17 * (ms::max_payload_bytes / chunk);
    if (ms::detail::sealed_size(ms::max_payload_bytes) != wire_max) {
        return 1;
    }
    try {
        (void)ms::detail::sealed_size(ms::max_payload_bytes + 1);
        return 1;
    } catch (const ms::PackageError& e) {
        return std::string_view(e.what()) == "invalid_size" ? 0 : 1;
    }
}
