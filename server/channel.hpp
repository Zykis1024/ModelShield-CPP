#pragma once

#include "workload.hpp"
#include <cpp-httplib/httplib.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace modelshield::http {
// All file descriptors are opened before the final seccomp checkpoint.
class Channel {
    using Bytes = std::array<unsigned char, 32>;
    using Time = std::chrono::steady_clock;
    static constexpr std::size_t limit = 4096;
    std::mutex lock_;
    std::map<std::string, std::pair<Time::time_point, std::int64_t>> used_;
    std::int64_t high_water_ = 0;
    const std::string slot_;
    Workload workload_;
    std::string boot_;

    static bool is_hex(std::string_view value) {
        return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == value.npos;
    }

    static std::string hex(const Bytes& bytes) {
        constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(64);
        for (auto byte : bytes) {
            result += digits[byte >> 4];
            result += digits[byte & 15];
        }
        return result;
    }

    static bool decimal(std::string_view raw, std::int64_t& value) {
        if (raw.empty() || raw[0] == '0') return false;
        const auto end = raw.data() + raw.size();
        const auto result = std::from_chars(raw.data(), end, value);
        return result.ptr == end && result.ec == std::errc{} && value > 0;
    }

    static std::string fingerprint(const httplib::Request& req, const Workload::Snapshot& state) {
        const auto* session = static_cast<const SSL*>(req.ssl);
        if (!session || SSL_version(session) != TLS1_3_VERSION ||
            SSL_get_verify_result(session) != X509_V_OK) return {};
        const auto local = Workload::fingerprint(SSL_get_certificate(session));
        if (local.empty() || (local != state.server && local != state.prior)) return {};
        return Workload::fingerprint(SSL_get0_peer_certificate(session));
    }

    bool consume(const std::string& nonce, std::int64_t issued) {
        std::lock_guard guard(lock_);
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (now < high_water_ || issued > now + 1 || issued < now - 5) return false;
        high_water_ = now;
        const auto tick = Time::now();
        // Retain until expiry on both clocks. Never evict a live nonce.
        for (auto it = used_.begin(); it != used_.end();) {
            if (tick >= it->second.first && now > it->second.second) it = used_.erase(it);
            else ++it;
        }
        return used_.size() < limit && used_.emplace(nonce, std::make_pair(tick + std::chrono::seconds(8), issued + 5)).second;
    }

public:
    explicit Channel(std::string slot) : slot_(std::move(slot)), workload_(slot_) {
        Bytes id{};
        if (RAND_bytes(id.data(), 32) != 1)
            throw std::runtime_error("channel_identity");
        boot_ = hex(id);
    }

    auto status() { return workload_.status(); }

    const std::string& boot() const { return boot_; }

    bool setup(httplib::tls::ctx_t raw) {
        auto* ctx = static_cast<SSL_CTX*>(raw);
        SSL_CTX_set_cert_cb(ctx, Workload::select, &workload_);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_verify_depth(ctx, 1);
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
        return SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1 &&
               SSL_CTX_set_num_tickets(ctx, 0) == 1 &&
               SSL_CTX_load_verify_locations(ctx, "/channel/clients.crt", nullptr) == 1;
    }

    bool gateway(const httplib::Request& req) {
        const auto state = workload_.get();
        const auto peer = fingerprint(req, *state);
        return state->locate(peer, "east") || state->locate(peer, "west");
    }

    struct Grant {
        std::uint64_t revision{};
        std::int64_t issued{};
    };

    // Called only for an already authorized, single-use request, on the
    // original connection. Rotation during a wait requires a fresh grant.
    bool current(const httplib::Request& req, Grant grant) {
        const auto state = workload_.get();
        if (grant.revision != state->revision || fingerprint(req, *state).empty()) return false;
        std::lock_guard guard(lock_);
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (now < high_water_) return false;
        high_water_ = now;
        return grant.issued <= now + 1 && grant.issued >= now - 5;
    }

    bool authorize(const httplib::Request& req, const std::string& manifest, Grant& grant) {
        constexpr auto name = "X-ModelShield-Grant";
        if (req.get_header_value_count(name) != 1 ||
            req.get_header_value_count("X-Request-ID") != 1 ||
            req.get_header_value_count("X-Timeout-Ms") != 1) return false;
        const auto token = req.get_header_value(name);
        if (token.size() > 192) return false;
        std::array<std::string_view, 6> fields;
        std::string_view rest(token);
        for (std::size_t i = 0; i < 5; ++i) {
            const auto split = rest.find('.');
            if (split == rest.npos) return false;
            fields[i] = rest.substr(0, split);
            rest.remove_prefix(split + 1);
        }
        fields[5] = rest;
        std::int64_t epoch{}, issued{}, timeout{};
        const auto rid = req.get_header_value("X-Request-ID");
        const auto ms = req.get_header_value("X-Timeout-Ms");
        const auto state = workload_.get();
        const auto pin = fingerprint(req, *state);
        const auto* principal = state->locate(pin, fields[1]);
        if (fields[0] != "ms1" || rid.empty() || !decimal(ms, timeout) ||
            !decimal(fields[2], epoch) || !decimal(fields[3], issued) ||
            !is_hex(fields[4]) || !is_hex(fields[5]) ||
            !principal) return false;
        const auto& key = principal->key;
        Bytes body{}, mac{};
        if (EVP_Digest(req.body.data(), req.body.size(), body.data(), nullptr, EVP_sha256(), nullptr) != 1)
            return false;
        const auto input = token.substr(0, token.size() - 65) + "\nPOST\n/v1/chat/completions\n" +
            slot_ + "\n" + boot_ + "\n" + manifest + "\n" + pin + "\n" + rid + "\n" + ms + "\n" + hex(body);
        std::size_t length = 0;
        if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(),
                       reinterpret_cast<const unsigned char*>(input.data()), input.size(),
                       mac.data(), mac.size(), &length) || length != mac.size() ||
            CRYPTO_memcmp(hex(mac).data(), fields[5].data(), 64) != 0) return false;
        if (!consume(std::string(fields[4]), issued)) return false;
        grant = {state->revision, issued};
        return true;
    }
};
}  // namespace modelshield::http
