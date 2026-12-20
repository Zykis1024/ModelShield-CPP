#pragma once

#include <nlohmann/json.hpp>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>

namespace modelshield::http {

// One slot, one pre-opened update file. The single trusted writer must edit
// this inode in place. Partial or stale publications never replace live state.
class Workload {
    using Json = nlohmann::json;
    using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
    using Store = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>;
    using Verify = std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)>;

    static bool valid_hex(const std::string& s) {
        return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == s.npos;
    }

    static void require(bool ok) {
        if (!ok) throw std::runtime_error("invalid_workload");
    }

    static int no_password(char*, int, int, void*) { return 0; }

public:
    struct Principal {
        std::string pin, key;
        ~Principal() { OPENSSL_cleanse(key.data(), key.size()); }
    };
    struct Snapshot {
        std::uint64_t revision{};
        std::string server, prior;
        Cert leaf{nullptr, X509_free};
        Key secret{nullptr, EVP_PKEY_free};
        std::array<Principal, 4> clients;

        const Principal* locate(const std::string& pin, std::string_view side) const {
            if (pin.empty() || (side != "east" && side != "west")) return nullptr;
            for (std::size_t i = side == "east" ? 0 : 1; i < clients.size(); i += 2)
                if (clients[i].pin == pin) return &clients[i];
            return nullptr;
        }
    };

    static bool live(X509* cert) {
        return cert && X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
               X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
    }

    static std::string fingerprint(X509* cert) {
        std::array<unsigned char, 32> digest{};
        unsigned int len{};
        if (!live(cert) || X509_digest(cert, EVP_sha256(), digest.data(), &len) != 1 ||
            len != digest.size()) return {};
        std::string out;
        for (auto b : digest) {
            out += "0123456789abcdef"[b >> 4];
            out += "0123456789abcdef"[b & 15];
        }
        return out;
    }

    explicit Workload(std::string slot) : slot_(std::move(slot)) {
        std::ifstream key("/channel/update.key", std::ios::binary);
        require(key.read(auth_.data(), 64) && key.peek() == EOF && valid_hex(auth_));
        require(roots_ && X509_STORE_load_file(roots_.get(), "/channel/servers.crt") == 1);
        require(bool(get()));
    }

    ~Workload() { OPENSSL_cleanse(auth_.data(), auth_.size()); }

    std::shared_ptr<const Snapshot> get() {
        std::lock_guard guard(mutex_);
        try {
            refresh();
        } catch (...) {
            ERR_clear_error();
            ++failures_;
        }
        return current_;
    }

    Json status() {
        std::lock_guard guard(mutex_);
        return {{"revision", current_->revision}, {"server", current_->server},
                {"overlap", !current_->prior.empty()}, {"refusals", failures_}};
    }

    static int select(SSL* ssl, void* opaque) noexcept {
        try {
            auto state = static_cast<Workload*>(opaque)->get();
            return live(state->leaf.get()) &&
                   SSL_use_cert_and_key(ssl, state->leaf.get(), state->secret.get(), nullptr, 1) == 1;
        } catch (...) {
            return 0;
        }
    }

private:
    std::string slot_;
    std::string auth_ = std::string(64, '\0');
    Store roots_{X509_STORE_new(), X509_STORE_free};
    std::ifstream updates_{"/channel/update", std::ios::binary};
    std::mutex mutex_;
    std::uint64_t failures_{};
    std::shared_ptr<const Snapshot> current_;
    std::array<unsigned char, 32> accepted_{};

    void refresh() {
        std::array<char, 16385> raw{};
        updates_.clear();
        updates_.seekg(0);
        updates_.read(raw.data(), raw.size());
        const auto len = updates_.gcount();
        require(updates_.eof() && len > 32 && len <= 16384);
        std::array<unsigned char, 32> mac{};
        std::size_t size{};
        require(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, auth_.data(), auth_.size(),
                          reinterpret_cast<unsigned char*>(raw.data()+32), len-32, mac.data(),
                          mac.size(), &size) && size == 32 && CRYPTO_memcmp(raw.data(), mac.data(), 32) == 0);
        if (current_ && mac == accepted_) return;
        const auto data = Json::parse(raw.data()+32, raw.data()+len);
        auto next = std::make_shared<Snapshot>();
        require(data.at("slot") == slot_ && data.at("revision").is_number_unsigned());
        next->revision = data.at("revision").get<std::uint64_t>();
        require(next->revision > (current_ ? current_->revision : 0));
        const auto pem = data.at("cert").get<std::string>();
        const auto key = data.at("key").get<std::string>();
        Bio chain(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
        Bio priv(BIO_new_mem_buf(key.data(), static_cast<int>(key.size())), BIO_free);
        require(chain && priv);
        next->leaf.reset(PEM_read_bio_X509(chain.get(), nullptr, no_password, nullptr));
        next->secret.reset(PEM_read_bio_PrivateKey(priv.get(), nullptr, no_password, nullptr));
        auto* cert = next->leaf.get();
        Verify verify(X509_STORE_CTX_new(), X509_STORE_CTX_free);
        const auto host = slot_ == "a" ? "modelshield" : "modelshield-" + slot_;
        require(verify && live(cert) && next->secret &&
                X509_check_private_key(cert, next->secret.get()) == 1 &&
                X509_check_host(cert, host.c_str(), host.size(), X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                                X509_CHECK_FLAG_NO_WILDCARDS, nullptr) == 1 &&
                X509_check_ip_asc(cert, "127.0.0.1", 0) == 1 &&
                X509_STORE_CTX_init(verify.get(), roots_.get(), cert, nullptr) == 1 &&
                X509_STORE_CTX_set_purpose(verify.get(), X509_PURPOSE_SSL_SERVER) == 1 &&
                X509_verify_cert(verify.get()) == 1);
        next->server = fingerprint(cert);
        next->prior = data.at("prior").get<std::string>();
        require(valid_hex(next->server) && (next->prior.empty() ||
                (valid_hex(next->prior) && next->prior != next->server)));
        const auto& clients = data.at("clients");
        require(clients.is_array() && clients.size() == (next->prior.empty() ? 2 : 4));
        for (std::size_t i = 0; i < clients.size(); ++i) {
            auto& row = next->clients[i];
            row.pin = clients[i].at("pin").get<std::string>();
            row.key = clients[i].at("key").get<std::string>();
            require(valid_hex(row.pin) && valid_hex(row.key) &&
                    clients[i].at("side") == (i % 2 ? "west" : "east"));
            for (std::size_t j = 0; j < i; ++j)
                require(row.pin != next->clients[j].pin && row.key != next->clients[j].key);
        }
        current_ = std::move(next);
        accepted_ = mac;
    }
};
}  // namespace modelshield::http
