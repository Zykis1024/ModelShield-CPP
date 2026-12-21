#include "service.hpp"
#include "modelshield/trust.hpp"
#include "modelshield/secure_model.hpp"

#include <llama.h>

#include <iostream>
#include <set>

namespace {
using namespace modelshield;

int run(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << "modelshield-server PACKAGE --public-key FILE --data-key FILE (--scratch DIR | --scratch-mode memfd) "
                     "--model-id ID --model-version VERSION [--trust-store DIR [--recovery-file FILE] | --frozen-trust DIR] [--payload-sha256 HEX] [--max-mib N] [--scratch-reserve-mib N] "
                     "[--data-slot a|b|c] [--metrics 0|1] [--listen loopback|internal] [--queue-limit 0] [--contexts 1|2] [--weights independent|shared] [--port 8080] [--ctx 1024] [--threads 4] [--max-tokens 128] [--timeout-ms 15000]\n"
                     "modelshield-server --probe|--probe-tls live|ready PORT\n";
        return 0;
    }
    if (argc == 4 && (std::string_view(argv[1]) == "--probe" || std::string_view(argv[1]) == "--probe-tls")) {
        return http::probe(argv[2], http::number(argv[3], 1, 65535), std::string_view(argv[1]) == "--probe-tls");
    }
    http::Config config;
    LoadPolicy policy;
    http::Release release{};
    LoadReport metrics;
    std::set<std::string_view> seen;
    for (int i = 2; i < argc; i += 2) {
        const std::string_view flag = argv[i];
        if (i + 1 >= argc || !seen.insert(flag).second) return 2;
        const auto* value = argv[i + 1];
        if (flag == "--public-key") policy.trusted_public_key = value;
        else if (flag == "--data-slot") {
            config.data_slot = value;
            if (config.data_slot.size() != 1 || config.data_slot.find_first_not_of("abc") != std::string::npos)
                return 2;
        }
        else if (flag == "--metrics") config.metrics = http::number(value, 0, 1) ? &metrics : nullptr;
        else if (flag == "--trust-store" || flag == "--frozen-trust") {
            if (policy.trust_store) return 2;
            policy.trust_store = value;
            if (flag == "--frozen-trust") {
                policy.frozen_trust = true;
                config.release = &release;
            }
        }
        else if (flag == "--recovery-file") policy.recovery_file = value;
        else if (flag == "--data-key") policy.data_key = value;
        else if (flag == "--scratch") policy.scratch_directory = value;
        else if (flag == "--scratch-mode") {
            if (std::string_view(value) != "memfd") return 2;
            policy.scratch_mode = ScratchMode::sealed_memfd;
        }
        else if (flag == "--model-id") policy.expected.model_id = value;
        else if (flag == "--model-version") policy.expected.model_version = value;
        else if (flag == "--payload-sha256") policy.payload_sha256 = value;
        else if (flag == "--listen") {
            const std::string_view mode = value;
            if (mode != "loopback" && mode != "internal") return 2;
            config.internal_network = mode == "internal";
        } else if (flag == "--scratch-reserve-mib") {
            policy.scratch_reserve_bytes = static_cast<std::uint64_t>(http::number(value, 1, 65536)) << 20;
        } else if (flag == "--max-mib") {
            policy.max_plaintext_bytes = static_cast<std::uint64_t>(http::number(value, 1, 65536)) << 20;
        } else if (flag == "--port") config.port = http::number(value, 0, 65535);
        else if (flag == "--contexts") config.contexts = static_cast<std::size_t>(http::number(value, 1, 2));
        else if (flag == "--weights") {
            const std::string_view mode = value;
            if (mode != "shared" && mode != "independent") return 2;
            config.shared_weights = mode == "shared";
        }
        else if (flag == "--queue-limit") config.queue_limit = static_cast<std::size_t>(http::number(value, 0, 2));
        else if (flag == "--timeout-ms") config.timeout_ms = http::number(value, 1, 120000);
        else if (flag == "--threads") config.inference.threads = http::number(value, 1, 32);
        else if (flag == "--ctx") config.inference.context = http::number(value, 64, 8192);
        else if (flag == "--max-tokens") config.inference.max_tokens = http::number(value, 1, 2048);
        else return 2;
    }
    if (argc < 2 || policy.trusted_public_key.empty() || policy.data_key.empty() ||
        (policy.scratch_mode == ScratchMode::private_file
            ? policy.scratch_directory.empty() : seen.contains("--scratch")) ||
        policy.expected.model_id.empty() ||
        policy.expected.model_version.empty() || config.inference.max_tokens >= config.inference.context) {
        return 2;
    }
    // Both two-slot modes require the same explicit trust pins.
    if (config.shared_weights && config.contexts != 2) return 2;
    if (config.contexts > 1 && (!policy.payload_sha256 || policy.recovery_file ||
        policy.max_plaintext_bytes > (1ULL << 30))) return 2;
    if (!config.data_slot.empty() && !policy.frozen_trust) return 2;
    if (policy.frozen_trust && (!policy.payload_sha256 || policy.recovery_file)) return 2;
    llama_log_set([](ggml_log_level, const char*, void*) {}, nullptr);
    std::string first_manifest;
    return http::serve(config, [&] {
        auto model = std::make_shared<const SecureModel>(argv[1], policy, config.metrics);
        if (config.inference.context > model->trained_context()) throw InferenceError("invalid_context");
        if (config.contexts > 1) {
            const auto identity = manifest_digest(model->release());
            if (!first_manifest.empty() && first_manifest != identity) throw InferenceError("changed_release");
            first_manifest = identity;
        }
        if (policy.frozen_trust) release = {model->release(), manifest_digest(model->release())};
        return [model](const auto& messages, GenerationOptions options) {
            return model->generate(messages, std::move(options));
        };
    });
}
}  // namespace

int main(int argc, char** argv) {
    try {
        const int code = run(argc, argv);
        if (code == 2) std::cerr << "invalid_options (see --help)\n";
        return code;
    } catch (const std::invalid_argument&) {
        std::cerr << "invalid_options (see --help)\n";
        return 2;
    } catch (...) {
        std::cerr << "server_failed\n";
        return 1;
    }
}
