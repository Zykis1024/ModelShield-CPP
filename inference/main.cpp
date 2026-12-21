#include "modelshield/secure_model.hpp"
#include <set>

#include <llama.h>
#include <nlohmann/json.hpp>
#include <sys/resource.h>

#include <charconv>
#include <chrono>
#include <iostream>
#include <string_view>

namespace {
using Json = nlohmann::json;
using namespace modelshield;

void emit(const Json& row) {
    // Generation can stop partway through a UTF-8 codepoint.
    std::cout << row.dump(-1, ' ', false, Json::error_handler_t::replace) << std::endl;
}

Json peak_mib() {
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return nullptr;
    }
#ifdef __APPLE__
    return static_cast<double>(usage.ru_maxrss) / (1024 * 1024);
#else
    return static_cast<double>(usage.ru_maxrss) / 1024;
#endif
}

int number(std::string_view value, int low, int high) {
    int n = 0;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    if (result.ec != std::errc{} || result.ptr != end || n < low || n > high) {
        throw InferenceError("invalid_options");
    }
    return n;
}

std::unique_ptr<RawModel> open_model(const std::filesystem::path& path, bool handle) {
    if (!handle) {
        return std::make_unique<RawModel>(path);
    }
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error)) {
        throw InferenceError("invalid_model_file");
    }
    std::unique_ptr<std::FILE, decltype(&std::fclose)> file(std::fopen(path.c_str(), "rb"), std::fclose);
    if (!file) {
        throw InferenceError("open_failed");
    }
    return std::make_unique<RawModel>(file.get());  // close before the first request
}

void run(int argc, char** argv, LoadReport& report) {
    GenerationOptions opt;
    int repeat = 1;
    std::string loader = "path";
    LoadPolicy policy;
    std::set<std::string_view> settings;
    std::vector<ChatMessage> prefix;
    std::vector<std::string> prompts;
    for (int i = 2; i < argc; ++i) {
        const std::string_view flag = argv[i];
        const auto next = [&]() -> const char* {
            if (++i >= argc) {
                throw InferenceError("missing_value");
            }
            return argv[i];
        };
        if (flag != "--prompt" && flag != "--turn" && !settings.insert(flag).second) {
            throw InferenceError("duplicate_option");
        }
        if (flag == "--loader") loader = next();
        else if (flag == "--public-key") policy.trusted_public_key = next();
        else if (flag == "--trust-store") policy.trust_store = next();
        else if (flag == "--recovery-file") policy.recovery_file = next();
        else if (flag == "--data-key") policy.data_key = next();
        else if (flag == "--scratch") policy.scratch_directory = next();
        else if (flag == "--scratch-mode") {
            if (std::string_view(next()) != "memfd") throw InferenceError("invalid_scratch_mode");
            policy.scratch_mode = ScratchMode::sealed_memfd;
        }
        else if (flag == "--model-id") policy.expected.model_id = next();
        else if (flag == "--model-version") policy.expected.model_version = next();
        else if (flag == "--payload-sha256") policy.payload_sha256 = next();
        else if (flag == "--pipeline-reads") policy.pipeline_reads = true;
        else if (flag == "--scratch-reserve-mib") {
            policy.scratch_reserve_bytes = static_cast<std::uint64_t>(number(next(), 1, 65536)) << 20;
        } else if (flag == "--max-mib") {
            policy.max_plaintext_bytes = static_cast<std::uint64_t>(number(next(), 1, 65536)) << 20;
        }
        else if (flag == "--system" && prefix.empty()) prefix.push_back({"system", next()});
        else if (flag == "--turn") {
            prefix.push_back({"user", next()});
            prefix.push_back({"assistant", next()});
        } else if (flag == "--prompt") prompts.emplace_back(next());
        else if (flag == "--threads") opt.threads = number(next(), 1, 32);
        else if (flag == "--ctx") opt.context = number(next(), 64, 8192);
        else if (flag == "--max-tokens") opt.max_tokens = number(next(), 1, 8191);
        else if (flag == "--batch") opt.batch_tokens = number(next(), 32, 2048);
        else if (flag == "--repeat") repeat = number(next(), 1, 100);
        else throw InferenceError("unknown_option");
    }
    const bool sealed = loader == "sealed";
    if (!sealed && (policy.trust_store || policy.recovery_file || settings.contains("--public-key") || settings.contains("--data-key") ||
        settings.contains("--scratch-mode") || settings.contains("--scratch") || settings.contains("--model-id") ||
        settings.contains("--model-version") || settings.contains("--payload-sha256") ||
        policy.pipeline_reads || settings.contains("--scratch-reserve-mib") || settings.contains("--max-mib"))) {
        throw InferenceError("invalid_options");
    }
    if (sealed && (policy.trusted_public_key.empty() || policy.data_key.empty() ||
        (policy.scratch_mode == ScratchMode::private_file
            ? policy.scratch_directory.empty() : settings.contains("--scratch")) ||
        policy.expected.model_id.empty() ||
        policy.expected.model_version.empty())) {
        throw InferenceError("missing_load_policy");
    }
    if ((!sealed && loader != "path" && loader != "handle") || prompts.empty() ||
        prompts.size() > 100 / static_cast<unsigned>(repeat) || opt.max_tokens >= opt.context) {
        throw InferenceError("invalid_options");
    }
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    const auto complete = [&](const auto& model) {
        const double load = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
        Json ready{{"event", "ready"}, {"loader", loader}, {"revision", LLAMA_REVISION},
              {"load_ms", load}, {"parameters", model.parameters()}, {"trained_context", model.trained_context()},
              {"batch", opt.batch_tokens}, {"threads", opt.threads}, {"ctx", opt.context}, {"max_tokens", opt.max_tokens},
              {"peak_rss_mib", peak_mib()}};
        if (sealed) {
            ready["manifest_ms"] = report.manifest_ms;
            ready["stream_ms"] = report.stream_ms;
            ready["engine_calls"] = report.engine_calls;
            ready["verify_decrypt_ms"] = report.verify_decrypt_ms;
            ready["engine_ms"] = report.engine_ms;
        }
        emit(ready);
        int index = 0;
        for (int i = 0; i < repeat; ++i) {
            for (const auto& prompt : prompts) {
                auto messages = prefix;
                messages.push_back({"user", prompt});
                const auto r = model.generate(messages, opt);
                Json rate = nullptr, ttft = nullptr;
                if (r.generated_tokens > 0) ttft = r.first_token_ms;
                if (r.generated_tokens > 1 && r.decode_ms > 0) {
                    rate = (r.generated_tokens - 1) * 1000.0 / r.decode_ms;
                }
                emit({{"event", "completion"}, {"index", index++}, {"text", r.text},
                      {"finish_reason", r.finish_reason}, {"prompt_tokens", r.prompt_tokens},
                      {"generated_tokens", r.generated_tokens}, {"initial_kv_position", r.initial_kv_position},
                      {"ctx_capacity", r.context_capacity}, {"batch_capacity", r.batch_capacity},
                      {"microbatch_capacity", r.microbatch_capacity}, {"final_kv_position", r.final_kv_position},
                      {"prefill_calls", r.prefill_calls}, {"decode_calls", r.decode_calls},
                      {"template_ms", r.template_ms}, {"tokenize_ms", r.tokenize_ms},
                      {"context_ms", r.context_ms}, {"prefill_ms", r.prefill_ms}, {"first_token_ms", ttft},
                      {"decode_ms", r.decode_ms}, {"tokens_per_second", rate},
                      {"total_ms", r.total_ms}, {"peak_rss_mib", peak_mib()}});
            }
        }
    };
    if (sealed) {
        complete(SecureModel(argv[1], policy, &report));
    } else {
        complete(*open_model(argv[1], loader == "handle"));
    }
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << "modelshield-infer INPUT --prompt TEXT [--prompt TEXT ...] "
                     "[--loader path|handle|sealed] [--system TEXT] [--turn USER ASSISTANT] "
                     "[--batch N] [--ctx N] [--threads N] [--max-tokens N] [--repeat N]\n"
                     "sealed requires --public-key FILE --data-key FILE (--scratch DIR | --scratch-mode memfd) "
                     "--model-id ID --model-version VERSION [--trust-store DIR [--recovery-file FILE]] [--max-mib N] [--scratch-reserve-mib N] [--pipeline-reads] [--payload-sha256 HEX]\n";
        return 0;
    }
    llama_log_set([](ggml_log_level, const char*, void*) {}, nullptr);
    modelshield::LoadReport report;
    try {
        run(argc, argv, report);
        return 0;
    } catch (const modelshield::PackageError& error) {
        std::cerr << error.what() << '\n';
    } catch (const modelshield::InferenceError& error) {
        std::cerr << error.what() << '\n';
    } catch (const std::exception&) {
        std::cerr << "inference_failed\n";
    }
    return 1;
}
