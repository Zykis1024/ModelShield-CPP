#include "modelshield/inference.hpp"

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

void run(int argc, char** argv) {
    GenerationOptions opt;
    int repeat = 1;
    std::string loader = "path";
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
        if (flag == "--loader") loader = next();
        else if (flag == "--system" && prefix.empty()) prefix.push_back({"system", next()});
        else if (flag == "--turn") {
            prefix.push_back({"user", next()});
            prefix.push_back({"assistant", next()});
        } else if (flag == "--prompt") prompts.emplace_back(next());
        else if (flag == "--threads") opt.threads = number(next(), 1, 32);
        else if (flag == "--ctx") opt.context = number(next(), 64, 8192);
        else if (flag == "--max-tokens") opt.max_tokens = number(next(), 1, 8191);
        else if (flag == "--repeat") repeat = number(next(), 1, 100);
        else throw InferenceError("unknown_option");
    }
    if ((loader != "path" && loader != "handle") || prompts.empty() ||
        prompts.size() > 100 / static_cast<unsigned>(repeat) || opt.max_tokens >= opt.context) {
        throw InferenceError("invalid_options");
    }
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    auto model = open_model(argv[1], loader == "handle");
    const double load = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    emit({{"event", "ready"}, {"loader", loader}, {"revision", LLAMA_REVISION},
          {"load_ms", load}, {"parameters", model->parameters()}, {"trained_context", model->trained_context()},
          {"threads", opt.threads}, {"ctx", opt.context}, {"max_tokens", opt.max_tokens},
          {"peak_rss_mib", peak_mib()}});
    int index = 0;
    for (int i = 0; i < repeat; ++i) {
        for (const auto& prompt : prompts) {
            auto messages = prefix;
            messages.push_back({"user", prompt});
            const auto r = model->generate(messages, opt);
            Json rate = nullptr, ttft = nullptr;
            if (r.generated_tokens > 0) ttft = r.first_token_ms;
            if (r.generated_tokens > 1 && r.decode_ms > 0) {
                rate = (r.generated_tokens - 1) * 1000.0 / r.decode_ms;
            }
            emit({{"event", "completion"}, {"index", index++}, {"text", r.text},
                  {"finish_reason", r.finish_reason}, {"prompt_tokens", r.prompt_tokens},
                  {"generated_tokens", r.generated_tokens}, {"initial_kv_position", r.initial_kv_position},
                  {"template_ms", r.template_ms}, {"tokenize_ms", r.tokenize_ms},
                  {"context_ms", r.context_ms}, {"prefill_ms", r.prefill_ms}, {"first_token_ms", ttft},
                  {"decode_ms", r.decode_ms}, {"tokens_per_second", rate},
                  {"total_ms", r.total_ms}, {"peak_rss_mib", peak_mib()}});
        }
    }
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << "modelshield-infer trusted.gguf --prompt TEXT [--prompt TEXT ...] "
                     "[--loader path|handle] [--system TEXT] [--turn USER ASSISTANT] "
                     "[--ctx N] [--threads N] [--max-tokens N] [--repeat N]\n";
        return 0;
    }
    llama_log_set([](ggml_log_level, const char*, void*) {}, nullptr);
    try {
        run(argc, argv);
        return 0;
    } catch (const modelshield::InferenceError& error) {
        std::cerr << error.what() << '\n';
    } catch (const std::exception&) {
        std::cerr << "inference_failed\n";
    }
    return 1;
}
