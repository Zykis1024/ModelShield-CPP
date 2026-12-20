#include "modelshield/inference.hpp"

#include <llama.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <utility>

namespace modelshield {
namespace {
using Clock = std::chrono::steady_clock;
double elapsed(Clock::time_point start, Clock::time_point end = Clock::now()) {
    return std::chrono::duration<double, std::milli>(end - start).count();
}

struct Backend {
    Backend() { llama_backend_init(); }
    ~Backend() { llama_backend_free(); }
};

llama_model_params cpu_params() {
    static Backend backend;
    auto params = llama_model_default_params();
    params.n_gpu_layers = 0;
    params.load_mode = LLAMA_LOAD_MODE_NONE;
    params.lazy_mode = LLAMA_LAZY_MODE_OFF;
    return params;
}

template<class T, void (*Free)(T*)>
using Owned = std::unique_ptr<T, decltype(Free)>;
using Context = Owned<llama_context, llama_free>;
using Sampler = Owned<llama_sampler, llama_sampler_free>;
using Batch = Owned<llama_batch_ext, llama_batch_ext_free>;

std::string format(const llama_model* model, const std::vector<ChatMessage>& messages) {
    if (messages.empty() || messages.size() > 32 || messages.back().role != "user") {
        throw InferenceError("invalid_messages");
    }
    std::vector<llama_chat_message> chat;
    bool expect_user = true;
    for (const auto& msg : messages) {
        if (msg.content.empty() || msg.content.size() > 16384 ||
            msg.content.find('\0') != std::string::npos) {
            throw InferenceError("invalid_messages");
        }
        if (!(chat.empty() && msg.role == "system")) {
            if (msg.role != (expect_user ? "user" : "assistant")) {
                throw InferenceError("invalid_messages");
            }
            expect_user = !expect_user;
        }
        chat.push_back({msg.role.c_str(), msg.content.c_str()});
    }
    const char* tmpl = llama_model_chat_template(model, nullptr);
    if (!tmpl) {
        throw InferenceError("missing_template");
    }
    const auto apply = [&](char* dst, int n) {
        return llama_chat_apply_template(tmpl, chat.data(), chat.size(), true, dst, n);
    };
    const int bytes = apply(nullptr, 0);
    if (bytes <= 0 || bytes > 1024 * 1024) {
        throw InferenceError("unsupported_template");
    }
    std::string result(static_cast<std::size_t>(bytes) + 1, '\0');
    if (apply(result.data(), bytes + 1) != bytes) {
        throw InferenceError("template_failed");
    }
    result.pop_back();
    return result;
}

void evaluate(llama_context* ctx, llama_batch_ext* batch, const llama_token* tokens,
              int count, int position, const GenerationOptions& options) {
    options.checkpoint();
    llama_batch_ext_clear(batch);
    for (int i = 0; i < count; ++i) {
        const auto index = llama_batch_ext_add_token(batch, 0, tokens[i]);
        const llama_pos pos = position + i;
        if (index < 0 || !llama_batch_ext_set_pos(batch, index, &pos)) {
            throw InferenceError("batch_failed");
        }
    }
    if (!llama_batch_ext_set_output_logits(batch, count - 1, true) ||
        llama_process(ctx, LLAMA_PROCESS_TYPE_DECODE, batch) != 0) {
        options.checkpoint();
        throw InferenceError("decode_failed");
    }
    llama_synchronize(ctx);
    options.checkpoint();
}

std::string detokenize(const llama_vocab* vocab, const std::vector<llama_token>& ids) {
    if (ids.empty()) {
        return {};
    }
    const auto convert = [&](char* dst, int n) {
        return llama_detokenize(vocab, ids.data(), static_cast<int>(ids.size()), dst, n, true, false);
    };
    std::string text(4096, '\0');
    int n = convert(text.data(), static_cast<int>(text.size()));
    if (n < 0 && n >= -1024 * 1024) {
        text.resize(static_cast<std::size_t>(-n));
        n = convert(text.data(), static_cast<int>(text.size()));
    }
    if (n < 0) {
        throw InferenceError("detokenize_failed");
    }
    text.resize(static_cast<std::size_t>(n));
    return text;
}
}  // namespace

struct RawModel::Impl {
    using Model = Owned<llama_model, llama_model_free>;
    Model model;

    explicit Impl(Model input) : model(std::move(input)) {
        if (!model) {
            throw InferenceError("model_load_failed");
        }
        if (!llama_model_has_decoder(model.get()) || llama_model_has_encoder(model.get())) {
            throw InferenceError("unsupported_architecture");
        }
    }
};

RawModel::RawModel(const std::filesystem::path& path) {
    std::error_code error;
    if (path.native().find('\0') != std::string::npos ||
        !std::filesystem::is_regular_file(path, error)) {
        throw InferenceError("invalid_model_file");
    }
    Impl::Model model(llama_model_load_from_file(path.c_str(), cpu_params()), llama_model_free);
    impl_ = std::make_unique<Impl>(std::move(model));
}

RawModel::RawModel(std::FILE* stream) {
    if (!stream || std::ftell(stream) != 0) {
        throw InferenceError("invalid_stream_position");
    }
    Impl::Model model(llama_model_load_from_file_ptr(stream, cpu_params()), llama_model_free);
    impl_ = std::make_unique<Impl>(std::move(model));
}

RawModel::~RawModel() = default;
std::uint64_t RawModel::parameters() const { return llama_model_n_params(impl_->model.get()); }
int RawModel::trained_context() const { return llama_model_n_ctx_train(impl_->model.get()); }

Completion RawModel::generate(const std::vector<ChatMessage>& messages, GenerationOptions opt) const {
    const auto start = Clock::now();
    opt.checkpoint();
    if (opt.context < 64 || opt.context > std::min(8192, trained_context()) ||
        opt.batch_tokens < 32 || opt.batch_tokens > 2048 ||
        opt.threads < 1 || opt.threads > 32 || opt.max_tokens < 1 || opt.max_tokens >= opt.context) {
        throw InferenceError("invalid_options");
    }
    Completion result;
    auto* model = impl_->model.get();
    const auto* vocab = llama_model_get_vocab(model);
    const auto prompt = format(model, messages);
    const auto formatted = Clock::now();
    result.template_ms = elapsed(start, formatted);
    std::vector<llama_token> tokens(static_cast<std::size_t>(opt.context));
    const auto count = llama_tokenize(vocab, prompt.data(), static_cast<int>(prompt.size()),
                                      tokens.data(), opt.context, true, true);
    if (count == 0 || count == std::numeric_limits<int>::min()) {
        throw InferenceError("tokenize_failed");
    }
    if (count < 0 || count > opt.context - opt.max_tokens) {
        throw InferenceError("context_overflow");
    }
    result.prompt_tokens = count;
    const auto tokenized = Clock::now();
    result.tokenize_ms = elapsed(formatted, tokenized);

    // Context, KV state, batch and sampler are never shared between requests.
    auto params = llama_context_default_params();
    params.n_ctx = static_cast<unsigned>(opt.context);
    params.n_batch = std::min(static_cast<unsigned>(opt.batch_tokens), params.n_ctx);
    params.n_ubatch = params.n_batch;
    params.n_threads = opt.threads;
    params.n_threads_batch = opt.threads;
    params.offload_kqv = false;
    opt.checkpoint();
    if (opt.deadline != Clock::time_point::max() || opt.cpu_cancelled) {
        // The context and CPU workers are destroyed before opt leaves scope.
        params.abort_callback_data = &opt;
        params.abort_callback = [](void* data) noexcept {
            const auto& request = *static_cast<const GenerationOptions*>(data);
            if (Clock::now() >= request.deadline) return true;
            try {
                return request.cpu_cancelled && request.cpu_cancelled();
            } catch (...) {
                return true;  // never propagate C++ exceptions through the C callback
            }
        };
    }
    {
        Context ctx(llama_init_from_model(model, params), llama_free);
        if (!ctx || !llama_get_memory(ctx.get())) {
            throw InferenceError("context_failed");
        }
        result.initial_kv_position = llama_memory_seq_pos_max(llama_get_memory(ctx.get()), 0);
        if (result.initial_kv_position != -1) {
            throw InferenceError("context_not_empty");
        }
        Batch batch(llama_batch_ext_init(ctx.get()), llama_batch_ext_free);
        Sampler sampler(llama_sampler_init_greedy(), llama_sampler_free);
        if (!batch || !sampler) {
            throw InferenceError("allocation_failed");
        }
        const auto ready = Clock::now();
        result.context_ms = elapsed(tokenized, ready);
        int position = 0;
        const int capacity = static_cast<int>(llama_n_batch(ctx.get()));
        result.context_capacity = static_cast<int>(llama_n_ctx(ctx.get()));
        result.batch_capacity = capacity;
        result.microbatch_capacity = static_cast<int>(llama_n_ubatch(ctx.get()));
        if (capacity <= 0) {
            throw InferenceError("invalid_batch_capacity");
        }
        while (position < count) {
            const int n = std::min(capacity, count - position);
            evaluate(ctx.get(), batch.get(), tokens.data() + position, n, position, opt);
            ++result.prefill_calls;
            position += n;
        }
        result.prefill_ms = elapsed(ready);
        std::vector<llama_token> ids;
        result.finish_reason = "length";
        Clock::time_point first{}, last{};
        for (int i = 0; i < opt.max_tokens; ++i) {
            const auto id = llama_sampler_sample(sampler.get(), ctx.get(), -1);
            if (id == LLAMA_TOKEN_NULL) {
                throw InferenceError("sampling_failed");
            }
            if (llama_vocab_is_eog(vocab, id)) {
                result.finish_reason = "stop";
                break;
            }
            last = Clock::now();
            if (ids.empty()) {
                first = last;
                result.first_token_ms = elapsed(start, first);
            }
            ids.push_back(id);
            if (i + 1 < opt.max_tokens) {
                evaluate(ctx.get(), batch.get(), &id, 1, position++, opt);
                ++result.decode_calls;
            }
        }
        result.final_kv_position = llama_memory_seq_pos_max(llama_get_memory(ctx.get()), 0);
        result.generated_tokens = static_cast<int>(ids.size());
        result.decode_ms = elapsed(first, last);
        result.text = detokenize(vocab, ids);
    }
    opt.checkpoint();
    result.total_ms = elapsed(start);
    return result;
}
}  // namespace modelshield
