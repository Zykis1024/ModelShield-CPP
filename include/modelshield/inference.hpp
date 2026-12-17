#pragma once

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace modelshield {
struct ChatMessage {
    std::string role;
    std::string content;
};

struct GenerationOptions {
    int context = 1024;
    int max_tokens = 32;
    int threads = 4;
};

struct Completion {
    std::string text;
    std::string finish_reason;
    int prompt_tokens = 0;
    int generated_tokens = 0;
    int initial_kv_position = -1;
    double template_ms = 0;
    double tokenize_ms = 0;
    double context_ms = 0;
    double prefill_ms = 0;
    double first_token_ms = 0;
    double decode_ms = 0;
    double total_ms = 0;
};

class InferenceError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Raw, local, decoder-only GGUF baseline. One model, fresh context per call.
// Use serially. This entry point does not verify or decrypt a ModelShield package.
class RawModel {
public:
    explicit RawModel(const std::filesystem::path& path);
    // The caller owns this seekable stream. It must be positioned at offset zero.
    explicit RawModel(std::FILE* stream);
    ~RawModel();
    RawModel(const RawModel&) = delete;
    RawModel& operator=(const RawModel&) = delete;
    [[nodiscard]] std::uint64_t parameters() const;
    [[nodiscard]] int trained_context() const;
    [[nodiscard]] Completion generate(const std::vector<ChatMessage>& messages,
                                      GenerationOptions options = {}) const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}  // namespace modelshield
