#pragma once

#include "modelshield/inference.hpp"
#include "modelshield/load_policy.hpp"

namespace modelshield {
// One report per construction attempt, including attempts that throw.
// Durations are populated only for completed operations.
struct LoadReport {
    unsigned engine_calls = 0;
    double verify_decrypt_ms = 0;
    double engine_ms = 0;
    bool ready = false;
    // Non-overlapping subsets of verify_decrypt_ms, not additional costs.
    double manifest_ms = 0;
    double stream_ms = 0;
};

// Eagerly loaded model. The pinned CPU adapter can share weights between
// two callers with independent contexts. No plaintext filename, key or input handle
// is exposed to callers or retained after construction.
class SecureModel final {
public:
    SecureModel(const std::filesystem::path& package, const LoadPolicy& policy,
                LoadReport* report = nullptr);
    SecureModel(const SecureModel&) = delete;
    SecureModel& operator=(const SecureModel&) = delete;

    [[nodiscard]] const SealedPackage& release() const noexcept { return release_; }
    [[nodiscard]] std::uint64_t parameters() const { return model_->parameters(); }
    [[nodiscard]] int trained_context() const { return model_->trained_context(); }
    [[nodiscard]] Completion generate(const std::vector<ChatMessage>& messages,
                                      GenerationOptions options = {}) const {
        return model_->generate(messages, options);
    }

private:
    SealedPackage release_;
    std::optional<RawModel> model_;
};
}  // namespace modelshield
