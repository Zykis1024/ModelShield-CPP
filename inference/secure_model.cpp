#include "modelshield/secure_model.hpp"
#include "verified_input.hpp"

#include <chrono>

namespace modelshield {
SecureModel::SecureModel(const std::filesystem::path& package, const LoadPolicy& policy,
                         LoadReport* report) {
    using Clock = std::chrono::steady_clock;
    using Milliseconds = std::chrono::duration<double, std::milli>;
    LoadReport local;
    auto& stats = report ? *report : local;
    stats = {};
    const auto start = Clock::now();
    detail::VerificationTimes times;
    auto input = detail::VerifiedInput::open(package, policy, &times);
    stats.manifest_ms = times.manifest_ms;
    stats.stream_ms = times.stream_ms;
    release_ = input.metadata();
    const auto verified = Clock::now();
    stats.verify_decrypt_ms = Milliseconds(verified - start).count();

    // This is the only engine call. On exception the input owns cleanup.
    ++stats.engine_calls;
    model_.emplace(input.borrow());
    stats.engine_ms = Milliseconds(Clock::now() - verified).count();
    input.close_checked();
    stats.ready = true;
}
}  // namespace modelshield
