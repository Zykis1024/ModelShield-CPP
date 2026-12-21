#pragma once

#include "service.hpp"

#include <array>
#include <stdexcept>

namespace modelshield::http {

// Validate before binding the socket. Keep one of four HTTP workers free for probes.
class Residency {
public:
    using Engines = std::array<Generator, 2>;

    explicit Residency(const Config& config)
        : slots_(config.contexts), loads_(config.shared_weights ? 1 : slots_) {
        if (config.shared_weights && slots_ != 2)
            throw std::invalid_argument("invalid_weight_mode");
        if (config.queue_limit > 2)
            throw std::invalid_argument("invalid_queue_limit");
        if (!slots_ || slots_ > Engines{}.size() || slots_ > 3 - config.queue_limit ||
            (slots_ > 1 && (config.internal_network || config.release || config.metrics ||
                            !config.data_slot.empty() || config.inference.threads > 16 ||
                            config.inference.context > 4096)))
            throw std::invalid_argument("invalid_context_budget");
#ifdef MODELSHIELD_ISOLATION
        if (slots_ != 1) throw std::invalid_argument("invalid_isolation_profile");
#endif
    }

    [[nodiscard]] std::size_t loads() const noexcept { return loads_; }

    // Publish only a complete set. A failed second load destroys the first closure.
    [[nodiscard]] Engines stage(const Loader& load) const {
        Engines staged;
        for (std::size_t i = 0; i < slots_; ++i) {
            // A shared closure owns a const model, never per-request generation state.
            staged[i] = i < loads_ ? load() : staged[0];
            if (!staged[i]) throw InferenceError("no_engine");
        }
        return staged;
    }

private:
    const std::size_t slots_;
    const std::size_t loads_;
};

}  // namespace modelshield::http
