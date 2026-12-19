// Separate test-only executable. No switches or fallback in the real server.
#include "service.hpp"

#include <thread>

int main() {
    using namespace modelshield;
    using namespace std::chrono_literals;
    http::Config config;
    config.port = 0;
    config.timeout_ms = 5000;
    return http::serve(config, [] {
        std::this_thread::sleep_for(400ms);
        return [](const std::vector<ChatMessage>& chat, const GenerationOptions& opt) {
            const auto& input = chat.back().content;
            if (input == "slow") {
                for (int i = 0; i < 1500; ++i) {
                    opt.checkpoint();
                    std::this_thread::sleep_for(2ms);
                }
            }
            if (input == "overflow") throw InferenceError("context_overflow");
            if (input == "fail") throw std::runtime_error("NEVER_EXPOSE");
            Completion out;
            out.text = input;
            out.finish_reason = opt.max_tokens == 1 ? "length" : "stop";
            return out;
        };
    });
}
