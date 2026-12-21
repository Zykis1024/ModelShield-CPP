// Separate test-only executable. No switches or fallback in the real server.
#include "service.hpp"

#include <thread>

int main(int argc, char** argv) {
    using namespace modelshield;
    using namespace std::chrono_literals;
    http::Config config;
    if (argc == 2 && std::string_view(argv[1]) == "queue") config.queue_limit = 2;
    const bool partial = argc == 2 && std::string_view(argv[1]) == "partial";
    if (partial || (argc == 2 && std::string_view(argv[1]) == "dual")) {
        config.contexts = 2;
        config.queue_limit = 1;
    }
    int count = 0;
    config.port = 0;
    config.timeout_ms = 5000;
    return http::serve(config, [&] {
        if (partial && ++count == 2) throw InferenceError("second_load");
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
