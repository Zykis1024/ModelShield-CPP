#pragma once

#include <string_view>
#include "modelshield/secure_model.hpp"

namespace modelshield::http {
struct Release {
    SealedPackage package;
    std::string digest;
};

struct Config {
    // Written once by the loader, published by the ready state transition.
    Release* release = nullptr;
    // Opt-in diagnostics for the local benchmark. Never sent over HTTP.
    LoadReport* metrics = nullptr;
    std::string data_slot;
    bool internal_network = false;
    int port = 8080;  // zero lets the OS pick a port
    int timeout_ms = 15000;
    std::size_t queue_limit = 0;
    std::size_t contexts = 1;
    bool shared_weights = false;
    GenerationOptions inference{1024, 128, 4};
};

using Generator = std::function<Completion(const std::vector<ChatMessage>&, GenerationOptions)>;
using Loader = std::function<Generator()>;

int probe(std::string_view kind, int port, bool secure = false);
int serve(const Config& config, const Loader& load);
int number(std::string_view value, int low, int high);
}  // namespace modelshield::http
