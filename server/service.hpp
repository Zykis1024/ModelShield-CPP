#pragma once

#include <string_view>
#include "modelshield/inference.hpp"

namespace modelshield::http {
struct Config {
    int port = 8080;  // zero lets the OS pick a loopback port
    int timeout_ms = 15000;
    GenerationOptions inference{1024, 128, 4};
};

using Generator = std::function<Completion(const std::vector<ChatMessage>&, GenerationOptions)>;
using Loader = std::function<Generator()>;

int serve(const Config& config, const Loader& load);
int number(std::string_view value, int low, int high);
}  // namespace modelshield::http
