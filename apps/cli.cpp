#include "modelshield/version.hpp"

#include <iostream>
#include <string_view>

int main(int argc, char** argv) {
    constexpr std::string_view usage = "Usage: modelshield-cli version | --help\n";
    if (argc == 2) {
        const std::string_view command{argv[1]};
        if (command == "version") {
            std::cout << "ModelShield " << modelshield::version() << '\n';
            return 0;
        }
        if (command == "--help") {
            std::cout << usage;
            return 0;
        }
    }
    std::cerr << usage;
    return 2;
}
