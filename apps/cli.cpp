#include "modelshield/package.hpp"
#include "modelshield/version.hpp"

#include <iostream>
#include <string_view>

namespace {
constexpr std::string_view usage =
    "Usage: modelshield-cli version | --help\n"
    "       modelshield-cli info FILE\n"
    "       modelshield-cli pack-plain FILE PACKAGE MODEL_ID MODEL_VERSION\n"
    "       modelshield-cli inspect PACKAGE\n"
    "       modelshield-cli extract-plain PACKAGE OUTPUT\n"
    "Plain packages are unsigned and unencrypted.\n";
}

int main(int argc, char** argv) {
    const std::string_view command = argc > 1 ? argv[1] : "";
    try {
        if (argc == 2 && command == "version") {
            std::cout << "ModelShield " << modelshield::version() << '\n';
        } else if (argc == 2 && command == "--help") {
            std::cout << usage;
        } else if (argc == 3 && command == "info") {
            const auto info = modelshield::inspect_file(argv[2]);
            std::cout << "{\"bytes\":" << info.bytes << ",\"sha256\":\"" << info.sha256 << "\"}\n";
        } else if (argc == 6 && command == "pack-plain") {
            std::cout << modelshield::pack_plain(argv[2], argv[3], argv[4], argv[5]).manifest();
        } else if (argc == 3 && command == "inspect") {
            std::cout << modelshield::inspect_plain(argv[2]).manifest();
        } else if (argc == 4 && command == "extract-plain") {
            std::cout << modelshield::extract_plain(argv[2], argv[3]).manifest();
        } else {
            std::cerr << usage;
            return 2;
        }
    } catch (const modelshield::PackageError& error) {
        std::cerr << "modelshield: " << error.what() << '\n';
        return 1;
    } catch (const std::exception&) {
        std::cerr << "modelshield: internal_error\n";
        return 1;
    }
    return 0;
}
