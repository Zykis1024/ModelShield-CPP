#include "modelshield/package.hpp"
#include "modelshield/signing.hpp"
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
    "       modelshield-cli keygen NEW_KEY_DIR\n"
    "       modelshield-cli pack-signed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM\n"
    "       modelshield-cli verify PACKAGE TRUSTED_PUBLIC_PEM [MODEL_ID MODEL_VERSION]\n"
    "       modelshield-cli extract-signed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM [MODEL_ID MODEL_VERSION]\n"
    "Plain packages are unsigned. Both formats store unencrypted weights.\n";

std::optional<modelshield::ExpectedRelease> expected_release(int argc, char** argv, int index) {
    if (argc == index) {
        return std::nullopt;
    }
    return modelshield::ExpectedRelease{argv[index], argv[index + 1]};
}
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
        } else if (argc == 3 && command == "keygen") {
            modelshield::generate_publisher_keys(argv[2]);
            std::cout << "{\"algorithm\":\"Ed25519\",\"created\":true}\n";
        } else if (argc == 7 && command == "pack-signed") {
            const auto pkg = modelshield::pack_signed(argv[2], argv[3], argv[4], argv[5], argv[6]);
            std::cout << pkg.manifest();
        } else if ((argc == 4 || argc == 6) && command == "verify") {
            const auto pkg = modelshield::verify_signed(argv[2], argv[3],
                                                        expected_release(argc, argv, 4));
            std::cout << pkg.manifest();
        } else if ((argc == 5 || argc == 7) && command == "extract-signed") {
            const auto pkg = modelshield::extract_signed(argv[2], argv[3], argv[4],
                                                         expected_release(argc, argv, 5));
            std::cout << pkg.manifest();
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
