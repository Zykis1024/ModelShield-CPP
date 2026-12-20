#include "modelshield/package.hpp"
#include "modelshield/sealed.hpp"
#include "modelshield/signing.hpp"
#include "modelshield/version.hpp"

#include "modelshield/trust.hpp"

#include <charconv>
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
    "       modelshield-cli data-keygen NEW_KEY_FILE\n"
    "       modelshield-cli pack-sealed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM DATA_KEY\n"
    "       modelshield-cli verify-sealed PACKAGE TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]\n"
    "       modelshield-cli extract-sealed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]\n"
    "       modelshield-cli pack-release FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM DATA_KEY PUBLISHER SEQUENCE\n"
    "       modelshield-cli trust-init NEW_STORE MODEL_ID PUBLISHER PUBLIC_PEM RECOVERY_PUBLIC_PEM MINIMUM\n"
    "       modelshield-cli trust-add STORE PUBLISHER PUBLIC_PEM\n"
    "       modelshield-cli trust-revoke STORE KEY_ID\n"
    "       modelshield-cli trust-status STORE\n"
    "       modelshield-cli trust-cancel STORE\n"
    "       modelshield-cli sign-recovery RECOVERY_PRIVATE_PEM STATE_SHA256 MANIFEST_SHA256 TICKET\n"
    "       modelshield-cli admit PACKAGE PUBLIC_PEM DATA_KEY SCRATCH MODEL_ID MODEL_VERSION STORE [RECOVERY_FILE]\n"
    "       modelshield-cli promote PACKAGE PUBLIC_PEM DATA_KEY SCRATCH MODEL_ID MODEL_VERSION STORE STATE_SHA256 MANIFEST_SHA256\n"
    "Only sealed packages encrypt weights. Plain packages are unsigned.\n";

std::uint64_t sequence(std::string_view text) {
    std::uint64_t n{};
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, n);
    if (result.ec != std::errc{} || result.ptr != end || !n || text.front() == '0') {
        throw modelshield::PackageError("invalid_sequence");
    }
    return n;
}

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
        } else if (argc == 3 && command == "data-keygen") {
            modelshield::generate_data_key(argv[2]);
            std::cout << "{\"created\":true,\"key_bytes\":32}\n";
        } else if (argc == 10 && command == "pack-release") {
            std::cout << modelshield::pack_release(argv[2], argv[3], argv[4], argv[5], argv[6],
                                                    argv[7], argv[8], sequence(argv[9])).manifest();
        } else if (argc == 8 && command == "trust-init") {
            modelshield::initialize_trust(argv[2], argv[3], argv[4], argv[5], argv[6], sequence(argv[7]));
            std::cout << "{\"created\":true}\n";
        } else if (argc == 5 && command == "trust-add") {
            modelshield::enroll_key(argv[2], argv[3], argv[4]);
            std::cout << "{\"enrolled\":true}\n";
        } else if (argc == 4 && command == "trust-revoke") {
            modelshield::revoke_key(argv[2], argv[3]);
            std::cout << "{\"revoked\":true}\n";
        } else if (argc == 3 && command == "trust-status") {
            std::cout << modelshield::trust_status(argv[2]);
        } else if (argc == 3 && command == "trust-cancel") {
            modelshield::cancel_recovery(argv[2]);
            std::cout << "{\"cancelled\":true}\n";
        } else if (argc == 6 && command == "sign-recovery") {
            std::cout << modelshield::sign_recovery(argv[2], argv[3], argv[4], argv[5]);
        } else if (((argc == 9 || argc == 10) && command == "admit") ||
                   (argc == 11 && command == "promote")) {
            modelshield::LoadPolicy policy{argv[3], argv[4], argv[5], {argv[6], argv[7]}};
            policy.trust_store = argv[8];
            if (argc == 10) policy.recovery_file = argv[9];
            if (argc == 11) {
                policy.expected_state = argv[9];
                policy.expected_manifest = argv[10];
            }
            std::cout << modelshield::admit_release(argv[2], policy).manifest();
        } else if (argc == 8 && command == "pack-sealed") {
            const auto pkg = modelshield::pack_sealed(argv[2], argv[3], argv[4], argv[5],
                                                       argv[6], argv[7]);
            std::cout << pkg.manifest();
        } else if ((argc == 5 || argc == 7) && command == "verify-sealed") {
            const auto pkg = modelshield::verify_sealed(argv[2], argv[3], argv[4],
                                                         expected_release(argc, argv, 5));
            std::cout << pkg.manifest();
        } else if ((argc == 6 || argc == 8) && command == "extract-sealed") {
            const auto pkg = modelshield::extract_sealed(argv[2], argv[3], argv[4], argv[5],
                                                          expected_release(argc, argv, 6));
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
