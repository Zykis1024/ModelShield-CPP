#include "modelshield/package.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace ms = modelshield;

int main() {
    const std::string hash(64, 'f');
    const ms::PlainPackage max{std::string(64, 'a'), "v1", {ms::max_payload_bytes, hash}};
    const auto raw = max.manifest();
    if (ms::parse_plain_manifest(raw).manifest() != raw) {
        return 1;
    }
    // Every proper byte prefix, including a missing LF, must fail.
    for (std::size_t i = 0; i < raw.size(); ++i) {
        try {
            (void)ms::parse_plain_manifest(std::string_view(raw).substr(0, i));
            std::cerr << "Unexpected prefix accepted at " << i << '\n';
            return 1;
        } catch (const ms::PackageError&) {
        }
    }
    try {
        (void)ms::inspect_file(std::string("name\0suffix", 11));
        return 1;
    } catch (const ms::PackageError& e) {
        if (std::string_view(e.what()) != "invalid_path") {
            return 1;
        }
    }
    return 0;
}
