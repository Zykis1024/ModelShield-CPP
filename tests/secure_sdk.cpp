#include "modelshield/secure_model.hpp"
#include "process_stats.hpp"

#include <iostream>

namespace {
using namespace modelshield;
using namespace modelshield::stats;

void run(int argc, char** argv) {
    if (argc < 6 || argc > 8) throw std::runtime_error("bad args");
    const bool extended = std::string_view(argv[1]) == "repeat";
    const bool cycle = extended || std::string_view(argv[1]) == "cycle";
    LoadPolicy policy{argv[3], argv[4], argv[5], {"demo", "v1"}};
    if (argc >= 7) policy.trust_store = argv[6];
    if (argc == 8) policy.recovery_file = argv[7];
    int baseline = 0;
    for (int i = 0; i < (extended ? 8 : 3); ++i) {
        LoadReport report{7, 1, 1, true};  // verify reset on every attempt
        std::string result = "loaded";
        try {
            SecureModel model(argv[2], policy, &report);
            if (!cycle || model.release().model_id != "demo" || !report.ready ||
                report.engine_calls != 1 || report.manifest_ms <= 0 || report.stream_ms <= 0 ||
                report.manifest_ms + report.stream_ms > report.verify_decrypt_ms || report.engine_ms <= 0) {
                throw std::runtime_error("unexpected success");
            }
            auto answer = model.generate({{"user", "Write one paragraph about how rain forms."}}, {128, 4, 4});
            if (answer.initial_kv_position != -1 || answer.generated_tokens != 4 || answer.text.empty()) {
                throw std::runtime_error("bad generation");
            }
        } catch (const PackageError& e) {
            result = e.what();
        } catch (const InferenceError& e) {
            result = e.what();
        }
        if ((cycle && result != "loaded") || report.ready != cycle ||
            !std::filesystem::is_empty(policy.scratch_directory)) {
            throw std::runtime_error("unexpected state");
        }
        const int count = descriptors();
        if (i == 0) baseline = count;
        if (count != baseline) throw std::runtime_error("descriptor drift");
        std::cout << result << ' ' << report.engine_calls << ' ' << report.ready
                  << ' ' << count << ' ' << peak_kib() << ' ' << (cycle ? resident_kib() : 0) << '\n';
    }
}
}  // namespace

int main(int argc, char** argv) {
    try {
        run(argc, argv);
    } catch (const std::exception& err) {
        std::cerr << err.what() << '\n';
        return 1;
    }
}
