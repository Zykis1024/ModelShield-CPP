#include "modelshield/secure_model.hpp"

#include <dirent.h>
#include <sys/resource.h>

#include <iostream>
#ifdef __APPLE__
#include <mach/mach.h>
#else
#include <fstream>
#include <unistd.h>
#endif

namespace {
using namespace modelshield;

int descriptors() {
    auto* dir = opendir("/dev/fd");
    if (!dir) throw std::runtime_error("fd_count_failed");
    int count = 0;
    while (readdir(dir)) ++count;
    closedir(dir);
    return count;
}

long peak_kib() {
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) throw std::runtime_error("rss_failed");
#ifdef __APPLE__
    return usage.ru_maxrss / 1024;
#else
    return usage.ru_maxrss;
#endif
}

// Report current resident pages separately from the lifetime high-water mark.
long resident_kib() {
#ifdef __APPLE__
    mach_task_basic_info_data_t info{};
    mach_msg_type_number_t size = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, reinterpret_cast<task_info_t>(&info),
                  &size) == KERN_SUCCESS) {
        return static_cast<long>(info.resident_size / 1024);
    }
#else
    std::ifstream statm("/proc/self/statm");
    long total = 0, resident = 0;
    const auto page = sysconf(_SC_PAGESIZE);
    if (page > 0 && (statm >> total >> resident)) return resident * page / 1024;
#endif
    throw std::runtime_error("resident_memory_unavailable");
}

void run(int argc, char** argv) {
    if (argc != 6) throw std::runtime_error("bad args");
    const bool extended = std::string_view(argv[1]) == "repeat";
    const bool cycle = extended || std::string_view(argv[1]) == "cycle";
    LoadPolicy policy{argv[3], argv[4], argv[5], {"demo", "v1"}};
    int baseline = 0;
    for (int i = 0; i < (extended ? 8 : 3); ++i) {
        LoadReport report{7, 1, 1, true};  // verify reset on every attempt
        std::string result = "loaded";
        try {
            SecureModel model(argv[2], policy, &report);
            if (!cycle || model.release().model_id != "demo" || !report.ready ||
                report.engine_calls != 1 || report.verify_decrypt_ms <= 0 || report.engine_ms <= 0) {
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
