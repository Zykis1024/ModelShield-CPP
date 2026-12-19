#pragma once

#include <dirent.h>
#include <sys/resource.h>

#include <stdexcept>
#ifdef __APPLE__
#include <mach/mach.h>
#else
#include <fstream>
#include <unistd.h>
#endif

namespace modelshield::stats {
inline int descriptors() {
    auto* dir = opendir("/dev/fd");
    if (!dir) throw std::runtime_error("fd_count_failed");
    int count = 0;
    while (const auto* entry = readdir(dir)) {
        if (entry->d_name[0] != '.') ++count;
    }
    closedir(dir);
    return count - 1;  // exclude the directory opened for this sample
}

inline long peak_kib() {
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) throw std::runtime_error("rss_failed");
#ifdef __APPLE__
    return usage.ru_maxrss / 1024;
#else
    return usage.ru_maxrss;
#endif
}

// Report current resident pages separately from the lifetime high-water mark.
inline long resident_kib() {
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

}  // namespace modelshield::stats
