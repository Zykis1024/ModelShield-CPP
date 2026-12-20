#pragma once

#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string_view>
#ifdef MODELSHIELD_ISOLATION
#include <fcntl.h>
#include <unistd.h>
#endif

namespace modelshield::runtime {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using Text = std::string_view;
using Sample = std::array<Text, 7>;
inline constexpr auto interval = 250ms;
inline constexpr auto expiry = 2s;

inline bool number(Text text, std::uint64_t& value) {
    if (text.empty()) return false;
    auto end = text.data() + text.size();
    auto result = std::from_chars(text.data(), end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

inline Text field(Text status, Text key) {
    auto pos = status.find(key);
    if (pos == Text::npos || status.find(key, pos + 1) != Text::npos) return {};
    auto tail = status.substr(pos + key.size());
    auto end = tail.find('\n');
    return end == Text::npos ? Text{} : tail.substr(0, end);
}

inline Text evaluate(const Sample& s) {
    for (auto value : s) if (value.empty()) return "monitor";
    if (s[0] != "200000 100000") return "cpu";
    if (s[1] != "2147483648") return "memory";
    if (s[2] != "0") return "swap";
    if (s[3] != "128") return "pids";
    for (auto key : {"\nCapInh:\t", "\nCapPrm:\t", "\nCapEff:\t", "\nCapBnd:\t", "\nCapAmb:\t"})
        if (field(s[6], key) != "0000000000000000") return "capabilities";
    std::uint64_t filters{}, bytes{}, tasks{};
    if (field(s[6], "\nNoNewPrivs:\t") != "1" || field(s[6], "\nSeccomp:\t") != "2" ||
        !number(field(s[6], "\nSeccomp_filters:\t"), filters) || filters < 3) return "seccomp";
    if (!number(s[4], bytes) || !number(s[5], tasks) || !tasks) return "monitor";
    constexpr auto threshold = [](std::uint64_t limit) { return (9 * limit + 9) / 10; };
    return bytes >= threshold(2ULL << 30) || tasks >= threshold(128) ? "pressure" : "none";
}

struct Snapshot {
    Text reason = "none";
    std::uint64_t checks = 0;
    bool trusted() const { return checks && reason == "none"; }
    Text status() const { return !checks ? "starting" : trusted() ? "verified" : "quarantined"; }
};

// Never hold the state lock during kernel reads. A request can expire a stalled
// monitor. A delayed good sample cannot overwrite the first failure.
class Watch {
    std::mutex lock;
    Snapshot state;
    Time last{};
    unsigned pressure = 0;

    void expire(Time now) {
        if (state.trusted() && now - last >= expiry) state.reason = "stale";
    }

public:
    Snapshot read(Time now = Clock::now()) {
        std::lock_guard guard(lock);
        expire(now);
        return state;
    }

    Snapshot update(const Sample& sample, Time now = Clock::now()) {
        const auto reason = evaluate(sample);
        std::lock_guard guard(lock);
        expire(now);
        if (state.reason != "none") return state;
        ++state.checks;
        last = now;
        pressure = reason == "pressure" ? pressure + 1 : 0;
        if (reason != "pressure" || pressure >= 3) state.reason = reason;
        return state;
    }
};

#ifdef MODELSHIELD_ISOLATION
class Sources {
    std::array<int, 7> fds;
public:
    Sources() : fds{} {
        std::size_t i = 0;
        for (auto file : {"/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/memory.max",
                          "/sys/fs/cgroup/memory.swap.max", "/sys/fs/cgroup/pids.max",
                          "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/pids.current",
                          "/proc/self/status"})
            fds[i++] = open(file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    }
    Sources(const Sources&) = delete;
    Sources& operator=(const Sources&) = delete;
    ~Sources() { for (int fd : fds) if (fd >= 0) close(fd); }

    Snapshot poll(Watch& watch) const {
        char buffer[8192];
        Sample sample{};
        std::size_t offset = 0;
        for (std::size_t i = 0; i < fds.size(); ++i) {
            auto remaining = sizeof(buffer) - offset;
            auto bytes = pread(fds[i], buffer + offset, remaining, 0);
            if (bytes <= 1 || static_cast<std::size_t>(bytes) >= remaining) break;
            auto size = static_cast<std::size_t>(bytes);
            if (buffer[offset + size - 1] != '\n') break;
            sample[i] = Text(buffer + offset, size - 1);
            offset += size;
        }
        return watch.update(sample);
    }
};
#endif
}  // namespace modelshield::runtime
