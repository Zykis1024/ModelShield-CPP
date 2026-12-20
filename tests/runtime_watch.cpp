// Deterministic samples and monotonic timestamps. No resource exhaustion or test
// switches in the release process.
#include "../server/runtime_watch.hpp"

#include <cassert>
#include <thread>

using namespace modelshield::runtime;

constexpr Text status = "Name:\tserver\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n"
    "CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\n"
    "NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t3\nThreads:\t7\n";
constexpr Sample healthy{"200000 100000", "2147483648", "0", "128", "1024", "7", status};

int main() {
    Time start{};
    Watch idle;
    assert(idle.read(start).status() == "starting");
    assert(idle.update(healthy, start).trusted());
    assert(idle.read(start + expiry - 1ms).trusted());
    assert(idle.read(start + expiry).reason == "stale");
    assert(idle.update(healthy, start + expiry + 1ms).reason == "stale");
    Watch delayed;
    delayed.update(healthy, start);
    assert(delayed.update(healthy, start + expiry).reason == "stale");

    constexpr Text faults[]{"cpu", "memory", "swap", "pids", "monitor", "monitor", "capabilities"};
    for (std::size_t i = 0; i < healthy.size(); ++i) {
        Watch watch;
        Sample sample = healthy;
        sample[i] = {};
        assert(evaluate(sample) == "monitor");
        sample[i] = "max";
        assert(watch.update(sample, start).reason == faults[i]);
        assert(watch.update(healthy, start + interval).reason == faults[i]);
    }
    Sample weak = healthy;
    weak[6] = status.substr(0, status.find("Seccomp_filters"));
    assert(evaluate(weak) == "seccomp");
    weak[6] = status.substr(0, status.find("CapEff"));
    assert(evaluate(weak) == "capabilities");

    for (bool memory : {true, false}) {
        Watch watch;
        Sample hot = healthy;
        hot[memory ? 4 : 5] = memory ? "1932735284" : "116";
        assert(watch.update(hot, start).trusted());
        assert(watch.update(hot, start + interval).trusted());
        assert(watch.update(healthy, start + 2 * interval).trusted());
        assert(watch.update(hot, start + 3 * interval).trusted());
        assert(watch.update(hot, start + 4 * interval).trusted());
        auto fault = watch.update(hot, start + 5 * interval);
        assert(fault.reason == "pressure" && fault.checks == 6);
        assert(watch.update(healthy, start + 6 * interval).checks == 6);
    }

    Watch race;
    race.update(healthy, start);
    std::thread worker([&] {
        for (int i = 0; i < 4096; ++i) race.update(healthy, start + interval);
    });
    assert(race.read(start + expiry + interval).reason == "stale");
    worker.join();
    assert(!race.read(start + expiry + interval).trusted());
}
