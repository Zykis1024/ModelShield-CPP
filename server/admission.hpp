#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <list>
#include <mutex>

namespace modelshield::http {
// At most one inference owner. A waiting handler retains its request, never
// a model context. All list operations and ownership transfers use one lock.
class Admission {
    using Clock = std::chrono::steady_clock;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::list<const void*> waiting_;
    std::atomic_bool active_{false};

public:
    enum class Result { acquired, full, timeout, cancelled };
    bool busy() const { return active_.load(); }
    std::size_t depth() {
        std::lock_guard lock(mutex_);
        return waiting_.size();
    }

    class Lease {
        Admission& gate_;
        bool held_ = false;
    public:
        explicit Lease(Admission& gate) : gate_(gate) {}
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        ~Lease() {
            if (held_) {
                std::lock_guard lock(gate_.mutex_);
                gate_.active_ = false;
                gate_.changed_.notify_all();
            }
        }
        template<class Cancelled>
        Result enter(std::size_t limit, Clock::time_point deadline, Cancelled cancelled) {
            auto& queue = gate_.waiting_;
            std::unique_lock lock(gate_.mutex_);
            if (held_) return Result::full;
            if (gate_.active_ || !queue.empty()) {
                if (queue.size() >= limit) return Result::full;
                auto it = queue.insert(queue.end(), this);
                struct Remove {
                    Admission& gate;
                    std::list<const void*>::iterator it;
                    ~Remove() {
                        gate.waiting_.erase(it);
                        gate.changed_.notify_all();
                    }
                } remove{gate_, it};
                for (;;) {
                    const auto now = Clock::now();
                    if (now >= deadline) return Result::timeout;
                    if (cancelled()) return Result::cancelled;
                    if (!gate_.active_ && queue.front() == this) break;
                    gate_.changed_.wait_until(lock, std::min(deadline, now + std::chrono::milliseconds(10)));
                }
            }
            if (Clock::now() >= deadline) return Result::timeout;
            gate_.active_ = true;
            held_ = true;
            return Result::acquired;
        }
    };
};
}  // namespace modelshield::http
