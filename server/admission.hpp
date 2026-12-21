#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <list>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace modelshield::http {
// One exclusive lease per resident engine. A waiting handler retains its request, never
// a model context. All list operations and ownership transfers use one lock.
class Admission {
    using Clock = std::chrono::steady_clock;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::list<const void*> waiting_;
    const std::size_t capacity_;
    std::array<bool, 2> occupied_{};
    std::size_t next_ = 0;
    std::atomic_size_t active_{0};

public:
    enum class Result { acquired, full, timeout, cancelled };
    explicit Admission(std::size_t count) : capacity_(count) {
        if (!count || count > occupied_.size()) throw std::invalid_argument("invalid_context_count");
    }
    std::size_t active() const { return active_.load(); }
    bool busy() const { return active() == capacity_; }
    std::pair<std::size_t, std::size_t> snapshot() {
        std::lock_guard lock(mutex_);
        return {active(), waiting_.size()};
    }

    class Lease {
        Admission& gate_;
        bool held_ = false;
        std::size_t index_ = 0;
    public:
        explicit Lease(Admission& gate) : gate_(gate) {}
        std::size_t slot() const { return index_; }
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        ~Lease() {
            if (held_) {
                std::lock_guard lock(gate_.mutex_);
                gate_.occupied_[index_] = false;
                --gate_.active_;
                gate_.changed_.notify_all();
            }
        }
        template<class Cancelled>
        Result enter(std::size_t limit, Clock::time_point deadline, Cancelled cancelled) {
            auto& queue = gate_.waiting_;
            std::unique_lock lock(gate_.mutex_);
            if (held_) return Result::full;
            if (gate_.busy() || !queue.empty()) {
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
                    if (!gate_.busy() && queue.front() == this) break;
                    gate_.changed_.wait_until(lock, std::min(deadline, now + std::chrono::milliseconds(10)));
                }
            }
            if (Clock::now() >= deadline) return Result::timeout;
            index_ = gate_.next_;
            if (gate_.occupied_[index_]) index_ = 1 - index_;
            gate_.next_ = (index_ + 1) % gate_.capacity_;
            gate_.occupied_[index_] = true;
            ++gate_.active_;
            held_ = true;
            return Result::acquired;
        }
    };
};
}  // namespace modelshield::http
