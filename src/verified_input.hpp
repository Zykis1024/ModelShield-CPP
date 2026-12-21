#pragma once

#include "file.hpp"
#include "modelshield/load_policy.hpp"

#include <utility>

namespace modelshield::detail {
constexpr bool scratch_fits(std::uint64_t blocks, std::uint64_t unit,
                            std::uint64_t payload, std::uint64_t reserve) {
    if (!unit) return false;
    const auto rounded = [unit](std::uint64_t bytes) {
        return bytes / unit + static_cast<std::uint64_t>(bytes % unit != 0);
    };
    return rounded(payload) <= blocks && rounded(reserve) <= blocks - rounded(payload);
}
InputFile private_scratch(const LoadPolicy& policy, std::uint64_t plaintext);
void seal_scratch(std::FILE* file, ScratchMode mode);

struct VerificationTimes {
    double manifest_ms = 0;
    double stream_ms = 0;
};

// Internal, single-owner handoff. No constructor from a path or public metadata.
class VerifiedInput final {
public:
    [[nodiscard]] static VerifiedInput open(const std::filesystem::path& package,
                                            const LoadPolicy& policy, VerificationTimes* times = nullptr);
    [[nodiscard]] std::FILE* borrow() const noexcept { return file_.get(); }
    [[nodiscard]] const SealedPackage& metadata() const noexcept { return metadata_; }
    void close_checked();

private:
    VerifiedInput(InputFile file, SealedPackage metadata)
        : file_(std::move(file)), metadata_(std::move(metadata)) {}
    InputFile file_;
    SealedPackage metadata_;
};
}  // namespace modelshield::detail
