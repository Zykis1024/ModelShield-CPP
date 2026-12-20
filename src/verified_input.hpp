#pragma once

#include "file.hpp"
#include "modelshield/load_policy.hpp"

#include <utility>

namespace modelshield::detail {
InputFile private_scratch(const LoadPolicy& policy);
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
