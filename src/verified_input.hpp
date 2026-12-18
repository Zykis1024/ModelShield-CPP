#pragma once

#include "file.hpp"
#include "modelshield/load_policy.hpp"

#include <utility>

namespace modelshield::detail {
InputFile private_scratch(const std::filesystem::path& directory);

// Internal, single-owner handoff. No constructor from a path or public metadata.
class VerifiedInput final {
public:
    [[nodiscard]] static VerifiedInput open(const std::filesystem::path& package,
                                            const LoadPolicy& policy);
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
