#pragma once

#include <cstdio>
#include <memory>

namespace modelshield::detail {
struct CloseFile {
    void operator()(std::FILE* file) const noexcept {
        std::fclose(file);
    }
};

// For input handles. Writers must also check flush/close errors before publication.
using InputFile = std::unique_ptr<std::FILE, CloseFile>;
}  // namespace modelshield::detail
