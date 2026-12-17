#pragma once

#include <string_view>

namespace modelshield::detail {
void validate_metadata(std::string_view id, std::string_view version);
}
