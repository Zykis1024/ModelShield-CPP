#include <modelshield/trust.hpp>
#include <modelshield/version.hpp>
int main(int argc, char** argv) {
    if (argc != 2 || modelshield::version().empty()) return 1;
    return modelshield::inspect_file(argv[1]).bytes == 17 ? 0 : 1;
}
