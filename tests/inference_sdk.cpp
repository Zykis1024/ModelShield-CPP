#include "modelshield/inference.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <iostream>
#include <string_view>

namespace {
using namespace modelshield;
using File = std::unique_ptr<std::FILE, decltype(&std::fclose)>;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

void rejects(std::string_view expected, auto operation) {
    try {
        operation();
    } catch (const InferenceError& err) {
        if (err.what() == expected) return;
        throw;
    }
    throw std::runtime_error("expected rejection");
}

int descriptors() {
    auto* dir = opendir("/dev/fd");
    require(dir != nullptr, "cannot inspect open descriptors");
    int n = 0;
    while (readdir(dir)) ++n;
    closedir(dir);
    return n;
}

void exercise(File file) {
    require(file != nullptr, "open failed");
    const int fd = fileno(file.get());
    require(std::fseek(file.get(), 1, SEEK_SET) == 0, "seek failed");
    rejects("invalid_stream_position", [&] { RawModel invalid(file.get()); });
    require(std::ftell(file.get()) == 1, "offset changed");
    std::rewind(file.get());
    RawModel model(file.get());
    require(fcntl(fd, F_GETFD) >= 0 && std::fseek(file.get(), 0, SEEK_SET) == 0,
            "borrowed stream closed");
    file.reset();
    require(fcntl(fd, F_GETFD) < 0, "caller did not close stream");

    const std::vector<ChatMessage> a{{"user", "Write one paragraph about how rain forms."}};
    rejects("invalid_messages", [&] { (void)model.generate({{"assistant", "hi"}}); });
    rejects("invalid_messages", [&] { (void)model.generate({{"user", std::string("a\0b", 3)}}); });
    rejects("invalid_options", [&] { (void)model.generate(a, {64, 64, 1}); });
    rejects("context_overflow", [&] { (void)model.generate(a, {64, 63, 1}); });
    // Only the CPU callback can set this flag. No timing threshold required.
    std::atomic_bool aborted{false};
    GenerationOptions opt{128, 4, 1};
    opt.cancelled = [&] { return aborted.load(); };
    opt.cpu_cancelled = [&] { aborted = true; return true; };
    rejects("generation_cancelled", [&] { (void)model.generate(a, opt); });
    require(aborted, "CPU abort callback did not run");
    const auto answer = model.generate(a, {128, 1, 1});
    require(answer.initial_kv_position == -1 && answer.generated_tokens == 1 &&
            answer.finish_reason == "length" && answer.decode_ms == 0, "recovery failed");
}

File anonymous_copy(const char* path) {
    File in(std::fopen(path, "rb"), std::fclose);
    File out(std::tmpfile(), std::fclose);
    require(in && out, "tmpfile unavailable");
    struct stat info{};
    require(fstat(fileno(out.get()), &info) == 0 && info.st_nlink == 0, "expected unnamed file");
    std::array<char, 65536> block{};
    while (auto n = std::fread(block.data(), 1, block.size(), in.get())) {
        require(std::fwrite(block.data(), 1, n, out.get()) == n, "short write");
    }
    require(std::feof(in.get()) && std::fflush(out.get()) == 0, "copy failed");
    std::rewind(out.get());
    return out;
}
}  // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "missing model");
        rejects("invalid_stream_position", [] { RawModel invalid(nullptr); });
        exercise(File(std::fopen(argv[1], "rb"), std::fclose));
        const int warm = descriptors();
        exercise(anonymous_copy(argv[1]));
        require(descriptors() == warm, "descriptor count changed after anonymous load");
        exercise(File(std::fopen(argv[1], "rb"), std::fclose));
        require(descriptors() == warm, "descriptor count changed after reload");
    } catch (const std::exception& err) {
        std::cerr << err.what() << '\n';
        return 1;
    }
}
