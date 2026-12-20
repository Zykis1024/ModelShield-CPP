# ModelShield-CPP developer guide

[Home](../README.md) · [中文命令参考](commands.zh-CN.md) · [Document map](README.md)

## Build and test

Run commands from the repository root. Use GCC or Clang with C++20 support, CMake 3.21+, Ninja, OpenSSL 3+, libsodium 1.0.14+ and Python 3.9+. For package tests you also need an OpenSSL 3+ executable. On macOS, if your shell finds LibreSSL, put the Homebrew OpenSSL bin directory first with `export PATH="$(brew --prefix openssl)/bin:$PATH"`.

```sh
cmake --preset debug
cmake --build --preset debug --parallel 2
ctest --preset debug
./build/debug/modelshield-cli --help
```

Use `release` or `sanitize` for optimized or ASan/UBSan builds. These core presets and the [quickstart](../examples/quickstart.sh) work without an inference engine or weights. The quickstart uses its own build directory. The [demo](../examples/sealed_demo.py) returns a nonzero status on an unexpected outcome and removes its temporary directory on normal exit.

## Choose the package

Each package is a directory containing one payload. Use the matching CLI commands. The protected loader accepts only a sealed package.

| Format | Create | Check | What is bound |
| --- | --- | --- | --- |
| [Plain](package-format-v1.md) | `pack-plain` | `inspect` | Digest of plaintext. Someone who replaces both files can also replace this digest. |
| [Signed](signed-format-v1.md) | `pack-signed` | `verify` | An Ed25519 signature authenticates the manifest. Weights are readable. |
| [Sealed](sealed-format-v1.md) | `pack-sealed` | `verify-sealed` | Signed manifest, ciphertext digest and authenticated blocks. |
| [Sealed v2](publisher-trust.md) | `pack-release` | `admit` | Stateful authorization, publisher and key ID, sequence and exact manifest. Admission updates the store. |

A sealed directory holds `manifest.json`, `manifest.sig` and `weights.bin`. The publisher signs the manifest with a private key. The recipient obtains the verification key through an independent channel. A separate 32-byte key encrypts the weights with libsodium secretstream (XChaCha20-Poly1305). The package carries neither key. The CLI can export plaintext with `extract-sealed`. Use the SDK to avoid publishing a plaintext file at a named path.

## Trust boundaries

| Situation | Enforced behavior | Evidence |
| --- | --- | --- |
| Signature changed or wrong publisher | Reject before processing the encrypted stream | [Order tests](../tests/sealed.py) |
| Valid package for the wrong release | Compare both ID and version to trusted policy | [Release tests](../tests/verified.cpp) |
| Wrong key, corrupted block or truncation | Stop on authentication or size failure | [SDK cases](../tests/secure.py) |
| Another valid encrypted stream for the same source | Match the ciphertext against the signed digest | [Integrity cases](../tests/secure.py) |
| Authentic bytes that are not a valid GGUF | The engine can reject an authenticated input | [Failure cases](../tests/secure.py) |

Treat policy files and key storage as trusted. A version check is exact matching. It cannot protect against rollback of the deployment configuration itself. An optional `payload_sha256` pins a specific ciphertext, which changes on repackaging. Test keys are unencrypted. Keep all private material outside the checkout.

The loader creates a private temporary file, unlinks it before writing plaintext, verifies the entire input, then lends the open handle to the engine once. The handle closes before the loader signals readiness. Reserve space for plaintext and use a private directory owned by the runtime user with mode `0700`. Unlinking does not guarantee secure erasure. The host, filesystem, runtime memory and inference engine remain in the trust boundary. Authentication does not establish model behavior or parser safety.

## Embed the C++ SDK

Enable inference as shown below. In the same CMake build tree link your target with `target_link_libraries(my_app PRIVATE ModelShield::secure)`. Supply trusted paths from deployment configuration. This example assumes the caller provisioned the keys and a private scratch directory. It uses the SDK directly.

```cpp
#include <modelshield/secure_model.hpp>

modelshield::Completion answer(const std::filesystem::path& package,
                               const std::filesystem::path& public_key,
                               const std::filesystem::path& data_key,
                               const std::filesystem::path& scratch) {
    modelshield::LoadPolicy policy{public_key, data_key, scratch, {"demo", "v1"}};
    modelshield::LoadReport report;
    modelshield::SecureModel model(package, policy, &report);
    return model.generate({{"user", "What is 2 + 2?"}}, {1024, 16, 4});
}
```

For repeated requests, retain one initialized [SecureModel](../include/modelshield/secure_model.hpp) and call `generate` serially. Each call creates a new context. The default 1 GiB plaintext limit in [LoadPolicy](../include/modelshield/load_policy.hpp) does not cap total inference memory. Handle `PackageError` and `InferenceError` at the application boundary. Verification failures leave `engine_calls` at zero. An engine failure can occur after one call. Never fall back to loading unchecked weights after an error.

## Run a local model

The optional [pinned inputs](../inference/lock.json) include llama.cpp and Qwen2.5-0.5B-Instruct Q4_K_M. The first run needs curl and about 533 MB of downloads. Allow an additional GiB for the encrypted package and scratch file, plus build and runtime space. The preparation script checks existing files against the recorded hashes.

```sh
python3 -I tools/prepare_inference.py --model
cmake --preset inference -DMODELSHIELD_REAL_TESTS=ON
cmake --build --preset inference --parallel 4
ctest --preset inference
python3 -I examples/serve_local.py
```

Wait for the ready event. In another terminal at the repository root, run

```sh
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'X-Request-ID: example-001' \
  --data-binary @contracts/http/v1/request.json
```

The [server example](../examples/serve_local.py) creates disposable keys, seals the model and removes the signing key before startup. Stop with Ctrl+C. If port 8080 is occupied, pass `--port 0` and use the assigned port. The [HTTP contract](../contracts/http/v1/README.md) supports non-streaming requests only. A busy inference slot returns 503. Keep loopback binding for this demo. The optional gateway handles client authentication and request policy separately.

## Measure and deliver

- **Replay offline.** Run `python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl`. The result goes into a new directory under `build/acceptance/`. Compare its summary with the [archived summary](../experiments/phase-7/summary.json). Rebuild the README figure with `python3 -I tools/readme_chart.py`.
- **Exercise real paths.** With pinned inputs prepared, run `python3 -I benchmarks/acceptance.py --smoke`. Omit `--smoke` for the full run. Compare timing only for matching workloads, hardware, builds and dependencies.
- **Build a Linux candidate.** In a clean checkout with the pinned inputs, Docker BuildKit and Compose v2, run `python3 -I tools/release.py --smoke --output build/new-candidate`. Use a fresh destination. Run `python3 -I tools/release.py --verify build/new-candidate` to check the bundle offline. This checks internal consistency. Independently verify its source and expected revision.
- **Audit separately.** Follow the [BinaryGuard contract](../contracts/binaryguard/v1/README.md) with a trusted tool and policy. Preserve the report and receipt outside the candidate. The [historical integration](integration-plan.md) distinguishes static checks on two architectures from live gateway verification on ARM64.
