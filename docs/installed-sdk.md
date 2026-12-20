# Package SDK for downstream consumers

Use a fresh release build with CMake 3.21+, Ninja, OpenSSL 3 and libsodium.
The release preset enables MODELSHIELD_INSTALL_SDK. Package installations are
independent of GGUF, the inference engine and the server.

```sh
cmake --preset release
cmake --build --preset release
ctest --preset release -R sdk.relocated
cmake --install build/release --prefix "$PWD/build/prefix"
cmake -S tests/consumer -B build/consumer -G Ninja -DCMAKE_PREFIX_PATH="$PWD/build/prefix"
cmake --build build/consumer
python3 -m pip wheel --no-deps --wheel-dir build/wheels sdk/python
```

For Homebrew OpenSSL, also pass `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl)"` to
the consumer. Use `find_package(ModelShield CONFIG REQUIRED)` and link
`ModelShield::core` for the static C++20 API, or `ModelShield::admission` for C.
Rebuild C++ consumers when changing SDK or toolchain. The shared library exports
two C functions. Check ABI version 1 and initialize the complete size-tagged
[policy](../include/modelshield/admission.h). Never pass invalid pointers.
The loader trusts its caller and expects a separately provisioned trust store.

The wheel contains the ctypes adapter only. Install it into your environment and
pass an absolute trusted library path under the installation prefix. Use
`libmodelshield_admission.dylib` on macOS and `libmodelshield_admission.so` on Linux.
See the [relocation test](../tests/sdk_install.py) for real key and package setup.

```python
from modelshield import Admission

api = Admission(library)
api.admit(package, public_key=publisher, data_key=key, scratch=private_dir,
          trust_store=store, model_id="demo", model_version="v1",
          payload_sha256=trusted_pin, max_bytes=1 << 30)
```

A successful v2 call authenticates the complete package, updates durable trust
state and discards plaintext. It can raise the floor even without inference.
The result never authorizes loading a file by path later. The shared library
returns 0 for success, 1 for invalid arguments, 2 for package or policy failures
including I/O, and 3 for unexpected exceptions. Python maps the errors to
ValueError, PermissionError and RuntimeError. Do not retry a failure with
relaxed policy. No private key material or plaintext crosses the ABI.
