# Explicit, offline opt-in. The prepare script is the only download step.
include(FetchContent)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/lock.json" lock)
string(JSON revision GET "${lock}" llama_cpp revision)
string(JSON digest GET "${lock}" llama_cpp sha256)
set(archive "${PROJECT_SOURCE_DIR}/build/downloads/llama.tar.gz")
if(NOT EXISTS "${archive}")
    message(FATAL_ERROR "Run python3 tools/prepare_inference.py before configuring inference")
endif()
file(SHA256 "${archive}" actual)
if(NOT actual STREQUAL digest)
    message(FATAL_ERROR "Unexpected llama.cpp archive SHA-256")
endif()
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

set(BUILD_SHARED_LIBS OFF)
foreach(flag IN ITEMS LLAMA_BUILD_IS_DEV LLAMA_BUILD_COMMON LLAMA_BUILD_TESTS LLAMA_BUILD_TOOLS
        LLAMA_BUILD_EXAMPLES LLAMA_BUILD_SERVER LLAMA_BUILD_APP LLAMA_OPENSSL GGML_METAL
        GGML_CUDA GGML_BLAS GGML_OPENMP GGML_CCACHE GGML_NATIVE GGML_BUILD_EXAMPLES GGML_BUILD_TESTS)
    set(${flag} OFF CACHE BOOL "CPU baseline" FORCE)
endforeach()
FetchContent_Declare(llama_cpp URL "${archive}" URL_HASH "SHA256=${digest}")
# The extracted archive is inside our Git tree. Do not identify ggml as ModelShield.
set(GIT_EXE "")
set(LLAMA_BUILD_COMMIT "${revision}")
set(LLAMA_BUILD_NUMBER 0)
# All static libraries sharing libc++ containers must use the same ASan annotations.
if(MODELSHIELD_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()
FetchContent_MakeAvailable(llama_cpp)

# Compile upstream's minimal example against exactly the same library as our adapter.
add_executable(upstream-simple EXCLUDE_FROM_ALL "${llama_cpp_SOURCE_DIR}/examples/simple/simple.cpp")
target_link_libraries(upstream-simple PRIVATE llama)
target_compile_features(upstream-simple PRIVATE cxx_std_17)

add_library(modelshield_inference STATIC engine.cpp)
add_library(ModelShield::inference ALIAS modelshield_inference)
target_include_directories(modelshield_inference PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_compile_features(modelshield_inference PUBLIC cxx_std_20)
target_link_libraries(modelshield_inference PRIVATE llama)
modelshield_defaults(modelshield_inference)

add_library(modelshield_secure STATIC secure_model.cpp)
add_library(ModelShield::secure ALIAS modelshield_secure)
target_include_directories(modelshield_secure PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(modelshield_secure PUBLIC ModelShield::core ModelShield::inference)
modelshield_defaults(modelshield_secure)

add_executable(modelshield-infer main.cpp)
target_compile_definitions(modelshield-infer PRIVATE LLAMA_REVISION="${revision}")
target_link_libraries(modelshield-infer PRIVATE ModelShield::secure ModelShield::inference llama)
target_include_directories(modelshield-infer SYSTEM PRIVATE "${llama_cpp_SOURCE_DIR}/vendor")
modelshield_defaults(modelshield-infer)
set_target_properties(modelshield-infer upstream-simple PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

if(BUILD_TESTING)
    add_executable(secure_sdk_tests "${PROJECT_SOURCE_DIR}/tests/secure_sdk.cpp")
    target_link_libraries(secure_sdk_tests PRIVATE ModelShield::secure)
    target_include_directories(secure_sdk_tests PRIVATE "${PROJECT_SOURCE_DIR}/src")
    modelshield_defaults(secure_sdk_tests)
    add_test(NAME secure.trust COMMAND "${Python3_EXECUTABLE}" -I
        "${PROJECT_SOURCE_DIR}/tests/trust.py" "$<TARGET_FILE:modelshield-cli>"
        "${OPENSSL_CLI}" engine "$<TARGET_FILE:secure_sdk_tests>")
    set_tests_properties(secure.trust PROPERTIES TIMEOUT 90)
    foreach(case IN ITEMS auth integrity failure cli)
        add_test(NAME secure.${case} COMMAND "${Python3_EXECUTABLE}" -I
            "${PROJECT_SOURCE_DIR}/tests/secure.py" "$<TARGET_FILE:modelshield-cli>"
            "$<TARGET_FILE:secure_sdk_tests>" "$<TARGET_FILE:modelshield-infer>" "${case}")
        set_tests_properties(secure.${case} PROPERTIES TIMEOUT 90)
    endforeach()
    set(probe "${PROJECT_SOURCE_DIR}/tests/inference.py")
    add_test(NAME inference.invalid COMMAND "${Python3_EXECUTABLE}" -I "${probe}"
        "$<TARGET_FILE:modelshield-infer>" invalid)
    option(MODELSHIELD_REAL_TESTS "Run tests with the pinned local Qwen GGUF" OFF)
    if(MODELSHIELD_REAL_TESTS)
        string(JSON filename GET "${lock}" model filename)
        set(weights "${PROJECT_SOURCE_DIR}/models/${filename}")
        add_test(NAME inference.integrity COMMAND "${Python3_EXECUTABLE}" -I
            "${PROJECT_SOURCE_DIR}/tools/prepare_inference.py" --model --check)
        set_tests_properties(inference.integrity PROPERTIES FIXTURES_SETUP verified_model)
        add_executable(inference_sdk_tests "${PROJECT_SOURCE_DIR}/tests/inference_sdk.cpp")
        target_link_libraries(inference_sdk_tests PRIVATE ModelShield::inference)
        modelshield_defaults(inference_sdk_tests)
        add_test(NAME inference.sdk COMMAND inference_sdk_tests "${weights}")
        foreach(case IN ITEMS isolation context)
            add_test(NAME inference.${case} COMMAND "${Python3_EXECUTABLE}" -I "${probe}"
                "$<TARGET_FILE:modelshield-infer>" "${case}" "${weights}")
        endforeach()
        add_test(NAME secure.real COMMAND "${Python3_EXECUTABLE}" -I
            "${PROJECT_SOURCE_DIR}/benchmarks/secure_inference.py" --smoke
            --build "$<TARGET_FILE_DIR:modelshield-infer>" --probe "$<TARGET_FILE:secure_sdk_tests>")
        set_tests_properties(secure.real PROPERTIES FIXTURES_REQUIRED verified_model
            TIMEOUT 600 RUN_SERIAL TRUE)
        set_tests_properties(inference.sdk inference.isolation inference.context PROPERTIES
            FIXTURES_REQUIRED verified_model TIMEOUT 180 RUN_SERIAL TRUE)
    endif()
endif()

# Use the split HTTP sources in the same verified archive as llama, without
# enabling upstream's apps, common utilities or TLS client.
find_package(Threads REQUIRED)
set(vendor_dir "${llama_cpp_SOURCE_DIR}/vendor")
set(server_dir "${PROJECT_SOURCE_DIR}/server")
add_library(modelshield_http STATIC "${vendor_dir}/cpp-httplib/httplib.cpp")
target_compile_features(modelshield_http PRIVATE cxx_std_20)
target_include_directories(modelshield_http SYSTEM PUBLIC "${vendor_dir}")
find_package(OpenSSL 3 REQUIRED COMPONENTS SSL Crypto)
target_compile_definitions(modelshield_http PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(modelshield_http PUBLIC OpenSSL::SSL OpenSSL::Crypto PRIVATE Threads::Threads)
if(APPLE)
    # cpp-httplib consults the system trust store even when using OpenSSL.
    find_library(MODELSHIELD_SECURITY Security REQUIRED)
    find_library(MODELSHIELD_COREFOUNDATION CoreFoundation REQUIRED)
    target_link_libraries(modelshield_http PRIVATE
        "${MODELSHIELD_SECURITY}" "${MODELSHIELD_COREFOUNDATION}")
endif()

add_library(modelshield_service STATIC "${server_dir}/service.cpp")
target_compile_features(modelshield_service PUBLIC cxx_std_20)
target_include_directories(modelshield_service PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(modelshield_service PRIVATE modelshield_http Threads::Threads)
target_include_directories(modelshield_service PRIVATE "${PROJECT_SOURCE_DIR}/src")
option(MODELSHIELD_ISOLATION "Require the Linux Compose deployment boundary" OFF)
if(MODELSHIELD_ISOLATION)
    target_compile_definitions(modelshield_service PRIVATE MODELSHIELD_ISOLATION)
    target_compile_definitions(modelshield_core PRIVATE MODELSHIELD_LOCK_KEYS)
endif()
modelshield_defaults(modelshield_service)
add_executable(modelshield-server "${server_dir}/main.cpp")
target_link_libraries(modelshield-server PRIVATE modelshield_service ModelShield::secure ModelShield::inference llama)
modelshield_defaults(modelshield-server)
set_target_properties(modelshield-server PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

if(BUILD_TESTING)
    add_executable(http_fixture "${server_dir}/fixture.cpp")
    target_link_libraries(http_fixture PRIVATE modelshield_service)
    modelshield_defaults(http_fixture)
endif()

if(BUILD_TESTING)
    set(http_test "${PROJECT_SOURCE_DIR}/tests/http_service.py")
    foreach(case IN ITEMS startup contract control queue dual shutdown)
        add_test(NAME http.${case} COMMAND "${Python3_EXECUTABLE}" -I "${http_test}"
            "${case}" "$<TARGET_FILE:http_fixture>")
        set_tests_properties(http.${case} PROPERTIES TIMEOUT 60)
    endforeach()
    add_test(NAME http.failed COMMAND "${Python3_EXECUTABLE}" -I "${http_test}"
        failed "$<TARGET_FILE_DIR:modelshield-server>")
    set_tests_properties(http.failed PROPERTIES TIMEOUT 60)
    if(MODELSHIELD_REAL_TESTS)
        add_test(NAME http.real COMMAND "${Python3_EXECUTABLE}" -I "${http_test}"
            real "$<TARGET_FILE_DIR:modelshield-server>" "${weights}")
        add_test(NAME http.managed COMMAND "${Python3_EXECUTABLE}" -I "${http_test}"
            managed "$<TARGET_FILE_DIR:modelshield-server>" "${weights}")
        add_test(NAME http.parallel COMMAND "${Python3_EXECUTABLE}" -I "${http_test}"
            parallel "$<TARGET_FILE_DIR:modelshield-server>" "${weights}")
        set_tests_properties(http.real http.managed http.parallel PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE FIXTURES_REQUIRED verified_model)
    endif()
endif()
