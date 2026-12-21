cmake_minimum_required(VERSION 3.21)
project(ModelShield VERSION 0.0.9 LANGUAGES CXX)

include(CTest)
set(CMAKE_CXX_EXTENSIONS OFF)
option(MODELSHIELD_SANITIZE "Enable address and undefined behavior sanitizers" OFF)

function(modelshield_defaults target)
    if(CMAKE_CXX_COMPILER_ID MATCHES "^(AppleClang|Clang|GNU)$")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
        if(MODELSHIELD_SANITIZE)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=address,undefined)
        endif()
    elseif(MODELSHIELD_SANITIZE)
        message(FATAL_ERROR "Sanitizer preset requires Clang or GCC")
    endif()
endfunction()

if(APPLE AND NOT OPENSSL_ROOT_DIR AND NOT DEFINED ENV{OPENSSL_ROOT_DIR})
    find_program(BREW_EXECUTABLE brew)
    if(BREW_EXECUTABLE)
        execute_process(COMMAND "${BREW_EXECUTABLE}" --prefix openssl
            OUTPUT_VARIABLE OPENSSL_ROOT_DIR OUTPUT_STRIP_TRAILING_WHITESPACE)
    endif()
endif()
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
find_path(SODIUM_INCLUDE_DIR sodium.h HINTS /opt/homebrew/include REQUIRED)
find_library(SODIUM_LIBRARY NAMES sodium HINTS /opt/homebrew/lib REQUIRED)
add_library(Sodium::Sodium UNKNOWN IMPORTED)
set_target_properties(Sodium::Sodium PROPERTIES
    IMPORTED_LOCATION "${SODIUM_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${SODIUM_INCLUDE_DIR}")

add_library(modelshield_core STATIC src/version.cpp src/manifest.cpp src/package.cpp
    src/signature.cpp src/trust.cpp src/sealed_stream.cpp src/verified_input.cpp)
find_package(Threads REQUIRED)
target_link_libraries(modelshield_core PRIVATE OpenSSL::Crypto Sodium::Sodium Threads::Threads)
add_library(ModelShield::core ALIAS modelshield_core)
target_compile_features(modelshield_core PUBLIC cxx_std_20)
target_include_directories(modelshield_core PUBLIC "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>")
target_compile_definitions(modelshield_core PRIVATE MODELSHIELD_VERSION="${PROJECT_VERSION}")
modelshield_defaults(modelshield_core)

add_executable(modelshield-cli apps/cli.cpp)
target_link_libraries(modelshield-cli PRIVATE ModelShield::core)
modelshield_defaults(modelshield-cli)

if(BUILD_TESTING)
    add_executable(core_tests tests/core_tests.cpp)
    target_link_libraries(core_tests PRIVATE ModelShield::core)
    target_include_directories(core_tests PRIVATE src)
    modelshield_defaults(core_tests)
    add_test(NAME core.version COMMAND core_tests version "${PROJECT_VERSION}")
    add_test(NAME core.transfer COMMAND core_tests transfer)
    add_test(NAME core.file_move COMMAND core_tests move)
    add_test(NAME core.file_early_return COMMAND core_tests early)
    foreach(scenario IN ITEMS version help missing unknown extra)
        add_test(NAME cli.${scenario}
            COMMAND "${CMAKE_COMMAND}"
                "-DCLI=$<TARGET_FILE:modelshield-cli>"
                "-DVERSION=${PROJECT_VERSION}"
                "-DSCENARIO=${scenario}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli.cmake")
    endforeach()

    add_executable(manifest_tests tests/manifest_tests.cpp)
    target_link_libraries(manifest_tests PRIVATE ModelShield::core)
    modelshield_defaults(manifest_tests)
    add_test(NAME package.manifest COMMAND manifest_tests)

    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    add_test(NAME benchmark.context_profile COMMAND "${Python3_EXECUTABLE}" -I
        "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/context_profile.py"
        "${CMAKE_CURRENT_SOURCE_DIR}/experiments/phase-25/cpu.json")
    add_test(NAME benchmark.load_replay COMMAND "${Python3_EXECUTABLE}" -I
        "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/load_compare.py" --replay
        "${CMAKE_CURRENT_SOURCE_DIR}/experiments/phase-22/apple-arm64.json")
    add_test(NAME benchmark.load_validation COMMAND "${Python3_EXECUTABLE}" -I
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/load_validation.py")
    add_test(NAME benchmark.analysis COMMAND "${Python3_EXECUTABLE}" -I
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/benchmark_analysis.py")
    foreach(scenario IN ITEMS roundtrip block_sizes invalid_inputs metadata strict_manifest
            corruption unsigned_boundary layout links no_overwrite write_failure concurrent_publish)
        add_test(NAME package.${scenario}
            COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/packages.py"
                "$<TARGET_FILE:modelshield-cli>" "Packages.test_${scenario}")
        set_tests_properties(package.${scenario} PROPERTIES TIMEOUT 45)
    endforeach()

    # The system openssl on macOS may be LibreSSL. Use the CLI next to libcrypto.
    get_filename_component(crypto_dir "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)
    find_program(OPENSSL_CLI openssl HINTS "${crypto_dir}/../bin" REQUIRED)
    foreach(scenario IN ITEMS keys roundtrip interop publisher secret_handling invalid_keys
            release manifest_order signed_schema signature content no_downgrade)
        add_test(NAME signing.${scenario}
            COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/signing.py"
                "$<TARGET_FILE:modelshield-cli>" "${OPENSSL_CLI}" "Signing.test_${scenario}")
        set_tests_properties(signing.${scenario} PROPERTIES TIMEOUT 45)
    endforeach()
    add_test(NAME signing.demo
        COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/examples/signed_demo.py"
            --cli "$<TARGET_FILE:modelshield-cli>")
    set_tests_properties(signing.demo PROPERTIES TIMEOUT 45)

    foreach(scenario IN ITEMS rotation binding recovery scope concurrent storage interrupted promotion)
        add_test(NAME trust.${scenario} COMMAND "${Python3_EXECUTABLE}" -I
            "${PROJECT_SOURCE_DIR}/tests/trust.py" "$<TARGET_FILE:modelshield-cli>"
            "${OPENSSL_CLI}" "${scenario}")
        set_tests_properties(trust.${scenario} PROPERTIES TIMEOUT 60)
    endforeach()

    add_test(NAME trust.demo COMMAND "${Python3_EXECUTABLE}" -I
        "${PROJECT_SOURCE_DIR}/examples/trust_demo.py" --cli "$<TARGET_FILE:modelshield-cli>")

    add_executable(verified_tests tests/verified.cpp)
    target_link_libraries(verified_tests PRIVATE ModelShield::core)
    target_include_directories(verified_tests PRIVATE src)
    modelshield_defaults(verified_tests)
    foreach(scenario IN ITEMS handoff policy abrupt_exit memfd pipeline)
        add_test(NAME verified.${scenario} COMMAND verified_tests ${scenario})
        set_tests_properties(verified.${scenario} PROPERTIES TIMEOUT 30)
    endforeach()

    add_executable(sealed_stream_tests tests/sealed_stream_tests.cpp)
    target_link_libraries(sealed_stream_tests PRIVATE ModelShield::core Sodium::Sodium OpenSSL::Crypto)
    target_include_directories(sealed_stream_tests PRIVATE src)
    modelshield_defaults(sealed_stream_tests)
    add_test(NAME sealed.stream_tags COMMAND sealed_stream_tests)
    foreach(scenario IN ITEMS roundtrip boundaries randomized keys key_paths truncation
            stream_auth signature_order schema no_downgrade no_overwrite write_failure)
        add_test(NAME sealed.${scenario}
            COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/tests/sealed.py"
                "$<TARGET_FILE:modelshield-cli>" "${OPENSSL_CLI}" "Sealed.test_${scenario}")
        set_tests_properties(sealed.${scenario} PROPERTIES TIMEOUT 45)
    endforeach()
    add_test(NAME sealed.demo
        COMMAND "${Python3_EXECUTABLE}" -I "${CMAKE_CURRENT_SOURCE_DIR}/examples/sealed_demo.py"
            --cli "$<TARGET_FILE:modelshield-cli>")
    set_tests_properties(sealed.demo PROPERTIES TIMEOUT 45)
endif()

option(MODELSHIELD_INSTALL_SDK "Build and install the package and admission SDK" OFF)
if(MODELSHIELD_INSTALL_SDK)
    add_subdirectory(sdk)
endif()

option(MODELSHIELD_INFERENCE "Build the opt-in CPU GGUF baseline" OFF)
if(MODELSHIELD_INFERENCE)
    enable_language(C)
    add_subdirectory(inference)
endif()
