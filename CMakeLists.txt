cmake_minimum_required(VERSION 3.21)
project(ModelShield VERSION 0.0.1 LANGUAGES CXX)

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

add_library(modelshield_core STATIC src/version.cpp)
add_library(ModelShield::core ALIAS modelshield_core)
target_compile_features(modelshield_core PUBLIC cxx_std_20)
target_include_directories(modelshield_core PUBLIC include)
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
endif()
