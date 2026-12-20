include(CMakePackageConfigHelpers)
set(dest lib/cmake/ModelShield)
set_target_properties(modelshield_core PROPERTIES EXPORT_NAME core POSITION_INDEPENDENT_CODE ON)
add_library(modelshield_admission SHARED admission.cpp)
target_link_libraries(modelshield_admission PRIVATE ModelShield::core)
modelshield_defaults(modelshield_admission)
set_target_properties(modelshield_admission PROPERTIES EXPORT_NAME admission SOVERSION 1)
if(APPLE)
    target_link_options(modelshield_admission PRIVATE
        "LINKER:-exported_symbol,_ms_abi_version" "LINKER:-exported_symbol,_ms_admit_v1")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(modelshield_admission PRIVATE "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/admission.map")
    set_property(TARGET modelshield_admission APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/admission.map")
endif()
install(TARGETS modelshield_core modelshield_admission EXPORT ModelShieldTargets
    ARCHIVE DESTINATION lib LIBRARY DESTINATION lib INCLUDES DESTINATION include)
install(EXPORT ModelShieldTargets NAMESPACE ModelShield:: DESTINATION ${dest})
foreach(header IN ITEMS package.hpp signing.hpp sealed.hpp load_policy.hpp trust.hpp version.hpp admission.h)
    install(FILES "${PROJECT_SOURCE_DIR}/include/modelshield/${header}" DESTINATION include/modelshield)
endforeach()
configure_package_config_file(ModelShieldConfig.cmake.in ModelShieldConfig.cmake
    INSTALL_DESTINATION ${dest})
write_basic_package_version_file(ModelShieldConfigVersion.cmake COMPATIBILITY ExactVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/ModelShieldConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/ModelShieldConfigVersion.cmake" DESTINATION ${dest})
if(BUILD_TESTING)
    add_test(NAME sdk.relocated COMMAND "${Python3_EXECUTABLE}" -I
        "${PROJECT_SOURCE_DIR}/tests/sdk_install.py" "${PROJECT_BINARY_DIR}"
        "$<TARGET_FILE:modelshield-cli>" "$<TARGET_FILE_NAME:modelshield_admission>" "${OPENSSL_ROOT_DIR}")
    set_tests_properties(sdk.relocated PROPERTIES TIMEOUT 90)
endif()
