set(usage [=[Usage: modelshield-cli version | --help
       modelshield-cli info FILE
       modelshield-cli pack-plain FILE PACKAGE MODEL_ID MODEL_VERSION
       modelshield-cli inspect PACKAGE
       modelshield-cli extract-plain PACKAGE OUTPUT
       modelshield-cli keygen NEW_KEY_DIR
       modelshield-cli pack-signed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM
       modelshield-cli verify PACKAGE TRUSTED_PUBLIC_PEM [MODEL_ID MODEL_VERSION]
       modelshield-cli extract-signed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM [MODEL_ID MODEL_VERSION]
       modelshield-cli data-keygen NEW_KEY_FILE
       modelshield-cli pack-sealed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM DATA_KEY
       modelshield-cli verify-sealed PACKAGE TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]
       modelshield-cli extract-sealed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]
Only sealed packages encrypt weights. Plain packages are unsigned.
]=])
set(code 2)
set(out "")
set(err "${usage}")
if(SCENARIO STREQUAL "version")
    set(args version)
    set(code 0)
    set(out "ModelShield ${VERSION}\n")
    set(err "")
elseif(SCENARIO STREQUAL "help")
    set(args --help)
    set(code 0)
    set(out "${usage}")
    set(err "")
elseif(SCENARIO STREQUAL "missing")
    set(args "")
elseif(SCENARIO STREQUAL "unknown")
    set(args unknown)
elseif(SCENARIO STREQUAL "extra")
    set(args version extra)
else()
    message(FATAL_ERROR "Invalid test scenario")
endif()

execute_process(COMMAND "${CLI}" ${args} RESULT_VARIABLE status
    OUTPUT_VARIABLE stdout ERROR_VARIABLE stderr TIMEOUT 5)
if(NOT status STREQUAL code OR NOT stdout STREQUAL out OR NOT stderr STREQUAL err)
    message(FATAL_ERROR "${SCENARIO}: exit=${status}, stdout=[${stdout}], stderr=[${stderr}]")
endif()
