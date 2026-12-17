set(usage [=[Usage: modelshield-cli version | --help
       modelshield-cli info FILE
       modelshield-cli pack-plain FILE PACKAGE MODEL_ID MODEL_VERSION
       modelshield-cli inspect PACKAGE
       modelshield-cli extract-plain PACKAGE OUTPUT
Plain packages are unsigned and unencrypted.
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
