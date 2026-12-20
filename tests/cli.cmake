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
       modelshield-cli pack-release FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM DATA_KEY PUBLISHER SEQUENCE
       modelshield-cli trust-init NEW_STORE MODEL_ID PUBLISHER PUBLIC_PEM RECOVERY_PUBLIC_PEM MINIMUM
       modelshield-cli trust-add STORE PUBLISHER PUBLIC_PEM
       modelshield-cli trust-revoke STORE KEY_ID
       modelshield-cli trust-status STORE
       modelshield-cli trust-cancel STORE
       modelshield-cli sign-recovery RECOVERY_PRIVATE_PEM STATE_SHA256 MANIFEST_SHA256 TICKET
       modelshield-cli admit PACKAGE PUBLIC_PEM DATA_KEY SCRATCH MODEL_ID MODEL_VERSION STORE [RECOVERY_FILE]
       modelshield-cli promote PACKAGE PUBLIC_PEM DATA_KEY SCRATCH MODEL_ID MODEL_VERSION STORE STATE_SHA256 MANIFEST_SHA256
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
