if(NOT DEFINED RAGEAUTH_VALIDATION_MODULE OR
   NOT DEFINED RAGEAUTH_VALIDATION_CASE_SCRIPT)
    message(FATAL_ERROR "Validation module and case script paths are required.")
endif()

function(run_case name variable value should_succeed expected_message)
    execute_process(
        COMMAND
            "${CMAKE_COMMAND}"
            "-DRAGEAUTH_VALIDATION_MODULE=${RAGEAUTH_VALIDATION_MODULE}"
            "-DRAGEAUTH_TEST_VARIABLE=${variable}"
            "-DRAGEAUTH_TEST_VALUE=${value}"
            -P "${RAGEAUTH_VALIDATION_CASE_SCRIPT}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
    )
    set(combined "${output}\n${error}")
    if(should_succeed)
        if(NOT result EQUAL 0)
            message(FATAL_ERROR
                "${name} unexpectedly failed validation:\n${combined}"
            )
        endif()
    else()
        if(result EQUAL 0)
            message(FATAL_ERROR "${name} unexpectedly passed validation.")
        endif()
        if(NOT combined MATCHES "${expected_message}")
            message(FATAL_ERROR
                "${name} failed for the wrong reason:\n${combined}"
            )
        endif()
    endif()
endfunction()

run_case("valid defaults" "" "" TRUE "")
run_case(
    "canonical optional File ID"
    "RAGEAUTH_V2_FILE_ID"
    "01234567-89ab-4cde-8f01-23456789abcd"
    TRUE
    ""
)
run_case(
    "uppercase File ID"
    "RAGEAUTH_V2_FILE_ID"
    "01234567-89AB-4CDE-8F01-23456789ABCD"
    FALSE
    "canonical lowercase hex"
)
run_case(
    "malformed File ID"
    "RAGEAUTH_V2_FILE_ID"
    "not-a-file-id"
    FALSE
    "canonical 36-character UUID"
)
run_case(
    "generated-header delimiter injection"
    "RAGEAUTH_V2_SIGNING_KEY_ID"
    "safe)rageauth_config\" injected"
    FALSE
    "generated-header raw-string"
)
run_case(
    "malformed application UUID"
    "RAGEAUTH_V2_APPLICATION_ID"
    "00000000-0000-4000-8000-00000000000z"
    FALSE
    "canonical 36-character UUID"
)
run_case(
    "unsafe loader version"
    "RAGEAUTH_V2_LOADER_VERSION"
    "2.0.0 beta"
    FALSE
    "printable ASCII characters"
)
run_case(
    "unsafe artifact variant ID"
    "RAGEAUTH_V2_ARTIFACT_ID"
    "loader win64"
    FALSE
    "printable ASCII characters"
)
run_case(
    "malformed TLS pin"
    "RAGEAUTH_V2_TLS_SPKI_PIN"
    "sha256//not-a-real-pin=;sha256//PzxTsqWbf80UkoG4q5Kw5Jn7rgvhTkygdYsABimebcc="
    FALSE
    "sha256//BASE64="
)
run_case(
    "single TLS pin"
    "RAGEAUTH_V2_TLS_SPKI_PIN"
    "sha256//jWHS5ZxufiFeQ/6I5w691k61o7VMNJONe/ewx1ebg+4="
    FALSE
    "exactly two"
)
run_case(
    "duplicate TLS pins"
    "RAGEAUTH_V2_TLS_SPKI_PIN"
    "sha256//jWHS5ZxufiFeQ/6I5w691k61o7VMNJONe/ewx1ebg+4=;sha256//jWHS5ZxufiFeQ/6I5w691k61o7VMNJONe/ewx1ebg+4="
    FALSE
    "two distinct"
)
run_case(
    "duplicate Ed25519 key IDs"
    "RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID"
    "test-ed25519"
    FALSE
    "key IDs must be distinct"
)
run_case(
    "duplicate Ed25519 public keys"
    "RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY"
    "MXOLkW7lMt7p4tjYJpQgDJ05aI7iNxbfauciArtX65k"
    FALSE
    "public keys must be distinct"
)
run_case(
    "extended telemetry without inventory consent path"
    "RAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY"
    "ON"
    FALSE
    "requires"
)
run_case(
    "disconnected gateway placeholder"
    "RAGEAUTH_V2_GATEWAY_URL"
    "https://gateway.example.invalid/loader-gateway"
    FALSE
    "Disconnected review placeholders"
)
run_case(
    "nil application placeholder"
    "RAGEAUTH_V2_APPLICATION_ID"
    "00000000-0000-4000-8000-000000000000"
    FALSE
    "Disconnected review placeholders"
)
run_case(
    "placeholder Ed25519 public key"
    "RAGEAUTH_V2_SERVER_PUBLIC_KEY"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    FALSE
    "Disconnected review placeholders"
)
run_case(
    "placeholder TLS pin"
    "RAGEAUTH_V2_TLS_SPKI_PIN"
    "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;sha256//PzxTsqWbf80UkoG4q5Kw5Jn7rgvhTkygdYsABimebcc="
    FALSE
    "Disconnected review placeholders"
)
