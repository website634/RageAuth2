function(rageauth_require_embeddable_value name maximum_length)
    set(value "${${name}}")
    string(LENGTH "${value}" value_length)
    if(value_length EQUAL 0 OR value_length GREATER maximum_length)
        message(FATAL_ERROR
            "${name} must contain between 1 and ${maximum_length} characters."
        )
    endif()
    if(NOT "${value}" MATCHES "^[!-~]+$")
        message(FATAL_ERROR
            "${name} must contain printable ASCII characters without whitespace."
        )
    endif()
    string(FIND "${value}" ")rageauth_config\"" delimiter_position)
    if(NOT delimiter_position EQUAL -1)
        message(FATAL_ERROR
            "${name} contains the generated-header raw-string delimiter."
        )
    endif()
endfunction()

function(rageauth_validate_uuid name)
    set(value "${${name}}")
    string(LENGTH "${value}" value_length)
    if(NOT value_length EQUAL 36 OR
       NOT "${value}" MATCHES "^[0-9A-Fa-f-]+$")
        message(FATAL_ERROR "${name} must be a canonical 36-character UUID.")
    endif()
    foreach(position IN ITEMS 8 13 18 23)
        string(SUBSTRING "${value}" ${position} 1 separator)
        if(NOT separator STREQUAL "-")
            message(FATAL_ERROR "${name} must be a canonical 36-character UUID.")
        endif()
    endforeach()
    string(REPLACE "-" "" hex_value "${value}")
    string(LENGTH "${hex_value}" hex_length)
    if(NOT hex_length EQUAL 32 OR
       NOT "${hex_value}" MATCHES "^[0-9A-Fa-f]+$")
        message(FATAL_ERROR "${name} must be a canonical 36-character UUID.")
    endif()
endfunction()

function(rageauth_validate_safe_token name maximum_length allow_dot)
    rageauth_require_embeddable_value("${name}" "${maximum_length}")
    set(value "${${name}}")
    if(allow_dot)
        set(pattern "^[0-9A-Za-z._-]+$")
    else()
        set(pattern "^[0-9A-Za-z_-]+$")
    endif()
    if(NOT "${value}" MATCHES "${pattern}")
        message(FATAL_ERROR "${name} contains unsupported characters.")
    endif()
endfunction()

function(rageauth_validate_ed25519_public_key name)
    rageauth_require_embeddable_value("${name}" 43)
    set(value "${${name}}")
    string(LENGTH "${value}" value_length)
    if(NOT value_length EQUAL 43 OR
       NOT "${value}" MATCHES "^[0-9A-Za-z_-]+$")
        message(FATAL_ERROR
            "${name} must be an unpadded base64url-encoded 32-byte key."
        )
    endif()
endfunction()

function(rageauth_validate_spki_pinset name)
    rageauth_require_embeddable_value("${name}" 200)
    set(pinset "${${name}}")
    set(pins ${pinset})
    list(LENGTH pins pin_count)
    if(NOT pin_count EQUAL 2)
        message(FATAL_ERROR
            "${name} must contain exactly two SHA-256 SPKI pins for overlap rotation."
        )
    endif()
    list(REMOVE_DUPLICATES pins)
    list(LENGTH pins distinct_pin_count)
    if(NOT distinct_pin_count EQUAL 2)
        message(FATAL_ERROR "${name} must contain two distinct SHA-256 SPKI pins.")
    endif()
    foreach(pin IN LISTS pins)
        string(LENGTH "${pin}" pin_length)
        if(NOT pin_length EQUAL 52 OR
           NOT "${pin}" MATCHES "^sha256//[0-9A-Za-z+/]+=$")
            message(FATAL_ERROR
                "${name} entries must use the sha256//BASE64= format."
            )
        endif()
        string(SUBSTRING "${pin}" 8 43 pin_payload)
        string(LENGTH "${pin_payload}" payload_length)
        if(NOT payload_length EQUAL 43)
            message(FATAL_ERROR "${name} contains an invalid SHA-256 SPKI pin.")
        endif()
    endforeach()
endfunction()

function(rageauth_validate_v2_build_config)
    foreach(name IN ITEMS
        RAGEAUTH_V2_GATEWAY_URL
        RAGEAUTH_V2_APPLICATION_ID
        RAGEAUTH_V2_LOADER_VERSION
        RAGEAUTH_V2_ARTIFACT_ID
        RAGEAUTH_V2_FILE_ID
        RAGEAUTH_V2_SIGNING_KEY_ID
        RAGEAUTH_V2_SERVER_PUBLIC_KEY
        RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID
        RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY
        RAGEAUTH_V2_TLS_SPKI_PIN
        RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION
    )
        string(FIND "${${name}}" ")rageauth_config\"" delimiter_position)
        if(NOT delimiter_position EQUAL -1)
            message(FATAL_ERROR
                "${name} contains the generated-header raw-string delimiter."
            )
        endif()
    endforeach()

    rageauth_require_embeddable_value("RAGEAUTH_V2_GATEWAY_URL" 2048)
    if(NOT RAGEAUTH_V2_GATEWAY_URL MATCHES "^https://")
        message(FATAL_ERROR
            "RAGEAUTH_V2_GATEWAY_URL must use HTTPS in a production build."
        )
    endif()
    rageauth_validate_uuid("RAGEAUTH_V2_APPLICATION_ID")
    rageauth_validate_safe_token("RAGEAUTH_V2_LOADER_VERSION" 32 TRUE)
    rageauth_validate_safe_token("RAGEAUTH_V2_ARTIFACT_ID" 128 TRUE)
    if(NOT "${RAGEAUTH_V2_FILE_ID}" STREQUAL "")
        rageauth_validate_uuid("RAGEAUTH_V2_FILE_ID")
        string(TOLOWER "${RAGEAUTH_V2_FILE_ID}" normalized_file_id)
        if(NOT "${RAGEAUTH_V2_FILE_ID}" STREQUAL "${normalized_file_id}")
            message(FATAL_ERROR
                "RAGEAUTH_V2_FILE_ID must use canonical lowercase hex."
            )
        endif()
    endif()
    rageauth_validate_safe_token("RAGEAUTH_V2_SIGNING_KEY_ID" 32 FALSE)
    rageauth_validate_ed25519_public_key("RAGEAUTH_V2_SERVER_PUBLIC_KEY")
    rageauth_validate_safe_token(
        "RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID"
        32
        FALSE
    )
    rageauth_validate_ed25519_public_key(
        "RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY"
    )
    if(RAGEAUTH_V2_SIGNING_KEY_ID STREQUAL
       RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID)
        message(FATAL_ERROR
            "Primary and secondary Ed25519 key IDs must be distinct."
        )
    endif()
    if(RAGEAUTH_V2_SERVER_PUBLIC_KEY STREQUAL
       RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY)
        message(FATAL_ERROR
            "Primary and secondary Ed25519 public keys must be distinct."
        )
    endif()
    rageauth_validate_spki_pinset("RAGEAUTH_V2_TLS_SPKI_PIN")
    rageauth_validate_safe_token(
        "RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION"
        64
        TRUE
    )
    if(RAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY AND
       NOT RAGEAUTH_ENABLE_HARDWARE_INVENTORY)
        message(FATAL_ERROR
            "RAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY requires RAGEAUTH_ENABLE_HARDWARE_INVENTORY."
        )
    endif()

    if(NOT RAGEAUTH_ALLOW_DISCONNECTED_REVIEW_CONFIG)
        if(RAGEAUTH_V2_GATEWAY_URL MATCHES
           "^https://[^/]*\\.invalid(/|$)" OR
           RAGEAUTH_V2_APPLICATION_ID STREQUAL
           "00000000-0000-4000-8000-000000000000" OR
           RAGEAUTH_V2_SIGNING_KEY_ID STREQUAL "deployment-key-id" OR
           RAGEAUTH_V2_SERVER_PUBLIC_KEY STREQUAL
           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" OR
           RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID STREQUAL
           "next-deployment-key-id" OR
           RAGEAUTH_V2_TLS_SPKI_PIN MATCHES
           "(^|;)sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=(;|$)")
            message(FATAL_ERROR
                "Disconnected review placeholders are forbidden in a production SDK build."
            )
        endif()
    endif()
endfunction()
