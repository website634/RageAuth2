cmake_minimum_required(VERSION 3.24)

project(rageauth_cpp_sdk_v2 VERSION 2.0.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "The bundled production example currently targets Windows only.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(RAGEAUTH_V2_GATEWAY_URL "https://gateway.example.invalid/loader-gateway" CACHE STRING "RageAuth v2 gateway URL")
set(RAGEAUTH_V2_APPLICATION_ID "00000000-0000-4000-8000-000000000000" CACHE STRING "RageAuth v2 application ID")
set(RAGEAUTH_V2_LOADER_VERSION "2.0.0" CACHE STRING "RageAuth v2 loader protocol version")
set(RAGEAUTH_V2_ARTIFACT_ID "loader-win64" CACHE STRING "RageAuth v2 protected artifact variant ID")
set(RAGEAUTH_V2_FILE_ID "" CACHE STRING "Optional RageAuth dashboard File ID to download in the example")
set(RAGEAUTH_V2_SIGNING_KEY_ID "deployment-key-id" CACHE STRING "RageAuth v2 Ed25519 key ID")
set(RAGEAUTH_V2_SERVER_PUBLIC_KEY "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" CACHE STRING "RageAuth v2 Ed25519 public key")
set(
    RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID
    "next-deployment-key-id"
    CACHE STRING
    "RageAuth v2 backup Ed25519 key ID"
)
set(
    RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY
    "nNuepBAedNVFNKdYqjO_E-2f-MD371eoHLWQPIibkLA"
    CACHE STRING
    "RageAuth v2 backup Ed25519 public key"
)
set(
    RAGEAUTH_V2_TLS_SPKI_PIN
    "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;sha256//PzxTsqWbf80UkoG4q5Kw5Jn7rgvhTkygdYsABimebcc="
    CACHE STRING
    "RageAuth v2 current and backup TLS SPKI pins"
)
set(
    RAGEAUTH_V2_TLS_CA_CERT_FILE
    ""
    CACHE FILEPATH
    "Optional PEM CA bundle embedded for a private RageAuth v2 TLS endpoint"
)
set(RAGEAUTH_V2_TLS_CA_PEM "")
if(RAGEAUTH_V2_TLS_CA_CERT_FILE)
    if(NOT IS_ABSOLUTE "${RAGEAUTH_V2_TLS_CA_CERT_FILE}" OR
       NOT EXISTS "${RAGEAUTH_V2_TLS_CA_CERT_FILE}" OR
       IS_DIRECTORY "${RAGEAUTH_V2_TLS_CA_CERT_FILE}")
        message(FATAL_ERROR
            "RAGEAUTH_V2_TLS_CA_CERT_FILE must name an existing absolute PEM file."
        )
    endif()
    file(SIZE "${RAGEAUTH_V2_TLS_CA_CERT_FILE}" tls_ca_size)
    if(tls_ca_size LESS 1 OR tls_ca_size GREATER 65536)
        message(FATAL_ERROR
            "RAGEAUTH_V2_TLS_CA_CERT_FILE must contain between 1 and 65536 bytes."
        )
    endif()
    file(READ "${RAGEAUTH_V2_TLS_CA_CERT_FILE}" RAGEAUTH_V2_TLS_CA_PEM)
    string(FIND "${RAGEAUTH_V2_TLS_CA_PEM}" "-----BEGIN CERTIFICATE-----" tls_ca_begin)
    string(FIND "${RAGEAUTH_V2_TLS_CA_PEM}" "-----END CERTIFICATE-----" tls_ca_end)
    string(FIND "${RAGEAUTH_V2_TLS_CA_PEM}" ")rageauth_config\"" tls_ca_delimiter)
    if(NOT tls_ca_begin EQUAL 0 OR tls_ca_end EQUAL -1)
        message(FATAL_ERROR
            "RAGEAUTH_V2_TLS_CA_CERT_FILE must contain a PEM certificate bundle."
        )
    endif()
    if(NOT tls_ca_delimiter EQUAL -1)
        message(FATAL_ERROR
            "RAGEAUTH_V2_TLS_CA_CERT_FILE contains the generated-header delimiter."
        )
    endif()
endif()
set(
    RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION
    "privacy-notice-v1"
    CACHE STRING
    "Version of the user-facing hardware inventory consent notice"
)
option(
    RAGEAUTH_ENABLE_HARDWARE_INVENTORY
    "Collect consented detailed hardware inventory during license login"
    OFF
)
option(
    RAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY
    "Include consented posture, software, network, time, and display telemetry"
    OFF
)
option(
    RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART
    "Enable the example's signed, user-confirmed, non-forced restart flow"
    OFF
)
option(
    RAGEAUTH_ALLOW_DISCONNECTED_REVIEW_CONFIG
    "Allow intentionally disconnected placeholder trust values for local review builds"
    OFF
)
option(RAGEAUTH_BUILD_DEVICE_TESTS "Build deterministic device fingerprint tests and probe" ON)
option(RAGEAUTH_ENABLE_MSVC_STATIC_ANALYSIS "Run MSVC code analysis while compiling" OFF)
option(
    RAGEAUTH_ENABLE_SPECTRE_MITIGATIONS
    "Compile and link against the MSVC Spectre-mitigated runtime"
    OFF
)

include(CTest)
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/RageAuthBuildConfigValidation.cmake")
rageauth_validate_v2_build_config()

function(rageauth_harden_target target)
    if(MSVC)
        set_property(
            TARGET ${target}
            PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
        )
        target_compile_options(
            ${target}
            PRIVATE
                /O2
                /W4
                /WX
                /GS
                /guard:cf
                /guard:ehcont
                /permissive-
                /sdl
                /ZH:SHA_256
        )
        if(RAGEAUTH_ENABLE_SPECTRE_MITIGATIONS)
            target_compile_options(${target} PRIVATE /Qspectre)
        endif()
        if(RAGEAUTH_ENABLE_MSVC_STATIC_ANALYSIS)
            target_compile_options(
                ${target}
                PRIVATE
                    /analyze
                    /analyze:external-
            )
        endif()
        target_link_options(
            ${target}
            PRIVATE
                /DYNAMICBASE
                /HIGHENTROPYVA
                /NXCOMPAT
                /GUARD:CF
                /CETCOMPAT
                /INCREMENTAL:NO
        )
    endif()
endfunction()

file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/rageauth_build_config.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/rageauth_build_config.hpp"
    @ONLY
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/rageauth_version.rc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/rageauth_version.rc"
    @ONLY
)

find_package(CURL CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-sodium CONFIG REQUIRED)

add_executable(rageauth-v2-example example_v2.cpp)
target_sources(
    rageauth-v2-example
    PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}/generated/rageauth_version.rc"
)
target_include_directories(
    rageauth-v2-example
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}/generated"
)
target_link_libraries(
    rageauth-v2-example
    PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        unofficial-sodium::sodium
        advapi32
        bcrypt
        setupapi
        uuid
        ncrypt
        iphlpapi
        ntdll
        ole32
        oleaut32
        tbs
        user32
        wbemuuid
        ws2_32
)
target_compile_definitions(
    rageauth-v2-example
    PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
)

rageauth_harden_target(rageauth-v2-example)

add_executable(rageauth-v2-interop-client v2_interop_client.cpp)
target_include_directories(
    rageauth-v2-interop-client
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}/generated"
)
target_link_libraries(
    rageauth-v2-interop-client
    PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        unofficial-sodium::sodium
        advapi32
        bcrypt
        setupapi
        uuid
        ncrypt
        iphlpapi
        ntdll
        ole32
        oleaut32
        tbs
        user32
        wbemuuid
        ws2_32
)
target_compile_definitions(
    rageauth-v2-interop-client
    PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
)
rageauth_harden_target(rageauth-v2-interop-client)

add_executable(rageauth-v2-sdk-config-tests sdk_config_tests.cpp)
target_include_directories(rageauth-v2-sdk-config-tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(
    rageauth-v2-sdk-config-tests
    PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        unofficial-sodium::sodium
        advapi32
        bcrypt
        ncrypt
        iphlpapi
        ntdll
        ole32
        oleaut32
        setupapi
        tbs
        user32
        uuid
        wbemuuid
        ws2_32
)
target_compile_definitions(
    rageauth-v2-sdk-config-tests
    PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
)
rageauth_harden_target(rageauth-v2-sdk-config-tests)
if(BUILD_TESTING)
    add_test(
        NAME rageauth-v2-build-config-validation
        COMMAND
            "${CMAKE_COMMAND}"
            "-DRAGEAUTH_VALIDATION_MODULE=${CMAKE_CURRENT_SOURCE_DIR}/cmake/RageAuthBuildConfigValidation.cmake"
            "-DRAGEAUTH_VALIDATION_CASE_SCRIPT=${CMAKE_CURRENT_SOURCE_DIR}/cmake/ValidateBuildConfigCase.cmake"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/TestBuildConfigValidation.cmake"
    )
    set_tests_properties(
        rageauth-v2-build-config-validation
        PROPERTIES LABELS "unit;security;build"
    )
    add_test(
        NAME rageauth-v2-sdk-config-tests
        COMMAND rageauth-v2-sdk-config-tests
    )
    set_tests_properties(
        rageauth-v2-sdk-config-tests
        PROPERTIES LABELS "unit;security"
    )
endif()

if(RAGEAUTH_BUILD_DEVICE_TESTS)
    add_executable(rageauth-device-fingerprint-tests device_fingerprint_tests.cpp)
    target_include_directories(rageauth-device-fingerprint-tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(
        rageauth-device-fingerprint-tests
        PRIVATE
            advapi32
            bcrypt
            setupapi
            uuid
    )
    target_compile_definitions(
        rageauth-device-fingerprint-tests
        PRIVATE
            WIN32_LEAN_AND_MEAN
            NOMINMAX
    )

    add_executable(rageauth-device-fingerprint-probe device_fingerprint_probe.cpp)
    target_include_directories(rageauth-device-fingerprint-probe PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(
        rageauth-device-fingerprint-probe
        PRIVATE
            advapi32
            bcrypt
            setupapi
            uuid
    )
    target_compile_definitions(
        rageauth-device-fingerprint-probe
        PRIVATE
            WIN32_LEAN_AND_MEAN
            NOMINMAX
    )

    add_executable(rageauth-device-key-tests device_key_tests.cpp)
    target_include_directories(rageauth-device-key-tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(
        rageauth-device-key-tests
        PRIVATE
            bcrypt
            ncrypt
    )
    target_compile_definitions(
        rageauth-device-key-tests
        PRIVATE
            WIN32_LEAN_AND_MEAN
            NOMINMAX
    )

    add_executable(
        rageauth-hardware-inventory-tests
        hardware_inventory_tests.cpp
    )
    target_include_directories(
        rageauth-hardware-inventory-tests
        PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_link_libraries(
        rageauth-hardware-inventory-tests
        PRIVATE
            advapi32
            bcrypt
            ncrypt
            iphlpapi
            ntdll
            ole32
            oleaut32
            setupapi
            tbs
            user32
            uuid
            wbemuuid
            ws2_32
    )
    target_compile_definitions(
        rageauth-hardware-inventory-tests
        PRIVATE
            WIN32_LEAN_AND_MEAN
            NOMINMAX
    )

    foreach(
        target
        rageauth-device-fingerprint-tests
        rageauth-device-fingerprint-probe
        rageauth-device-key-tests
        rageauth-hardware-inventory-tests
    )
        rageauth_harden_target(${target})
    endforeach()

    if(BUILD_TESTING)
        add_test(
            NAME rageauth-device-fingerprint-tests
            COMMAND rageauth-device-fingerprint-tests
        )
        add_test(
            NAME rageauth-device-key-tests
            COMMAND rageauth-device-key-tests
        )
        add_test(
            NAME rageauth-hardware-inventory-tests
            COMMAND rageauth-hardware-inventory-tests
        )
        set_tests_properties(
            rageauth-device-fingerprint-tests
            rageauth-device-key-tests
            rageauth-hardware-inventory-tests
            PROPERTIES LABELS "unit;security"
        )
    endif()
endif()
