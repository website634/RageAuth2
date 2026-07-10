cmake_minimum_required(VERSION 3.24)

project(rageauth_cpp_sdk_example VERSION 1.1.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "The bundled production example currently targets Windows only.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(RAGEAUTH_GATEWAY_URL "https://api.ragebyte.xyz/loader-gateway" CACHE STRING "RageAuth loader gateway URL")
set(RAGEAUTH_LOADER_VERSION "1.0.0" CACHE STRING "Loader protocol version allowed by the gateway")
set(RAGEAUTH_TLS_SPKI_PIN "" CACHE STRING "Optional libcurl sha256// SPKI pin")

find_package(CURL CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_executable(rageauth-production-example example.cpp)
target_include_directories(rageauth-production-example PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(
    rageauth-production-example
    PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        advapi32
        bcrypt
        user32
)
target_compile_definitions(
    rageauth-production-example
    PRIVATE
        RAGEAUTH_GATEWAY_URL="${RAGEAUTH_GATEWAY_URL}"
        RAGEAUTH_LOADER_VERSION="${RAGEAUTH_LOADER_VERSION}"
        RAGEAUTH_TLS_SPKI_PIN="${RAGEAUTH_TLS_SPKI_PIN}"
        WIN32_LEAN_AND_MEAN
        NOMINMAX
)

if(MSVC)
    set_property(
        TARGET rageauth-production-example
        PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
    )
    target_compile_options(
        rageauth-production-example
        PRIVATE
            /O2
            /W4
            /WX
            /GS
            /guard:cf
            /permissive-
            /sdl
    )
    target_link_options(
        rageauth-production-example
        PRIVATE
            /DYNAMICBASE
            /HIGHENTROPYVA
            /NXCOMPAT
    )
endif()
