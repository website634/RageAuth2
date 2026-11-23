cmake_minimum_required(VERSION 3.24)
project(rageauth_robrun_sdk VERSION 2.0.6 LANGUAGES CXX)
if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
        NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
    message(FATAL_ERROR "This SDK targets Windows x64.")
endif()

find_package(CURL 8.23.0 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-sodium CONFIG REQUIRED)

add_library(rageauth-robrun INTERFACE)
target_compile_features(rageauth-robrun INTERFACE cxx_std_17)
target_include_directories(rageauth-robrun INTERFACE include production-trust)
target_compile_definitions(rageauth-robrun INTERFACE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(rageauth-robrun INTERFACE CURL::libcurl nlohmann_json::nlohmann_json
    unofficial-sodium::sodium advapi32 bcrypt ncrypt ntdll setupapi ole32 ws2_32)

add_executable(rageauth-robrun-example examples/product_example.cpp)
target_link_libraries(rageauth-robrun-example PRIVATE rageauth-robrun)
add_executable(rageauth-robrun-tests tests/package_tests.cpp)
target_link_libraries(rageauth-robrun-tests PRIVATE rageauth-robrun)

if(MSVC)
    foreach(target IN ITEMS rageauth-robrun-example rageauth-robrun-tests)
        set_property(TARGET ${target} PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        target_compile_options(${target} PRIVATE /W4 /WX /GS /guard:cf /guard:ehcont /permissive- /sdl /ZH:SHA_256)
        target_link_options(${target} PRIVATE /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO)
    endforeach()
endif()

enable_testing()
add_test(NAME robrun-sdk-policy-and-inventory COMMAND rageauth-robrun-tests)

option(RAGEAUTH_BUILD_LIVE_PROBE "Build an opt-in live entitlement probe for an isolated test license" OFF)
if(RAGEAUTH_BUILD_LIVE_PROBE)
    add_executable(rageauth-robrun-live-probe tests/live_probe.cpp)
    target_link_libraries(rageauth-robrun-live-probe PRIVATE rageauth-robrun)
    if(MSVC)
        set_property(TARGET rageauth-robrun-live-probe PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        target_compile_options(rageauth-robrun-live-probe PRIVATE /W4 /WX /GS /guard:cf /guard:ehcont /permissive- /sdl /ZH:SHA_256)
        target_link_options(rageauth-robrun-live-probe PRIVATE /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO)
    endif()
endif()
