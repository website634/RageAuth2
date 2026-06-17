cmake_minimum_required(VERSION 3.10)
project(authgate_example)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Find required packages
find_package(PkgConfig REQUIRED)
pkg_check_modules(CURL REQUIRED libcurl)

# Find nlohmann_json
find_package(nlohmann_json REQUIRED)

# Find OpenSSL
find_package(OpenSSL REQUIRED)

# Add executable
add_executable(${PROJECT_NAME} 
    authgate_api.cpp
)

# Link libraries
target_link_libraries(${PROJECT_NAME} 
    ${CURL_LIBRARIES}
    nlohmann_json::nlohmann_json
    OpenSSL::SSL
    OpenSSL::Crypto
)

# Add include directories
target_include_directories(${PROJECT_NAME} PRIVATE
    ${CURL_INCLUDE_DIRS}
)

# Add compile flags
target_compile_options(${PROJECT_NAME} PRIVATE
    ${CURL_CFLAGS_OTHER}
) 
