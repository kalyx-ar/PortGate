cmake_minimum_required(VERSION 3.20)

project(portgate VERSION 0.5.0 LANGUAGES C CXX)

# C++17 keeps the core buildable with the v141_xp toolset (Windows XP) and with ESP-IDF.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PORTGATE_BUILD_TESTS "Build the native unit and integration tests" ON)
option(PORTGATE_ENABLE_TLS "Build the TLS transport with Mbed TLS" ON)
option(PORTGATE_WINDOWS_XP "Target Windows XP (v141_xp toolset): own entropy source instead of BCryptGenRandom" OFF)
set(PORTGATE_MBEDTLS_SOURCE_DIR "" CACHE PATH "Local Mbed TLS 4.1.1 source tree (offline builds); downloaded and verified when empty")
option(PORTGATE_ENABLE_PQ "Build the post-quantum layer of Link (ML-KEM-768 with mlkem-native); needs TLS" ON)
set(PORTGATE_MLKEM_SOURCE_DIR "" CACHE PATH "Local mlkem-native v2.1.0 source tree (offline builds); fetched at its pinned commit when empty")

if(PORTGATE_ENABLE_TLS)
    # Mbed TLS 4.1 LTS (Apache-2.0), maintained until at least March 2029. Pinned to the release archive and its SHA-256
    # published at https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.1. Update both together.
    include(FetchContent)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
    set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
    set(TF_PSA_CRYPTO_USER_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/tls/config/portgate_tf_psa_crypto_user_config.h" CACHE FILEPATH "" FORCE)
    # threading_alt.h must be visible to every Mbed TLS translation unit.
    include_directories(BEFORE "${CMAKE_CURRENT_SOURCE_DIR}/tls/config")
    if(PORTGATE_WINDOWS_XP)
        add_compile_definitions(PORTGATE_TLS_CUSTOM_ENTROPY _WIN32_WINNT=0x0501)
    endif()
    if(PORTGATE_MBEDTLS_SOURCE_DIR)
        set(FETCHCONTENT_SOURCE_DIR_MBEDTLS "${PORTGATE_MBEDTLS_SOURCE_DIR}")
    endif()
    FetchContent_Declare(mbedtls
        URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.1.1/mbedtls-4.1.1.tar.bz2
        URL_HASH SHA256=3359a349e23db3d5536fcee032ae7b2ecbfc08972fab643089b5cbf2a375c98c
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    FetchContent_MakeAvailable(mbedtls)
endif()

# mlkem-native v2.1.0 (PQ Code Package, Apache-2.0 OR ISC OR MIT; CBMC and HOL Light proofs), decided by the user on 2026-12-11
# (EDC #712, PortGate #3). Pinned to the commit of the v2.1.0 tag: git verifies it. Only ML-KEM-768, portable C.
if(PORTGATE_ENABLE_PQ AND (NOT PORTGATE_ENABLE_TLS OR PORTGATE_WINDOWS_XP))
    message(STATUS "PortGate: post-quantum layer off (needs TLS; not built for Windows XP)")
    set(PORTGATE_ENABLE_PQ OFF)
endif()
if(PORTGATE_ENABLE_PQ)
    if(PORTGATE_MLKEM_SOURCE_DIR)
        set(FETCHCONTENT_SOURCE_DIR_MLKEM_NATIVE "${PORTGATE_MLKEM_SOURCE_DIR}")
    endif()
    FetchContent_Declare(mlkem_native
        GIT_REPOSITORY https://github.com/pq-code-package/mlkem-native.git
        GIT_TAG 4d69d6b0358e678e3a694ea1bb8404a41770f68e
        GIT_SHALLOW FALSE)
    # mlkem-native has no CMake project: MakeAvailable only fetches it; the library is declared here.
    FetchContent_MakeAvailable(mlkem_native)
    add_library(portgate_mlkem STATIC "${mlkem_native_SOURCE_DIR}/mlkem/mlkem_native.c" pq/portgate_mlkem_random.c)
    target_link_libraries(portgate_mlkem PUBLIC tfpsacrypto)
    target_compile_definitions(portgate_mlkem PUBLIC MLK_CONFIG_FILE="portgate_mlkem_config.h")
    target_include_directories(portgate_mlkem PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/pq" "${mlkem_native_SOURCE_DIR}/mlkem")
    set_target_properties(portgate_mlkem PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)
endif()

add_library(portgate_core STATIC
    core/src/cbor.cpp
    core/src/link.cpp
    core/src/arbiter.cpp
    core/src/virtual_com_protocol.cpp
    core/src/capture.cpp
    core/src/config_cbor.cpp
    core/src/events.cpp
    core/src/state.cpp
    core/src/supervisor.cpp
    platform/common/files.cpp
    core/src/agent.cpp
    core/src/soft_takeover.cpp
    core/src/pq_transport.cpp
    platform/common/net.cpp
    platform/common/tcp_device.cpp
    platform/common/test_serial.cpp)

if(PORTGATE_ENABLE_TLS)
    target_sources(portgate_core PRIVATE tls/src/tls_mbedtls.cpp tls/src/threading_alt.cpp)
    if(PORTGATE_WINDOWS_XP)
        target_sources(portgate_core PRIVATE tls/src/entropy_win32_xp.c)
    endif()
    target_link_libraries(portgate_core PUBLIC mbedtls mbedx509 tfpsacrypto)
    if(PORTGATE_ENABLE_PQ)
        target_sources(portgate_core PRIVATE tls/src/pq_layer.cpp)
        target_link_libraries(portgate_core PUBLIC portgate_mlkem)
    else()
        target_sources(portgate_core PRIVATE tls/src/pq_disabled.cpp)
    endif()
else()
    target_sources(portgate_core PRIVATE tls/src/tls_disabled.cpp tls/src/pq_disabled.cpp)
endif()

if(WIN32)
    target_sources(portgate_core PRIVATE platform/win32/serial_win32.cpp platform/win32/protect_win32.cpp platform/win32/devices_win32.cpp platform/win32/virtual_com_win32.cpp)
    target_link_libraries(portgate_core PUBLIC ws2_32 crypt32 setupapi cfgmgr32 advapi32)
    # 0x0501 = Windows XP: fail the build if an API newer than the oldest supported target slips into PortGate code.
    target_compile_definitions(portgate_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0501)
else()
    target_sources(portgate_core PRIVATE platform/posix/serial_posix.cpp platform/posix/protect_posix.cpp platform/posix/devices_posix.cpp platform/posix/virtual_com_posix.cpp)
    find_package(Threads REQUIRED)
    target_link_libraries(portgate_core PUBLIC Threads::Threads)
endif()

target_include_directories(portgate_core PUBLIC core/include)
target_compile_definitions(portgate_core PUBLIC PORTGATE_VERSION="${PROJECT_VERSION}")
if(PORTGATE_WINDOWS_XP)
    target_compile_definitions(portgate_core PUBLIC PORTGATE_WINDOWS_XP=1)
endif()

# Warnings as errors apply to PortGate sources only (C++); Mbed TLS keeps its own settings.
if(MSVC)
    target_compile_options(portgate_core PUBLIC $<$<COMPILE_LANGUAGE:CXX>:/W4 /WX /permissive- /utf-8>)
else()
    target_compile_options(portgate_core PUBLIC $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic -Werror>)
endif()

if(WIN32)
    add_executable(portgate app/main.cpp app/service_win32.cpp)
    if(PORTGATE_WINDOWS_XP)
        target_sources(portgate PRIVATE app/vcom_setup_unsupported.cpp)
    else()
        target_sources(portgate PRIVATE app/vcom_setup_win32.cpp)
    endif()
    target_link_libraries(portgate PRIVATE advapi32)
else()
    add_executable(portgate app/main.cpp app/service_posix.cpp app/vcom_setup_unsupported.cpp)
endif()
target_link_libraries(portgate PRIVATE portgate_core)

if(PORTGATE_BUILD_TESTS)
    enable_testing()
    add_executable(portgate-tests tests/test_main.cpp)
    target_link_libraries(portgate-tests PRIVATE portgate_core)
    target_compile_definitions(portgate-tests PRIVATE PORTGATE_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../conformance/link-v1/vectors.txt"
        PORTGATE_PQ_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../conformance/link-v1/pq-vectors.txt")
    add_test(NAME portgate-tests COMMAND portgate-tests)
    add_executable(portgate-vcom-tests tests/virtual_com_tests.cpp)
    target_link_libraries(portgate-vcom-tests PRIVATE portgate_core)
    add_test(NAME portgate-vcom-tests COMMAND portgate-vcom-tests)
endif()

install(TARGETS portgate RUNTIME DESTINATION bin)
