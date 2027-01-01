cmake_minimum_required(VERSION 4.0)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
  message(FATAL_ERROR "Choose a build directory, for example: cmake -S qualification/fuzz -B qualification/build/fuzz")
endif()

get_filename_component(cares_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(CARES_TOOLCHAIN_NAME "clang-glibc" CACHE STRING "Compiler SDK providing libFuzzer")
set(triplet "x64-linux-${CARES_TOOLCHAIN_NAME}-asan")

set(prebuilt_vcpkg "")
if(DEFINED CARES_PREBUILT_VCPKG_DIR AND NOT "${CARES_PREBUILT_VCPKG_DIR}" STREQUAL "")
  set(prebuilt_vcpkg "${CARES_PREBUILT_VCPKG_DIR}")
else()
  set(cand "${cares_root}/build/${CARES_TOOLCHAIN_NAME}-asan-ubsan/vcpkg_installed/${triplet}")
  if(EXISTS "${cand}/share/c-ares/c-ares-config.cmake"
     AND EXISTS "${cand}/share/uarch/uarch-config.cmake"
     AND EXISTS "${cand}/share/uring/uring-config.cmake")
    set(prebuilt_vcpkg "${cand}")
  endif()
endif()

set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "")
set(CMAKE_CXX_SCAN_FOR_MODULES OFF CACHE BOOL "")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL "")
set(CMAKE_MAP_IMPORTED_CONFIG_DEBUG "Release;None;" CACHE STRING "")
set(CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO "Release;None;" CACHE STRING "")

if(NOT "${prebuilt_vcpkg}" STREQUAL "")
  set(CMAKE_TOOLCHAIN_FILE "${cares_root}/cmake/toolchain/${CARES_TOOLCHAIN_NAME}.cmake" CACHE FILEPATH "")
  list(PREPEND CMAKE_PREFIX_PATH "${prebuilt_vcpkg}")
  set(CMAKE_PREFIX_PATH "${CMAKE_PREFIX_PATH}" CACHE PATH "" FORCE)
else()
  set(overlay_ports "$ENV{HOME}/.local/trunkszi/vcpkg")
  if(NOT "$ENV{VCPKG_OVERLAY_PORTS}" STREQUAL "")
    set(overlay_ports "$ENV{VCPKG_OVERLAY_PORTS}")
  endif()
  set(CMAKE_TOOLCHAIN_FILE "$ENV{HOME}/.vcpkg/scripts/buildsystems/vcpkg.cmake" CACHE FILEPATH "")
  set(VCPKG_CHAINLOAD_TOOLCHAIN_FILE "${cares_root}/cmake/toolchain/${CARES_TOOLCHAIN_NAME}.cmake" CACHE FILEPATH "")
  set(VCPKG_TARGET_TRIPLET "${triplet}" CACHE STRING "")
  set(VCPKG_HOST_TRIPLET "x64-linux-gcc-glibc" CACHE STRING "")
  set(VCPKG_MANIFEST_DIR "${cares_root}" CACHE PATH "")
  set(VCPKG_INSTALLED_DIR "${CMAKE_BINARY_DIR}/vcpkg_installed" CACHE PATH "")
  set(VCPKG_INSTALL_OPTIONS "--no-print-usage" CACHE STRING "")
  set(VCPKG_OVERLAY_PORTS "${overlay_ports}" CACHE STRING "")
  set(VCPKG_OVERLAY_TRIPLETS "${cares_root}/cmake/triplets" CACHE STRING "")
  set(ENV{VCPKG_FORCE_SYSTEM_BINARIES} 1)
  if("$ENV{VCPKG_MAX_CONCURRENCY}" STREQUAL "")
    set(ENV{VCPKG_MAX_CONCURRENCY} 3)
  endif()
endif()

project(cares_qualification_fuzz DESCRIPTION "libFuzzer targets for cares" LANGUAGES CXX)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "libFuzzer targets require Clang")
endif()

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

find_program(CARES_CCACHE ccache)
if(CARES_CCACHE)
  set(CMAKE_CXX_COMPILER_LAUNCHER "${CARES_CCACHE}")
endif()

set(CARES_ENABLE_SANITIZERS ON CACHE BOOL "" FORCE)
foreach(opt IN ITEMS CARES_BUILD_TESTS CARES_BUILD_EXAMPLES CARES_BUILD_BENCHES CARES_BUILD_TOOLS CARES_INSTALL_PACKAGE)
  set(${opt} OFF CACHE BOOL "" FORCE)
endforeach()
set(CMAKE_FIND_PACKAGE_TARGETS_GLOBAL ON)
add_subdirectory(../.. cares_core EXCLUDE_FROM_ALL)

foreach(target IN ITEMS
    fuzz_wire_parse_roundtrip
    fuzz_query_table_decode
    fuzz_hosts_and_endpoint_parse
    fuzz_tcp_stream_framing
    fuzz_state_machine_ops)
  add_executable(${target} "${target}.cc")
  cares_configure_internal(${target} NO_SANITIZERS)
  target_compile_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
endforeach()
