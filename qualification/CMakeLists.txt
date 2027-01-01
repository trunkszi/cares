cmake_minimum_required(VERSION 4.0)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
  message(FATAL_ERROR "Choose a build directory, for example: cmake -S qualification -B qualification/build/clang-release")
endif()

get_filename_component(cares_root "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)

set(CARES_TOOLCHAIN_NAME "clang-glibc" CACHE STRING "Compiler SDK: clang-glibc, gcc-glibc, or gcc-musl")
option(CARES_ENABLE_SANITIZERS "Enable ASan and UBSan" OFF)
option(CARES_QUALIFICATION_ENABLE_TSAN "Enable ThreadSanitizer" OFF)
if(NOT CARES_TOOLCHAIN_NAME MATCHES "^(clang-glibc|gcc-glibc|gcc-musl)$")
  message(FATAL_ERROR "Unsupported CARES_TOOLCHAIN_NAME: ${CARES_TOOLCHAIN_NAME}")
endif()
if(CARES_ENABLE_SANITIZERS AND CARES_QUALIFICATION_ENABLE_TSAN)
  message(FATAL_ERROR "ThreadSanitizer cannot be combined with AddressSanitizer")
endif()

set(triplet "x64-linux-${CARES_TOOLCHAIN_NAME}")
if(CARES_ENABLE_SANITIZERS)
  string(APPEND triplet "-asan")
endif()

set(prebuilt_vcpkg "")
if(DEFINED CARES_PREBUILT_VCPKG_DIR AND NOT "${CARES_PREBUILT_VCPKG_DIR}" STREQUAL "")
  set(prebuilt_vcpkg "${CARES_PREBUILT_VCPKG_DIR}")
else()
  set(candidates)
  if(CARES_ENABLE_SANITIZERS)
    list(APPEND candidates "${cares_root}/build/${CARES_TOOLCHAIN_NAME}-asan-ubsan/vcpkg_installed/${triplet}")
  else()
    list(APPEND candidates
      "${cares_root}/build/${CARES_TOOLCHAIN_NAME}-release/vcpkg_installed/${triplet}"
      "${cares_root}/build/${CARES_TOOLCHAIN_NAME}-debug/vcpkg_installed/${triplet}")
  endif()
  foreach(cand IN LISTS candidates)
    if(EXISTS "${cand}/share/c-ares/c-ares-config.cmake"
       AND EXISTS "${cand}/share/uarch/uarch-config.cmake"
       AND EXISTS "${cand}/share/uring/uring-config.cmake")
      set(prebuilt_vcpkg "${cand}")
      break()
    endif()
  endforeach()
endif()

set(CMAKE_BUILD_TYPE "Release" CACHE STRING "")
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

project(cares_qualification DESCRIPTION "Standalone qualification drivers for cares" LANGUAGES CXX)

if(NOT "${prebuilt_vcpkg}" STREQUAL "")
  list(APPEND CMAKE_FIND_ROOT_PATH "${prebuilt_vcpkg}")
endif()

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

find_program(CARES_CCACHE ccache)
if(CARES_CCACHE)
  set(CMAKE_CXX_COMPILER_LAUNCHER "${CARES_CCACHE}")
endif()

if(CARES_QUALIFICATION_ENABLE_TSAN)
  add_compile_options(-fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
  add_link_options(-fsanitize=thread)
endif()

foreach(opt IN ITEMS CARES_BUILD_TESTS CARES_BUILD_EXAMPLES CARES_BUILD_BENCHES CARES_BUILD_TOOLS CARES_INSTALL_PACKAGE)
  set(${opt} OFF CACHE BOOL "" FORCE)
endforeach()
set(CMAKE_FIND_PACKAGE_TARGETS_GLOBAL ON)
add_subdirectory(.. cares_core EXCLUDE_FROM_ALL)
find_package(Threads REQUIRED)

function(cares_configure_qual_driver target)
  cares_configure_internal(${target})
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/bins")
  target_link_libraries(${target} PRIVATE Threads::Threads)
endfunction()

foreach(driver IN ITEMS
    fast_dns_responder
    wire_conformance_driver
    chaos_driver
    oom_driver
    resilience_driver
    bench_soak_tma_driver)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bins/${driver}.cc")
    add_executable(${driver} "bins/${driver}.cc")
    cares_configure_qual_driver(${driver})
  endif()
endforeach()

if(NOT CARES_ENABLE_SANITIZERS AND NOT CARES_QUALIFICATION_ENABLE_TSAN)
  foreach(wrapped IN ITEMS bench_soak_tma_driver resilience_driver)
    if(TARGET ${wrapped})
      target_compile_definitions(${wrapped} PRIVATE CARES_QUAL_WRAP_ALLOC=1)
      target_link_options(${wrapped} PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free)
    endif()
  endforeach()
endif()
