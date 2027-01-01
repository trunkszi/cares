cmake_minimum_required(VERSION 4.0)

set(PACKAGE_PREFIX "" CACHE PATH "Installed prefix providing caresConfig.cmake")
set(VCPKG_PREFIX "" CACHE PATH "Installed vcpkg triplet prefix providing uarch, uring, and c-ares")
option(CARES_CONSUMER_NEG_ESCAPE "Compile with intentional negative-control contract violation" OFF)

if(NOT "${PACKAGE_PREFIX}" STREQUAL "")
  list(PREPEND CMAKE_PREFIX_PATH "${PACKAGE_PREFIX}")
endif()
if(NOT "${VCPKG_PREFIX}" STREQUAL "")
  list(PREPEND CMAKE_PREFIX_PATH "${VCPKG_PREFIX}")
endif()

project(cares_external_consumer DESCRIPTION "External find_package(cares) consumer check" LANGUAGES CXX)

if(NOT "${PACKAGE_PREFIX}" STREQUAL "")
  list(APPEND CMAKE_FIND_ROOT_PATH "${PACKAGE_PREFIX}")
endif()
if(NOT "${VCPKG_PREFIX}" STREQUAL "")
  list(APPEND CMAKE_FIND_ROOT_PATH "${VCPKG_PREFIX}")
endif()
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(cares CONFIG REQUIRED)

add_executable(external_consumer main.cc)
target_link_libraries(external_consumer PRIVATE cares::cares)
target_compile_options(external_consumer PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wswitch -Werror)
if(CARES_CONSUMER_NEG_ESCAPE)
  target_compile_definitions(external_consumer PRIVATE CARES_CONSUMER_NEG_ESCAPE=1)
endif()
