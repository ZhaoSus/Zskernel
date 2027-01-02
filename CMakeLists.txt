cmake_minimum_required(VERSION 3.22)
project(zskernel VERSION 4.3.0 LANGUAGES CXX)

# Kernel modules use the root Makefile; CMake builds the Android userspace SDK.
add_subdirectory(sdk)
option(ZSKERNEL_BUILD_TESTS "Build on-device ABI regression tests" OFF)
if(ZSKERNEL_BUILD_TESTS)
    add_subdirectory(tests)
endif()
