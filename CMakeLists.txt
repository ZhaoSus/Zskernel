cmake_minimum_required(VERSION 3.22)
project(zskernel VERSION 3.2.0 LANGUAGES CXX)

# Kernel modules use the root Makefile; CMake builds the Android userspace SDK.
add_subdirectory(sdk)
