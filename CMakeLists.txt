cmake_minimum_required(VERSION 3.10)
project(Groundwire CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra -O2)

add_library(groundwire_core
  src/packet.cpp
  src/parser.cpp
  src/stats.cpp
  src/pcap_file.cpp
  src/generator.cpp
)
target_include_directories(groundwire_core PUBLIC include)

add_executable(groundwire src/main.cpp src/capture.cpp)
target_link_libraries(groundwire PRIVATE groundwire_core)
target_include_directories(groundwire PRIVATE include)

enable_testing()
add_executable(groundwire_tests tests/test_parser.cpp)
target_link_libraries(groundwire_tests PRIVATE groundwire_core)
target_include_directories(groundwire_tests PRIVATE include)
add_test(NAME parser_tests COMMAND groundwire_tests)
