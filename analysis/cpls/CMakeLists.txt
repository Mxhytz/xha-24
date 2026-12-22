cmake_minimum_required(VERSION 3.20)
project(xha24_active_sboxes_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(milp_active_sboxes main.cpp)

install(TARGETS milp_active_sboxes RUNTIME DESTINATION bin)
