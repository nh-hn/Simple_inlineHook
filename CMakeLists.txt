cmake_minimum_required(VERSION 3.22.1)

project("hook")

enable_language(ASM)

add_library(
        ${CMAKE_PROJECT_NAME} SHARED
        hook.c
        shellcode.asm
)
find_library(log-lib log)
target_link_libraries(${PROJECT_NAME} ${log-lib})
