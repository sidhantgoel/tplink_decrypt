cmake_minimum_required(VERSION 3.10)

project(tplink_decrypt C)

set(CMAKE_C_STANDARD 11)

set(C_SOURCE    src/decrypt.c
                src/aes.c
                src/rsaVerify.c
                src/bigNumber.c
                src/shaAndSha512.c
                src/md5.c)

# Add the executable
add_executable(tplink_decrypt ${C_SOURCE})