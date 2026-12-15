# LinkHelm-WFP — WFP connect-redirect + phone SOCKS5 data plane.
#
# Based on the frozen LinkHelm-exp v0.6.0 baseline. WinDivert DLL/SYS/header
# have been removed; the Windows data plane is now:
#   app -> WFP ALE_CONNECT_REDIRECT_V4 callout -> loopback relay -> SOCKS5.
#
#   cmake -S . -B build -G "MinGW Makefiles" ^
#         -DCMAKE_CXX_COMPILER=../toolchain/mingw64/bin/g++.exe
#   cmake --build build --parallel
cmake_minimum_required(VERSION 3.16)
project(LinkHelmWFP LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_CXX_COMPILER)
    set(CMAKE_CXX_COMPILER "${CMAKE_CURRENT_SOURCE_DIR}/../toolchain/mingw64/bin/g++.exe")
endif()

add_executable(LinkHelmWFP WIN32
    src/app_main.cpp
    src/net_control.cpp
    src/tray.cpp
    src/file_transfer.cpp
    src/exp_socks5.cpp
    src/exp_engine.cpp
    src/wfp_backend.cpp
    src/wfp_driver.cpp
    src/dns_shared.cpp
    src/web_proxy.cpp
)

target_include_directories(LinkHelmWFP PRIVATE src shared)
target_compile_definitions(LinkHelmWFP PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)

target_compile_options(LinkHelmWFP PRIVATE
    -fno-rtti -fno-exceptions -Os -ffunction-sections -fdata-sections)

# fwpuclnt.dll provides Fwpm* user-mode APIs on Windows; advapi32 drives the
# kernel service. No WinDivert import is needed.
target_link_libraries(LinkHelmWFP PRIVATE
    fwpuclnt advapi32 winhttp wininet iphlpapi shlwapi comctl32 shell32 user32 gdi32
    ws2_32 wsock32 ole32 oleaut32 comdlg32)

set_target_properties(LinkHelmWFP PROPERTIES
    LINK_FLAGS "-municode -mwindows -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections")

# ---------------------------------------------------------------------------
# Test tools — no admin and no kernel driver needed.
# exp_selftest: DNS wire protocol + WFP context contract + redirect policy.
# socks5_probe: read-only phone probe (unchanged protocol from v0.6.0).
# wfp_probe: read-only WFP/driver diagnostics (does not install or delete).
# ---------------------------------------------------------------------------
add_executable(exp_selftest
    tests/exp_selftest.cpp
    src/dns_shared.cpp)
target_include_directories(exp_selftest PRIVATE src shared)
target_compile_definitions(exp_selftest PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(exp_selftest PRIVATE -fno-rtti -fno-exceptions)
target_link_libraries(exp_selftest PRIVATE ws2_32 wsock32)
set_target_properties(exp_selftest PROPERTIES
    LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")

add_executable(socks5_probe
    tests/socks5_probe.cpp
    src/exp_socks5.cpp)
target_include_directories(socks5_probe PRIVATE src shared)
target_compile_definitions(socks5_probe PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(socks5_probe PRIVATE -fno-rtti -fno-exceptions)
target_link_libraries(socks5_probe PRIVATE ws2_32 wsock32)
set_target_properties(socks5_probe PROPERTIES
    LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")

add_executable(relay_policy_test
    tests/relay_policy_test.cpp
    src/dns_shared.cpp)
target_include_directories(relay_policy_test PRIVATE src shared)
target_compile_definitions(relay_policy_test PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(relay_policy_test PRIVATE -fno-rtti -fno-exceptions)
target_link_libraries(relay_policy_test PRIVATE ws2_32 wsock32)
set_target_properties(relay_policy_test PROPERTIES
    LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")

add_executable(wfp_probe
    tests/wfp_probe.cpp
    src/wfp_driver.cpp)
target_include_directories(wfp_probe PRIVATE src shared)
target_compile_definitions(wfp_probe PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(wfp_probe PRIVATE -fno-rtti -fno-exceptions)
target_link_libraries(wfp_probe PRIVATE advapi32 ws2_32 wsock32)
set_target_properties(wfp_probe PROPERTIES
    LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")

# Restored from the frozen v0.6.0 baseline (audit 09: keep the original
# protocol semantics and their real-phone test cases).
add_executable(liveness_probe
    tests/liveness_probe.cpp
    src/exp_socks5.cpp)
target_include_directories(liveness_probe PRIVATE src shared)
target_compile_definitions(liveness_probe PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(liveness_probe PRIVATE -fno-rtti -fno-exceptions)
target_link_libraries(liveness_probe PRIVATE ws2_32 wsock32)
set_target_properties(liveness_probe PROPERTIES
    LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")

add_executable(fast_handshake_probe
    tests/fast_handshake_probe.cpp
    src/exp_socks5.cpp)
target_include_directories(fast_handshake_probe PRIVATE src shared)
target_compile_definitions(fast_handshake_probe PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(fast_handshake_probe PRIVATE -fno-rtti -fno-exceptions)
target_link_libraries(fast_handshake_probe PRIVATE ws2_32 wsock32)
set_target_properties(fast_handshake_probe PROPERTIES
    LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")
