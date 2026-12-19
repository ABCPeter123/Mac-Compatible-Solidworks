cmake_minimum_required(VERSION 3.20)
cmake_policy(SET CMP0091 NEW)
project(swcompat_webview2_mfc LANGUAGES CXX)

if(NOT WIN32 OR NOT MSVC)
    message(FATAL_ERROR "The MFC control requires MSVC on Windows.")
endif()
if(NOT DEFINED WEBVIEW2_SDK_INCLUDE OR NOT EXISTS "${WEBVIEW2_SDK_INCLUDE}/WebView2.h")
    message(FATAL_ERROR "WEBVIEW2_SDK_INCLUDE must point to the verified SDK.")
endif()

# Static MFC and CRT keep the control independent of a separately installed
# MFC redistributable. This target is self-authored and contains no vendor code.
set(CMAKE_MFC_FLAG 1)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
add_executable(webview2_mfc_render_probe ../webview2_mfc_render_probe.cpp)
target_compile_features(webview2_mfc_render_probe PRIVATE cxx_std_17)
target_compile_definitions(webview2_mfc_render_probe PRIVATE UNICODE _UNICODE)
target_include_directories(webview2_mfc_render_probe PRIVATE "${WEBVIEW2_SDK_INCLUDE}")
target_compile_options(webview2_mfc_render_probe PRIVATE /W4 /EHsc /utf-8)
target_link_libraries(webview2_mfc_render_probe PRIVATE ole32 user32 gdi32 crypt32)
