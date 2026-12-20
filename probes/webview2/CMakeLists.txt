cmake_minimum_required(VERSION 3.20)
project(swcompat_webview2_controller LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "The original Windows WebView2 probe must be built for Windows.")
endif()
if(NOT DEFINED WEBVIEW2_SDK_INCLUDE OR
   NOT EXISTS "${WEBVIEW2_SDK_INCLUDE}/WebView2.h")
    message(FATAL_ERROR "WEBVIEW2_SDK_INCLUDE must point to official NuGet build/native/include")
endif()

add_executable(webview2_controller_probe ../webview2_controller_probe.cpp)
target_compile_features(webview2_controller_probe PRIVATE cxx_std_17)
target_include_directories(webview2_controller_probe PRIVATE "${WEBVIEW2_SDK_INCLUDE}")
target_link_libraries(webview2_controller_probe PRIVATE ole32 user32)
if(MSVC)
    target_compile_options(webview2_controller_probe PRIVATE /W4 /EHsc /utf-8)
endif()

add_executable(webview2_render_probe ../webview2_render_probe.cpp)
target_compile_features(webview2_render_probe PRIVATE cxx_std_17)
target_include_directories(webview2_render_probe PRIVATE "${WEBVIEW2_SDK_INCLUDE}")
target_link_libraries(webview2_render_probe PRIVATE ole32 user32 gdi32 crypt32)
if(MSVC)
    target_compile_options(webview2_render_probe PRIVATE /W4 /EHsc /utf-8)
endif()

# Separate self-authored policy host, with the same requested privilege level
# as the authenticated SLDIM manifest. The ordinary render probe stays unchanged.
if(MSVC)
    add_executable(webview2_policy_probe ../webview2_render_probe.cpp)
    target_compile_features(webview2_policy_probe PRIVATE cxx_std_17)
    target_include_directories(webview2_policy_probe PRIVATE "${WEBVIEW2_SDK_INCLUDE}")
    target_link_libraries(webview2_policy_probe PRIVATE ole32 user32 gdi32 crypt32)
    target_compile_options(webview2_policy_probe PRIVATE /W4 /EHsc /utf-8)
    target_link_options(webview2_policy_probe PRIVATE "/MANIFESTUAC:level='highestAvailable' uiAccess='false'")
    set_target_properties(webview2_policy_probe PROPERTIES OUTPUT_NAME webview2_render_probe
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/policy")
endif()
