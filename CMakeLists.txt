cmake_minimum_required(VERSION 3.29)
project(libzcomms LANGUAGES C CXX)

# libzcomms: shared C-style C++ code for the Win32 / Dear ImGui apps (see README.md). Consumed as a git submodule:
#     add_subdirectory(third_party/libzcomms)
#     target_link_libraries(app PRIVATE zcomms)          # every non-UI area
#     target_link_libraries(gui PRIVATE zc_ui)           # Win32 + D3D11 + ImGui app shell (optional)
# Each area is its own static library (zc_core, zc_text, zc_fs, zc_os, zc_term, zc_pty, zc_net, zc_ui), so an app links only what
# it uses. Headers: include/zc/*.h, included as "zc/<name>.h".

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    message(FATAL_ERROR "libzcomms builds with clang-cl (see CMakePresets.json)")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")     # static CRT, like every consumer
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
if(PROJECT_IS_TOP_LEVEL)
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

option(ZCOMMS_UI "Build zc_ui (Win32 + D3D11 + Dear ImGui app shell)" ON)
option(ZCOMMS_CFG "Compile with Control Flow Guard (/guard:cf) so hardened consumers keep CFG coverage" ON)
option(ZCOMMS_IMGUI_WCHAR32 "Build the vendored Dear ImGui with IMGUI_USE_WCHAR32 (only when the consumer has no imgui target)" ON)
option(ZCOMMS_TESTS "Build the libzcomms test executables" ${PROJECT_IS_TOP_LEVEL})

# Flags for our own targets: the same baseline every consumer uses (x86-64-v2, no exceptions / RTTI, UTF-8).
add_library(zc_flags INTERFACE)
target_compile_options(zc_flags INTERFACE /EHs-c- /GR- /clang:-march=x86-64-v2 /clang:-mtune=generic /utf-8 /Zc:__cplusplus
    $<$<BOOL:${ZCOMMS_CFG}>:/guard:cf>)
target_compile_definitions(zc_flags INTERFACE
    _HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS)
add_library(zc_warnings INTERFACE)
target_compile_options(zc_warnings INTERFACE /W4 -Wno-missing-field-initializers -Wno-unused-parameter)

# One static library per area: src/<area>/*.cpp (glob: adding a file needs no edit here). Private headers live next
# to the sources; public ones in include/zc.
function(zc_area area)
    cmake_parse_arguments(A "" "" "DEPS;SYSLIBS" ${ARGN})
    file(GLOB srcs CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/${area}/*.cpp ${CMAKE_CURRENT_SOURCE_DIR}/src/${area}/*.c)
    if(NOT srcs)
        return()        # area not written yet
    endif()
    add_library(zc_${area} STATIC ${srcs})
    add_library(zcomms::${area} ALIAS zc_${area})
    target_include_directories(zc_${area} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/${area})
    target_link_libraries(zc_${area} PUBLIC ${A_DEPS} ${A_SYSLIBS} PRIVATE zc_flags zc_warnings)
endfunction()

zc_area(core SYSLIBS kernel32 bcrypt)
zc_area(text DEPS zc_core)                                              # pure: no <windows.h>
zc_area(fs   DEPS zc_text zc_core SYSLIBS advapi32 shell32 ole32 shlwapi)
zc_area(os   DEPS zc_core SYSLIBS advapi32 shell32 ole32 bcrypt dbghelp)
zc_area(term DEPS zc_core)                                              # pure: no <windows.h>
zc_area(pty  DEPS zc_core SYSLIBS advapi32 shell32 ole32)
zc_area(net  DEPS zc_core SYSLIBS winhttp ws2_32 bcrypt crypt32 advapi32)

# Everything that isn't UI.
add_library(zcomms INTERFACE)
add_library(zcomms::zcomms ALIAS zcomms)
foreach(area core text fs os term pty net)
    if(TARGET zc_${area})
        target_link_libraries(zcomms INTERFACE zc_${area})
    endif()
endforeach()

# Dear ImGui 1.93.1-docking (vendored, byte-identical to the apps' copies). A consumer that already defines an
# `imgui` target keeps its own (its defines win); otherwise this one is built.
if(ZCOMMS_UI)
    if(NOT TARGET imgui)
        set(ZC_IMGUI_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/imgui)
        add_library(imgui STATIC
            ${ZC_IMGUI_DIR}/imgui.cpp ${ZC_IMGUI_DIR}/imgui_draw.cpp ${ZC_IMGUI_DIR}/imgui_tables.cpp
            ${ZC_IMGUI_DIR}/imgui_widgets.cpp
            ${ZC_IMGUI_DIR}/backends/imgui_impl_win32.cpp ${ZC_IMGUI_DIR}/backends/imgui_impl_dx11.cpp)
        target_include_directories(imgui SYSTEM PUBLIC ${ZC_IMGUI_DIR} ${ZC_IMGUI_DIR}/backends)
        target_compile_definitions(imgui PUBLIC IMGUI_DISABLE_OBSOLETE_FUNCTIONS IMGUI_DISABLE_DEMO_WINDOWS
            $<$<BOOL:${ZCOMMS_IMGUI_WCHAR32}>:IMGUI_USE_WCHAR32>)
        target_compile_options(imgui PRIVATE /W0)
        target_link_libraries(imgui PRIVATE zc_flags)
    endif()
    zc_area(ui DEPS zc_core imgui SYSLIBS d3d11 dxgi dwmapi windowscodecs comdlg32 shell32 ole32 uuid)
endif()

# Test harness (also usable by apps: zc/test.h). zc_test_main is an object library so wmain is always linked.
add_library(zc_test STATIC ${CMAKE_CURRENT_SOURCE_DIR}/src/test/test.cpp)
target_link_libraries(zc_test PUBLIC zc_core PRIVATE zc_flags zc_warnings)
add_library(zc_test_main OBJECT ${CMAKE_CURRENT_SOURCE_DIR}/src/test/test_main.cpp)
target_link_libraries(zc_test_main PUBLIC zc_test PRIVATE zc_flags)

if(ZCOMMS_TESTS)
    # One test exe per area (zc-<area>-tests: tests/<area>/*.cpp) plus zcomms-tests with all of them.
    set(all_test_srcs)
    set(all_test_libs)
    foreach(area core text fs os term pty net ui)
        if(NOT TARGET zc_${area})
            continue()
        endif()
        file(GLOB tsrcs CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/${area}/*.cpp)
        if(NOT tsrcs)
            continue()
        endif()
        add_executable(zc-${area}-tests ${tsrcs})
        target_include_directories(zc-${area}-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_link_libraries(zc-${area}-tests PRIVATE zc_${area} zc_test_main zc_flags zc_warnings)
        target_link_options(zc-${area}-tests PRIVATE $<$<BOOL:${ZCOMMS_CFG}>:/guard:cf>)
        list(APPEND all_test_srcs ${tsrcs})
        list(APPEND all_test_libs zc_${area})
    endforeach()
    add_executable(zcomms-tests ${all_test_srcs})
    target_include_directories(zcomms-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_link_libraries(zcomms-tests PRIVATE ${all_test_libs} zc_test_main zc_flags zc_warnings)
    target_link_options(zcomms-tests PRIVATE $<$<BOOL:${ZCOMMS_CFG}>:/guard:cf>)

    # Example / smoke app for zc_ui (examples/*.cpp, one exe each).
    if(TARGET zc_ui)
        file(GLOB examples CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/examples/*.cpp)
        foreach(ex ${examples})
            get_filename_component(name ${ex} NAME_WE)
            add_executable(zc-example-${name} WIN32 ${ex})
            target_link_libraries(zc-example-${name} PRIVATE zc_ui zc_flags zc_warnings)
        endforeach()
    endif()
endif()

# Extra build pieces: cmake/*.cmake.
file(GLOB zc_cmake_extras CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/cmake/*.cmake)
foreach(f ${zc_cmake_extras})
    include(${f})
endforeach()
