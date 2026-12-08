# Fuzz harness. Configured by ./fuzz build, one build dir per variant;
# every instrumentation flag comes from afl-cc's AFL_USE_* env vars.
#
#   fuzz      the campaign binary (afl-cc, libAFLDriver via -fsanitize=fuzzer)
#   fuzz2     reproducer: file replay, no engine, asan+ubsan
#             (FUZZ_REPRO_SANITIZER=memory: msan)
#   fuzz_cov  coverage: no engine, no sanitizer, -fprofile-instr-generate
#
# ./fuzz build passes -DFUZZ_VARIANT=<variant> (fast, asan, ..., cov, repro,
# repro-msan). The campaign variants need nothing from it - afl-cc applies
# AFL_USE_* to every file it compiles - but the engine-free ones are plain
# clang, so code that is not compiled into the harness target itself (a
# library from add_subdirectory) gets their flags via TARGET_FLAGS below.
cmake_minimum_required(VERSION 3.13)
project(fuzz_harness C CXX)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

set(FUZZ_VARIANT "fast" CACHE STRING "set by ./fuzz build")
set(FUZZ_REPRO_SANITIZER "address" CACHE STRING "fuzz2 sanitizer: address or memory")
if(FUZZ_REPRO_SANITIZER STREQUAL "address")
    set(REPRO_SAN -fsanitize=address,undefined -fno-sanitize-recover=all)
elseif(FUZZ_REPRO_SANITIZER STREQUAL "memory")
    set(REPRO_SAN -fsanitize=memory -fsanitize-memory-track-origins=2)
else()
    message(FATAL_ERROR "FUZZ_REPRO_SANITIZER must be address or memory")
endif()
set(COV_FLAGS -fprofile-instr-generate -fcoverage-mapping)

# Flags a separately built target library needs in this variant.
set(TARGET_FLAGS -fno-omit-frame-pointer)
if(FUZZ_VARIANT MATCHES "^repro")
    list(APPEND TARGET_FLAGS -O0 ${REPRO_SAN})
elseif(FUZZ_VARIANT STREQUAL "cov")
    list(APPEND TARGET_FLAGS ${COV_FLAGS})
endif()

# ── the target ────────────────────────────────────────────────────────────────
# Pick one (inih: b).
#
# (a) A CMake project: build it here, static, with this compiler.
#   set(MYLIB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
#   add_subdirectory(${REPO_ROOT} target EXCLUDE_FROM_ALL)
#   target_compile_options(mylib PRIVATE ${TARGET_FLAGS})
#   set(TARGET_LIBS mylib)
#
# (b) A handful of sources: compile them into every harness binary, so each
#     variant's flags reach them with no extra work.
#   set(TARGET_SOURCES ${REPO_ROOT}/src/foo.c ${REPO_ROOT}/src/bar.c)
#   set(TARGET_INCLUDES ${REPO_ROOT}/include)
# inih is a single file: compiled into every harness binary, with the C++
# INIReader wrapper on top (both at the library's default settings).
set(TARGET_SOURCES ${REPO_ROOT}/ini.c ${REPO_ROOT}/cpp/INIReader.cpp)
set(TARGET_INCLUDES ${REPO_ROOT} ${REPO_ROOT}/cpp)
set(TARGET_LIBS "")

# ── inih configurations ───────────────────────────────────────────────────────
# ini.c again, once per line of variants.def (variant.c): its INI_* defines and
# a symbol prefix per copy, so one binary holds every configuration.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             ${CMAKE_CURRENT_SOURCE_DIR}/variants.def)
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/variants.def _vlines REGEX "^V\\(")
set(VARIANTS "")
foreach(_l IN LISTS _vlines)
    if(NOT _l MATCHES "^V\\(([A-Za-z0-9_]+), *([^)]*)\\)")
        message(FATAL_ERROR "variants.def: cannot parse: ${_l}")
    endif()
    list(APPEND VARIANTS ${CMAKE_MATCH_1})
    separate_arguments(VARIANT_DEFS_${CMAKE_MATCH_1} UNIX_COMMAND "${CMAKE_MATCH_2}")
endforeach()

set(BASE_OPTS -g -O2 -fno-omit-frame-pointer -D_GNU_SOURCE)

# Allocation failure injection (fuzz_alloc_fail.h): every malloc/calloc/realloc
# reference in a statically linked object goes through __wrap_*.
set(ALLOC_WRAP_LINK -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)

function(harness name)
    cmake_parse_arguments(A "" "" "OPTIONS;LINK" ${ARGN})
    # inireader_alt.cpp: INIReader again, on the inireader_alt variant
    add_executable(${name} ${CMAKE_CURRENT_SOURCE_DIR}/main.cpp
                   ${CMAKE_CURRENT_SOURCE_DIR}/inireader_alt.cpp ${TARGET_SOURCES})
    target_include_directories(${name} PRIVATE ${TARGET_INCLUDES})
    foreach(v IN LISTS VARIANTS)
        add_library(${name}_${v} OBJECT ${CMAKE_CURRENT_SOURCE_DIR}/variant.c)
        target_include_directories(${name}_${v} PRIVATE ${TARGET_INCLUDES})
        target_compile_definitions(${name}_${v} PRIVATE VARIANT=${v} ${VARIANT_DEFS_${v}})
        target_compile_options(${name}_${v} PRIVATE ${BASE_OPTS} ${A_OPTIONS})
        target_sources(${name} PRIVATE $<TARGET_OBJECTS:${name}_${v}>)
    endforeach()
    target_compile_options(${name} PRIVATE ${BASE_OPTS} ${A_OPTIONS})
    target_link_options(${name} PRIVATE ${A_LINK} ${ALLOC_WRAP_LINK} -rdynamic)
    target_link_libraries(${name} PRIVATE ${TARGET_LIBS} ${CMAKE_DL_LIBS})
endfunction()

harness(fuzz     LINK -fsanitize=fuzzer)
harness(fuzz2    OPTIONS -O0 -DREPRODUCER ${REPRO_SAN} LINK ${REPRO_SAN})
harness(fuzz_cov OPTIONS -DREPRODUCER ${COV_FLAGS} LINK -fprofile-instr-generate)
