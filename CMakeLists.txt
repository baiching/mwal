# CMakeList.txt : CMake project for mwal, include source and define
# project specific logic here.
#
cmake_minimum_required (VERSION 3.28)

# Enable Hot Reload for MSVC compilers if supported.
if (POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)
  set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<IF:$<AND:$<C_COMPILER_ID:MSVC>,$<CXX_COMPILER_ID:MSVC>>,$<$<CONFIG:Debug,RelWithDebInfo>:EditAndContinue>,$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>>")
endif()

project ("mwal" LANGUAGES C)

# Add source to this project's executable.
add_library(mwal STATIC
    mwal.c
    mwal.h
 )
target_include_directories(mwal PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

include(CTest)
if(BUILD_TESTING)
    add_executable(mwal_test      tests/mwal_test.c)
    target_link_libraries(mwal_test PRIVATE mwal)
    add_test(NAME mwal_basic_test COMMAND mwal_test)

    add_executable(mwal_test_all  tests/mwal_test_all.c)
    target_link_libraries(mwal_test_all PRIVATE mwal)
    add_test(NAME mwal_all_test   COMMAND mwal_test_all)
endif()

# Let CMake handle the C standard for compilers that support it.
set_target_properties(mwal PROPERTIES
  C_STANDARD 11
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS OFF
)

if (CMAKE_VERSION VERSION_GREATER 3.12)
  set_property(TARGET mwal PROPERTY C 11)
endif()

# TODO: Add tests and install targets if needed.
