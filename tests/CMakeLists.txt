# The tests run two hosts on a simulated clock and network, so they need no sockets and give the same result every time.
set(TEST_ENET_SOURCES)
foreach(SOURCE_FILE ${SOURCE_FILES})
    list(APPEND TEST_ENET_SOURCES ${PROJECT_SOURCE_DIR}/${SOURCE_FILE})
endforeach()

# Source properties only apply to targets in this directory. The library itself keeps its real clock.
set_source_files_properties(${PROJECT_SOURCE_DIR}/unix.c PROPERTIES COMPILE_DEFINITIONS "enet_time_get=enet_system_time_get")

add_executable(loss_recovery_tests loss_recovery.c ${TEST_ENET_SOURCES})
target_include_directories(loss_recovery_tests PRIVATE ${PROJECT_SOURCE_DIR})

add_test(NAME loss_recovery COMMAND loss_recovery_tests)
