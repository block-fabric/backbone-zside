# One test binary: Thunder's cases plus the core's (bt_core_test_cases from core/).
add_executable(bt_tests
  test_zside_types.cpp
  test_zside_replay.cpp
  test_zside_quirks.cpp
  test_zside_orchard.cpp)
target_link_libraries(bt_tests PRIVATE bt_test_harness bt_core_test_cases zside_core bt_core)
target_compile_definitions(bt_tests PRIVATE BT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
add_test(NAME bt_tests COMMAND bt_tests)
if(BT_WITH_NET)
  # The node's P2P hardening, over QUIC on loopback.
  # test_zside_v019.cpp: the v0.19 rules; its 2WPD-window cases drive a Node on an in-memory store.
  target_sources(bt_tests PRIVATE test_zside_node.cpp test_zside_v019.cpp)
  target_link_libraries(bt_tests PRIVATE zside_node bt_net)
  # The app layer (doc/app.md): the LayerTwo RPC the same with it, its reads, the phrase's flows, the shielded account,
  # the manifest.
  target_sources(bt_tests PRIVATE test_zside_appui.cpp)
  target_compile_definitions(bt_tests PRIVATE BT_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
endif()
