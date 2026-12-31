add_library(licom_win INTERFACE)
add_library(licom::win ALIAS licom_win)

target_include_directories(licom_win INTERFACE
  ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(licom_win INTERFACE
  licom::core
  ws2_32
  bcrypt
)

