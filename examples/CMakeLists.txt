if(WIN32 AND TARGET licom_win)
  add_executable(licom_win_client
    win-client/main.cpp
  )
  target_link_libraries(licom_win_client PRIVATE
    licom::win
  )
  set_target_properties(licom_win_client PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
  )
  if(MSVC)
    target_compile_options(licom_win_client PRIVATE /W4)
  endif()
endif()
