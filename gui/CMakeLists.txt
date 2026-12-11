cmake_minimum_required(VERSION 3.21)
project(oc-app LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Network Qml Quick QuickControls2 DBus Test)
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(QRENCODE QUIET IMPORTED_TARGET libqrencode)
endif()

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB oc-app_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM oc-app_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(oc-app_core STATIC ${oc-app_sources})
target_include_directories(oc-app_core PUBLIC src)
target_link_libraries(oc-app_core PUBLIC
  Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus)
if(QRENCODE_FOUND)
  target_link_libraries(oc-app_core PUBLIC PkgConfig::QRENCODE)
  target_compile_definitions(oc-app_core PUBLIC OC_HAVE_QRENCODE=1)
endif()
target_compile_options(oc-app_core PUBLIC -Wall -Wextra)

add_executable(oc-app src/main.cpp src/resources.qrc)
target_link_libraries(oc-app PRIVATE oc-app_core)

# The tests load the real Main.qml, so they carry the resources too.
enable_testing()
add_executable(oc-app_tests tests/oc-app_tests.cpp src/resources.qrc)
target_link_libraries(oc-app_tests PRIVATE oc-app_core Qt6::Test)
add_test(NAME oc-app_tests COMMAND oc-app_tests)
set_tests_properties(oc-app_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)

# `cmake --install build --prefix ~/.local` puts the app in the launcher
# before it is packaged; a package installs the same files under /usr.
include(GNUInstallDirs)
install(TARGETS oc-app RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES share/oc-app.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES share/oc-app.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/oc-app)
