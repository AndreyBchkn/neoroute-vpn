# --------------------------------------------------------------------------------------------------
# qt-solutions
# --------------------------------------------------------------------------------------------------
ExternalProject_Add(qt-solutions-${qt-solutions-TAG}
    PREFIX ${CMAKE_BINARY_DIR}/external/
    INSTALL_DIR ${CMAKE_BINARY_DIR}/external

    # Qt-префикс берём из Qt6_DIR, а не из общего CMAKE_PREFIX_PATH: тот может
    # содержать список путей (наши legacy-библиотеки; Qt), а ExternalProject
    # вставляет аргументы без кавычек — «;» ломает разбор аргументов CMake.
    CMAKE_ARGS -DQt6_DIR=${Qt6_DIR} -DCMAKE_PREFIX_PATH=${Qt6_DIR}/../../.. -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX:PATH=<INSTALL_DIR>

    UPDATE_DISCONNECTED 0
    UPDATE_COMMAND ""

    GIT_REPOSITORY https://code.qt.io/qt-solutions/qt-solutions.git
    GIT_TAG ${qt-solutions-TAG}
    GIT_SHALLOW 1

    BUILD_IN_SOURCE 1

    PATCH_COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_SOURCE_DIR}/CMake/Includes/CMakeLists_qt-solutions.cmake.in
        ${CMAKE_BINARY_DIR}/external/src/qt-solutions-${qt-solutions-TAG}/CMakeLists.txt

    BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/external/lib/libqtsingleapplication.a
    INSTALL_COMMAND ${CMAKE_COMMAND} --build . --target install
)

add_library(qt-solutions::qtsingleapplication STATIC IMPORTED)
set_target_properties(qt-solutions::qtsingleapplication PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_BINARY_DIR}/external/include"
    IMPORTED_LOCATION ${CMAKE_BINARY_DIR}/external/lib/libqtsingleapplication.a
)
set_property(TARGET qt-solutions::qtsingleapplication PROPERTY
    DEPENDS qt-solutions-${qt-solutions-TAG}
)
