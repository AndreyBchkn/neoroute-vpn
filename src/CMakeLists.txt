set(CMAKE_VERBOSE_MAKEFILE ON)

set_property(SOURCE ${PROJECT_NAME}.cpp PROPERTY SKIP_AUTOGEN ON)
set_property(SOURCE timestamp.cpp PROPERTY SKIP_AUTOGEN ON)

set(${PROJECT_NAME}_SRCS
    openconnect-gui.qrc
    cert.cpp
    common.h
    config.h.in
    cryptdata.cpp
    dialog/MyCertMsgBox.cpp
    dialog/MyInputDialog.cpp
    dialog/MyMsgBox.cpp
    dialog/editdialog.cpp
    dialog/editdialog.ui
dialog/services_catalog.cpp
dialog/services_catalog.h
dialog/splitlists.cpp
dialog/splitlists.h
dialog/list_sources.cpp
    dialog/catalog_store.cpp
    dialog/catalog_store.h
    dialog/rockblack.cpp
    dialog/rockblack.h
    dialog/splitrules.h
    branding_migration.cpp
    branding_migration.h
    cisco_discovery.cpp
    cisco_discovery.h
    dialog/list_sources.h
dialog/neohelpdialog.cpp
dialog/neohelpdialog.h
dialog/splitrulesdialog.cpp
dialog/splitrulesdialog.h
    dialog/NewProfileDialog.cpp
    dialog/NewProfileDialog.ui
    dialog/logdialog.cpp
    dialog/logdialog.ui
    dialog/VpnProtocolModel.cpp
    dialog/mainwindow.cpp
    dialog/mainwindow.ui
    gtdb.cpp
    key.cpp
    keypair.cpp
    main.cpp
    i18n.cpp
    i18n.h
    updater.cpp
    updater.h
    selftest.cpp
    server_storage.cpp

    timestamp.cpp

    vpninfo.cpp

    logger.cpp

    FileLogger.cpp
    OcSettings.h
)

set_source_files_properties(
    ${PROJECT_NAME}.cpp
    timestamp.cpp
    PROPERTIES
        GENERATED true
)

configure_file(
    config.h.in
    config.h
    @ONLY
)

if(MINGW)
    # .rc содержит русский текст: без явной кодовой страницы windres
    # компилирует его как ANSI и подписи превращаются в кракозябры.
    set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} --codepage=65001")

    list(APPEND ${PROJECT_NAME}_RESOURCES
        ${PROJECT_NAME}.rc.in
        ${PROJECT_NAME}.rc
    )

    set_source_files_properties(
       ${PROJECT_NAME}.rc
        PROPERTIES
            GENERATED true
    )
endif()
if(APPLE)
    # NeoRoute: скрипты маршрутизации и DNS едут внутри .app — и копируются
    # в сессионный каталог при подключении, как vpnc-script.js на Windows.
    list(APPEND ${PROJECT_NAME}_RESOURCES
        Resources/mono_lock.icns
        macos/vpnc-script.sh
        macos/system-dns.sh
    )
    set_source_files_properties(
        Resources/mono_lock.icns
        macos/vpnc-script.sh
        macos/system-dns.sh
            PROPERTIES MACOSX_PACKAGE_LOCATION Resources
    )
    # macOS >= 10.14: вложенный openconnect CLI и библиотеки к нему. На
    # legacy-сборке (minos 10.14) это единственный работающий вариант —
    # на Mac с 10.14 Homebrew-путей нет. Пути задаются при упаковке и
    # копируются после add_executable ниже.
    set(NEOROUTE_VENDOR_OC_BIN "" CACHE FILEPATH "Путь к openconnect CLI для встраивания в macOS-бандл")
    set(NEOROUTE_VENDOR_LIBS_DIR "" CACHE PATH "Каталог legacy-библиотек для Resources/lib")
endif()

add_executable(${PROJECT_NAME}
    ${${PROJECT_NAME}_SRCS}
    ${${PROJECT_NAME}_RESOURCES}
)

if(APPLE AND NEOROUTE_VENDOR_OC_BIN AND NEOROUTE_VENDOR_LIBS_DIR)
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/bin"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${NEOROUTE_VENDOR_OC_BIN}"
            "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/bin/openconnect"
        COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/lib"
    )
endif()

if(MINGW)
    add_definitions(-DSPDLOG_WCHAR_FILENAMES)

    # A dependency of the executable target, not a link-time POST_BUILD step:
    # rebuilding the target also refreshes script/CA edits and missing copies.
    # Match the output directory from ProjectSettings, including config suffixes
    # in multi-config generators; no TARGET_FILE_DIR dependency cycle.
    get_property(_neoroute_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    set(_neoroute_runtime_dir "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}")
    if(_neoroute_multi_config)
        string(APPEND _neoroute_runtime_dir "/$<CONFIG>")
    endif()
    add_custom_target(neoroute-windows-runtime
        COMMAND ${CMAKE_COMMAND} -E make_directory "${_neoroute_runtime_dir}"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                ${NEOROUTE_WINDOWS_RUNTIME_FILES} "${_neoroute_runtime_dir}"
        DEPENDS ${NEOROUTE_WINDOWS_RUNTIME_FILES}
        COMMENT "Deploying NeoRoute Windows runtime assets"
        VERBATIM
    )
    add_dependencies(${PROJECT_NAME} neoroute-windows-runtime)

    set_target_properties(${PROJECT_NAME} PROPERTIES
        WIN32_EXECUTABLE true
    OUTPUT_NAME "${APP_EXE_NAME}"
    )

    target_link_libraries (${PROJECT_NAME}
        # system libraries
        wsock32
    iphlpapi
    dnsapi
    )
endif()

#code signing
if(SIGN_EXE STREQUAL "true")
    add_custom_command(
        TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND sh -c "${CMAKE_SOURCE_DIR}/contrib/sign.sh \"$<TARGET_FILE:${PROJECT_NAME}>\""
        COMMENT "Signing executable ..."
        VERBATIM
    )
endif()

if(WIN32 AND NOT CMAKE_CROSSCOMPILING)
    add_dependencies(${PROJECT_NAME}
        openconnect-devel-${openconnect-TAG}
        openconnect-${openconnect-TAG}
    )

    target_link_libraries (${PROJECT_NAME}
        # 3rd party dependencies
    openconnect::gmp
    openconnect::gnutls
    openconnect::hogweed
    openconnect::nettle
        openconnect::openconnect
    openconnect::p11-kit
    openconnect::stoken
    openconnect::xml2
    )
else()
    target_link_libraries (${PROJECT_NAME}
        ${OPENCONNECT_LIBRARIES}
        ${GNUTLS_LIBRARY}
    )
endif()

if(APPLE)
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/Resources/${PROJECT_NAME}.plist.in
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}.plist
        @ONLY
    )
    set_target_properties(${PROJECT_NAME} PROPERTIES
        MACOSX_BUNDLE true
        OUTPUT_NAME ${PRODUCT_NAME_SHORT}
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}.plist"
        MACOSX_BUNDLE_BUNDLE_NAME ${PRODUCT_NAME_SHORT}
        MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}"
        MACOSX_BUNDLE_COPYRIGHT "${PRODUCT_NAME_COPYRIGHT_SHORT}"
        MACOSX_BUNDLE_GUI_IDENTIFIER ru.neoroute.vpn
        MACOSX_BUNDLE_ICON_FILE mono_lock.icns
        MACOSX_BUNDLE_INFO_STRING ${PRODUCT_NAME_LONG}
    )
endif()


# common stuff to link...
target_link_libraries (${PROJECT_NAME}
    spdlog::spdlog
    qt-solutions::qtsingleapplication

    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Network
)

if(APPLE)
    # NeoRoute: привилегированный хелпер (root-демон launchd, unix-сокет).
    add_executable(neoroute-helper macos/helper/neoroute-helper.cpp)
    set_target_properties(neoroute-helper PROPERTIES
        OUTPUT_NAME "ru.neoroute.vpn.helper"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/helper"
    )
endif()

if(UNIX)
    target_link_libraries(${PROJECT_NAME}
        Threads::Threads
    )
    if(APPLE)
        target_link_libraries (${PROJECT_NAME}
            ${SECURITY_LIBRARY}
        )
    endif()
endif()

# install executable
install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION . COMPONENT App
    BUNDLE DESTINATION . COMPONENT App
    LIBRARY DESTINATION . COMPONENT App
)

# fixup the bundle
get_target_property(QT_LIBRARY_DIR Qt6::Core LOCATION)
get_filename_component(QT_LIBRARY_DIR ${QT_LIBRARY_DIR} PATH)
list(APPEND libSearchDirs ${QT_LIBRARY_DIR})

if(MINGW)
    set(APPS "\${CMAKE_INSTALL_PREFIX}/${APP_EXE_NAME}.exe")
    list(APPEND libSearchDirs ${CMAKE_RUNTIME_OUTPUT_DIRECTORY})

    # Follow the same plugins/<type> layout as the release installer and qt.conf.
    # Older Qt builds may not provide every optional plugin.
    macro(neoroute_install_qt_plugin plugin type)
        if(TARGET Qt6::${plugin})
            install(FILES "$<TARGET_FILE:Qt6::${plugin}>"
                DESTINATION "plugins/${type}"
                COMPONENT App
            )
            list(APPEND additionalLib
                "\${CMAKE_INSTALL_PREFIX}/plugins/${type}/$<TARGET_FILE_NAME:Qt6::${plugin}>")
        endif()
    endmacro()
    if(NOT TARGET Qt6::QWindowsIntegrationPlugin)
        message(FATAL_ERROR "Qt's Windows platform plugin is required")
    endif()
    neoroute_install_qt_plugin(QWindowsIntegrationPlugin platforms)
    neoroute_install_qt_plugin(QGifPlugin imageformats)
    neoroute_install_qt_plugin(QICOPlugin imageformats)
    neoroute_install_qt_plugin(QJpegPlugin imageformats)
    neoroute_install_qt_plugin(QNLMNIPlugin networkinformation)
    if(TARGET Qt6::QModernWindowsStylePlugin)
        neoroute_install_qt_plugin(QModernWindowsStylePlugin styles)
    else()
        neoroute_install_qt_plugin(QWindowsVistaStylePlugin styles)
    endif()
    neoroute_install_qt_plugin(QSchannelBackendPlugin tls)
    neoroute_install_qt_plugin(QTlsBackendCertOnlyPlugin tls)
elseif(APPLE)
    set(APPS "\${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.app")
    list(APPEND libSearchDirs "")

    # Qt Platform Plugin
    install(FILES
        ${_qcocoa_dylib}
        DESTINATION ${PROJECT_NAME}.app/Contents/PlugIns/platforms
        COMPONENT App
    )
    set(additionalLib \${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.app/Contents/PlugIns/platforms/libqcocoa.dylib)
    if(NOT Qt6Core_VERSION STRLESS "6.0")
        install(FILES
            ${_qmacstyle_dylib}
            DESTINATION ${PROJECT_NAME}.app/Contents/PlugIns/styles
            COMPONENT App
        )
        set(additionalLib
            ${additionalLib}
            \${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.app/Contents/PlugIns/styles/libqmacstyle.dylib
        )
    endif()
    install(FILES
        ${CMAKE_SOURCE_DIR}/bundle/qt.conf
        DESTINATION ${PROJECT_NAME}.app/Contents/Resources
        COMPONENT App
    )
else()
    message(STATUS "Nothing to bundle...")
endif()

if(MINGW)
    #wintun
    install(FILES
        ${CMAKE_BINARY_DIR}/bin/wintun.dll
        DESTINATION .
        COMPONENT App
    )
endif()

install(CODE "
    include(BundleUtilities)
    if(APPLE)
        set(BU_CHMOD_BUNDLE_ITEMS on)
    endif()
    fixup_bundle(\"${APPS}\" \"${additionalLib}\" \"${libSearchDirs}\")
    "
)















# Файлы переводов: .qm кладём рядом с программой (macOS — в Resources),
# исходники .ts — туда же, чтобы их можно было править вручную.
file(GLOB TRANSLATION_QM "${CMAKE_CURRENT_SOURCE_DIR}/translations/*.qm")
if(TRANSLATION_QM)
    if(APPLE)
        set_target_properties(${PROJECT_NAME} PROPERTIES
            MACOSX_PACKAGE_LOCATION "Resources")
        foreach(qm ${TRANSLATION_QM})
            get_filename_component(qm_name ${qm} NAME)
            add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E make_directory
                    "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/translations"
                COMMAND ${CMAKE_COMMAND} -E copy_if_different ${qm}
                    "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/translations/${qm_name}")
            add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${CMAKE_CURRENT_SOURCE_DIR}/translations/${qm_name}"
                    "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/translations/${qm_name}")
        endforeach()
    else()
        foreach(qm ${TRANSLATION_QM})
            get_filename_component(qm_name ${qm} NAME)
            add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:${PROJECT_NAME}>/translations"
                COMMAND ${CMAKE_COMMAND} -E copy_if_different ${qm}
                    "$<TARGET_FILE_DIR:${PROJECT_NAME}>/translations/${qm_name}")
        endforeach()
    endif()
endif()
file(GLOB TRANSLATION_TS "${CMAKE_CURRENT_SOURCE_DIR}/translations/*.ts")
if(TRANSLATION_TS)
    foreach(ts ${TRANSLATION_TS})
        get_filename_component(ts_name ${ts} NAME)
        if(APPLE)
            add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different ${ts}
                    "$<TARGET_BUNDLE_CONTENT_DIR:${PROJECT_NAME}>/Resources/translations/${ts_name}")
        else()
            add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different ${ts}
                    "$<TARGET_FILE_DIR:${PROJECT_NAME}>/translations/${ts_name}")
        endif()
    endforeach()
endif()
