# Windows runtime assets are owned by NeoRoute. Do not fetch or install
# upstream vpnc-script-win.js in place of our routing/DNS helpers.
set(NEOROUTE_WINDOWS_RUNTIME_FILES
    "${PROJECT_SOURCE_DIR}/src/windows/vpnc-script.js"
    "${PROJECT_SOURCE_DIR}/src/windows/dnscache-routes.ps1"
    "${PROJECT_SOURCE_DIR}/src/windows/system-dns.ps1"
    "${PROJECT_SOURCE_DIR}/src/windows/ca-bundle.pem"
    "${PROJECT_SOURCE_DIR}/nsis/qt.conf"
)
foreach(_runtime_file IN LISTS NEOROUTE_WINDOWS_RUNTIME_FILES)
    if(NOT EXISTS "${_runtime_file}" OR IS_DIRECTORY "${_runtime_file}")
        message(FATAL_ERROR "Missing NeoRoute Windows runtime asset: ${_runtime_file}")
    endif()
endforeach()

install(FILES ${NEOROUTE_WINDOWS_RUNTIME_FILES}
    DESTINATION .
    COMPONENT App
)
