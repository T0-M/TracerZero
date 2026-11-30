# Debian package for the Cardputer Zero Store (arm64, Debian trixie).
#   cmake -S . -B build-deb -DCMAKE_BUILD_TYPE=Release -DTZ_BUILD_CLI=OFF -DTZ_BUILD_TESTS=OFF
#   cmake --build build-deb && (cd build-deb && cpack)
# Build on the target distro (or a matching container) so dpkg-shlibdeps
# picks the right library package names.
include(GNUInstallDirs)

set(TZ_SUMMARY "Visual traceroute: world map, latency colours, GeoIP and VirusTotal")
set(TZ_MAINTAINER "T0-M <T0-M@users.noreply.github.com>" CACHE STRING "Debian Maintainer field")
set(TZ_DEBIAN_REVISION "1" CACHE STRING "Debian revision")

configure_file(${PROJECT_SOURCE_DIR}/packaging/tracerzero.desktop.in
               ${CMAKE_BINARY_DIR}/packaging/tracerzero.desktop @ONLY)

# The launcher reads /usr/share/APPLaunch/applications/*.desktop; Icon is
# relative to /usr/share/APPLaunch (same layout as the official Template).
install(FILES ${CMAKE_BINARY_DIR}/packaging/tracerzero.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/APPLaunch/applications)
install(FILES ${PROJECT_SOURCE_DIR}/packaging/icons/tracerzero-100.png
        DESTINATION ${CMAKE_INSTALL_DATADIR}/APPLaunch/share/images RENAME tracerzero.png)
install(FILES ${PROJECT_SOURCE_DIR}/packaging/icons/tracerzero-100.png
        DESTINATION ${CMAKE_INSTALL_DATADIR}/APPLaunch/share/images RENAME tracerzero_100.png)
install(FILES ${PROJECT_SOURCE_DIR}/packaging/icons/tracerzero-80.png
        DESTINATION ${CMAKE_INSTALL_DATADIR}/APPLaunch/share/images RENAME tracerzero_80.png)

install(FILES ${PROJECT_SOURCE_DIR}/README.md ${PROJECT_SOURCE_DIR}/LICENSE
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/tracerzero)
install(FILES ${PROJECT_SOURCE_DIR}/src/app/assets/fonts/LICENSE
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/tracerzero RENAME LICENSE.Inter)

set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_PACKAGE_NAME "tracerzero")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_CONTACT "${TZ_MAINTAINER}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${TZ_SUMMARY}")
set(CPACK_PACKAGE_DESCRIPTION
    "TracerZero traces the route to a host without root (ICMP, UDP or TCP) and\n"
    "draws it on a world map with lines coloured by latency. Each hop shows its\n"
    "reverse DNS name, city, country and network owner. Optional VirusTotal checks\n"
    "(your own API key) put a red ring on flagged hops. Locations come from free\n"
    "online lookups or an optional offline GeoIP database.")
string(REPLACE ";" "" CPACK_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
set(CPACK_DEBIAN_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
set(CPACK_DEBIAN_PACKAGE_NAME "tracerzero")
set(CPACK_DEBIAN_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_DEBIAN_PACKAGE_RELEASE "${TZ_DEBIAN_REVISION}")
set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "arm64" CACHE STRING "")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${TZ_MAINTAINER}")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/T0-M/TracerZero")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)   # libcurl, libmaxminddb, libsqlite3 ... from the binary
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "ca-certificates")
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)
set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")  # tracerzero_0.1.0-1_arm64.deb
set(CPACK_STRIP_FILES ON)
set(CPACK_OUTPUT_FILE_PREFIX "${CMAKE_BINARY_DIR}/dist")
include(CPack)
