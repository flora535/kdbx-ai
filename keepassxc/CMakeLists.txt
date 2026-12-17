# kdbx-ai child executable: trimmed KeePassXC core.
#
# This is an independent subproject: it compiles only the upstream core,
# format, crypto, stream and key sources required by the private JSON
# protocol child.  It intentionally does not build the GUI, browser,
# CLI command registry, exporters, networking or KeeShare code.

cmake_minimum_required(VERSION 3.19)
project(kdbx-ai-child LANGUAGES C CXX)

option(KDBX_AI_TEST_UNLOCK "Build test-only synthetic unlock hooks and test tools" OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/upstream.json" lock)
string(JSON KEEPASSXC_VERSION GET "${lock}" version)
set(CMAKE_C_STANDARD 99)
if(KEEPASSXC_VERSION VERSION_LESS "2.8.0")
    set(qt Qt5)
    set(template_suffix cmake)
    set(CMAKE_CXX_STANDARD 17)
    find_package(Qt5 5.12 REQUIRED COMPONENTS Core Concurrent Gui Widgets)
else()
    set(qt Qt6)
    set(template_suffix in)
    set(CMAKE_CXX_STANDARD 20)
    set(KEEPASSXC_DIST_TYPE "Native")
    find_package(Qt6 6.2.4 REQUIRED COMPONENTS Core Concurrent Gui Widgets)
endif()
message(STATUS "Building KeePassXC ${KEEPASSXC_VERSION} with ${qt}")
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_AUTOMOC ON)

if(APPLE AND NOT KDBX_AI_TEST_UNLOCK)
    get_target_property(qt_core_type ${qt}::Core TYPE)
    if(NOT qt_core_type STREQUAL "STATIC_LIBRARY")
        message(FATAL_ERROR "The macOS release broker requires static Qt. Use keepassxc/build.sh.")
    endif()
endif()
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

# Botan (2.11+; 2.x is what KeePassXC expects by default)
find_path(BOTAN_INCLUDE_DIR NAMES botan/build.h
        HINTS "${BOTAN_ROOT}/include" "${BOTAN_ROOT}/include/botan-2"
        PATH_SUFFIXES botan-2)
find_library(BOTAN_LIBRARY NAMES botan-2 botan
        HINTS "${BOTAN_ROOT}/lib")
if(NOT BOTAN_INCLUDE_DIR OR NOT BOTAN_LIBRARY)
    message(FATAL_ERROR "Botan 2.x not found. Set BOTAN_ROOT or BOTAN_INCLUDE_DIR/BOTAN_LIBRARY.")
endif()
file(READ "${BOTAN_INCLUDE_DIR}/botan/build.h" _botan_build_h)
string(REGEX MATCH "BOTAN_VERSION_MAJOR ([0-9]+)" _ "${_botan_build_h}")
set(_botan_major "${CMAKE_MATCH_1}")
if(NOT _botan_major STREQUAL "2")
    message(FATAL_ERROR "This child is built for Botan 2.x (found major ${_botan_major}).")
endif()

# libargon2
find_path(ARGON2_INCLUDE_DIR NAMES argon2.h
        HINTS "${ARGON2_ROOT}/include" "${ARGON2_ROOT}")
find_library(ARGON2_LIBRARY NAMES argon2
        HINTS "${ARGON2_ROOT}/lib" "${ARGON2_ROOT}")
if(NOT ARGON2_INCLUDE_DIR OR NOT ARGON2_LIBRARY)
    message(FATAL_ERROR "libargon2 not found. Set ARGON2_ROOT or ARGON2_INCLUDE_DIR/ARGON2_LIBRARY.")
endif()

set(KEEPASSXC_BUILD_TYPE "Release")
set(KEEPASSXC_BUILD_TYPE_RELEASE TRUE)
set(PLUGIN_INSTALL_DIR "lib/keepassxc")
set(DATA_INSTALL_DIR "share/keepassxc")
set(GIT_HEAD "${KEEPASSXC_VERSION}")
configure_file("${KEEPASSXC_SRC}/config-keepassx.h.${template_suffix}"
        "${CMAKE_CURRENT_BINARY_DIR}/config-keepassx.h" @ONLY)
configure_file("${KEEPASSXC_SRC}/git-info.h.${template_suffix}"
        "${CMAKE_CURRENT_BINARY_DIR}/git-info.h" @ONLY)

set(KDBX_AI_UPSTREAM_SOURCES
        core/Alloc.cpp
        core/AutoTypeAssociations.cpp
        core/Base32.cpp
        core/Clock.cpp
        core/Config.cpp
        core/CustomData.cpp
        core/Database.cpp
        core/Entry.cpp
        core/EntryAttachments.cpp
        core/EntryAttributes.cpp
        core/FileWatcher.cpp
        core/Group.cpp
        core/Metadata.cpp
        core/ModifiableObject.cpp
        core/PasswordGenerator.cpp
        core/PasswordHealth.cpp
        core/TimeDelta.cpp
        core/TimeInfo.cpp
        core/Tools.cpp
        core/Totp.cpp
        crypto/Crypto.cpp
        crypto/CryptoHash.cpp
        crypto/Random.cpp
        crypto/SymmetricCipher.cpp
        crypto/kdf/AesKdf.cpp
        crypto/kdf/Argon2Kdf.cpp
        crypto/kdf/Kdf.cpp
        format/Kdbx3Reader.cpp
        format/Kdbx3Writer.cpp
        format/Kdbx4Reader.cpp
        format/Kdbx4Writer.cpp
        format/KdbxReader.cpp
        format/KdbxWriter.cpp
        format/KdbxXmlReader.cpp
        format/KdbxXmlWriter.cpp
        format/KeePass2.cpp
        format/KeePass2RandomStream.cpp
        format/KeePass2Reader.cpp
        format/KeePass2Writer.cpp
        keys/ChallengeResponseKey.cpp
        keys/CompositeKey.cpp
        keys/FileKey.cpp
        keys/PasswordKey.cpp
        keys/drivers/YubiKey.h
        streams/HashedBlockStream.cpp
        streams/HashingStream.cpp
        streams/HmacBlockStream.cpp
        streams/LayeredStream.cpp
        streams/StoreDataStream.cpp
        streams/SymmetricCipherStream.cpp
        streams/qtiocompressor.cpp
        thirdparty/zxcvbn/zxcvbn.c)

if(qt STREQUAL "Qt6")
    list(APPEND KDBX_AI_UPSTREAM_SOURCES core/EntryPlaceholders.cpp)
    set(hardware_stub NoHardwareKeys.cpp)
else()
    list(APPEND KDBX_AI_UPSTREAM_SOURCES keys/drivers/YubiKeyStub.cpp)
endif()
list(TRANSFORM KDBX_AI_UPSTREAM_SOURCES PREPEND "${KEEPASSXC_SRC}/")

add_library(kdbx_ai_core STATIC ${KDBX_AI_UPSTREAM_SOURCES} ${hardware_stub})

include(Wordlist.cmake)

target_include_directories(kdbx_ai_core PUBLIC
        "${KEEPASSXC_SRC}"
        "${CMAKE_CURRENT_BINARY_DIR}"
        "${KEEPASSXC_SRC}/thirdparty/zxcvbn"
        "${BOTAN_INCLUDE_DIR}"
        "${ARGON2_INCLUDE_DIR}"
        ${${qt}Gui_INCLUDE_DIRS}
        ${${qt}Widgets_INCLUDE_DIRS})

target_compile_definitions(kdbx_ai_core PUBLIC
        KEEPASSX_BUILDING_CORE
        QT_NO_CAST_TO_ASCII
        QT_STRICT_ITERATORS
        QT_NO_DEBUG_OUTPUT)

target_compile_options(kdbx_ai_core PRIVATE
        -Wall -Wextra -Wno-long-long -Wno-deprecated-declarations)

target_link_libraries(kdbx_ai_core PUBLIC
        ${qt}::Core
        ${qt}::Concurrent
        ${qt}::Gui
        "${BOTAN_LIBRARY}"
        "${ARGON2_LIBRARY}"
        ZLIB::ZLIB
        Threads::Threads)

if(APPLE)
    target_link_libraries(kdbx_ai_core PUBLIC
            "-framework CoreFoundation"
            "-framework Security")
endif()

add_executable(kdbx-ai-child
        main.cpp
        ChildSession.cpp VaultManagement.cpp
        VaultCollection.cpp
        ChildSession.h
        PasswordChange.cpp
        PasswordChange.h
        UnlockFd.cpp
        UnlockFd.h)
target_link_libraries(kdbx-ai-child PRIVATE kdbx_ai_core)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/core-version.txt" KDBX_AI_CORE_VERSION LIMIT_COUNT 1)
target_compile_definitions(kdbx-ai-child PRIVATE KDBX_AI_VERSION="${KDBX_AI_CORE_VERSION}")

if(APPLE AND NOT KDBX_AI_TEST_UNLOCK)
    enable_language(OBJCXX)
    set_target_properties(kdbx-ai-child PROPERTIES OBJCXX_STANDARD ${CMAKE_CXX_STANDARD})
    target_sources(kdbx-ai-child PRIVATE MacKeychain.cpp MacGrantStore.cpp MacKeychain.h MacBroker.cpp MacBroker.h MacVaultEvents.mm)
    target_compile_definitions(kdbx-ai-child PRIVATE KDA_MAC_VAULT_EVENTS)
    target_link_libraries(kdbx-ai-child PRIVATE "-framework AppKit")
endif()

if(KDBX_AI_TEST_UNLOCK)
    add_executable(kdbx-ai-vault-collection-test tests/vault_collection.cpp VaultCollection.cpp ChildSession.cpp VaultManagement.cpp UnlockFd.cpp)
    target_include_directories(kdbx-ai-vault-collection-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(kdbx-ai-vault-collection-test PRIVATE kdbx_ai_core)
    add_executable(kdbx-ai-password-test tests/password_test.cpp PasswordChange.cpp)
    target_include_directories(kdbx-ai-password-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(kdbx-ai-password-test PRIVATE kdbx_ai_core)
    # A disposable file still shares securityd with the host login session.
    if(APPLE AND "$ENV{GITHUB_ACTIONS}" STREQUAL "true"
             AND "$ENV{RUNNER_ENVIRONMENT}" STREQUAL "github-hosted")
        add_executable(kdbx-ai-keychain-test tests/keychain_test.cpp MacKeychain.cpp MacGrantStore.cpp MacBroker.cpp
                ChildSession.cpp VaultManagement.cpp VaultCollection.cpp UnlockFd.cpp PasswordChange.cpp)
        target_include_directories(kdbx-ai-keychain-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(kdbx-ai-keychain-test PRIVATE kdbx_ai_core)
    endif()
    if(APPLE)
        add_executable(kdbx-ai-mac-broker-test tests/mac_broker.cpp ChildSession.cpp VaultManagement.cpp VaultCollection.cpp UnlockFd.cpp MacBroker.cpp)
        target_include_directories(kdbx-ai-mac-broker-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(kdbx-ai-mac-broker-test PRIVATE kdbx_ai_core)
    endif()
    # Test-only unlock hooks: never compiled or linked into a release child.
    target_sources(kdbx-ai-child PRIVATE TestUnlockHook.cpp TestUnlockHook.h
        MasterPasswordDialog.cpp MasterPasswordDialog.h SecureEventInput.cpp SecureEventInput.h)
    target_link_libraries(kdbx-ai-child PRIVATE ${qt}::Widgets)
    if(APPLE)
        target_link_libraries(kdbx-ai-child PRIVATE "-framework Carbon")
    endif()
    target_compile_definitions(kdbx-ai-child PRIVATE KDBX_AI_ENABLE_TEST_UNLOCK)

    add_executable(kdbx-ai-make-fixture tests/make_fixture.cpp)
    target_link_libraries(kdbx-ai-make-fixture PRIVATE kdbx_ai_core)

    add_executable(kdbx-ai-dialog-test
            tests/dialog_test.cpp
            MasterPasswordDialog.cpp
            MasterPasswordDialog.h
            SecureEventInput.cpp
            SecureEventInput.h)
    target_compile_definitions(kdbx-ai-dialog-test PRIVATE KDBX_AI_ENABLE_TEST_UNLOCK)
    target_include_directories(kdbx-ai-dialog-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(kdbx-ai-dialog-test PRIVATE ${qt}::Widgets)
    if(APPLE)
        target_link_libraries(kdbx-ai-dialog-test PRIVATE "-framework Carbon")
    endif()

    add_executable(kdbx-ai-secure-input-test
            tests/secure_input_test.cpp
            SecureEventInput.cpp
            SecureEventInput.h)
    target_link_libraries(kdbx-ai-secure-input-test PRIVATE ${qt}::Core)
    target_include_directories(kdbx-ai-secure-input-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    if(APPLE)
        target_link_libraries(kdbx-ai-secure-input-test PRIVATE "-framework Carbon")
    endif()
endif()

install(TARGETS kdbx-ai-child RUNTIME DESTINATION bin)
