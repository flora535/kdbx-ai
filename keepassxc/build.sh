#!/bin/bash
set -euo pipefail

project="$(cd "$(dirname "$0")/.." && pwd)"
build="$project/build"
sources="$build/sources"
platform="$(uname -s)"
lock="$project/keepassxc/upstream.json"
read_lock() {
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$lock" "$1"
}
version=$(read_lock version)
digest=$(read_lock sha256)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$digest" =~ ^[a-f0-9]{64}$ ]]
# Match the Qt boundary in CMakeLists.txt without capping future KeePassXC versions.
if [[ "$version" =~ ^([01]\.|2\.[0-7]\.) ]]; then
    qt_major=5
    qt="${QT5_PREFIX:-}"
else
    qt_major=6
    qt="${QT6_PREFIX:-}"
fi
jobs="${KDBX_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN || printf 2)}"
target="$build/keepassxc"
test_unlock=OFF
if [[ "${1:-}" == "--test" ]]; then
    target="$build/keepassxc-test"
    test_unlock=ON
elif [[ $# != 0 ]]; then
    printf 'Usage: %s [--test]\n' "$0" >&2
    exit 2
fi
mkdir -p "$sources"
native_target=""
if [[ "$platform" == Darwin && "$test_unlock" == OFF ]]; then
    native_target="13.0"
    export MACOSX_DEPLOYMENT_TARGET="$native_target"
fi

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    fi
}

fetch() {
    local url="$1" archive="$2" expected="$3"
    if [[ ! -f "$archive" ]]; then
        curl --fail --location --silent --show-error "$url" --output "$archive.part"
        mv "$archive.part" "$archive"
    fi
    if [[ "$(sha256 "$archive")" != "$expected" ]]; then
        printf 'Source archive checksum mismatch: %s\n' "$archive" >&2
        return 1
    fi
}

if [[ "$platform" == Darwin && -z "$qt" && "$qt_major" == 6 ]]; then
    qt_source="$sources/qtbase-everywhere-src-6.11.3"
    qt_archive="$qt_source.tar.xz"
    qt_build="$build/qtbase-6.11.3-static"
    qt="$qt_build/install"
    if [[ ! -f "$qt/lib/libQt6Widgets.a" ]]; then
        fetch "https://download.qt.io/archive/qt/6.11/6.11.3/submodules/${qt_archive##*/}" \
            "$qt_archive" 46de0710b594945a5d446ae44354daa386141c6903c53781b2ca547bc62f8f8f
        if [[ ! -f "$qt_source/configure" ]]; then tar -xf "$qt_archive" -C "$sources"; fi
        mkdir -p "$qt_build"
        (
            cd "$qt_build"
            "$qt_source/configure" -prefix "$qt" -opensource -confirm-license -static -release \
                -no-framework -nomake examples -nomake tests -no-opengl -no-dbus -no-openssl \
                -no-icu -no-feature-sql -no-feature-network -qt-pcre -qt-libpng -qt-libjpeg \
                -qt-freetype -qt-harfbuzz -- -DCMAKE_OSX_DEPLOYMENT_TARGET=13.0
            cmake --build . --parallel "$jobs"
            cmake --install .
        )
    fi
elif [[ "$platform" == Darwin && -z "$qt" && "$test_unlock" == ON ]]; then
    qt="$(brew --prefix qt@5)"
elif [[ "$platform" == Darwin && -z "$qt" ]]; then
    qt_source="$sources/qtbase-everywhere-src-5.15.19"
    qt_archive="$sources/qtbase-everywhere-opensource-src-5.15.19.tar.xz"
    qt_build="$build/qtbase-5.15.19-static"
    qt="$qt_build/install"
    if [[ ! -x "$qt/bin/qmake" || ! -d "$qt/mkspecs/macx-clang" || ! -f "$qt/lib/libQt5Widgets.a" ]]; then
        fetch "https://download.qt.io/archive/qt/5.15/5.15.19/submodules/${qt_archive##*/}" \
            "$qt_archive" 51e91c73abacab81e64efd01bf95794e79c0e605ad80947a024769f0dd620a32
        if [[ ! -f "$qt_source/configure" ]]; then
            tar -xf "$qt_archive" -C "$sources"
        fi
        mkdir -p "$qt_build"
        (
            cd "$qt_build"
            "$qt_source/configure" -prefix "$qt" -opensource -confirm-license -static -release \
                -no-framework -nomake examples -nomake tests -no-opengl -no-dbus -no-openssl \
                -no-icu -no-feature-sql -no-feature-network -no-feature-testlib \
                -no-feature-library -qt-pcre QMAKE_APPLE_DEVICE_ARCHS=arm64
            (cd src && ../bin/qmake "$qt_source/src/src.pro" -o Makefile)
            make -C src -j "$jobs" sub-concurrent sub-widgets
            make -C src -j "$jobs" sub-concurrent-install_subtargets sub-widgets-install_subtargets
            make install_mkspecs sub-qmake-qmake-aux-pro-install_subtargets
        )
    fi
fi

keepass="$sources/keepassxc-$version"
fetch "https://codeload.github.com/keepassxreboot/keepassxc/tar.gz/refs/tags/$version" \
    "$keepass.tar.gz" "$digest"
# Only compile freshly extracted sources from the verified archive.
mkdir -p "$target"
source_root=$(mktemp -d "$target/source.XXXXXX")
trap 'rm -rf "$source_root"' EXIT
tar -xf "$keepass.tar.gz" -C "$source_root"
keepass="$source_root/keepassxc-$version"
python3 - "$keepass/CMakeLists.txt" "$version" <<'PYTHON'
from pathlib import Path
import re, sys
metadata = Path(sys.argv[1]).read_text()
actual = ".".join(re.search(r'set\(KEEPASSXC_VERSION_' + part + r' "(\d+)"\)', metadata)[1]
                  for part in ("MAJOR", "MINOR", "PATCH"))
if actual != sys.argv[2]:
    raise SystemExit("Source version differs from upstream lock")
PYTHON

botan_prefix="${BOTAN_ROOT:-$build/botan${native_target:+-macos-$native_target}}"
if [[ -z "${BOTAN_ROOT:-}" && ! -f "$botan_prefix/lib/libbotan-2.a" ]]; then
    botan="$sources/Botan-2.19.5"
    fetch "https://botan.randombit.net/releases/Botan-2.19.5.tar.xz" \
        "$botan.tar.xz" dfeea0e0a6f26d6724c4af01da9a7b88487adb2d81ba7c72fcaf52db522c9ad4
    if [[ ! -f "$botan/configure.py" ]]; then
        tar -xf "$botan.tar.xz" -C "$sources"
    fi
    botan_build="$botan"
    if [[ -n "$native_target" ]]; then
        botan_build="$build/botan-macos-$native_target-build"
        mkdir -p "$botan_build"
    fi
    (
        cd "$botan_build"
        # Ubuntu's default PIE link needs position-independent static archives.
        # macOS does not require it and keeps the existing flags.
        if [[ "$platform" == "Linux" ]]; then
            python3 "$botan/configure.py" --prefix="$botan_prefix" --disable-shared-library \
                --without-documentation --build-targets=static --extra-cxxflags=-fPIC
        else
            python3 "$botan/configure.py" --prefix="$botan_prefix" --disable-shared-library \
                --without-documentation --build-targets=static
        fi
        make -j "$jobs" libs
        make install
    )
fi

argon_args=(-U ARGON2_INCLUDE_DIR -U ARGON2_LIBRARY)
if [[ -z "${ARGON2_ROOT:-}" ]]; then
    argon="$sources/phc-winner-argon2-20190702"
    fetch "https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/refs/tags/20190702" \
        "$argon.tar.gz" daf972a89577f8772602bf2eb38b6a3dd3d922bf5724d45e7f9589b5e830442c
    argon_archive="$argon.tar.gz"
    argon="${argon}${native_target:+-macos-$native_target}"
    if [[ "$platform" == "Linux" ]]; then
        argon="$argon-linux-x86_64"
    fi
    if [[ ! -f "$argon/include/argon2.h" ]]; then
        mkdir -p "$argon"
        tar -xf "$argon_archive" -C "$argon" --strip-components=1
    fi
    if [[ "$platform" == "Linux" ]]; then
        # Cached/distributed archives must not depend on the build host's CPU.
        CFLAGS="${CFLAGS:-} -fPIC" make -C "$argon" -j "$jobs" OPTTARGET=x86-64 libargon2.a
    else
        make -C "$argon" -j "$jobs" libargon2.a
    fi
    argon_args+=(-DARGON2_INCLUDE_DIR="$argon/include" -DARGON2_LIBRARY="$argon/libargon2.a")
fi

cmake_args=(-S "$project/keepassxc" -B "$target" -DKDBX_AI_TEST_UNLOCK="$test_unlock"
    -U BOTAN_INCLUDE_DIR -U BOTAN_LIBRARY -U 'Qt?*_DIR'
    -DKEEPASSXC_SRC="$keepass/src" -DBOTAN_ROOT="$botan_prefix"
    -DARGON2_ROOT="${ARGON2_ROOT:-}" -DCMAKE_PREFIX_PATH="$qt")
if [[ -n "$native_target" ]]; then
    cmake_args+=(-DCMAKE_OSX_DEPLOYMENT_TARGET="$native_target")
fi
cmake "${cmake_args[@]}" "${argon_args[@]}"
cmake --build "$target" --config Release --parallel "$jobs"
if [[ "$test_unlock" == OFF ]]; then
    cp "$target/kdbx-ai-child" "$build/kdbx-ai-vault"
    printf '%s\n' "$build/kdbx-ai-vault"
else
    printf '%s\n' "$target/kdbx-ai-child"
fi
