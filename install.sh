#!/bin/bash
# Fetch the published runtime, then hand installation to its Rust entrypoint.
set +x
set -euo pipefail
umask 077

KDA_REPOSITORY=flora535/kdbx-ai
KDA_WORK=

fail() { printf 'KDBX AI: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [[ -n "$KDA_WORK" ]]; then
        rm -rf -- "$KDA_WORK"
    fi
}

download() {
    curl -q --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --connect-timeout 10 \
        --max-time 180 --retry 2 --max-filesize 104857600 \
        --output "$2" "$1"
}

json_value() {
    if [[ "$platform" == macos-arm64 ]]; then
        /usr/bin/plutil -extract "$2" raw -o - "$1" 2>/dev/null
    else
        python3.12 -c '
import json, sys
try:
    value = json.load(open(sys.argv[1]))
    for key in sys.argv[2].split("."):
        value = value[int(key)] if isinstance(value, list) else value[key]
    print(str(value).lower() if isinstance(value, bool) else value)
except (KeyError, IndexError, ValueError, TypeError):
    sys.exit(1)
' "$1" "$2"
    fi
}

main() {
    [[ $# -eq 0 ]] || fail 'Set KDA_VERSION to select a version; no arguments are required.'
    [[ $EUID -ne 0 ]] || fail 'Run without sudo; the installer requests administrator access when needed.'
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64)
            platform=macos-arm64
            local macos_version
            macos_version=$(sw_vers -productVersion)
            [[ ${macos_version%%.*} -ge 13 ]] || fail 'macOS 13 or newer is required.'
            ;;
        Linux-x86_64)
            platform=linux-x86_64-ubuntu24.04
            ( . /etc/os-release; [[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] ) ||
                fail 'The Linux package requires Ubuntu 24.04 x86_64.'
            command -v python3.12 >/dev/null || fail 'Python 3.12 is required on Ubuntu.'
            ;;
        *) fail 'Supported platforms: Apple Silicon macOS 13+, Ubuntu 24.04 x86_64.' ;;
    esac
    command -v curl >/dev/null || fail 'curl is required.'
    [[ -t 1 ]] || fail 'Run this command in an interactive terminal.'
    # macOS kqueue cannot poll the /dev/tty alias; reopen the concrete terminal.
    local terminal_path
    exec 3>&1
    terminal_path=$(/usr/bin/tty <&3) || fail 'A terminal is required to continue installation.'
    [[ "$terminal_path" == /dev/* ]] || fail 'Cannot find the current terminal.'
    { exec 3<>"$terminal_path"; } 2>/dev/null || fail 'Cannot open the current terminal.'

    KDA_WORK=$(mktemp -d "${TMPDIR:-/tmp}/kda-install.XXXXXX")
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    local tag="${KDA_VERSION:-}"
    if [[ -z "$tag" ]]; then
        download "https://api.github.com/repos/$KDA_REPOSITORY/releases/latest" "$KDA_WORK/latest.json" ||
            fail 'Cannot find the latest release. Check your connection or set KDA_VERSION.'
        [[ $(json_value "$KDA_WORK/latest.json" draft) == false && $(json_value "$KDA_WORK/latest.json" prerelease) == false ]] ||
            fail 'Invalid stable release metadata.'
        tag=$(json_value "$KDA_WORK/latest.json" tag_name) || fail 'Invalid release metadata.'
    elif [[ "$tag" != v* ]]; then
        tag="v$tag"
    fi
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid release version.'

    local root="kdbx-ai-${tag#v}-$platform" archive checksum base
    archive="$root.tar.gz"
    checksum="$archive.sha256"
    base="https://github.com/$KDA_REPOSITORY/releases/download/$tag"
    printf 'Downloading KDBX AI %s…\n' "$tag"
    download "$base/$archive" "$KDA_WORK/$archive" || fail 'Package download failed. Run the install command again to retry.'
    download "$base/$checksum" "$KDA_WORK/$checksum" || fail 'Checksum download failed. Run the install command again to retry.'

    printf 'Verifying download…\n'
    local expected filename extra actual member
    read -r expected filename extra < "$KDA_WORK/$checksum" || fail 'Invalid checksum file.'
    [[ "$expected" =~ ^[0-9a-f]{64}$ && "$filename" == "$archive" && -z "$extra" ]] || fail 'Invalid checksum file.'
    if [[ "$platform" == macos-arm64 ]]; then
        actual=$(shasum -a 256 "$KDA_WORK/$archive")
    else
        actual=$(sha256sum "$KDA_WORK/$archive")
    fi
    [[ ${actual%% *} == "$expected" ]] || fail 'Download verification failed; nothing was installed.'
    tar -tzf "$KDA_WORK/$archive" > "$KDA_WORK/members" || fail 'Invalid package archive.'
    while IFS= read -r member; do
        [[ "$member" == "$root/"* && "$member" != *'/../'* && "$member" != *'/./'* && "$member" != */.. && "$member" != */. ]] || fail 'Unsafe package archive.'
    done < "$KDA_WORK/members"
    # bsdtar prints hardlinks with a regular-file mode followed by "link to".
    LC_ALL=C tar -tvzf "$KDA_WORK/$archive" |
        awk '(substr($0,1,1)!="-" && substr($0,1,1)!="d") || / link to / {exit 1}' ||
        fail 'Unsafe package archive.'
    mkdir "$KDA_WORK/package"
    # Keep archive modes inside our private directory, including executable 0755.
    tar -xpzf "$KDA_WORK/$archive" -C "$KDA_WORK/package"
    local cli="$KDA_WORK/package/$root/kda"
    [[ -f "$cli" && -x "$cli" ]] || fail 'The package is missing its installer.'
    "$cli" verify "$KDA_WORK/package/$root" >/dev/null
    printf 'Starting installer…\n'
    if [[ "$platform" == macos-arm64 ]]; then
        "$cli" install <&3
    else
        sudo -- "$cli" install <&3
    fi
}

# Dispatch only after the complete script has arrived through the pipe.
[[ -n "${BASH_SOURCE[0]:-}" && "${BASH_SOURCE[0]}" != "$0" ]] || main "$@"
