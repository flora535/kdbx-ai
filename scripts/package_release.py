#!/usr/bin/env python3
"""Build a deterministic kdbx-ai release artifact (standard library only).

Layout inside ``kdbx-ai-VERSION-PLATFORM.tar.gz``::

    kdbx-ai-VERSION-PLATFORM/
        kda                            (Rust CLI and interactive installer)
        README.md
        release.json
        *.whl                          (Linux broker backend)
        requirements-linux.txt          (Linux, when release/requirements-linux.txt exists)
        libexec/kdbx-ai-vault           (Linux ELF or signed macOS arm64 Mach-O)
"""

import argparse
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
from pathlib import Path

MACOS = "macos-arm64"
LINUX = "linux-x86_64-ubuntu24.04"
PLATFORMS = (MACOS, LINUX)
VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
REQUIREMENTS = Path(__file__).resolve().parent.parent / "release" / "requirements-linux.txt"
DEFAULT_REQUIREMENTS = object()
CORE_VERSION = (Path(__file__).resolve().parent.parent / "keepassxc/core-version.txt").read_text().strip()


class PackageError(Exception):
    """A release input or layout is not safe to package."""


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def platform_from(system, machine, os_release=""):
    """Map an OS identity to the two supported release platforms."""
    if system == "Darwin" and machine == "arm64":
        return MACOS
    if system == "Linux" and machine == "x86_64":
        values = {}
        for line in os_release.splitlines():
            key, separator, value = line.partition("=")
            if separator:
                values[key.strip()] = value.strip().strip('"')
        if values.get("ID") == "ubuntu" and values.get("VERSION_ID") == "24.04":
            return LINUX
    raise PackageError("unsupported_platform")


def detect_platform():
    try:
        os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        os_release = ""
    return platform_from(platform.system(), platform.machine(), os_release)


def safe_relative(relative):
    """Reject absolute, empty, dot and backslash path components."""
    if not relative or relative.startswith("/") or "\\" in relative:
        raise PackageError("unsafe_path")
    if any(part in ("", ".", "..") for part in relative.split("/")):
        raise PackageError("unsafe_path")
    if any(ord(character) < 32 for character in relative):
        raise PackageError("unsafe_path")
    return relative


def regular(path, reason):
    if path is None:
        raise PackageError(f"{reason}_missing")
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        raise PackageError(f"{reason}_missing") from None
    if stat.S_ISLNK(info.st_mode):
        raise PackageError(f"{reason}_symlink")
    if not stat.S_ISREG(info.st_mode):
        raise PackageError(f"{reason}_not_file")
    return info


def add_file(top, relative, source, mode):
    safe_relative(relative)
    destination = top / relative
    if destination.exists():
        raise PackageError("duplicate_path")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    os.chmod(destination, mode)


def write_file(top, relative, data, mode):
    safe_relative(relative)
    destination = top / relative
    if destination.exists():
        raise PackageError("duplicate_path")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    os.chmod(destination, mode)


def readme(version, platform_name, commit, artifact_name):
    instructions = ("""Run from this extracted directory in Terminal:

```sh
./kda install
```

The terminal installer verifies the package, installs the runtime, then lets you
choose an existing KDBX path or create `~/Library/Application Support/KDBX AI/vault.kdbx`.
Run `kda` to resume a paused vault setup.
The native process verifies the existing master password or asks twice for a new
master password. Passwords stay outside Python, command arguments and logs.
Chrome extension resources and the native host are prepared; load or reload the
extension through Chrome. Keychain may require a system authorization confirmation.
""" if platform_name == MACOS else """Install as root:

```sh
sudo ./kda install
```
""")
    return f"""# kdbx-ai {version}

Platform: `{platform_name}`
Commit: `{commit}`

Artifact: `{artifact_name}`

{instructions}

The native runtime remains root-owned and cannot be altered by the agent account.

`kda install` flags: `--prefix DIR`, `--bin-dir DIR`. Defaults are
`/Library/Application Support/KDBX AI/runtime` and `/usr/local/bin` on macOS,
and `/opt/kdbx-ai` and `/usr/local/bin` on Linux.

The installer verifies every file digest and the platform before changing
anything, installs into an immutable `releases/VERSION/`, verifies the
installed `kdbx-ai --version`, then atomically switches `current`.  The old
`current` target is kept in `previous` for rollback.

When run as root, `kda install` installs the runtime. Chrome extension loading
and Linux service configuration are performed separately.
"""


def write_tar(top, target):
    temporary = target.with_name(f".{target.name}.tmp")
    try:
        with open(temporary, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    paths = [top] + sorted(top.rglob("*"), key=lambda item: item.relative_to(top).as_posix())
                    for path in paths:
                        relative = "" if path == top else path.relative_to(top).as_posix()
                        info = tarfile.TarInfo(top.name if not relative else f"{top.name}/{relative}")
                        info.mtime = 0
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        if path.is_dir():
                            info.type = tarfile.DIRTYPE
                            info.mode = 0o755
                            archive.addfile(info)
                        else:
                            source = path.stat()
                            info.type = tarfile.REGTYPE
                            info.mode = stat.S_IMODE(source.st_mode)
                            info.size = source.st_size
                            with open(path, "rb") as stream:
                                archive.addfile(info, stream)
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def build_artifact(wheel, child, output, version, commit, platform_name,
                   requirements=DEFAULT_REQUIREMENTS, cli=None, native_version=CORE_VERSION):
    """Build the artifact and return ``(path, sha256)``."""
    if requirements is DEFAULT_REQUIREMENTS:
        requirements = REQUIREMENTS
    if not VERSION.fullmatch(version):
        raise PackageError("invalid_version")
    if not VERSION.fullmatch(native_version):
        raise PackageError("invalid_native_version")
    if not COMMIT.fullmatch(commit):
        raise PackageError("invalid_commit")
    if platform_name not in PLATFORMS:
        raise PackageError("unsupported_platform")

    cli = Path(cli) if cli is not None else Path(__file__).resolve().parent.parent / "target/release/kda"
    cli_info = regular(cli, "cli")
    if not cli_info.st_mode & 0o111:
        raise PackageError("cli_not_executable")
    wheel = Path(wheel) if wheel is not None else None
    child = Path(child)
    output = Path(output)
    if platform_name == LINUX:
        regular(wheel, "wheel")
        if wheel.suffix != ".whl" or not wheel.name.startswith("kdbx_ai-"):
            raise PackageError("invalid_wheel")
        if f"-{version}-" not in wheel.name:
            raise PackageError("wheel_version_mismatch")
    child_info = regular(child, "child")
    if not child_info.st_mode & 0o111:
        raise PackageError("child_not_executable")

    if platform_name == MACOS:
        with child.open("rb") as handle:
            header = handle.read(16)
        # Thin little-endian Mach-O, CPU_TYPE_ARM64, MH_EXECUTE.
        if len(header) != 16 or struct.unpack("<II4xI", header) != (0xFEEDFACF, 0x0100000C, 2):
            raise PackageError("invalid_macos_executable")

    requirements_path = None
    if platform_name == LINUX and requirements is not None:
        candidate = Path(requirements)
        try:
            candidate.lstat()
        except FileNotFoundError:
            candidate = None
        if candidate is not None:
            regular(candidate, "requirements")
            requirements_path = candidate

    try:
        output.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise PackageError("unsafe_output") from None
    if output.is_symlink() or not output.is_dir():
        raise PackageError("unsafe_output")
    name = f"kdbx-ai-{version}-{platform_name}"
    artifact = output / f"{name}.tar.gz"
    staging = Path(tempfile.mkdtemp(prefix=".package-", dir=output))
    try:
        top = staging / name
        top.mkdir(mode=0o755)
        add_file(top, "kda", cli, 0o755)
        if platform_name == LINUX:
            add_file(top, wheel.name, wheel, 0o644)
        add_file(top, "libexec/kdbx-ai-vault", child, 0o755)
        if requirements_path is not None:
            add_file(top, "requirements-linux.txt", requirements_path, 0o644)
        if platform_name == LINUX:
            for name in ("kdbx-ai.service", "kdbx-ai.socket", "config.example.json"):
                source = Path(__file__).resolve().parent.parent / "deploy" / name
                add_file(top, f"deploy/{name}", source, 0o644)
        write_file(top, "README.md", readme(version, platform_name, commit, artifact.name).encode("utf-8"), 0o644)

        files = {}
        for path in sorted(top.rglob("*")):
            if path.is_file():
                files[path.relative_to(top).as_posix()] = sha256(path)
        manifest = {"version": version, "native_version": native_version,
                    "platform": platform_name, "commit": commit, "files": files}
        write_file(top, "release.json",
                   (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o644)

        write_tar(top, artifact)
        digest = sha256(artifact)
        checksum = output / f"{artifact.name}.sha256"
        temporary = checksum.with_name(f".{checksum.name}.tmp")
        temporary.write_text(f"{digest}  {artifact.name}\n", encoding="utf-8")
        os.replace(temporary, checksum)
        return artifact, digest
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def parser():
    command = argparse.ArgumentParser(prog="package_release.py")
    command.add_argument("--wheel", type=Path, help="Linux broker backend wheel")
    command.add_argument("--cli", type=Path, required=True, help="native Rust kda executable")
    command.add_argument("--child", required=True, type=Path,
                         help="Linux ELF or signed macOS arm64 Mach-O")
    command.add_argument("--output", required=True, type=Path)
    command.add_argument("--version", required=True)
    command.add_argument("--native-version", default=CORE_VERSION)
    command.add_argument("--commit", required=True)
    return command


def main(argv=None):
    arguments = parser().parse_args(argv)
    try:
        platform_name = detect_platform()
        artifact, digest = build_artifact(
            arguments.wheel, arguments.child, arguments.output, arguments.version,
            arguments.commit, platform_name, requirements=REQUIREMENTS, cli=arguments.cli,
            native_version=arguments.native_version,
        )
    except PackageError as error:
        print(f"package_failed: {error}", file=sys.stderr)
        return 1
    print(f"{digest}  {artifact.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
