"""Download a GitHub Release or install a transferred release archive."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import subprocess
import sys
import tarfile
import tempfile

from .protocol import Failure


REPOSITORY = "flora535/kdbx-ai"
VERSION = re.compile(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")


def release_platform():
    if sys.platform == "darwin" and platform.machine() == "arm64":
        return "macos-arm64"
    if sys.platform == "linux" and platform.machine() == "x86_64":
        data = platform.freedesktop_os_release()
        if data.get("ID") == "ubuntu" and data.get("VERSION_ID") == "24.04":
            return "linux-x86_64-ubuntu24.04"
    raise Failure("unsupported_platform")


def checked_archive(archive, destination, *, expected_platform=None):
    archive = archive.resolve(strict=True)
    checksum = archive.with_name(archive.name + ".sha256").read_text().split()
    if (len(checksum) != 2 or checksum[1].lstrip("*") != archive.name
            or not re.fullmatch(r"[0-9a-f]{64}", checksum[0])):
        raise Failure("invalid_checksum")
    with archive.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != checksum[0]:
            raise Failure("checksum_mismatch")
    members = []
    names = set()
    roots = set()
    total = 0
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            name = PurePosixPath(member.name)
            if (name.is_absolute() or ".." in name.parts or "\\" in member.name
                    or not name.parts or name.as_posix() != member.name.rstrip("/")
                    or member.name in names or not (member.isfile() or member.isdir())
                    or member.mode & 0o7022):
                raise Failure("unsafe_archive")
            total += member.size
            if total > 1024 ** 3 or len(members) >= 10000:
                raise Failure("archive_too_large")
            names.add(member.name)
            roots.add(name.parts[0])
            members.append(member)
        if len(roots) != 1:
            raise Failure("invalid_archive")
        root, = roots
        bundle.extractall(destination, members=members, filter="data")
    release = destination / root
    manifest = json.loads((release / "release.json").read_text())
    if manifest.get("platform") != (expected_platform or release_platform()):
        raise Failure("platform_mismatch")
    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION.fullmatch(version) or version.startswith("v"):
        raise Failure("invalid_manifest")
    expected = f"kdbx-ai-{version}-{manifest['platform']}"
    if root != expected or archive.name != expected + ".tar.gz":
        raise Failure("invalid_archive")
    return release


def download(tag, destination):
    environment = os.environ.copy()
    command = ["gh", "release", "view"]
    if tag:
        if not VERSION.fullmatch(tag):
            raise Failure("invalid_version")
        command.append("v" + tag.removeprefix("v"))
    result = subprocess.run([*command, "--repo", REPOSITORY, "--json", "tagName"],
                            check=True, capture_output=True, env=environment)
    actual = json.loads(result.stdout)["tagName"]
    if not isinstance(actual, str) or not VERSION.fullmatch(actual):
        raise Failure("invalid_version")
    name = f"kdbx-ai-{actual.removeprefix('v')}-{release_platform()}.tar.gz"
    destination.mkdir(parents=True, exist_ok=True)
    if any((destination / asset).exists() for asset in (name, name + ".sha256")):
        raise Failure("download_already_exists")
    subprocess.run(["gh", "release", "download", actual, "--repo", REPOSITORY, "--dir", str(destination),
                    "--pattern", name, "--pattern", name + ".sha256"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment)
    return destination / name


def add_command(commands):
    parser = commands.add_parser("update", help="Install a release from GitHub or a local archive")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--archive", type=Path, help="Install an archive already transferred to this host")
    source.add_argument("--release", help="Install a specific version, for example v0.3.0")
    parser.add_argument("--download-only", type=Path, metavar="DIRECTORY")


def run(args):
    try:
        with tempfile.TemporaryDirectory(prefix="kdbx-ai-update-") as temporary:
            work = Path(temporary)
            archive = args.archive or download(args.release, args.download_only or work / "download")
            release = checked_archive(archive, work / "extract")
            if args.download_only:
                print(json.dumps({"ok": True, "status": "downloaded", "archive": str(archive.resolve())}))
                return 0
            command = [sys.executable, "-I", str(release / "install.py")]
            if os.geteuid() != 0:
                command = ["/usr/bin/sudo", "--", *command]
            return subprocess.run(command, check=False).returncode
    except Failure as error:
        code = error.code
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError):
        code = "update_failed"
    print(json.dumps({"ok": False, "error": code}))
    return 1
