#!/usr/bin/env python3
"""Install a kdbx-ai release artifact (standard library only).

Run from the extracted artifact directory as root::

    python3.12 -I install.py [--prefix DIR] [--bin-dir DIR]

Nothing is changed until the platform and every manifest digest are verified.
A completed release is never overwritten; ``current`` is switched atomically
only after the installed ``kdbx-ai --version`` command succeeds.
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import venv
from pathlib import Path

MACOS = "macos-arm64"
LINUX = "linux-x86_64-ubuntu24.04"
PLATFORMS = (MACOS, LINUX)
VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")


class InstallError(Exception):
    """The artifact or installation target is not safe to use."""


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def platform_from(system, machine, os_release=""):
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
    raise InstallError("unsupported_platform")


def current_platform():
    try:
        os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        os_release = ""
    return platform_from(platform.system(), platform.machine(), os_release)


def defaults(platform_name):
    if platform_name == MACOS:
        return Path("/Library/Application Support/KDBX AI/runtime"), Path("/usr/local/bin")
    if platform_name == LINUX:
        return Path("/opt/kdbx-ai"), Path("/usr/local/bin")
    raise InstallError("unsupported_platform")


def safe_relative(relative):
    if not relative or relative.startswith("/") or "\\" in relative:
        raise InstallError("unsafe_path")
    if any(part in ("", ".", "..") for part in relative.split("/")):
        raise InstallError("unsafe_path")
    if any(ord(character) < 32 for character in relative):
        raise InstallError("unsafe_path")
    return relative


def load_manifest(directory):
    path = Path(directory) / "release.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise InstallError("missing_manifest") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise InstallError("unsafe_manifest")
    if info.st_mode & 0o022:
        raise InstallError("writable_release_asset")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise InstallError("invalid_manifest") from None
    if not isinstance(data, dict):
        raise InstallError("invalid_manifest")
    version = data.get("version")
    platform_name = data.get("platform")
    commit = data.get("commit")
    files = data.get("files")
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise InstallError("invalid_manifest")
    if platform_name not in PLATFORMS:
        raise InstallError("invalid_manifest")
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
        raise InstallError("invalid_manifest")
    if not isinstance(files, dict) or not files:
        raise InstallError("invalid_manifest")
    for relative, digest in files.items():
        if not isinstance(relative, str) or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise InstallError("invalid_manifest")
        safe_relative(relative)
        if relative == "release.json":
            raise InstallError("invalid_manifest")
    if sum(relative.endswith(".whl") for relative in files) != 1:
        raise InstallError("invalid_manifest")
    return data


def verify_artifact(artifact, manifest):
    """Verify the exact manifest allowlist before any mutation."""
    try:
        info = artifact.lstat()
    except FileNotFoundError:
        raise InstallError("missing_artifact") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InstallError("unsafe_artifact")
    if info.st_mode & 0o022:
        raise InstallError("writable_release_asset")

    listed = manifest["files"]
    seen = set()
    for directory, names, files in os.walk(artifact, followlinks=False):
        for name in sorted(names):
            path = Path(directory) / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise InstallError("unsafe_symlink")
            if not stat.S_ISDIR(info.st_mode):
                raise InstallError("unsafe_release_asset")
            if info.st_mode & 0o022:
                raise InstallError("writable_release_asset")
        for name in sorted(files):
            path = Path(directory) / name
            relative = path.relative_to(artifact).as_posix()
            if relative == "release.json":
                continue
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise InstallError("unsafe_symlink")
            if not stat.S_ISREG(info.st_mode):
                raise InstallError("unsafe_release_asset")
            if info.st_mode & 0o6000:
                raise InstallError("unsafe_release_asset")
            if info.st_mode & 0o022:
                raise InstallError("writable_release_asset")
            if relative not in listed:
                raise InstallError("unexpected_file")
            if sha256(path) != listed[relative]:
                raise InstallError("digest_mismatch")
            seen.add(relative)
    if seen != set(listed):
        raise InstallError("missing_file")
    return {relative: artifact / relative for relative in listed}


def verify_release_files(release, manifest):
    for relative, digest in manifest["files"].items():
        path = release / relative
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise InstallError("release_corrupt") from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise InstallError("release_corrupt")
        if info.st_mode & 0o6000 or info.st_mode & 0o022:
            raise InstallError("release_corrupt")
        if sha256(path) != digest:
            raise InstallError("release_corrupt")


def prefix_problem(uid, mode):
    """Return the reason a prefix stat is unsafe, or ``None``."""
    if uid != 0:
        return "prefix_not_root_owned"
    if mode & 0o022:
        return "unsafe_prefix_permissions"
    return None


def validate_prefix(prefix, platform_name=None):
    del platform_name  # Both supported platforms require a root-owned prefix.
    if os.geteuid() != 0:
        raise InstallError("install_requires_root")
    prefix = Path(prefix)
    try:
        info = prefix.lstat()
    except FileNotFoundError:
        prefix.mkdir(parents=True, mode=0o755)
        info = prefix.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InstallError("unsafe_prefix")
    problem = prefix_problem(info.st_uid, info.st_mode)
    if problem is not None:
        raise InstallError(problem)
    validate_ancestors(prefix)


def validate_ancestors(path):
    for parent in path.parents:
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022):
            raise InstallError("unsafe_parent_directory")


def validate_bin_dir(bin_dir):
    bin_dir = Path(bin_dir)
    try:
        info = bin_dir.lstat()
    except FileNotFoundError:
        bin_dir.mkdir(parents=True, mode=0o755)
        info = bin_dir.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InstallError("unsafe_bin_directory")
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise InstallError("unsafe_bin_directory")
    validate_ancestors(bin_dir)


@contextlib.contextmanager
def readable_umask():
    """Create root-owned release trees the agent account can still execute."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


@contextlib.contextmanager
def installation_lock(prefix):
    path = Path(prefix) / ".install.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError:
        raise InstallError("unsafe_lock") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise InstallError("unsafe_lock")
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise InstallError("install_locked") from None
        yield
    finally:
        os.close(descriptor)


def run(command, env=None):
    try:
        return subprocess.run(command, check=True, capture_output=True, text=True, env=env)
    except (OSError, subprocess.CalledProcessError):
        raise InstallError("command_failed") from None


def create_venv(path):
    if sys.version_info < (3, 12):
        raise InstallError("python_too_old")
    venv.EnvBuilder(with_pip=True, clear=False, symlinks=False).create(path)


def pip_install_requirements(python, requirements):
    run([str(python), "-m", "pip", "install", "--no-deps", "--require-hashes",
         "--no-input", "--disable-pip-version-check", "-r", str(requirements)])


def pip_install_wheel(python, wheel):
    run([str(python), "-m", "pip", "install", "--no-deps", "--no-input",
         "--disable-pip-version-check", str(wheel)])


def prepare_browser_model(python):
    # The SDK stores this model in site-packages; preload it for read-only services.
    run([str(python), "-I", "-c",
         "import os\n"
         "os.environ.pop('FPGEN_MODEL_URL', None)\n"
         "from camoucore.fpgen_model import ensure_fpgen_model, fpgen_data_dir, PIN, STAMP\n"
         "ensure_fpgen_model()\n"
         "data = fpgen_data_dir()\n"
         "data.chmod(0o755)\n"
         "for name in (*PIN['file_sha256'], STAMP):\n"
         "    (data / name).chmod(0o644)\n"])


def verify_version(release, version):
    command = release / "venv" / "bin" / "kdbx-ai"
    if not command.is_file():
        raise InstallError("missing_entrypoint")
    result = run([str(command), "--version"], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if result.stdout.strip() != f"kdbx-ai {version}":
        raise InstallError("version_mismatch")


def verify_mac_runtime(release, version):
    child = release / "libexec/kdbx-ai-vault"
    run(["/usr/bin/codesign", "--verify", "--strict", str(child)])
    result = run([str(child), "--version"], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if result.stdout.strip() != f"kdbx-ai-vault {version}":
        raise InstallError("native_version_mismatch")


def replace_symlink(path, target):
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        temporary.unlink()
    except FileNotFoundError:
        pass
    os.symlink(target, temporary)
    try:
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def switch_current(prefix, release):
    """Point ``current`` at ``release``; return the previous target, if any."""
    current = prefix / "current"
    target = release.relative_to(prefix).as_posix()
    try:
        info = current.lstat()
    except FileNotFoundError:
        info = None
    if info is None:
        previous = None
    else:
        if not stat.S_ISLNK(info.st_mode):
            raise InstallError("unsafe_current")
        previous = os.readlink(current)
        if previous == target:
            return previous
        previous_link = prefix / "previous"
        if previous_link.is_symlink() or not previous_link.exists():
            replace_symlink(previous_link, previous)
        else:
            raise InstallError("unsafe_previous")
    replace_symlink(current, target)
    return previous


def restore_current(prefix, previous):
    current = prefix / "current"
    if previous is None:
        if current.is_symlink():
            current.unlink()
    else:
        replace_symlink(current, previous)


def register_bin(bin_dir, prefix):
    source = prefix / "current/venv/bin/kdbx-ai"
    if not source.is_file():
        raise InstallError("missing_entrypoint")
    links = [bin_dir / name for name in ("kdbx-ai", "kda")]
    for link in links:
        if os.path.lexists(link) and (not link.is_symlink() or os.readlink(link) != str(source)):
            raise InstallError("bin_conflict")
    created = []
    try:
        for link in links:
            if not link.is_symlink():
                os.symlink(source, link)
                created.append(link)
    except BaseException:
        for link in created:
            link.unlink()
        raise

    legacy = bin_dir / "kdbx-ai-update"
    if legacy.is_symlink() and os.readlink(legacy) == str(source.with_name(legacy.name)):
        legacy.unlink()


def root_owned(info):
    return os.geteuid() != 0 or info.st_uid == 0


def ensure_releases(prefix):
    releases = prefix / "releases"
    try:
        info = releases.lstat()
    except FileNotFoundError:
        releases.mkdir(mode=0o755)
        os.chmod(releases, 0o755)
        info = releases.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InstallError("unsafe_releases")
    if info.st_mode & 0o022 or not root_owned(info):
        raise InstallError("unsafe_releases")
    return releases


def copy_release_files(artifact, release, manifest):
    for relative in manifest["files"]:
        source = artifact / relative
        destination = release / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        os.chmod(destination, stat.S_IMODE(source.lstat().st_mode))
    shutil.copyfile(artifact / "release.json", release / "release.json")
    os.chmod(release / "release.json", 0o644)


def install_artifact(artifact, prefix=None, bin_dir=None, platform_name=None):
    artifact = Path(artifact)
    try:
        artifact_info = artifact.lstat()
    except FileNotFoundError:
        raise InstallError("missing_artifact") from None
    if stat.S_ISLNK(artifact_info.st_mode) or not stat.S_ISDIR(artifact_info.st_mode):
        raise InstallError("unsafe_artifact")
    manifest = load_manifest(artifact)
    platform_name = platform_name or current_platform()
    if platform_name not in PLATFORMS:
        raise InstallError("unsupported_platform")
    if manifest["platform"] != platform_name:
        raise InstallError("platform_mismatch")

    default_prefix, default_bin = defaults(platform_name)
    prefix = Path(prefix).expanduser().absolute() if prefix else default_prefix
    bin_dir = Path(bin_dir).expanduser().absolute() if bin_dir else default_bin

    verify_artifact(artifact, manifest)
    with readable_umask():
        validate_prefix(prefix, platform_name)
        with installation_lock(prefix):
            validate_bin_dir(bin_dir)
            return _install(artifact, prefix, bin_dir, platform_name, manifest)


def _install(artifact, prefix, bin_dir, platform_name, manifest):
    version = manifest["version"]
    releases = ensure_releases(prefix)
    release = releases / version
    wheel = next(relative for relative in manifest["files"] if relative.endswith(".whl"))
    try:
        info = release.lstat()
    except FileNotFoundError:
        info = None

    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or not root_owned(info):
            raise InstallError("unsafe_release")
        stored = load_manifest(release)
        if stored != manifest:
            raise InstallError("release_conflict")
        verify_release_files(release, manifest)
        verify_version(release, version)
        if platform_name == MACOS:
            verify_mac_runtime(release, version)
        previous = switch_current(prefix, release)
        try:
            register_bin(bin_dir, prefix)
        except BaseException:
            restore_current(prefix, previous)
            raise
        return {"status": "already_installed", "version": version,
                "platform": platform_name, "prefix": str(prefix), "release": str(release)}

    release.mkdir(mode=0o755)
    os.chmod(release, 0o755)
    try:
        copy_release_files(artifact, release, manifest)
        verify_release_files(release, manifest)
        create_venv(release / "venv")
        python = release / "venv" / "bin" / "python"
        if not python.is_file():
            raise InstallError("missing_venv")
        if platform_name == LINUX and "requirements-linux.txt" in manifest["files"]:
            pip_install_requirements(python, release / "requirements-linux.txt")
            prepare_browser_model(python)
        pip_install_wheel(python, release / wheel)
        verify_version(release, version)
        if platform_name == MACOS:
            verify_mac_runtime(release, version)
    except BaseException:
        shutil.rmtree(release, ignore_errors=True)
        raise

    previous = switch_current(prefix, release)
    try:
        register_bin(bin_dir, prefix)
    except BaseException:
        restore_current(prefix, previous)
        raise
    return {"status": "installed", "version": version, "platform": platform_name,
            "prefix": str(prefix), "release": str(release)}


def parser():
    command = argparse.ArgumentParser(prog="install.py")
    command.add_argument("--prefix", type=Path,
                         help="release root (default: /Library/Application Support/KDBX AI/runtime "
                              "or /opt/kdbx-ai)")
    command.add_argument("--bin-dir", type=Path, help="command symlink directory (default: /usr/local/bin)")
    return command


def install_for_user(artifact, arguments):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise InstallError("install_requires_terminal")
    manifest = load_manifest(artifact)
    if manifest["platform"] != current_platform():
        raise InstallError("platform_mismatch")
    verify_artifact(artifact, manifest)

    default_prefix, _ = defaults(MACOS)
    prefix = arguments.prefix.expanduser().absolute() if arguments.prefix else default_prefix
    version = manifest["version"]
    release = prefix / "releases" / version
    cli = release / "venv/bin/kdbx-ai"
    print(f"\n  KDBX AI {version}\n  macOS 安装\n\n  安装位置  {str(prefix)!r}\n", flush=True)
    try:
        installed = (prefix / "current").resolve(strict=True) == release and load_manifest(release) == manifest
    except (OSError, InstallError):
        installed = False
    if installed:
        verify_release_files(release, manifest)
        verify_mac_runtime(release, version)
    else:
        if input("  [Enter] 安装并配置  [Q] 退出  ").strip():
            return 0
        print("\n  安装运行时 · 如有提示，请输入 Mac 管理员密码。", flush=True)
        command = ["/usr/bin/sudo", "--", sys.executable, "-I", str(artifact / "install.py")]
        for option, value in (("--prefix", arguments.prefix), ("--bin-dir", arguments.bin_dir)):
            if value:
                command.extend([option, str(value)])
        result = subprocess.run(command, check=False, stdout=subprocess.PIPE, text=True)
        if result.returncode != 0:
            raise InstallError("runtime_install_failed")
    validate_ancestors(cli)
    info = cli.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise InstallError("unsafe_entrypoint")
    print(f"\n  ✓ 运行时已安装  {version}", flush=True)
    return subprocess.run([str(cli), "setup"], check=False).returncode


def main(argv=None):
    arguments = parser().parse_args(argv)
    try:
        if sys.platform == "darwin" and os.geteuid() != 0:
            return install_for_user(Path(__file__).resolve().parent, arguments)
        result = install_artifact(Path(__file__).resolve().parent,
                                  arguments.prefix, arguments.bin_dir)
    except InstallError as error:
        print(f"install_failed: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("install_failed: filesystem_error", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\n  安装已暂停。在此目录运行 ./install 继续。")
        return 0
    print(json.dumps({"ok": True, **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
