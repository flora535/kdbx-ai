"""Enroll an existing vault from a root terminal; no secret arguments."""
import argparse
import fcntl
import secrets
import getpass
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import sys
import tempfile

from .protocol import Failure
from .vault import Vault


def private_directory(path, mode, *, service_state=False):
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    info = path.lstat()
    if service_state and os.geteuid() == 0 and path.parent == Path("/var/lib") and stat.S_ISLNK(info.st_mode):
        resolved = path.resolve(strict=True)
        parent = resolved.parent.stat()
        if (info.st_uid != 0 or resolved != Path("/var/lib/private") / path.name
                or parent.st_uid != 0 or parent.st_mode & 0o022):
            raise Failure("unsafe_enrollment_directory")
        info = resolved.stat()
        if stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077:
            return
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise Failure("unsafe_enrollment_directory")


def enroll(source, master, client_user, child, config_path=Path("/etc/kdbx-ai/config.json"),
           state=Path("/var/lib/kdbx-ai")):
    try:
        uid = pwd.getpwnam(client_user).pw_uid
    except KeyError:
        raise Failure("invalid_client_user") from None
    if uid == 0:
        raise Failure("invalid_client_user")
    payload = master.encode("utf-8")
    if not payload or len(payload) > 16384 or b"\0" in payload or b"\n" in payload or b"\r" in payload:
        raise Failure("invalid_master_password")
    private_directory(config_path.parent, 0o755)
    private_directory(state, 0o700, service_state=True)
    credential_dir = config_path.parent / "credentials"
    private_directory(credential_dir, 0o700)
    lock = os.open(config_path.parent / "enroll.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    info = os.fstat(lock)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        os.close(lock); raise Failure("unsafe_config")
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        return _enroll_locked(source, payload, client_user, child, config_path, state, credential_dir)
    finally:
        os.close(lock)


def _enroll_locked(source, payload, client_user, child, config_path, state, credential_dir):
    records = []
    if os.path.lexists(config_path):
        descriptor = os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "r") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_size > 65536:
                raise Failure("unsafe_config")
            settings = json.load(handle)
        from .linux_service import validate_vaults
        validate_vaults(settings)
        from .linux_service import client_uid
        if client_uid(settings) != pwd.getpwnam(client_user).pw_uid:
            raise Failure("invalid_client_user")
        records = settings["vaults"]
        if any(v.get("source") == str(source.resolve()) for v in records):
            raise Failure("existing_enrollment")
    identity = secrets.token_hex(16)
    database = state / ("vault.kdbx" if not records else f"vault-{identity}.kdbx")
    master_path = credential_dir / ("master-" + identity)
    if os.path.lexists(database) or os.path.lexists(master_path):
        raise Failure("existing_enrollment")
    completed = []
    try:
        with tempfile.TemporaryDirectory(prefix=".enroll-", dir=state) as temporary, \
                tempfile.TemporaryDirectory(prefix=".enroll-", dir=config_path.parent) as credentials:
            staged_database = Path(temporary) / "vault.kdbx"
            shutil.copyfile(source, staged_database)
            staged_database.chmod(0o600)
            staged_master = Path(credentials) / "master"
            descriptor = os.open(staged_master, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            vault = Vault(child.resolve(strict=True), staged_database,
                          unlock_fd=os.open(staged_master, os.O_RDONLY | os.O_NOFOLLOW))
            try:
                vault.request("unlock")
            finally:
                vault.close()
            if os.geteuid() == 0:
                owner = state.stat()
                os.chown(staged_database, owner.st_uid, owner.st_gid)
            for staged, target in ((staged_database, database), (staged_master, master_path)):
                os.link(staged, target)
                completed.append((target, target.stat().st_ino))
            executable = child.resolve()
            release = executable.parent.parent
            if release.parent.name == "releases":
                executable = release.parent.parent / "current/libexec/kdbx-ai-vault"
            record = {"id": identity, "name": source.stem, "source": str(source.resolve()),
                      "database": str(database.absolute()), "master_credential": "vaults_master-" + identity, "login_hosts": {}}
            if not records:
                settings = {"child": str(executable), "client_user": client_user, "socket": "/run/kdbx-ai/broker.sock"}
            settings["vaults"] = [*records, record]
            from .linux_service import validate_vaults
            validate_vaults(settings)
            staged_config = Path(credentials) / "config.json"
            with staged_config.open("x") as handle:
                os.fchmod(handle.fileno(), 0o644)
                json.dump(settings, handle, indent=2)
                handle.flush(); os.fsync(handle.fileno())
            os.replace(staged_config, config_path)
    except BaseException:
        for path, inode in reversed(completed):
            if path.lstat().st_ino == inode:
                path.unlink()
        raise
    return {"ok": True, "status": "enrolled"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", type=Path, required=True)
    parser.add_argument("--client-user", required=True)
    parser.add_argument("--child", type=Path, default=Path(sys.prefix).parent / "libexec/kdbx-ai-vault")
    args = parser.parse_args()
    try:
        if not sys.platform.startswith("linux") or os.geteuid() != 0 or not sys.stdin.isatty():
            raise Failure("root_terminal_required")
        master = getpass.getpass("KDBX master password: ")
        reply = enroll(args.vault, master, args.client_user, args.child)
    except Failure as error:
        reply = {"ok": False, "error": error.code}
    except (OSError, ValueError):
        reply = {"ok": False, "error": "enrollment_failed"}
    print(json.dumps(reply))
    return 0 if reply["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
