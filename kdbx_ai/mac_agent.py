import json
import os
from pathlib import Path
import plistlib
import stat
import subprocess
import sys
import tempfile

from .config import load_sites
from .peer import pair_key
from .protocol import Failure


LABEL = "com.kdbx-ai.agent"


def enroll(vault, config, child, key_path, *, create=False, reuse=False):
    if sys.platform != "darwin" or os.getuid() == 0:
        raise Failure("invalid_arguments")
    load_sites(config)
    pair_key(key_path)
    child, config, key_path = [path.resolve(strict=True) for path in (child, config, key_path)]
    if create and os.path.lexists(vault):
        raise Failure("vault_already_exists")
    vault = vault.resolve(strict=not create)
    if reuse and not create:
        check = subprocess.run([str(child), "--mac-check", str(vault), str(config), str(key_path)],
                               stdout=subprocess.DEVNULL, check=False)
        if check.returncode == 0:
            install_agent(child, vault, config, key_path)
            return {"ok": True, "status": "enrolled", "login_agent": "installed", "vault": str(vault), "vault_created": False}
    result = subprocess.run([str(child), "--mac-enroll", str(vault), str(config), str(key_path),
                             *(["--create"] if create else [])],
                            stdout=subprocess.PIPE, check=False)
    try:
        reply = json.loads(result.stdout)
    except ValueError:
        raise Failure("keychain_enrollment_failed") from None
    if (result.returncode or not isinstance(reply, dict) or reply.get("ok") is not True
            or reply.get("status") != "enrolled"):
        allowed = {"trusted_installation_required", "enrollment_cancelled", "vault_authentication_failed",
                   "keychain_enrollment_failed", "invalid_configuration", "vault_unreadable",
                   "chrome_pairing_required", "trusted_extension_required", "enrollment_requires_terminal",
                   "vault_already_exists", "unsafe_vault", "writer_lock_unavailable", "vault_creation_cancelled",
                   "password_confirmation_mismatch", "key_derivation_failed", "vault_save_failed",
                   "vault_verification_failed", "vault_sync_failed", "credential_update_failed"}
        code = reply.get("error") if isinstance(reply, dict) else None
        if create and isinstance(reply, dict) and reply.get("vault_created") is True:
            return {"ok": False, "error": code if isinstance(code, str) and code in allowed else "keychain_enrollment_failed",
                    "vault_created": True, "vault": str(vault)}
        raise Failure(code if isinstance(code, str) and code in allowed else "keychain_enrollment_failed")
    try:
        install_agent(child, vault, config, key_path)
    except Failure as error:
        if create:
            return {"ok": False, "error": error.code, "vault_created": True, "vault": str(vault)}
        raise
    return {"ok": True, "status": "enrolled", "login_agent": "installed",
            "vault": str(vault), "vault_created": create}


def install_agent(child, vault, config, key_path):
    folder = Path.home() / "Library/LaunchAgents"
    folder.mkdir(parents=True, exist_ok=True)
    info = folder.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022):
        raise Failure("unsafe_launch_agent_directory")
    target = folder / f"{LABEL}.plist"
    if target.is_symlink() or (target.exists() and (not target.is_file() or target.stat().st_uid != os.getuid())):
        raise Failure("unsafe_launch_agent_file")
    # Resolve the executable for enrollment, but launch through current after upgrades.
    release = child.parent.parent
    current = release.parent.parent / "current/libexec/kdbx-ai-vault"
    executable = current if release.parent.name == "releases" else child
    settings = {"Label": LABEL,
                "ProgramArguments": [str(executable), "--mac-serve", str(vault), str(config), str(key_path), ""],
                "RunAtLoad": True, "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 30,
                "ProcessType": "Background", "LimitLoadToSessionType": "Aqua"}
    fd, temporary = tempfile.mkstemp(prefix=f".{LABEL}.", dir=folder)
    try:
        with os.fdopen(fd, "wb") as handle:
            plistlib.dump(settings, handle)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)
    domain = f"gui/{os.getuid()}"
    subprocess.run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    result = subprocess.run(["/bin/launchctl", "bootstrap", domain, str(target)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise Failure("launch_agent_failed")
