"""Owner terminal command. Passwords stay inside the native process."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys

from .protocol import Failure


def add_command(commands, child):
    command = commands.add_parser("passwd", help="Change a KDBX master password in the terminal")
    command.add_argument("vault", type=Path)
    command.add_argument("--child", type=Path, default=child)
    if sys.platform.startswith("linux"):
        command.add_argument("--config", type=Path, default=Path("/etc/kdbx-ai/config.json"))


def change(vault, child, config=None):
    if vault.is_symlink():
        raise Failure("unsafe_vault")
    try:
        vault = vault.resolve(strict=True)
        executable = child.resolve(strict=True)
    except OSError:
        raise Failure("password_change_unavailable") from None
    command = [str(executable), "--mac-passwd" if sys.platform == "darwin" else "--passwd", str(vault)]
    if sys.platform.startswith("linux") and config is not None and os.path.lexists(config):
        from .linux_service import load_config
        settings = load_config(config)
        try:
            selected = next((v for v in settings.get("vaults", []) if Path(v["database"]).resolve() == vault), None)
            from .linux_service import validate_vaults
            validate_vaults(settings)
            managed = selected is not None
        except (KeyError, TypeError, OSError):
            raise Failure("invalid_config") from None
        if managed:
            if os.geteuid() != 0:
                raise Failure("root_terminal_required")
            if selected is not None:
                from .linux_service import validate_vaults
                validate_vaults(settings)
                credential = config.resolve(strict=True).parent / "credentials" / ("master-" + selected["id"])
            else:
                credential = config.resolve(strict=True).parent / "master"
            command.append(str(credential))
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    except KeyboardInterrupt:
        raise Failure("password_change_interrupted") from None
    except OSError:
        raise Failure("password_change_unavailable") from None
    try:
        reply = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        raise Failure("password_change_failed") from None
    if not isinstance(reply, dict) or not isinstance(reply.get("ok"), bool):
        raise Failure("password_change_failed")
    if reply["ok"] and result.returncode:
        raise Failure("password_change_failed")
    if reply["ok"] and reply.get("credential_updated"):
        reply["restart_required"] = not restart(vault, config)
    return reply


def restart(vault, config=None):
    try:
        if sys.platform.startswith("linux"):
            if config is None or config.resolve() != Path("/etc/kdbx-ai/config.json").resolve():
                return False
            command = ["systemctl", "try-restart", "kdbx-ai.service"]
        else:
            agent = Path.home() / "Library/LaunchAgents/com.kdbx-ai.agent.plist"
            if not agent.exists():
                return True
            settings = plistlib.loads(agent.read_bytes())
            arguments = settings["ProgramArguments"]
            if len(arguments) < 3 or arguments[1] != "--mac-serve" or Path(arguments[2]).resolve() != vault:
                return True
            command = ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/com.kdbx-ai.agent"]
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode == 0
    except (OSError, ValueError, KeyError, TypeError):
        return False
