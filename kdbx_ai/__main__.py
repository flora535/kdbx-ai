import argparse
import json
import os
import sys
from pathlib import Path

from . import broker, update
from .protocol import Failure
from .setup_chrome import prepare, register, support_directory, extension_directory
from . import __version__


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse errors can repeat input text.
        raise Failure("invalid_arguments")


def parser():
    root = Parser(prog="kdbx-ai")
    root.add_argument("--version", action="version", version=f"kdbx-ai {__version__}")
    commands = root.add_subparsers(dest="op", required=True)
    update.add_command(commands)
    installed_child = Path(sys.prefix).parent / "libexec/kdbx-ai-vault"
    from .password import add_command
    add_command(commands, installed_child if installed_child.is_file() else Path("build/kdbx-ai-vault"))
    for operation, description in (("start", "Start the unattended Mac broker"),
                                   ("enroll", "Save the master password in Keychain and enable the Mac login agent")):
        command = commands.add_parser(operation, help=description)
        command.add_argument("vault", type=Path)
        command.add_argument("--config", type=Path, default=Path("sites.local.json"))
        command.add_argument("--child", type=Path,
                             default=installed_child if installed_child.is_file() else Path("build/kdbx-ai-vault"))
        command.add_argument("--pair-key", type=Path, default=support_directory() / "native-host.key")
    start = commands.choices["start"]
    start.add_argument("--log", type=Path, help="Save development diagnostics")
    setup = commands.add_parser("setup", help="Set up an existing or new vault from the Mac terminal")
    setup.add_argument("--config", type=Path)
    setup.add_argument("--child", type=Path,
                       default=installed_child if installed_child.is_file() else Path("build/kdbx-ai-vault"))
    setup.add_argument("--pair-key", type=Path)
    entries = commands.add_parser("entries", help="Find entries by title, group or stored hostname")
    entries.add_argument("--query", default="")
    entries.add_argument("--offset", type=int, default=0)
    for operation in ("login", "register"):
        command = commands.add_parser(operation, help=f"{operation.capitalize()} with vault credentials and optional Codex handoff")
        command.add_argument("site")
        command.add_argument("--entry", dest="entry_id", required=True)
        command.add_argument("--handoff", choices=("none", "codex"), default="none")
        command.add_argument("--show-login", action="store_true", default=None)
        command.add_argument("--keep-timeout-page", action="store_true", default=None)
    commands.add_parser("status")
    commands.add_parser("finish")
    extension = commands.add_parser("prepare-chrome", help="Generate a site-scoped Chrome extension")
    extension.add_argument("--config", type=Path, default=Path("sites.local.json"))
    extension.add_argument("--output", type=Path, default=extension_directory())
    reload = commands.add_parser("reload-extension", help="Reload the paired Chrome extension without unlocking the vault")
    reload.add_argument("--expect-version", required=True)
    reload.add_argument("--pair-key", type=Path, default=support_directory() / "native-host.key")
    native = commands.add_parser("register-chrome", help="Pair Chrome with the local native host")
    native.add_argument("extension_id")
    native.add_argument("--launcher", type=Path)
    native.add_argument("--chrome-data-dir", type=Path)
    native.add_argument("--extension-dir", type=Path, default=extension_directory())
    return root


def main():
    if sys.platform == "darwin":
        # The Mac interface is owned by Rust, including its vault registry.
        candidates = (Path(sys.prefix).parent / "kda", Path(__file__).resolve().parents[1] / "target/release/kda")
        binary = next((path for path in candidates if path.is_file()), None)
        if binary is None:
            print(json.dumps({"ok": False, "error": "rust_cli_required"}))
            return 1
        os.execv(binary, [str(binary), *sys.argv[1:]])
        return 0
    if sys.platform == "linux":
        from .linux_client import main as linux_main
        return linux_main()
    terminal_operation = False
    setup_operation = sys.platform == "darwin" and (
        not sys.argv[1:] and sys.stdin.isatty() and sys.stdout.isatty()
        or sys.argv[1:2] == ["setup"]
    )
    try:
        if setup_operation:
            from .mac_setup import setup
            arguments = parser().parse_args(sys.argv[1:] or ["setup"])
            reply = setup(arguments.config, arguments.child, arguments.pair_key, launch=len(sys.argv) == 1)
            return 0 if reply["ok"] else 1
        arguments = parser().parse_args()
        if arguments.op == "update":
            return update.run(arguments)
        if arguments.op == "start":
            terminal_operation = True
            if sys.platform != "darwin":
                raise Failure("use_linux_service")
            os.execv(arguments.child.resolve(), [str(arguments.child.resolve()), "--mac-serve",
                     str(arguments.vault.resolve()), str(arguments.config.resolve()),
                     str(arguments.pair_key.resolve()), str(arguments.log.resolve()) if arguments.log else ""])
        if arguments.op == "passwd":
            from .password import change
            reply = change(arguments.vault, arguments.child)
        elif arguments.op == "enroll":
            from .mac_agent import enroll
            reply = enroll(arguments.vault, arguments.config, arguments.child, arguments.pair_key)
        elif arguments.op == "prepare-chrome":
            prepare(arguments.config, arguments.output)
            reply = {"ok": True, "status": "extension_prepared"}
        elif arguments.op == "reload-extension":
            try:
                reply = broker.call({"op": "reload-extension", "expect_version": arguments.expect_version})
            except Failure as error:
                if error.code != "task_unavailable":
                    raise
                reply = broker.reload_extension(arguments.expect_version, arguments.pair_key)
        elif arguments.op == "register-chrome":
            register(arguments.extension_id, arguments.launcher, arguments.chrome_data_dir,
                     extension_dir=arguments.extension_dir)
            reply = {"ok": True, "status": "chrome_registered"}
        else:
            request = {key: value for key, value in vars(arguments).items() if value is not None}
            reply = broker.call(request)
    except KeyboardInterrupt:
        if terminal_operation:
            return 0
        reply = {"ok": False, "error": "interrupted"}
    except Failure as error:
        if setup_operation and sys.stdout.isatty():
            from .mac_setup import explain
            explain(error.code)
            return 1
        reply = {"ok": False, "error": error.code}
    except Exception:
        reply = {"ok": False, "error": "operation_failed"}
    print(json.dumps(reply, separators=(",", ":")))
    return 0 if reply["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
