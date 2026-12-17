import argparse
import json
import os
from pathlib import Path
import socket
import sys

from . import __version__, update
from .config import ENTRY_ID
from .protocol import Failure, receive, send


DEFAULT_SOCKET = "/run/kdbx-ai/broker.sock"
QUERY_LIMIT = 1024
OFFSET_LIMIT = 1_000_000


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse may echo user input; keep errors to a stable code.
        raise Failure("invalid_arguments")


def query(value):
    if not isinstance(value, str) or len(value) > QUERY_LIMIT:
        raise Failure("invalid_query")
    return value


def offset(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= OFFSET_LIMIT:
        raise Failure("invalid_offset")
    return value


def entry_id(value):
    if not isinstance(value, str) or not ENTRY_ID.fullmatch(value):
        raise Failure("invalid_entry")
    return value


def parser():
    common = Parser(add_help=False)
    common.add_argument("--socket", default=argparse.SUPPRESS)
    root = Parser(prog="kdbx-ai")
    root.add_argument("--version", action="version", version=f"kdbx-ai {__version__}")
    root.add_argument("--socket", default=DEFAULT_SOCKET)
    commands = root.add_subparsers(dest="op", required=True)
    update.add_command(commands)
    from .password import add_command
    installed_child = Path(sys.prefix).parent / "libexec/kdbx-ai-vault"
    add_command(commands, installed_child if installed_child.is_file() else Path("build/kdbx-ai-vault"))
    commands.add_parser("status", parents=[common])
    entries = commands.add_parser("entries", parents=[common])
    entries.add_argument("--query", default="")
    entries.add_argument("--vault")
    entries.add_argument("--snapshot")
    entries.add_argument("--offset", type=int, default=0)
    for operation in ("login", "register"):
        login = commands.add_parser(operation, parents=[common])
        login.add_argument("site", type=Path, help="JSON form configuration; never contains credentials")
        login.add_argument("--vault", required=True)
        login.add_argument("--entry", required=True, help="Entry ID within the selected vault")
        login.add_argument("--state", type=Path, required=True)
    connector = commands.add_parser("connector", parents=[common])
    connector.add_argument("--vault", required=True)
    connector.add_argument("connector", choices=["inbox", "openseo", "crawly", "bing", "api-key", "token", "postgres", "ssh"])
    connector.add_argument("action", choices=["tools", "call", "backlinks", "status"])
    connector.add_argument("target", nargs="?")
    connector.add_argument("--json", default="{}", help="Read-only tool arguments as a JSON object")
    return root


def read_site(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        raise Failure("invalid_site_config") from None
    if not isinstance(value, dict):
        raise Failure("invalid_site_config")
    return value


def request_for(arguments):
    if arguments.op == "status":
        return {"op": "status"}
    if arguments.op == "entries":
        return {"op": "entries", "query": query(arguments.query), "offset": offset(arguments.offset),
                **({"snapshot": arguments.snapshot} if arguments.snapshot else {}),
                **({"vault_id": entry_id(arguments.vault)} if arguments.vault else {})}
    if arguments.op == "connector":
        try:
            values = json.loads(arguments.json)
        except ValueError:
            raise Failure("invalid_connector_arguments") from None
        if not isinstance(values, dict):
            raise Failure("invalid_connector_arguments")
        return {"op": "connector", "vault_id": entry_id(arguments.vault), "connector": arguments.connector, "action": arguments.action,
                "tool": arguments.target, "domain": arguments.target, "arguments": values}
    site = read_site(arguments.site)
    if site.get("mode") != arguments.op:
        raise Failure("site_operation_mismatch")
    request = {"op": arguments.op, "site": site, "vault_id": entry_id(arguments.vault)}
    if arguments.entry is not None:
        request["entry"] = entry_id(arguments.entry)
    return request


def transact(path, request):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(360 if request.get("op") in ("login", "register") else 120)
            connection.connect(str(path))
            with connection.makefile("rwb") as stream:
                send(stream, request)
                return receive(stream)
    except Failure:
        raise
    except OSError:
        raise Failure("service_unavailable") from None


def write_state(path, state):
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise Failure("state_file_exists") from None
    except OSError:
        raise Failure("state_write_failed") from None
    owned = True
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            owned = False
            json.dump(state, stream)
    except OSError:
        raise Failure("state_write_failed") from None
    finally:
        if owned:
            os.close(descriptor)


def finish_login(result, state_path):
    state = result.pop("storage_state", None)
    if state is not None:
        write_state(state_path, state)
        result["state_file"] = str(state_path)
    return result


def main():
    try:
        arguments = parser().parse_args()
        if arguments.op == "update":
            return update.run(arguments)
        if arguments.op == "passwd":
            from .password import change
            result = change(arguments.vault, arguments.child, arguments.config)
            print(json.dumps(result, ensure_ascii=False))
            raise SystemExit(0 if result["ok"] else 1)
        result = transact(arguments.socket, request_for(arguments))
        if arguments.op in ("login", "register"):
            result = finish_login(result, arguments.state)
        print(json.dumps(result, ensure_ascii=False))
        raise SystemExit(0 if result.get("ok") else 1)
    except Failure as error:
        print(json.dumps({"ok": False, "error": error.code}))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
