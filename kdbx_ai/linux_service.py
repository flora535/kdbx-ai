"""Linux-only, separate-UID credential broker. No public network listener."""
import argparse
import hashlib
import secrets
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import struct

from .camoufox_login import run_login, validate_public_site
from .config import ENTRY_ID, origin
from .protocol import Failure, MAX_MESSAGE, encode, receive, send
from .vault import Vault


CONFIG_LIMIT = 64 * 1024
QUERY_LIMIT = 1024
OFFSET_LIMIT = 1_000_000
MAX_LISTEN_FDS = 16


def safe_config(info):
    """Config must be a regular root-owned file not writable by group/others."""
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and (info.st_mode & 0o022) == 0)


def load_config(path):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise Failure("unsafe_config") from None
    owned = True
    try:
        info = os.fstat(descriptor)
        if not safe_config(info) or info.st_size > CONFIG_LIMIT:
            raise Failure("unsafe_config")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            owned = False
            value = json.load(stream)
    except Failure:
        raise
    except (OSError, ValueError, UnicodeError):
        raise Failure("invalid_config") from None
    finally:
        if owned:
            os.close(descriptor)
    if not isinstance(value, dict):
        raise Failure("invalid_config")
    return value


def private_json(path):
    """Read a systemd credential without following links or accepting loose modes."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise Failure("credential_unavailable") from None
    owned = True
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022
                or info.st_size > CONFIG_LIMIT):
            raise Failure("unsafe_credential")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            owned = False
            value = json.load(stream)
    except Failure:
        raise
    except (OSError, ValueError, UnicodeError):
        raise Failure("invalid_credential") from None
    finally:
        if owned:
            os.close(descriptor)
    return value


def credentials_path():
    value = os.environ.get("CREDENTIALS_DIRECTORY")
    return Path(value) if value else None


def client_uid(config):
    """Resolve the Agent UID without assuming a stable DynamicUser identity."""
    value = config.get("client_uid")
    if isinstance(value, int) and not isinstance(value, bool):
        if 0 < value <= 0xFFFFFFFF:
            return value
        raise Failure("invalid_config")
    name = config.get("client_user")
    if isinstance(name, str) and name:
        try:
            uid = pwd.getpwnam(name).pw_uid
        except (KeyError, OSError):
            raise Failure("invalid_config") from None
        if 0 < uid <= 0xFFFFFFFF:
            return uid
    raise Failure("invalid_config")


def entry_id(value):
    if not isinstance(value, str) or not ENTRY_ID.fullmatch(value):
        raise Failure("invalid_entry")
    return value


def login_host(url):
    """The Agent target must be HTTPS on the default port; never a wildcard."""
    try:
        scheme, host, port = origin(url)
    except (KeyError, TypeError, ValueError):
        raise Failure("entry_not_authorized") from None
    if scheme != "https" or port != 443:
        raise Failure("entry_not_authorized")
    return host.lower()


def approved_hosts(config, entry):
    """Root-owned explicit grants only; malformed values never authorize."""
    mapping = config.get("login_hosts")
    if not isinstance(mapping, dict):
        return frozenset()
    values = mapping.get(entry)
    if not isinstance(values, list):
        return frozenset()
    return frozenset(value.lower() for value in values
                     if isinstance(value, str) and value and "*" not in value
                     and value == value.strip() and value.isascii())


def authorize_entry(config, entry, value, site):
    host = login_host(site.get("url"))
    stored = value.get("domain")
    stored = stored.lower() if isinstance(stored, str) else ""
    if stored and host == stored:
        return
    if host in approved_hosts(config, entry):
        return
    raise Failure("entry_not_authorized")


def validate_config(config):
    for key in ("child", "socket"):
        value = config.get(key)
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise Failure("invalid_config")
    client_uid(config)
    validate_vaults(config)
    if "entry" in config:
        entry_id(config["entry"])
    if "connector_entry" in config:
        entry_id(config["connector_entry"])
    return config


def default_entry(credentials, config):
    if credentials is not None:
        path = credentials / "entry"
        try:
            os.lstat(path)
        except FileNotFoundError:
            pass
        except OSError:
            raise Failure("credential_unavailable") from None
        else:
            value = private_json(path)
            if not isinstance(value, dict):
                raise Failure("invalid_credential")
            return entry_id(value.get("id"))
    if "entry" in config:
        return entry_id(config["entry"])
    raise Failure("entry_not_configured")


def open_master(credentials, name="master"):
    if credentials is None:
        raise Failure("credentials_unavailable")
    try:
        descriptor = os.open(credentials / name, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise Failure("credentials_unavailable") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise Failure("unsafe_credential")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


class Broker:
    def __init__(self, config, credentials=None):
        self.config = config
        self.credentials = credentials

    def handle(self, request):
        if not isinstance(request, dict):
            raise Failure("invalid_request")
        operation = request.get("op")
        if operation == "manage":
            if set(request) != {"op", "args"} or not isinstance(request["args"], dict):
                raise Failure("invalid_request")
            args = request["args"]
            # Linux tasks are short lived and each task closes its own vault.
            if args == {"action": "close"}:
                return {"ok": True, "status": "closed"}, None
            if args.get("action") not in (
                    "info", "verify", "backup", "groups", "list", "trash", "show", "history", "health",
                    "operations", "operation", "mkdir", "move-group", "rename-group", "rmdir", "restore-group",
                    "add", "edit", "move", "remove", "restore", "revert", "restore-password", "confirm", "reject",
                    "prepare-register", "prepare-change"):
                raise Failure("operation_not_allowed")
            if self.config.get("connector_entry") and args.get("id") == self.config["connector_entry"]:
                raise Failure("operation_not_allowed")
            if args.get("action") in ("prepare-register", "prepare-change"):
                raise Failure("chrome_required")
            vault = Vault(self.config["child"], self.config["database"],
                          unlock_fd=open_master(self.credentials, self.config.get("master_credential", "master")))
            try:
                vault.request("unlock")
                return vault.request("manage", args=args), None
            finally:
                vault.close()
        if operation == "connector":
            return self.connector(request), None
        if operation == "status":
            if set(request) != {"op"}:
                raise Failure("invalid_request")
            return {"ok": True, "configured": Path(self.config["database"]).is_file()}, None
        if operation == "entries":
            self.validate_entries(request)
            return self.entries(request), None
        if operation in ("login", "register"):
            entry = self.validate_login(request)
            return self.login(request, entry)
        # Only the management endpoint may initiate a vault mutation.
        raise Failure("operation_not_allowed")

    def connector(self, request):
        from .seo_access import connector_request
        selected = self.config.get("connector_entry")
        if selected is None:
            raise Failure("connector_not_configured")
        vault = Vault(self.config["child"], self.config["database"],
                      unlock_fd=open_master(self.credentials, self.config.get("master_credential", "master")))
        try:
            vault.request("unlock")
            configuration = vault.request("connector_config", id=entry_id(selected)).get("configuration")
            if not isinstance(configuration, dict):
                raise Failure("invalid_connector_credential")
        finally:
            vault.close()
        value = connector_request(request, configuration)
        return {"ok": True, "result": value}

    def validate_entries(self, request):
        if set(request) != {"op", "query", "offset"}:
            raise Failure("invalid_request")
        query = request["query"]
        offset = request["offset"]
        if not isinstance(query, str) or len(query.encode("utf-8")) > QUERY_LIMIT:
            raise Failure("invalid_query")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= OFFSET_LIMIT:
            raise Failure("invalid_offset")

    def entries(self, request):
        vault = Vault(self.config["child"], self.config["database"],
                      unlock_fd=open_master(self.credentials, self.config.get("master_credential", "master")))
        try:
            vault.request("unlock")
            return vault.request("entries", query=request["query"], offset=request["offset"])
        finally:
            vault.close()

    def validate_login(self, request):
        if not set(request) <= {"op", "site", "entry"}:
            raise Failure("invalid_request")
        if not isinstance(request.get("site"), dict):
            raise Failure("invalid_request")
        if request["site"].get("mode", "login") != request["op"]:
            raise Failure("site_operation_mismatch")
        entry = (entry_id(request["entry"]) if "entry" in request
                 else default_entry(self.credentials, self.config))
        validate_public_site(request["site"])
        return entry

    def login(self, request, entry):
        vault = Vault(self.config["child"], self.config["database"],
                      unlock_fd=open_master(self.credentials, self.config.get("master_credential", "master")))
        try:
            vault.request("unlock")
            value = vault.request("login", id=entry)
            # The child's stored host or an explicit root grant is authoritative;
            # the Agent cannot nominate a destination for an entry's password.
            authorize_entry(self.config, entry, value, request["site"])
            result, state = run_login(request["site"], value["username"], value["password"])
        finally:
            vault.close()
        return {"ok": True, **result}, state



def validate_vaults(config):
    records = config.get("vaults")
    if not isinstance(records, list) or not 1 <= len(records) <= 64:
        raise Failure("invalid_vault_registry")
    ids, paths, credentials = set(), set(), set()
    for record in records:
        if not isinstance(record, dict) or not set(record) <= {"id", "name", "database", "master_credential", "login_hosts", "connector_entry", "source"}:
            raise Failure("invalid_vault_registry")
        identity = record.get("id")
        path, name = record.get("database"), record.get("name")
        credential = record.get("master_credential")
        if (not isinstance(identity, str) or not ENTRY_ID.fullmatch(identity) or identity in ids
                or not isinstance(path, str) or not Path(path).is_absolute() or Path(path).resolve() in paths
                or not isinstance(name, str) or not 0 < len(name) <= 128 or any(ord(c) < 32 or ord(c) == 127 for c in name)
                or not isinstance(credential, str) or not credential.startswith("vaults_master-")
                or credential != "vaults_master-" + identity or credential in credentials):
            raise Failure("invalid_vault_registry")
        ids.add(identity); paths.add(Path(path).resolve()); credentials.add(credential)


class MultiBroker:
    """The root-owned registry is this Agent UID's explicit vault grant set."""
    def __init__(self, config, credentials=None):
        validate_vaults(config)
        self.records = config["vaults"]
        self.epoch = secrets.token_hex(16)
        self.brokers = {row["id"]: Broker({"child": config["child"], **row}, credentials) for row in self.records}

    def handle(self, request):
        if not isinstance(request, dict):
            raise Failure("invalid_request")
        op = request.get("op")
        if not isinstance(op, str) or op not in {"status", "entries", "login", "register", "connector", "manage"}:
            raise Failure("operation_not_allowed")
        if op == "status" and set(request) != {"op"}:
            raise Failure("invalid_request")
        if op == "status":
            return {"ok": True, "vaults": [{"id": v["id"], "name": v["name"],
                "configured": Path(v["database"]).is_file()} for v in self.records]}, None
        if op == "entries":
            if not set(request) <= {"op", "query", "offset", "vault_id", "snapshot"}:
                raise Failure("invalid_request")
            return self.entries(request), None
        # Selection is immutable for the entire browser/connector operation.
        selected = request.get("vault_id")
        if not isinstance(selected, str) or not ENTRY_ID.fullmatch(selected):
            raise Failure("vault_required")
        broker = self.brokers.get(selected)
        if broker is None:
            raise Failure("unknown_vault")
        message = {k: v for k, v in request.items() if k != "vault_id"}
        if op in ("login", "register") and "entry" not in message:
            raise Failure("entry_required")
        result, state = broker.handle(message)
        return {**result, "vault_id": selected, **({"entry_id": message["entry"]} if "entry" in message else {})}, state

    def entries(self, request):
        selected = request.get("vault_id")
        if "vault_id" in request and (not isinstance(selected, str) or selected not in self.brokers):
            raise Failure("unknown_vault")
        query, offset = request.get("query"), request.get("offset")
        Broker.validate_entries(None, {"op": "entries", "query": query, "offset": offset})
        records = [v for v in self.records if selected is None or v["id"] == selected]
        rows, unavailable, seen, size, more = [], [], 0, 0, False
        pages = {}
        for record in records:
            try:
                pages[record["id"]] = self.brokers[record["id"]].entries({"op": "entries", "query": query, "offset": 0})
            except Failure:
                unavailable.append({"id": record["id"], "name": record["name"], "error": "vault_unavailable"})
        available = len(pages)
        revisions = []
        for record in records:
            try:
                info = Path(record["database"]).stat()
                revision = [info.st_mtime_ns, info.st_size]
            except OSError:
                revision = None
            revisions.append([record["id"], record["id"] in pages, revision])
        token = hashlib.sha256(encode({"epoch": self.epoch, "query": query, "selected": selected, "revisions": revisions})).hexdigest()
        if offset > 0 and request.get("snapshot") != token:
            raise Failure("search_changed_retry_from_start")
        for record in records:
            if record["id"] not in pages:
                continue
            broker, local = self.brokers[record["id"]], 0
            try:
                while True:
                    page = pages[record["id"]] if local == 0 else broker.entries({"op": "entries", "query": query, "offset": local})
                    for value in page["entries"]:
                        if seen < offset:
                            seen += 1; continue
                        seen += 1
                        row = {k: value[k] for k in ("id", "title", "groups", "domain") if k in value}
                        row.update(vault_id=record["id"], vault_name=record["name"])
                        length = len(encode(row))
                        if length > 30000:
                            raise Failure("entry_metadata_too_large")
                        if len(rows) == 20 or size + length > 30000:
                            more = True; break
                        rows.append(row); size += length
                    if more or page["next_offset"] is None:
                        break
                    local = page["next_offset"]
            except Failure as error:
                available -= 1
                unavailable.append({"id": record["id"], "name": record["name"], "error": error.code if error.code == "entry_metadata_too_large" else "vault_unavailable"})
            if more:
                break

        if not available:
            return {"ok": False, "error": "vault_unavailable", "unavailable_vaults": unavailable}
        return {"ok": True, "status": "listed", "entries": rows, "partial": bool(unavailable),
                "unavailable_vaults": unavailable, "snapshot": token, "next_offset": offset + len(rows) if more else None}


def peer_uid(connection):
    option = getattr(socket, "SO_PEERCRED", None)
    if option is None:
        raise Failure("peer_credentials_unavailable")
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, option, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", raw)
    except (OSError, struct.error):
        raise Failure("peer_credentials_unavailable") from None
    return uid


def handle_connection(connection, broker, allowed_uid, uid_getter=peer_uid):
    try:
        if uid_getter(connection) != allowed_uid:
            return
    except Failure:
        return
    try:
        connection.settimeout(120)
        with connection.makefile("rwb") as stream:
            try:
                result, state = broker.handle(receive(stream))
                if state is not None:
                    result["storage_state"] = state
                if len(encode(result)) + 1 > MAX_MESSAGE:
                    raise Failure("response_too_large_narrow_query")
                send(stream, result)
            except Failure as error:
                try:
                    send(stream, {"ok": False, "error": error.code})
                except OSError:
                    pass
            except Exception:
                # Never serialize browser/library exceptions: they can contain secrets.
                try:
                    send(stream, {"ok": False, "error": "operation_failed"})
                except OSError:
                    pass
    except OSError:
        pass


def activation_listener(environment=None, *, fd=3):
    """Use the systemd LISTEN_PID/LISTEN_FDS handoff without unlinking it."""
    environment = os.environ if environment is None else environment
    if "LISTEN_FDS" not in environment and "LISTEN_PID" not in environment:
        return None
    if (environment.get("LISTEN_PID") != str(os.getpid())
            or environment.get("LISTEN_FDS") != "1"):
        raise Failure("invalid_socket_activation")
    try:
        listener = socket.socket(fileno=fd)
    except OSError:
        raise Failure("invalid_socket_activation") from None
    if listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM:
        listener.close()
        raise Failure("invalid_socket_activation")
    return listener


def safe_socket_directory(path):
    try:
        info = Path(path).lstat()
    except OSError:
        return False
    return (stat.S_ISDIR(info.st_mode) and info.st_uid in {0, os.geteuid()}
            and (info.st_mode & 0o022) == 0)


def standalone_listener(path):
    path = Path(path)
    try:
        path.parent.mkdir(mode=0o755, exist_ok=True)
    except OSError:
        raise Failure("socket_unavailable") from None
    if not safe_socket_directory(path.parent):
        raise Failure("unsafe_socket_directory")
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        raise Failure("socket_unavailable") from None
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(path))
        os.chmod(path, 0o666)
        listener.listen(8)
    except OSError:
        listener.close()
        raise Failure("socket_unavailable") from None
    return listener


def service_listener(config, environment=None, *, fd=3):
    listener = activation_listener(environment, fd=fd)
    if listener is not None:
        return listener
    return standalone_listener(config["socket"])


def serve(listener, broker, allowed_uid, uid_getter=peer_uid):
    while True:
        connection, _ = listener.accept()
        with connection:
            handle_connection(connection, broker, allowed_uid, uid_getter)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, type=Path)
    arguments = parser.parse_args()
    os.umask(0o077)
    try:
        config = validate_config(load_config(arguments.config))
        broker = MultiBroker(config, credentials_path())
        allowed_uid = client_uid(config)
        with service_listener(config) as listener:
            serve(listener, broker, allowed_uid)
    except Failure as error:
        raise SystemExit(error.code) from None


if __name__ == "__main__":
    main()
