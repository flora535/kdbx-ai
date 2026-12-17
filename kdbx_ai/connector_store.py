"""Administrator-only migration of legacy connector JSON into one KDBX entry."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import tempfile
from uuid import UUID

from .config import ENTRY_ID
from .protocol import Failure

DEFAULT_CONFIG = Path("/etc/kdbx-ai/config.json")
DEFAULT_SOURCE = Path("/etc/kdbx-ai/connectors.json")
CONFIG_LIMIT, SOURCE_LIMIT = 64 * 1024, 64 * 1024
MASTER_LIMIT, PAYLOAD_LIMIT = 16 * 1024, 48 * 1024


def _fail(code):
    raise Failure(code)


def _owned(info):
    if os.geteuid() == 0:
        return (info.st_uid, info.st_gid) == (0, 0)
    return info.st_uid == os.geteuid()


def _safe(path, label, limit=None, exact=None, any_owner=False):
    """Open no-follow, verify owner/mode, optionally read a bounded payload."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        _fail("unsafe_" + label)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or (not any_owner and not _owned(info))
                or info.st_mode & 0o022
                or (exact is not None and stat.S_IMODE(info.st_mode) != exact)):
            _fail("unsafe_" + label)
        raw = None
        if limit is not None:
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(limit + 1)
    except Failure:
        raise
    except OSError:
        _fail("unsafe_" + label)
    finally:
        os.close(descriptor)
    if raw is not None and len(raw) > limit:
        _fail(label + "_too_large")
    return raw, info


def _json(raw, code):
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        _fail(code)


def _load_config(path, vault_id):
    path = Path(path)
    raw, info = _safe(path, "config", CONFIG_LIMIT)
    config = _json(raw, "invalid_config")
    from .linux_service import validate_vaults
    if not isinstance(config, dict):
        _fail("invalid_config")
    validate_vaults(config)
    if not isinstance(vault_id, str) or not ENTRY_ID.fullmatch(vault_id):
        _fail("invalid_vault_id")
    selected = next((row for row in config["vaults"] if row["id"] == vault_id), None)
    if selected is None:
        _fail("unknown_vault")
    return selected, config, raw, info, path


def _read_master(config_path, selected):
    raw, _ = _safe(config_path.parent / "credentials" / ("master-" + selected["id"]), "master", MASTER_LIMIT, 0o600)
    if b"\0" in raw:
        _fail("invalid_master")
    raw = raw[:-2] if raw.endswith(b"\r\n") else raw[:-1] if raw.endswith(b"\n") else raw
    try:
        value = raw.decode("utf-8")
    except UnicodeError:
        _fail("invalid_master")
    return value or _fail("invalid_master")


def _read_source(path):
    raw, _ = _safe(path, "source", SOURCE_LIMIT, 0o600)
    value = _json(raw, "invalid_source")
    return value if isinstance(value, dict) else _fail("invalid_source")


def _dump(value):
    if not isinstance(value, dict):
        _fail("invalid_connector_payload")
    try:
        payload = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError):
        _fail("invalid_connector_payload")
    return payload if len(payload) <= PAYLOAD_LIMIT else _fail("connector_payload_too_large")


def _entry_id(value):
    return value if isinstance(value, str) and ENTRY_ID.fullmatch(value) \
        else _fail("invalid_connector_entry")


def _digest(path):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        _fail("unsafe_database")
    try:
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return hashlib.file_digest(stream, "sha256").digest()
    except OSError:
        _fail("unsafe_database")
    finally:
        os.close(descriptor)


def _metadata(path):
    return _safe(path, "database", any_owner=True)[1]


def _lock(database):
    try:
        descriptor = os.open(database.with_name("." + database.name + ".lock"),
                             os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError:
        _fail("lock_unavailable")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022:
            _fail("unsafe_lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.geteuid() == 0:
                owner = database.stat(follow_symlinks=False)
                os.fchown(descriptor, owner.st_uid, owner.st_gid)
        except BlockingIOError:
            _fail("connector_busy")
        except OSError:
            _fail("lock_unavailable")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _owner(descriptor, info, code):
    current = os.fstat(descriptor)
    if (current.st_uid, current.st_gid) != (info.st_uid, info.st_gid):
        try:
            os.fchown(descriptor, info.st_uid, info.st_gid)
        except OSError:
            _fail(code)


def _fsync_dir(path, code):
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        _fail(code)


def _open(database, master):
    try:
        from pykeepass import PyKeePass
        from pykeepass.exceptions import CredentialsError
    except ImportError:
        _fail("pykeepass_unavailable")
    try:
        return PyKeePass(str(database), password=master)
    except CredentialsError:
        _fail("master_rejected")
    except Exception:
        _fail("database_unreadable")


def _save(database, path):
    try:
        database.save(str(path))
    except Failure:
        raise
    except Exception:
        _fail("save_failed")


def _entry(database, value):
    try:
        entry = database.find_entries(uuid=UUID(_entry_id(value)), first=True)
    except (ValueError, TypeError):
        _fail("invalid_connector_entry")
    return entry or _fail("connector_entry_missing")


def _payload(entry):
    if not isinstance(entry.password, str):
        _fail("invalid_connector_credential")
    value = _json(entry.password, "invalid_connector_credential")
    return value if isinstance(value, dict) else _fail("invalid_connector_credential")


def _backup(database, info):
    path = database.with_name("." + database.name + ".backup-" + secrets.token_hex(8))
    try:
        output = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        _fail("backup_failed")
    try:
        try:
            os.fchmod(output, 0o600)
            _owner(output, info, "backup_failed")
            source = os.open(database, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(output, "wb", closefd=False) as destination, \
                    os.fdopen(source, "rb") as original:
                shutil.copyfileobj(original, destination)
                destination.flush()
                os.fsync(destination.fileno())
        except Failure:
            raise
        except OSError:
            _fail("backup_failed")
    finally:
        os.close(output)


def _replace(database, info, expected, guard, database_object):
    if _digest(database) != expected:
        _fail("database_changed")
    _backup(database, info)
    if _digest(database) != expected:
        _fail("database_changed")
    descriptor, name = tempfile.mkstemp(dir=database.parent, prefix=".connector-", suffix=".stage")
    os.close(descriptor)
    stage = Path(name)
    try:
        _save(database_object, stage)
        verified = _open(stage, database_object.password)
        if len(verified.entries) != len(database_object.entries):
            _fail("vault_verification_failed")
        staged_digest = _digest(stage)
        descriptor = os.open(stage, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                _fail("save_failed")
            _owner(descriptor, info, "save_failed")
            os.fchmod(descriptor, stat.S_IMODE(info.st_mode))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if _digest(database) != expected:
            _fail("database_changed")
        if not guard():
            _fail("config_changed")
        os.replace(stage, database)
        _fsync_dir(database.parent, "save_failed")
        if _digest(database) != staged_digest:
            _fail("commit_uncertain")
    except Failure:
        raise
    except OSError:
        _fail("save_failed")
    finally:
        stage.unlink(missing_ok=True)
        stage.with_suffix(".tmp").unlink(missing_ok=True)


def _write_config(path, value, info, expected):
    data = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(data) > CONFIG_LIMIT:
        _fail("config_too_large")
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=".connector-config-", suffix=".tmp")
    temporary = Path(name)
    try:
        try:
            _owner(descriptor, info, "config_write_failed")
            os.fchmod(descriptor, stat.S_IMODE(info.st_mode))
            with os.fdopen(descriptor, "wb", closefd=False) as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
        except Failure:
            raise
        except OSError:
            _fail("config_write_failed")
        current, _ = _safe(path, "config", CONFIG_LIMIT)
        if current != expected:
            _fail("config_changed")
        os.replace(temporary, path)
        _fsync_dir(path.parent, "config_write_failed")
    finally:
        os.close(descriptor)
        temporary.unlink(missing_ok=True)


def _unchanged(path, raw):
    def guard():
        try:
            current, _ = _safe(path, "config", CONFIG_LIMIT)
        except Failure:
            return False
        return current == raw
    return guard


def readblob(config_path, vault_id):
    """Read and parse the connector JSON entry referenced by the service config."""
    config, _, _, _, path = _load_config(config_path, vault_id)
    database = Path(config["database"])
    _metadata(database)
    return _payload(_entry(_open(database, _read_master(path, config)), config.get("connector_entry")))


def update(config_path, vault_id, transform):
    """Apply ``transform(connector_dict)`` to the referenced entry atomically."""
    config, _, raw, _, path = _load_config(config_path, vault_id)
    selected = _entry_id(config.get("connector_entry"))
    database = Path(config["database"])
    descriptor = _lock(database)
    try:
        database_info = _metadata(database)
        expected = _digest(database)
        database_object = _open(database, _read_master(path, config))
        entry = _entry(database_object, selected)
        replacement = _dump(transform(_payload(entry)))
        entry.save_history()
        entry.password = replacement
        entry.url = ""
        _replace(database, database_info, expected, _unchanged(path, raw), database_object)
        return selected
    finally:
        os.close(descriptor)


def migrate(config_path, source_path, vault_id):
    """Move the complete legacy connector JSON into one entry and update config."""
    config, document, raw, info, path = _load_config(config_path, vault_id)
    if "connector_entry" in config:
        _fail("connector_entry_exists")
    payload = _dump(_read_source(source_path))
    database = Path(config["database"])
    descriptor = _lock(database)
    try:
        database_info = _metadata(database)
        expected = _digest(database)
        database_object = _open(database, _read_master(path, config))
        try:
            entry = database_object.add_entry(database_object.root_group,
                                              "Connector credentials", "", payload, "")
        except Exception:
            _fail("entry_creation_failed")
        entry.url = ""
        entry_id = entry.uuid.hex
        _replace(database, database_info, expected, _unchanged(path, raw), database_object)
        updated = {**document, "vaults": [{**row, "connector_entry": entry_id} if row["id"] == vault_id else row
                                           for row in document["vaults"]]}
        _write_config(path, updated, info, raw)
        return entry_id
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", required=True, help="Registered vault ID")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    arguments = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run this migration command as root.")
    try:
        entry_id = migrate(arguments.config, arguments.source, arguments.vault)
    except Failure as error:
        print(json.dumps({"ok": False, "status": error.code, "source_preserved": True}))
        raise SystemExit(1) from None
    except Exception:
        print(json.dumps({"ok": False, "status": "connector_store_failed",
                          "source_preserved": True}))
        raise SystemExit(1) from None
    print(json.dumps({"ok": True, "status": "migrated", "entry_id": entry_id, "vault_id": arguments.vault,
                      "source_preserved": True}))


if __name__ == "__main__":
    main()
