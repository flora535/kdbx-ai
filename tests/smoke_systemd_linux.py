#!/usr/bin/env python3
"""Root-only systemd integration smoke for an installed kdbx-ai release.

Expected CI invocation (Ubuntu 24.04, root, artifact already installed):

    sudo -E uv run python tests/smoke_systemd_linux.py --prefix /opt/kdbx-ai-validation

Optional browser cache/HOME proof:

    sudo -E uv run python tests/smoke_systemd_linux.py --prefix /opt/kdbx-ai-validation --browser-smoke tests/smoke_camoufox_linux.py

The invoking sudo user (SUDO_UID) becomes the authorized Agent UID; pass
--client-user when the controller is already root.  The vault, master and
config are synthetic.  Only UUID-derived fixture paths are written and
removed; installed releases, real kdbx-ai units and real vaults never change.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid

REPO = Path(__file__).resolve().parent.parent
SYSTEMD = Path("/etc/systemd/system")
PASSWD = Path("/etc/passwd")
UNIT_TIMEOUT = 30
CLIENT_TIMEOUT = 90

PROBE = textwrap.dedent("""\
    import json, os, socket, sys
    master, path, *ops = sys.argv[1:]
    try:
        os.open(master, os.O_RDONLY)
    except OSError:
        print("master-denied")
    else:
        print("master-readable")
        raise SystemExit(3)
    for op in ops:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(20)
        connection.connect(path)
        with connection.makefile("rwb") as stream:
            stream.write(json.dumps({"op": op}).encode() + b"\\n")
            stream.flush()
            reply = json.loads(stream.readline(131073))
        print(json.dumps({"op": op, "reply": reply}, sort_keys=True))
""")


def run(command, *, timeout=UNIT_TIMEOUT, check=True, **options):
    result = subprocess.run(command, capture_output=True, text=True,
                            timeout=timeout, **options)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, command))} failed: {result.stderr.strip()}")
    return result


def systemctl(*arguments, check=True):
    return run(["systemctl", *arguments], check=check)


def is_active(unit):
    return systemctl("is-active", "--quiet", unit, check=False).returncode == 0


def wait_active(unit, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if is_active(unit):
            return
        time.sleep(0.2)
    state = systemctl("show", "-p", "ActiveState,SubState,Result,ExecMainStatus",
                      "--value", unit, check=False).stdout.strip()
    raise RuntimeError(f"{unit} did not become active: {state}")


def wait_path(path, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() or path.is_symlink():
            return
        time.sleep(0.1)
    raise RuntimeError(f"fixture path did not appear: {path}")


def replace_all(text, replacements):
    replacements = dict(replacements)
    for old in replacements:
        if old not in text:
            raise RuntimeError(f"shipped unit changed; missing {old!r}")
    pattern = "|".join(re.escape(old) for old in sorted(replacements, key=len, reverse=True))
    return re.sub(pattern, lambda match: replacements[match.group()], text)


def service_text(deploy, prefix, token, user, socket_unit, config, master):
    text = "\n".join(line for line in
                     (deploy / "kdbx-ai.service").read_text(encoding="utf-8").splitlines()
                     if line.strip() != "LoadCredential=entry") + "\n"
    text = replace_all(text, [
        ("User=kdbx-ai-runtime", f"User={user}"),
        ("kdbx-ai.socket", socket_unit),
        ("/opt/kdbx-ai", str(prefix)),
        ("/etc/kdbx-ai/config.json", str(config)),
        ("/etc/kdbx-ai/credentials", str(master.parent)),
        ("/var/lib/kdbx-ai", f"/var/lib/{token}"),
        ("/run/kdbx-ai", f"/run/{token}"),
        ("StateDirectory=kdbx-ai", f"StateDirectory={token}"),
        ("CacheDirectory=kdbx-ai", f"CacheDirectory={token}"),
        ("RuntimeDirectory=kdbx-ai/service", f"RuntimeDirectory={token}/service"),
        ("HOME=%S/kdbx-ai", f"HOME=%S/{token}"),
        ("XDG_STATE_HOME=%S/kdbx-ai", f"XDG_STATE_HOME=%S/{token}"),
        ("XDG_CACHE_HOME=%C/kdbx-ai", f"XDG_CACHE_HOME=%C/{token}"),
    ])
    if f"ExecStart={prefix}/current/venv/bin/python -m kdbx_ai.linux_service " not in text:
        raise RuntimeError("fixture substitutions changed the installed runtime path")
    if f"User={user}" not in text or "DynamicUser=yes" not in text:
        raise RuntimeError("service unit lost DynamicUser semantics")
    if "LoadCredential=vaults:" not in text:
        raise RuntimeError("service unit lost the per-vault LoadCredential binding")
    return text


def browser_text(base, python, script, token, user):
    if base.count("\nType=exec\n") != 1:
        raise RuntimeError("service unit Type=exec changed")
    lines, replaced = [], False
    for line in base.splitlines():
        if line == "Type=exec":
            line = "Type=oneshot"
        elif line.startswith("ExecStart="):
            if replaced:
                raise RuntimeError("service unit has multiple ExecStart lines")
            line = f"ExecStart={python} -I {script}"
            replaced = True
        lines.append(line)
    if not replaced:
        raise RuntimeError("service unit has no ExecStart")
    text = "\n".join(lines) + "\n"
    required = ("Type=oneshot", f"User={user}", "DynamicUser=yes",
                f"StateDirectory={token}", f"CacheDirectory={token}",
                f"Environment=HOME=%S/{token}",
                f"Environment=XDG_CACHE_HOME=%C/{token}",
                f"Environment=XDG_STATE_HOME=%S/{token}")
    if any(value not in text for value in required):
        raise RuntimeError("derived browser unit lost the service sandbox")
    return text


def socket_text(deploy, token):
    text = replace_all((deploy / "kdbx-ai.socket").read_text(encoding="utf-8"),
                       [("/run/kdbx-ai", f"/run/{token}")])
    listens = [line.split("=", 1)[1] for line in text.splitlines()
               if line.startswith("ListenStream=")]
    if len(listens) != 1:
        raise RuntimeError("shipped socket unit must have exactly one ListenStream")
    return text, Path(listens[0])


def write_file(path, text, mode):
    write_bytes(path, text.encode("utf-8"), mode)


def write_bytes(path, data, mode):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def make_fixture(work, master, title):
    from pykeepass import create_database

    database_path = work / "fixture.kdbx"
    password = secrets.token_urlsafe(24)
    database = create_database(database_path, password=master)
    database.add_entry(database.root_group, title, "synthetic-agent", password,
                       "https://example.invalid/")
    database.save()
    entry_id = database.find_entries(title=title, first=True).uuid.hex
    return database_path, password, entry_id


def actor(spec):
    spec = spec or os.environ.get("SUDO_UID")
    if not spec:
        raise SystemExit("--client-user is required when SUDO_UID is unset")
    try:
        account = pwd.getpwuid(int(spec)) if str(spec).isdigit() else pwd.getpwnam(str(spec))
    except (KeyError, ValueError):
        raise SystemExit(f"client user does not exist: {spec}") from None
    if account.pw_uid == 0:
        raise SystemExit("client user must be non-root")
    return account


def as_user(account, command, timeout=CLIENT_TIMEOUT):
    environment = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": "/tmp",
                   "LANG": "C.UTF-8"}
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                          user=account.pw_uid, group=account.pw_gid,
                          extra_groups=[], cwd="/", env=environment)


def process_ids(pid):
    values = {}
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith(("Uid:", "Gid:")):
            values[line.split(":", 1)[0]] = int(line.split()[1])
    return values["Uid"], values["Gid"]


def credentials_directory(pid):
    values = [part.split(b"=", 1)[1] for part in
              Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
              if part.startswith(b"CREDENTIALS_DIRECTORY=")]
    if len(values) != 1:
        raise RuntimeError("DynamicUser service lacks CREDENTIALS_DIRECTORY")
    # The credential mount is private to the service mount namespace.
    directory = Path(f"/proc/{pid}/root") / os.fsdecode(values[0]).lstrip("/")
    if not (directory / ("vaults_master-" + "a" * 32)).is_file():
        raise RuntimeError("LoadCredential master is not visible in the service namespace")
    return directory


def remove_fixture(path, token):
    if token not in str(path):
        raise RuntimeError(f"refusing to remove non-fixture path: {path}")
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def cleanup(units, unit_files, paths, token):
    for unit in units:
        try:
            systemctl("stop", unit, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
    for path in unit_files:
        remove_fixture(path, token)
    try:
        systemctl("daemon-reload", check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass
    for path in paths:
        remove_fixture(path, token)


def browser_result(unit, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        logs = run(["journalctl", "--unit", unit, "--output=cat", "--no-pager"],
                   timeout=UNIT_TIMEOUT, check=False).stdout
        for line in logs.splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict) and value.get("registration") is True:
                return value
        time.sleep(0.5)
    raise RuntimeError("browser smoke emitted no expected synthetic JSON")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--prefix", type=Path, required=True,
                        help="root-owned installed prefix containing current/")
    parser.add_argument("--client-user",
                        help="authorized non-root Agent user (default: SUDO_UID)")
    parser.add_argument("--browser-smoke", type=Path, metavar="PATH",
                        help="optional synthetic Camoufox script to run as a derived oneshot unit")
    arguments = parser.parse_args()

    if not sys.platform.startswith("linux"):
        parser.error("this smoke only runs on a Linux systemd host")
    if os.geteuid() != 0:
        parser.error("run as root (sudo -E ...), or pass --client-user as root")

    prefix = Path(arguments.prefix).expanduser().absolute()
    python = prefix / "current/venv/bin/python"
    child = prefix / "current/libexec/kdbx-ai-vault"
    for path in (prefix, python, child):
        if not path.exists():
            raise SystemExit(f"installed artifact missing: {path}")
        if os.stat(path).st_uid != 0:
            raise SystemExit(f"installed artifact is not root-owned: {path}")
    if not os.access(python, os.X_OK) or not os.access(child, os.X_OK):
        raise SystemExit("installed python/child is not executable")
    if any(character.isspace() for character in str(prefix)):
        raise SystemExit("--prefix must not contain whitespace")
    deploy = prefix / "current/deploy"
    if not (deploy / "kdbx-ai.service").is_file():
        deploy = REPO / "deploy"
    browser_source = None
    if arguments.browser_smoke:
        browser_source = Path(arguments.browser_smoke).expanduser().absolute()
        if not browser_source.is_file():
            raise SystemExit(f"browser smoke script missing: {browser_source}")
        if browser_source.stat().st_size > 2 * 1024 * 1024:
            raise SystemExit("browser smoke script is unexpectedly large")

    account = actor(arguments.client_user)
    try:
        nobody = pwd.getpwnam("nobody")
    except KeyError:
        raise SystemExit("nobody account is required for the denied-UID check") from None
    if account.pw_uid == nobody.pw_uid:
        raise SystemExit("client user must not be nobody")

    rows = [line.split(":") for line in PASSWD.read_text(encoding="utf-8").splitlines()]
    permanent_uids = {int(row[2]) for row in rows if len(row) >= 3 and row[2].isdigit()}

    run_id = uuid.uuid4().hex
    user = f"kdbx-v-{run_id[:8]}"
    token = f"kdbx-ai-smoke-{run_id}"
    service = f"{token}.service"
    socket_unit = f"{token}.socket"
    browser_unit = f"{token}-browser.service"
    config_dir = Path("/etc") / token
    config = config_dir / "config.json"
    master = config_dir / "credentials" / ("master-" + "a" * 32)
    socket_unit_text, socket_path = socket_text(deploy, token)
    state_link = Path("/var/lib") / token
    state_private = Path("/var/lib/private") / token
    cache_link = Path("/var/cache") / token
    cache_private = Path("/var/cache/private") / token
    unit_files = [SYSTEMD / service, SYSTEMD / socket_unit]
    units = [service, socket_unit]
    cleanup_paths = [config_dir, Path("/run") / token, state_link, state_private,
                     cache_link, cache_private]

    try:
        with tempfile.TemporaryDirectory(prefix=f"{token}-", dir="/var/tmp") as temporary:
            work = Path(temporary)
            os.chmod(work, 0o700)
            config_dir.mkdir(mode=0o755)
            os.chmod(config_dir, 0o755)
            master_value = secrets.token_urlsafe(32)
            master.parent.mkdir(mode=0o700)
            write_file(master, master_value, 0o600)
            title = f"Smoke {run_id[:12]}"
            database, password, entry_id = make_fixture(work, master_value, title)
            settings = {"child": str(child), "client_uid": account.pw_uid, "socket": str(socket_path),
                        "vaults": [{"id": "a" * 32, "name": "Synthetic", "database": str(state_link / "vault.kdbx"),
                                    "master_credential": "vaults_master-" + "a" * 32, "login_hosts": {}}]}
            write_file(config, json.dumps(settings, indent=2) + "\n", 0o644)
            # Match linux_enroll: root-owned state directory and 0600 vault.
            # systemd must migrate/chown/idmap this into DynamicUser state.
            state_link.mkdir(mode=0o700)
            os.chmod(state_link, 0o700)
            data = database.read_bytes()
            target = state_link / "vault.kdbx"
            write_bytes(target, data, 0o600)
            base_service = service_text(deploy, prefix, token, user, socket_unit, config, master)
            write_file(unit_files[0], base_service, 0o644)
            write_file(unit_files[1], socket_unit_text, 0o644)

            systemctl("daemon-reload")
            systemctl("start", socket_unit)
            wait_path(socket_path)
            if is_active(service):
                raise RuntimeError("service started before the first socket connection")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as trigger:
                trigger.settimeout(10)
                trigger.connect(str(socket_path))
            wait_active(service)

            pid = int(systemctl("show", "-p", "MainPID", "--value", service).stdout.strip())
            if pid <= 0:
                raise RuntimeError("service has no MainPID")
            uid, _ = process_ids(pid)
            if uid == 0:
                raise RuntimeError("DynamicUser service process is root")
            if uid in permanent_uids:
                raise RuntimeError(f"transient service UID {uid} appears in /etc/passwd")
            credentials_directory(pid)
            if not (Path(f"/proc/{pid}/root/var/lib") / token).is_dir():
                raise RuntimeError("service namespace lacks the managed StateDirectory")
            command_line = (Path(f"/proc/{pid}/cmdline").read_bytes()
                            .replace(b"\0", b" ").decode(errors="replace"))
            if (str(python) not in command_line
                    or "-m kdbx_ai.linux_service" not in command_line
                    or str(config) not in command_line):
                raise RuntimeError(f"service is not the installed runtime: {command_line}")

            command = [str(python), "-I", "-m", "kdbx_ai.linux_client",
                       "--socket", str(socket_path), "entries", "--query", title]
            authorized = as_user(account, command)
            if authorized.returncode != 0:
                raise RuntimeError(f"authorized client failed: {authorized.stdout} {authorized.stderr}")
            response = json.loads(authorized.stdout)
            entries = response.get("entries")
            if response.get("ok") is not True or not isinstance(entries, list) or len(entries) != 1:
                raise RuntimeError(f"authorized metadata response was wrong: {authorized.stdout}")
            row = entries[0]
            if row.get("id") != entry_id or row.get("title") != title:
                raise RuntimeError(f"unexpected entry metadata: {row}")
            visible = authorized.stdout + authorized.stderr + json.dumps(response)
            if password in visible or master_value in visible or "password" in response:
                raise RuntimeError("authorized metadata leaked a secret")

            denied = as_user(nobody, command)
            if denied.returncode == 0:
                raise RuntimeError("nobody was allowed to query entries")
            try:
                denied_response = json.loads(denied.stdout)
            except ValueError:
                raise RuntimeError(f"nobody response was not JSON: {denied.stdout}") from None
            if (denied_response.get("ok") is not False
                    or denied_response.get("error") not in {"connection_closed",
                                                             "service_unavailable"}
                    or title in denied.stdout):
                raise RuntimeError(f"nobody was not cleanly denied: {denied.stdout}")

            probe = as_user(account, [str(python), "-I", "-c", PROBE, str(master),
                                      str(socket_path), "write_url", "create", "totp",
                                      "connector_config", "passwd"])
            lines = probe.stdout.splitlines()
            if probe.returncode != 0 or lines[:1] != ["master-denied"]:
                raise RuntimeError(f"client could read the master or probe failed: {probe.stdout} {probe.stderr}")
            if len(lines) != 6:
                raise RuntimeError(f"direct operation probe was incomplete: {probe.stdout}")
            for line in lines[1:]:
                item = json.loads(line)
                if item.get("reply") != {"ok": False, "error": "operation_not_allowed"}:
                    raise RuntimeError(f"client operation was not rejected: {line}")

            if target.read_bytes() != data:
                raise RuntimeError("synthetic vault changed during read-only smoke")

            # Exercise the actual directory LoadCredential path and adding a second
            # independently encrypted vault after DynamicUser has claimed state.
            from pykeepass import PyKeePass
            from kdbx_ai.linux_enroll import enroll
            second_source = work / "second.kdbx"
            shutil.copyfile(database, second_source)
            second_db = PyKeePass(second_source, password=master_value)
            second_db.entries[0].title = "Secondary only"
            second_master = secrets.token_urlsafe(32)
            second_db.password = second_master; second_db.save()
            enroll(second_source, second_master, account.pw_name, child, config, state_link)
            registered = json.loads(config.read_text())["vaults"]
            assert len(registered) == 2 and registered[0]["id"] == "a" * 32
            systemctl("restart", service)
            wait_active(service)
            scoped = as_user(account, [str(python), "-I", "-m", "kdbx_ai.linux_client", "--socket", str(socket_path),
                "entries", "--vault", registered[1]["id"], "--query", "Secondary only"])
            scoped_reply = json.loads(scoped.stdout)
            assert scoped_reply["ok"] and len(scoped_reply["entries"]) == 1
            assert scoped_reply["entries"][0]["vault_id"] == registered[1]["id"]

            # Rotate through the installed production child, preserving DynamicUser ownership.
            from test_password import Terminal, CURRENT, NEW, CONFIRM
            replacement_master = secrets.token_urlsafe(32)
            owner = (target.stat().st_uid, target.stat().st_gid)
            terminal = Terminal(["--passwd", target, master], executable=child)
            try:
                terminal.answer(CURRENT, master_value)
                terminal.answer(NEW, replacement_master)
                terminal.answer(CONFIRM, replacement_master)
                rotated, code = terminal.result()
                assert code == 0 and rotated["credential_updated"], "production rotation failed"
                assert master_value.encode() not in terminal.output and replacement_master.encode() not in terminal.output
                assert Path(rotated["backup"]).read_bytes() == data, "old encrypted backup differs"
                assert (target.stat().st_uid, target.stat().st_gid) == owner, "rotation changed service ownership"
                assert target.stat().st_mode & 0o777 == 0o600
                assert master.read_text() == replacement_master and master.stat().st_uid == 0
                assert master.stat().st_mode & 0o777 == 0o600
            finally:
                terminal.close()
            master_value = replacement_master
            systemctl("restart", service)
            wait_active(service)
            authorized = as_user(account, command)
            assert authorized.returncode == 0 and json.loads(authorized.stdout)["entries"][0]["id"] == entry_id, \
                "restarted service could not unlock with the new systemd credential"

            if browser_source is not None:
                browser_script = config_dir / "browser-smoke.py"
                shutil.copyfile(browser_source, browser_script)
                os.chmod(browser_script, 0o644)
                os.chown(browser_script, 0, 0)
                units.insert(0, browser_unit)
                unit_files.append(SYSTEMD / browser_unit)
                browser_unit_text = browser_text(base_service, python, browser_script, token, user)
                if os.environ.get("GITHUB_TOKEN"):
                    environment_file = config_dir / "github.env"
                    write_file(environment_file, f"GITHUB_TOKEN={os.environ['GITHUB_TOKEN']}\n", 0o600)
                    browser_unit_text += f"\n[Service]\nEnvironmentFile={environment_file}\n"
                write_file(unit_files[-1], browser_unit_text, 0o644)
                systemctl("daemon-reload")
                systemctl("stop", service)
                if is_active(service):
                    raise RuntimeError("service did not stop before the derived browser unit")
                try:
                    started = run(["systemctl", "start", browser_unit],
                                  timeout=300, check=False)
                except subprocess.TimeoutExpired:
                    systemctl("stop", browser_unit, check=False)
                    raise RuntimeError("browser smoke exceeded five minutes") from None
                if started.returncode != 0:
                    state = systemctl("show", "-p", "Result,ExecMainStatus,ActiveState,SubState",
                                      "--value", browser_unit, check=False).stdout.strip()
                    raise RuntimeError(f"browser smoke failed: {state}")
                result = browser_result(browser_unit)
                expected = {"registration": True, "shared_password_confirmation": True,
                            "pending_session_handoff": True,
                            "email_code_continuation": True, "registration_posts": 1}
                if any(result.get(key) != value for key, value in expected.items()):
                    raise RuntimeError(f"browser smoke synthetic JSON mismatch: {result}")
                rendered = json.dumps(result)
                if master_value in rendered or password in rendered:
                    raise RuntimeError("browser smoke JSON contained synthetic vault secrets")

            print(f"OK {token}: socket activation, DynamicUser uid {uid} ({user}), "
                  "LoadCredential unlock, authorized metadata, nobody denied, "
                  "write/secret requests rejected, master protected, read-only queries preserved vault, "
                  "owner password rotation and fresh LoadCredential unlock"
                  + (", browser cache/HOME smoke" if browser_source is not None else ""))
    except Exception:
        for unit in units:
            logs = run(["journalctl", "--unit", unit, "--output=cat", "--no-pager", "-n", "50"],
                       check=False).stdout
            print(f"{unit}:\n{logs}", file=sys.stderr)
        raise
    finally:
        cleanup(units, unit_files, cleanup_paths, token)


if __name__ == "__main__":
    main()
