"""Probe the installed official macOS app using a disposable, synthetic database.

Run: uv run --no-project --with pykeepass==4.2.0 --with pynacl \
    python tests/probe_official_backend.py

The default reproduces a 2.8.0 crash when reading a URL-less fixture via the
browser protocol. Add --fixture-urls to run the remaining protocol checks.
Uses custom settings files and refuses an existing running app/browser socket.
Fixture passwords and decrypted replies stay in this process. Only check results
are output. The resident prompt reader is specific to these synthetic fixtures.
"""

import base64
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

from lxml import etree
from nacl.public import Box, PrivateKey, PublicKey
from pykeepass import PyKeePass, create_database


APP = Path("/Applications/KeePassXC.app/Contents/MacOS")
ROOT = Path(__file__).resolve().parents[1]
CLIENT_ID = "kdbx-ai-synthetic-probe"
RESULTS = []
WITH_URLS = "--fixture-urls" in sys.argv[1:]
APP_EXIT = None


def b64(value):
    return base64.b64encode(bytes(value)).decode("ascii")


def resident_cli(database, master, fixture_url):
    process = subprocess.Popen([str(APP / "keepassxc-cli"), "open", "--quiet", str(database)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def prompt():
        output = b""
        deadline = time.monotonic() + 20
        while not output.endswith(b"> "):
            if time.monotonic() >= deadline:
                raise RuntimeError("probe_cli_prompt_timeout")
            if select.select([process.stdout], [], [], 0.2)[0]:
                block = os.read(process.stdout.fileno(), 65536)
                if not block:
                    raise RuntimeError("probe_cli_closed")
                output += block
        return output

    try:
        process.stdin.write((master + "\n").encode())
        process.stdin.flush()
        prompt()
        output = b""
        for command in (b"ls\n", b"ls\n"):
            process.stdin.write(command)
            process.stdin.flush()
            output += prompt()
        url_argument = (' --url "' + fixture_url + '"') if fixture_url else ""
        command = ('add --generate --length 32 --username cli-user' + url_argument
                   + ' "Team US/Work/CLI Generated"\n')
        process.stdin.write(command.encode())
        process.stdin.flush()
        added = prompt()
        process.stdin.write(b'show --show-protected --attributes Password "Team US/Work/CLI Generated"\n')
        process.stdin.flush()
        readback = prompt()
        on_disk = PyKeePass(database, password=master).find_entries(title="CLI Generated", first=True)
        generated_password = on_disk.password if on_disk is not None else ""
        generation_ok = (len(generated_password) == 32 and generated_password.encode() in readback
                         and (on_disk.url or "") == fixture_url
                         and b"Successfully added" in added)
        process.stdin.write(b"exit\n")
        process.stdin.flush()
        process.wait(timeout=5)
        return {"resident_session": process.returncode == 0 and output.count(b"Team US") >= 2,
                "generated_and_saved": generation_ok,
                "generation_stdout_contains_password": generated_password.encode() in added}
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()


class Client:
    def __init__(self, path, association_key):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(10)
        self.socket.connect(str(path))
        self.buffer = ""
        self.private = PrivateKey.generate()
        self.association_key = association_key
        nonce = secrets.token_bytes(24)
        reply = self.exchange({"action": "change-public-keys", "clientID": CLIENT_ID,
                               "publicKey": b64(self.private.public_key), "nonce": b64(nonce)})
        self.box = Box(self.private, PublicKey(base64.b64decode(reply["publicKey"])))

    def close(self):
        self.socket.close()

    def exchange(self, message):
        self.socket.sendall(json.dumps(message).encode())
        decoder = json.JSONDecoder()
        while True:
            try:
                reply, end = decoder.raw_decode(self.buffer)
                self.buffer = self.buffer[end:].lstrip()
                if reply.get("action") == message["action"]:
                    return reply
            except json.JSONDecodeError:
                block = self.socket.recv(1024 * 1024)
                if not block:
                    raise RuntimeError("probe_connection_closed")
                self.buffer += block.decode()

    def request(self, action, **values):
        nonce = secrets.token_bytes(24)
        payload = {"action": action, "id": CLIENT_ID, **values}
        encrypted = self.box.encrypt(json.dumps(payload).encode(), nonce).ciphertext
        reply = self.exchange({"action": action, "clientID": CLIENT_ID,
                               "nonce": b64(nonce), "message": b64(encrypted)})
        if "errorCode" in reply:
            return {"errorCode": reply["errorCode"]}
        returned_nonce = base64.b64decode(reply["nonce"])
        if int.from_bytes(returned_nonce, "little") != (int.from_bytes(nonce, "little") + 1) % (1 << 192):
            raise RuntimeError("probe_nonce_mismatch")
        return json.loads(self.box.decrypt(base64.b64decode(reply["message"]), returned_nonce))

    def associate(self):
        return self.request("test-associate", key=self.association_key)

    def login(self, url):
        return self.request("get-logins", url=url, submitUrl="",
                            keys=[{"id": CLIENT_ID, "key": self.association_key}])


def main():
    global APP_EXIT
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    events = logs / "wide-events.log"
    events.write_text("")
    events.chmod(0o600)
    results = RESULTS

    def record(name, passed, **details):
        row = {"check": name, "passed": bool(passed), **details}
        results.append(row)
        with events.open("a") as log:
            log.write(json.dumps({"operation": "official_backend_probe", **row}) + "\n")
        print(json.dumps(row), flush=True)
        if not passed:
            raise RuntimeError("probe_check_failed:" + name)

    # macOS intentionally ignores TMPDIR for this browser socket (BrowserShared.cpp).
    temporary_root = subprocess.run(["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True,
                                    text=True, check=True).stdout.strip()
    socket_path = Path(temporary_root) / "org.keepassxc.KeePassXC.BrowserServer"
    running = subprocess.run(["pgrep", "-x", "KeePassXC"], capture_output=True)
    if running.returncode == 0 or socket_path.exists():
        raise RuntimeError("probe_refuses_existing_keepassxc_instance_or_socket")

    version = subprocess.run([str(APP / "keepassxc-cli"), "--version"],
                             capture_output=True, text=True, check=True).stdout.strip()
    record("official_version", version == "KeePassXC 2.8.0", version=version)
    with tempfile.TemporaryDirectory(prefix="kdbx-official-fixture-") as directory:
        directory = Path(directory)
        directory.chmod(0o700)
        database = directory / "synthetic.kdbx"
        master = secrets.token_urlsafe(32)
        association = b64(PrivateKey.generate().public_key)
        db = create_database(database, password=master)
        custom = etree.SubElement(db.tree.find("Meta"), "CustomData")
        item = etree.SubElement(custom, "Item")
        etree.SubElement(item, "Key").text = "KPXC_BROWSER_" + CLIENT_ID
        etree.SubElement(item, "Value").text = association
        parent = db.add_group(db.root_group, "Team US")
        group = db.add_group(parent, "Work")
        other_group = db.add_group(db.root_group, "Personal")
        fixture_url = "https://existing.fixture.invalid/" if WITH_URLS else ""
        target = db.add_entry(group, "Shared title", "work-user", secrets.token_urlsafe(30), fixture_url)
        duplicate = db.add_entry(other_group, "Shared title", "personal-user", secrets.token_urlsafe(30), fixture_url)
        source = db.add_entry(group, "Reference source", "ref-user", secrets.token_urlsafe(30), fixture_url)
        reference = db.add_entry(group, "Reference", "ref-user", "{REF:P@I:" + source.uuid.hex.upper() + "}", fixture_url)
        target.otp = "otpauth://totp/probe?secret=" + base64.b32encode(secrets.token_bytes(20)).decode()
        protected = db.add_entry(group, "Protected", "protected-user", secrets.token_urlsafe(30), fixture_url)
        protected._set_string_field("Title", secrets.token_urlsafe(24), protected=True)
        db.save()
        exported = subprocess.run([str(APP / "keepassxc-cli"), "export", "--quiet", str(database)],
                                  input=(master + "\n").encode(), capture_output=True, timeout=20, check=True)
        xml = etree.fromstring(exported.stdout)
        match = next(e for e in xml.findall(".//Entry") if e.findtext("UUID") == b64(target.uuid.bytes))
        record("cli_export_exact_uuid_and_full_group_path",
               [e.findtext("Name") for e in reversed(list(match.iterancestors("Group")))][1:] == ["Team US", "Work"])
        record("cli_export_password_stays_in_probe",
               match.find("String[Key='Password']/Value").text == target.password)
        record("cli_export_retains_protection_flag",
               any(e.find("String[Key='Title']/Value").get("ProtectInMemory") == "True"
                   for e in xml.findall(".//Entry") if e.findtext("UUID") == b64(protected.uuid.bytes)))
        cli_checks = resident_cli(database, master, fixture_url)
        record("cli_resident_session", cli_checks["resident_session"])
        record("cli_resident_generate_save_and_reopen", cli_checks["generated_and_saved"])
        record("cli_generate_save_stdout_omits_password", not cli_checks["generation_stdout_contains_password"])
        config = directory / "config.ini"
        config.write_text("[General]\nConfigVersion=2\nUpdateCheckMessageShown=true\n"
                          "AutoSaveAfterEveryChange=true\nAutoSaveNonDataChanges=true\n"
                          "[Browser]\nEnabled=true\nUpdateBinaryPath=false\n"
                          "AllowGetDatabaseEntriesRequest=true\nAlwaysAllowAccess=true\n"
                          "AlwaysAllowUpdate=true\n[GUI]\nLanguage=en_US\n")
        environment = {**os.environ, "TMPDIR": str(directory)}
        process = None
        client = None
        try:
            with (directory / "app-output.log").open("wb") as app_log:
                process = subprocess.Popen([str(APP / "KeePassXC"), "--config", str(config),
                                            "--localconfig", str(directory / "local.ini"),
                                            "--pw-stdin", str(database)],
                                           stdin=subprocess.PIPE, stdout=app_log, stderr=app_log,
                                           env=environment)
                process.stdin.write((master + "\n").encode())
                process.stdin.close()
                deadline = time.monotonic() + 30
                while not socket_path.exists():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("probe_app_start_failed")
                    time.sleep(0.1)
                client = Client(socket_path, association)
                deadline = time.monotonic() + 30
                while True:
                    reply = client.associate()
                    if reply.get("success") == "true":
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("probe_database_unlock_failed")
                    time.sleep(0.2)
                record("reuse_unlocked_gui", True, pairing="synthetic_preseeded_association")
                listed = client.request("get-database-entries")["entries"]
                record("list_duplicate_titles", len([e for e in listed if e["title"] == "Shared title"]) == 2
                       and all(e["url"] == fixture_url for e in listed), fixture_has_urls=WITH_URLS)
                record("list_metadata_shape", all(set(e) == {"title", "uuid", "url"} for e in listed),
                       fields=sorted(listed[0]))
                record("protected_title_is_resolved_in_metadata",
                       any(e["title"] == protected.title for e in listed),
                       limitation="protection_flags_absent_from_protocol")
                groups = client.request("get-database-groups")["groups"]
                record("group_tree_available", bool(groups))
                for entry in (target, duplicate):
                    response = client.login("keepassxc://by-uuid/" + entry.uuid.hex)
                    matches = response.get("entries", [])
                    record("exact_uuid_" + entry.username, len(matches) == 1
                           and matches[0]["uuid"] == entry.uuid.hex and matches[0]["password"] == entry.password,
                           returned_group=matches[0].get("group") if matches else None)
                record("uuid_lookup_preserves_url", (PyKeePass(database, password=master)
                       .find_entries(uuid=target.uuid, first=True).url or "") == fixture_url)
                response = client.login("keepassxc://by-uuid/" + reference.uuid.hex)
                record("password_reference_resolved", response["entries"][0]["password"] == source.password)
                response = client.request("get-totp", uuid=target.uuid.hex)
                record("totp_by_uuid", isinstance(response.get("totp"), str) and len(response["totp"]) == 6)
                record("unknown_uuid_rejected", "errorCode" in client.login("keepassxc://by-uuid/" + "0" * 32))
                client.close()
                client = Client(socket_path, association)
                record("reconnect_without_master_password", client.associate().get("success") == "true")
                generated = subprocess.run([str(APP / "keepassxc-cli"), "generate", "--length", "32"],
                                           capture_output=True, text=True, check=True).stdout.strip()
                record("official_cli_password_generation", len(generated) == 32)
                before_ids = {entry["uuid"] for entry in listed}
                saved = client.request("set-login", url="https://created.fixture.invalid/", submitUrl="",
                                       login="generated-user", password=generated, group="Work", groupUuid=group.uuid.hex)
                record("set_login_acknowledged", saved.get("error") == "success",
                       response_has_uuid="uuid" in saved)
                after = client.request("get-database-entries")["entries"]
                created = [entry for entry in after if entry["uuid"] not in before_ids]
                record("created_uuid_discovered_by_diff", len(created) == 1)
                created_uuid = created[0]["uuid"]
                readback = client.login("keepassxc://by-uuid/" + created_uuid)["entries"][0]
                record("created_password_and_group_readback", readback["password"] == generated
                       and readback["login"] == "generated-user" and readback["group"] == "Work")
                deadline = time.monotonic() + 10
                persisted = False
                while time.monotonic() < deadline:
                    disk = PyKeePass(database, password=master)
                    entry = next((e for e in disk.entries if e.uuid.hex == created_uuid), None)
                    if entry is not None and entry.password == generated:
                        persisted = True
                        break
                    time.sleep(0.2)
                record("created_password_persisted", persisted)
                record("create_title_derived_from_host", entry.title == "created.fixture.invalid")
                updated_password = secrets.token_urlsafe(30)
                client.request("set-login", url="https://created.fixture.invalid/", submitUrl="",
                               uuid=created_uuid, login="generated-user", password=updated_password)
                record("update_by_uuid", client.login("keepassxc://by-uuid/" + created_uuid)
                       ["entries"][0]["password"] == updated_password)
                client.request("lock-database")
                record("locked_database_rejects_read", "errorCode" in client.login("keepassxc://by-uuid/" + target.uuid.hex))
        finally:
            if client:
                client.close()
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                APP_EXIT = process.returncode
                print(json.dumps({"probe_app_exit": APP_EXIT}), flush=True)
                if subprocess.run(["pgrep", "-x", "KeePassXC"], capture_output=True).returncode != 0:
                    socket_path.unlink(missing_ok=True)
    report = {"version": version, "fixture_has_urls": WITH_URLS, "app_exit": APP_EXIT, "checks": results,
              "limitations": ["association dialog not exercised; fixture is prepaired",
                              "allow-all and allow-update enabled only in temporary test config",
                              "browser password generator requires GUI; CLI generator used instead",
                              "no production integration or real website login tested"]}
    (logs / ("official-backend-probe-urls.json" if WITH_URLS else "official-backend-probe-no-urls.json")).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never expose protocol payloads, app output, or library exception messages.
        code = str(error) if type(error) is RuntimeError and str(error).startswith("probe_") else type(error).__name__
        print(json.dumps({"ok": False, "error": code}), flush=True)
        report = {"ok": False, "error": code, "fixture_has_urls": WITH_URLS,
                  "app_exit": APP_EXIT, "checks": RESULTS}
        (ROOT / "logs" / ("official-backend-probe-urls.json" if WITH_URLS else "official-backend-probe-no-urls.json")).write_text(json.dumps(report, indent=2) + "\n")
        raise SystemExit(1)
