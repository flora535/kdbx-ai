"""Production Linux inherited-descriptor unlock tests.

These tests exercise the release child (no KDBX_AI_ENABLE_TEST_UNLOCK).  They
never read a real vault: each case creates a small synthetic database with a
random password in a temporary directory.
"""

import json
import os
import secrets
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pykeepass import create_database

from kdbx_ai.protocol import Failure
from kdbx_ai.vault import MAX_UNLOCK_FD, Vault


CHILD = Path(os.environ.get("KDBX_TEST_LINUX_CHILD", "build/kdbx-ai-vault")).resolve()
LINUX = sys.platform.startswith("linux")
MAX_PAYLOAD = 16 * 1024


def write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


@unittest.skipUnless(CHILD.is_file(), f"production child not built: {CHILD}")
class LinuxUnlockTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.file = self.directory / "synthetic.kdbx"
        self.master = secrets.token_urlsafe(32)
        create_database(self.file, password=self.master).save()

    def close(self, vault):
        self.addCleanup(vault.close)
        return vault

    def pipe(self, data):
        read_fd, write_fd = os.pipe()
        try:
            write_all(write_fd, data)
        finally:
            os.close(write_fd)
        return read_fd

    def vault_fd(self, fd):
        try:
            return Vault(CHILD, self.file, unlock_fd=fd)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def vault(self, data):
        return self.vault_fd(self.pipe(data))

    def raw_unlock(self, descriptor_value):
        environment = os.environ.copy()
        environment["KDBX_AI_UNLOCK_FD"] = descriptor_value
        environment["QT_QPA_PLATFORM"] = "offscreen"
        process = subprocess.Popen(
            [os.fspath(CHILD), os.fspath(self.file)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=environment,
        )
        try:
            process.stdin.write(b'{"op":"unlock"}\n')
            process.stdin.flush()
            ready, _, _ = select.select([process.stdout], [], [], 20)
            self.assertTrue(ready, "child did not answer the unlock request")
            line = process.stdout.readline()
            self.assertTrue(line.endswith(b"\n"), "child response was not framed")
            self.assertNotIn(self.master.encode(), line, "response leaked the master password")
            return json.loads(line)
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            process.stdout.close()

    def test_valid_descriptor_and_wrong_password(self):
        vault = self.close(self.vault(self.master.encode()))
        self.assertEqual(vault.request("unlock"), {"ok": True})

        wrong = self.close(self.vault(secrets.token_urlsafe(32).encode()))
        with self.assertRaisesRegex(Failure, "^vault_authentication_failed$"):
            wrong.request("unlock")

    def test_descriptor_framing_and_empty_secret(self):
        framed = self.close(self.vault(self.master.encode() + b"\n"))
        self.assertEqual(framed.request("unlock"), {"ok": True})

        crlf = self.close(self.vault(self.master.encode() + b"\r\n"))
        self.assertEqual(crlf.request("unlock"), {"ok": True})

        empty = self.close(self.vault(b""))
        with self.assertRaisesRegex(Failure, "^unlock_empty$"):
            empty.request("unlock")

    def test_oversized_descriptor_payload_is_rejected(self):
        oversized = self.directory / "oversized.secret"
        oversized.write_bytes(b"x" * (MAX_PAYLOAD + 1))
        fd = os.open(oversized, os.O_RDONLY)
        vault = self.close(self.vault_fd(fd))
        with self.assertRaisesRegex(Failure, "^unlock_credential_invalid$"):
            vault.request("unlock")

    def test_invalid_descriptor_and_payload_are_rejected(self):
        # A character device is not an acceptable credential source.
        device = self.close(self.vault_fd(os.open(os.devnull, os.O_RDONLY)))
        with self.assertRaisesRegex(Failure, "^unlock_credential_invalid$"):
            device.request("unlock")

        invalid_utf8 = self.close(self.vault(b"\xff\xfe"))
        with self.assertRaisesRegex(Failure, "^unlock_credential_invalid$"):
            invalid_utf8.request("unlock")

        embedded_nul = self.close(self.vault(b"not-a-password\x00trailing"))
        with self.assertRaisesRegex(Failure, "^unlock_credential_invalid$"):
            embedded_nul.request("unlock")

    def test_invalid_environment_descriptor_values_are_rejected(self):
        for value in ("", "abc", "-1", "0", "1", "2", "9", str(MAX_UNLOCK_FD)):
            with self.subTest(value=value):
                self.assertEqual(self.raw_unlock(value),
                                 {"ok": False, "error": "unlock credential invalid"})

    def test_parent_consumes_descriptor_once(self):
        fd = self.pipe(self.master.encode())
        vault = Vault(CHILD, self.file, unlock_fd=fd)
        self.addCleanup(vault.close)
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertEqual(vault.request("unlock"), {"ok": True})

    def test_closed_descriptor_is_rejected_before_spawn(self):
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        os.close(write_fd)
        with self.assertRaisesRegex(Failure, "^invalid_arguments$"):
            Vault(CHILD, self.file, unlock_fd=read_fd)

    def test_production_rejects_json_password_and_test_fields(self):
        for fields in (
            {"password": self.master},
            {"test_password": self.master},
            {"test_native": True},
            {"test_cancel": True},
        ):
            with self.subTest(fields=sorted(fields)):
                # The descriptor contains the valid secret.  If the release
                # child honoured any of these fields, the request would unlock.
                vault = self.close(self.vault(self.master.encode()))
                with self.assertRaisesRegex(Failure, "^invalid_request$"):
                    vault.request("unlock", **fields)

    def test_release_without_descriptor_fails_closed(self):
        vault = self.close(Vault(CHILD, self.file))
        with self.assertRaisesRegex(Failure, "^unlock_credential_unavailable$"):
            vault.request("unlock", timeout=20)

    def test_release_rejects_writes_and_preserves_database(self):
        before = self.file.read_bytes()
        vault = self.close(self.vault(self.master.encode()))
        vault.request("unlock")
        for operation in ("create", "write_url", "delete", "update"):
            with self.subTest(operation=operation), self.assertRaises(Failure):
                vault.request(operation, title="Rejected", username="Rejected", url="https://fixture.invalid/")
        self.assertEqual(self.file.read_bytes(), before)

    def test_connector_config_is_literal_and_requires_an_entry_without_url(self):
        from pykeepass import PyKeePass
        database = PyKeePass(self.file, password=self.master)
        payload = {"test": {"key": "{USERNAME}", "allowed_tools": ["query"]}}
        entry = database.add_entry(database.root_group, "Connectors", "not-a-substitution", json.dumps(payload))
        website = database.add_entry(database.root_group, "Website", "user", json.dumps(payload), "https://example.com/")
        database.save()
        vault = self.close(self.vault(self.master.encode()))
        vault.request("unlock")
        self.assertEqual(vault.request("connector_config", id=entry.uuid.hex), {"ok": True, "configuration": payload})
        with self.assertRaisesRegex(Failure, "^invalid_connector_credential$"):
            vault.request("connector_config", id=website.uuid.hex)

    def test_running_broker_reopens_changed_database_without_master_password(self):
        from pykeepass import PyKeePass
        vault = self.close(self.vault(self.master.encode()))
        vault.request("unlock")
        database = PyKeePass(self.file, password=self.master)
        database.add_entry(database.root_group, "New after sync", "user", "synthetic-password")
        database.save()
        rows = vault.request("entries", query="New after sync", offset=0)["entries"]
        self.assertEqual(len(rows), 1)
        changed = self.directory / "changed.kdbx"
        create_database(changed, password="a-different-master-password").save()
        os.replace(changed, self.file)
        with self.assertRaisesRegex(Failure, "^vault_changed$"):
            vault.request("entries", query="", offset=0)


if __name__ == "__main__":
    unittest.main()
