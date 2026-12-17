import base64
import hashlib
import hmac
import os
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path

from pykeepass import PyKeePass, create_database

from kdbx_ai.protocol import Failure
from kdbx_ai.vault import Vault


CHILD = Path(os.environ.get("KDBX_TEST_CHILD", "build/keepassxc-test/kdbx-ai-child")).resolve()
URL = "https://fixture.example/login"


def code_at(seed, timestamp):
    digest = hmac.digest(seed, (timestamp // 30).to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % 1000000:06d}"


class VaultTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name) / "test.kdbx"
        self.master = secrets.token_urlsafe(32)
        self.password = secrets.token_urlsafe(30) + "\n" + secrets.token_urlsafe(12)
        self.seed = secrets.token_bytes(10)
        db = create_database(self.file, password=self.master)
        source = db.add_entry(db.root_group, "Reference source", "example", self.password, URL)
        entry = db.add_entry(db.root_group, "Reference", "example",
                             "{REF:P@I:" + source.uuid.hex.upper() + "}", URL)
        self.entry_id = entry.uuid.hex
        entry.otp = "otpauth://totp/test?secret=" + base64.b32encode(self.seed).decode()
        db.save()

    def unlock(self):
        child = Vault(CHILD, self.file)
        self.addCleanup(child.close)
        child.request("unlock", test_password=self.master)
        return child

    def test_unlock_distinguishes_authentication_damage_and_timeout(self):
        malformed = self.file.with_name("damaged.kdbx")
        malformed.write_bytes(self.file.read_bytes()[:16])
        for file, password, timeout, expected in (
            (self.file, "", 30, "unlock_empty"),
            (self.file, secrets.token_urlsafe(32), 30, "vault_authentication_failed"),
            (malformed, self.master, 30, "vault_open_failed"),
            (self.file, self.master, 0, "unlock_timeout"),
        ):
            with self.subTest(expected=expected):
                child = Vault(CHILD, file)
                try:
                    with self.assertRaisesRegex(Failure, "^" + expected + "$"):
                        child.request("unlock", test_password=password, timeout=timeout)
                finally:
                    child.close()

    def test_private_protocol_and_short_totp(self):
        child = self.unlock()
        reply = child.request("login", id=self.entry_id)
        self.assertTrue(reply["password"] == self.password, "password reference did not resolve")
        fields = {"ok", "username", "password", "has_otp", "domain"}
        if sys.platform == "darwin":
            fields.add("origin")
            self.assertEqual(reply["origin"], "https://fixture.example")
        self.assertEqual(set(reply), fields)
        self.assertEqual(reply["domain"], "fixture.example")
        self.assertTrue(reply["has_otp"] is True)
        before = int(time.time())
        totp = child.request("totp", id=self.entry_id)
        now = int(time.time())
        self.assertTrue(totp["otp"] in {code_at(self.seed, when) for when in (before, now)}, "TOTP mismatch")
        self.assertTrue(0 < totp["valid_for"] <= 30)
        for blocked in ("show", "export", "list", "get-field"):
            with self.assertRaises(Failure):
                child.request(blocked, id=self.entry_id)

    def test_rejects_recursive_and_cross_field_references(self):
        db = PyKeePass(self.file, password=self.master)
        reference = db.find_entries(title="Reference", first=True)
        source = db.find_entries(title="Reference source", first=True)
        source.password = "{REF:P@I:" + reference.uuid.hex + "}"
        other = db.add_entry(db.root_group, "Other", "{REF:P@I:" + source.uuid.hex + "}", "synthetic", URL)
        db.save()
        child = self.unlock()
        for uuid in (reference.uuid, other.uuid):
            with self.assertRaisesRegex(Failure, "entry_unavailable"):
                child.request("login", id=uuid.hex)

    def test_metadata_search_and_pagination(self):
        db = PyKeePass(self.file, password=self.master)
        team = db.add_group(db.root_group, "Team US")
        duplicate = db.add_entry(team, "Reference", "example", self.password)
        other = db.add_entry(team, "Same host", "example", self.password,
                             "https://fixture.example/login?token=" + self.master)
        protected = db.add_entry(team, "Hidden", "example", self.password)
        protected._set_string_field("Title", self.master, protected=True)
        protected._set_string_field("URL", "https://hidden.example/", protected=True)
        for count in range(21):
            db.add_entry(team, f"Page fixture {count}", "example", self.password)
        db.save()
        child = self.unlock()
        for item in (duplicate, protected):
            self.assertNotIn("origin", child.request("login", id=item.uuid.hex))
        result = child.request("entries", query="referenCe US", offset=0)
        self.assertEqual(result, {"ok": True, "next_offset": None, "entries": [
            {"id": duplicate.uuid.hex, "title": "Reference", "groups": [db.root_group.name, "Team US"],
             "domain": None},
        ]})
        by_host = child.request("entries", query="fixture.example same", offset=0)
        self.assertEqual(by_host["entries"], [
            {"id": other.uuid.hex, "title": "Same host", "groups": [db.root_group.name, "Team US"],
             "domain": "fixture.example"},
        ])
        self.assertEqual(child.request("entries", query="hidden.example", offset=0)["entries"], [])
        metadata = child.request("entries", query="Team US", offset=0)["entries"]
        self.assertIn({"id": protected.uuid.hex, "title": "", "groups": [db.root_group.name, "Team US"],
                       "domain": None}, metadata)
        first = child.request("entries", query="Page fixture", offset=0)
        second = child.request("entries", query="Page fixture", offset=first["next_offset"])
        self.assertEqual(first["next_offset"], 20)
        self.assertIsNone(second["next_offset"])
        self.assertEqual(len({row["id"] for row in first["entries"] + second["entries"]}), 21)

    def test_url_write_requires_approval_and_respects_external_changes(self):
        child = self.unlock()
        stale = self.unlock()
        checksum = hashlib.sha256(self.file.read_bytes()).digest()
        change = {"id": self.entry_id, "url": "https://approved.example/"}
        with self.assertRaisesRegex(Failure, "^url_write_declined$"):
            child.request("write_url", **change, test_url_confirmation=False)
        self.assertEqual(hashlib.sha256(self.file.read_bytes()).digest(), checksum)
        self.assertEqual(child.request("write_url", **change, test_url_confirmation=True), {"ok": True})
        with self.assertRaisesRegex(Failure, "^vault_changed$"):
            stale.request("write_url", id=self.entry_id, url="https://stale.example/", test_url_confirmation=True)
        reopened = PyKeePass(self.file, password=self.master)
        self.assertEqual(reopened.find_entries(title="Reference", first=True).url, change["url"])

    def test_saved_entry_and_stale_writer(self):
        writer = self.unlock()
        stale_writer = self.unlock()
        first = writer.create("Generated first", "example", URL)
        second = writer.create("Generated second", "example", URL)
        checksum = hashlib.sha256(self.file.read_bytes()).digest()
        with self.assertRaisesRegex(Failure, "^vault_changed$"):
            stale_writer.create("Stale write", "example", URL)
        self.assertTrue(hashlib.sha256(self.file.read_bytes()).digest() == checksum)
        reopened = PyKeePass(self.file, password=self.master)
        for title, expected in (("Generated first", first), ("Generated second", second)):
            entry = reopened.find_entries(title=title, first=True)
            self.assertTrue(entry is not None and entry.uuid.hex == expected and len(entry.password) >= 24)
        self.assertIsNone(reopened.find_entries(title="Stale write", first=True))


if __name__ == "__main__":
    unittest.main()
