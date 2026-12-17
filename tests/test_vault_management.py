"""Hosted integration cases for the native child with disposable encrypted fixtures."""
import hashlib
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from uuid import UUID

from lxml.etree import SubElement
from pykeepass import PyKeePass, create_database

from kdbx_ai.connector_store import _lock
from kdbx_ai.protocol import Failure
from kdbx_ai.vault import Vault
from kdbx_fixture import add_fields, check_fields, check_sibling
from test_password import Terminal, CURRENT
from test_vault import CHILD


class VaultManagement(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.file = Path(temporary.name).resolve() / "fixture.kdbx"
        self.master = secrets.token_urlsafe(30)
        self.secret = secrets.token_urlsafe(26)
        db = create_database(self.file, password=self.master)
        self.entry = db.add_entry(db.root_group, "Original", "sample", self.secret, "https://example.invalid/").uuid.hex
        db.save()
        self.file.chmod(0o600)
        self.child = self.reopen()
        self.info = self.request("info")

    def reopen(self):
        child = Vault(CHILD, self.file)
        self.addCleanup(child.close)
        child.request("unlock", test_password=self.master)
        return child

    def request(self, action, **kwargs):
        value = self.child.request("manage", args={"action": action, **kwargs})
        self.assertNotIn(self.secret, json.dumps(value))
        self.assertNotIn(self.master, json.dumps(value))
        return value

    def write(self, action, **kwargs):
        result = self.request(action, request_id=secrets.token_hex(16), version=self.info["version"], **kwargs)
        self.info = self.request("info")
        self.assertEqual(self.info["version"], result["version"])
        return result

    def test_idempotent_generation_and_external_lock(self):
        args = dict(request_id=secrets.token_hex(16), version=self.info["version"], title="Web",
                    username="synthetic", group=self.info["root"], url="https://example.invalid", words=8)
        lock = _lock(self.file)
        try:
            with self.assertRaisesRegex(Failure, "vault_busy"):
                self.request("add", **args)
        finally:
            os.close(lock)
        self.child = self.reopen()
        first = self.request("add", **args)
        self.child = self.reopen()
        second = self.request("add", **args)
        self.assertTrue(second["replayed"])
        self.assertEqual(first["id"], second["id"])
        with self.assertRaisesRegex(Failure, "request_conflict"):
            self.request("add", **{**args, "title": "different"})
        with self.assertRaisesRegex(Failure, "version_conflict"):
            self.request("add", **{**args, "request_id": secrets.token_hex(16)})
        db = PyKeePass(self.file, password=self.master)
        self.assertEqual(len(db.entries), 2)
        self.assertEqual(len(db.find_entries(title="Web", first=True).password.split("-")), 8)
        copies = list(self.file.parent.glob("*.before-write-*.kdbx"))
        self.assertEqual(len(copies), 1)
        self.assertEqual(hashlib.sha256(copies[0].read_bytes()).hexdigest(), args["version"])

    def test_explicit_backup_survives_file_and_session_close(self):
        before = self.file.read_bytes()
        self.assertEqual(self.write("backup")["status"], "backed_up")
        self.child.close()
        backup, = self.file.parent.glob("*.before-write-*.kdbx")
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backup.read_bytes(), before)
        self.assertEqual(self.file.read_bytes(), before)

    def test_edit_restore_and_no_owner_actions_over_json(self):
        self.write("edit", id=self.entry, title="Updated", tags="one;two")
        self.assertEqual(self.request("show", id=self.entry)["entry"]["title"], "Updated")
        self.assertEqual(len(self.request("history", id=self.entry)["items"]), 1)
        self.write("revert", id=self.entry, index=0)
        self.assertEqual(self.request("show", id=self.entry)["entry"]["title"], "Original")
        before = self.file.read_bytes()
        for action in ("purge", "delete-history", "clear-history", "empty-trash", "password", "export"):
            with self.assertRaises(Failure):
                self.write(action, id=self.entry, authorized=True)
        with self.assertRaises(Failure):
            self.write("edit", id=self.entry, password="never accepted")
        self.assertEqual(self.file.read_bytes(), before)

    def test_edit_and_revert_preserve_fields_history_and_shared_attachments(self):
        db = PyKeePass(self.file, password=self.master)
        entry_id = UUID(self.entry)
        sibling = add_fields(db, db.find_entries(uuid=entry_id, first=True))
        db.save()
        self.info = self.request("info")
        self.write("edit", id=self.entry, title="Updated")
        backup, = self.file.parent.glob("*.before-write-*.kdbx")

        def check(path, title, history):
            reopened = PyKeePass(path, password=self.master)
            current = reopened.find_entries(uuid=entry_id, first=True)
            self.assertEqual(current.title, title)
            self.assertEqual([item.title for item in current.history], history)
            for version in [current, *current.history]:
                self.assertTrue(version.password == self.secret)
                check_fields(self, reopened, version)
            check_sibling(self, reopened, sibling)

        check(backup, "Original", [])
        check(self.file, "Updated", ["Original"])
        self.write("revert", id=self.entry, index=0)
        check(self.file, "Original", ["Original", "Updated"])

    def test_history_item_custom_data(self):
        # KeePassXC TestEntry::testHistoryItemCustomData, across disk writes.
        db = PyKeePass(self.file, password=self.master)
        item = SubElement(SubElement(db.entries[0]._element, "CustomData"), "Item")
        SubElement(item, "Key").text = "CustomKey"
        SubElement(item, "Value").text = "CustomValue"
        db.save()
        self.info = self.request("info")
        self.write("edit", id=self.entry, title="Updated")
        db = PyKeePass(self.file, password=self.master)
        current = db.entries[0]
        previous, = current.history
        path = "CustomData/Item[Key='CustomKey']/Value"
        self.assertEqual(current._element.findtext(path), "CustomValue")
        pin = Path(__file__).resolve().parents[1] / "keepassxc/upstream.json"
        if previous._element.find(path) is None and json.loads(pin.read_text())["version"] == "2.7.12":
            self.skipTest("KeePassXC 2.7.12 beginUpdate omitted CustomData from the history snapshot")
        self.assertEqual(previous._element.findtext(path), "CustomValue")
        current._element.find(path).text = "Changed"
        db.save()
        self.info = self.request("info")
        self.write("revert", id=self.entry, index=0)
        restored = PyKeePass(self.file, password=self.master).entries[0]
        self.assertEqual(restored._element.findtext(path), "CustomValue")
        self.assertEqual(restored.history[-1]._element.findtext(path), "Changed")

    def test_history_deletion_needs_a_fresh_master_and_exact_confirmation(self):
        self.write("edit", id=self.entry, title="Revised")
        for typed, expected in (("other", 1), ("delete-history", 0)):
            terminal = Terminal(["--owner", self.file, "delete-history", self.entry, "0"], executable=CHILD)
            self.addCleanup(terminal.close)
            terminal.answer(CURRENT, self.master)
            terminal.answer(b"confirm the destructive operation: ", typed)
            _, code = terminal.result()
            self.assertEqual(code, expected)
            self.assertEqual(len(self.request("history", id=self.entry)["items"]), expected)

    def test_recycling_is_never_permanent(self):
        group = self.write("mkdir", title="Test", group=self.info["root"])["id"]
        self.assertEqual(PyKeePass(self.file, password=self.master).version, (4, 0))
        self.write("move", id=self.entry, group=group)
        # KeePass2Writer upgrades to 4.1 to store the previous parent.
        moved = PyKeePass(self.file, password=self.master)
        self.assertEqual(moved.version, (4, 1))
        entry = moved.find_entries(uuid=UUID(self.entry), first=True)
        self.assertEqual(entry.group.uuid.hex, group)
        self.assertEqual(entry._element.findtext("PreviousParentGroup"), moved.root_group._element.findtext("UUID"))
        if not self.info["recycle_enabled"]:
            with self.assertRaisesRegex(Failure, "recycle_disabled"):
                self.write("rmdir", id=group)
        else:
            self.write("rmdir", id=group)
            with self.assertRaises(Failure):
                self.write("rmdir", id=group)
            self.assertIn(self.entry, {row["id"] for row in self.request("trash")["items"]})
            self.write("restore-group", id=group, group=self.info["root"])
        self.assertEqual(self.request("show", id=self.entry)["entry"]["group"], group)

    def test_pending_state_survives_restart_and_refuses_early_confirmation(self):
        prepared = self.write("prepare-change", id=self.entry)
        job = prepared["operation"]["operation"]
        saved = PyKeePass(self.file, password=self.master).entries[0]
        candidate = saved.get_custom_property("KDA.Candidate")
        self.assertTrue(candidate and candidate != self.secret)
        self.assertTrue(saved.is_custom_property_protected("KDA.Candidate"))
        self.assertTrue(saved.password == self.secret)
        self.child.close()
        self.child = self.reopen()
        self.assertEqual(self.request("operation", operation=job)["operation"]["state"], "prepared")
        self.assertEqual(self.request("list")["items"], [])
        with self.assertRaises(Failure):
            self.write("confirm", operation=job)
        with self.assertRaises(Failure):
            self.write("remove", id=self.entry)
        result = self.write("reject", operation=job)
        self.assertTrue(candidate not in json.dumps(result))
        rejected = PyKeePass(self.file, password=self.master).entries[0]
        self.assertTrue(rejected.password == self.secret)
        self.assertNotIn("KDA.Candidate", rejected.custom_properties)
        self.assertTrue(rejected.is_custom_property_protected("KDA.Rejected." + job))
        self.assertTrue(rejected.get_custom_property("KDA.Rejected." + job) == candidate)

    def test_password_recovery_does_not_depend_on_history(self):
        db = PyKeePass(self.file, password=self.master)
        db.tree.find("Meta/HistoryMaxItems").text = "0"
        db.save()
        replacement = secrets.token_urlsafe(32)
        terminal = Terminal(["--owner", self.file, "password", self.entry, ""], executable=CHILD)
        self.addCleanup(terminal.close)
        terminal.answer(CURRENT, self.master)
        terminal.answer(b"Private value: ", replacement)
        reply, code = terminal.result()
        self.assertEqual((code, reply.get("ok")), (0, True))
        self.assertNotIn(replacement.encode(), terminal.output)
        self.info = self.request("info")
        self.assertEqual(self.info["history_limit"], 0)
        self.assertTrue(self.request("show", id=self.entry)["entry"]["previous_password_available"])
        self.write("restore-password", id=self.entry)
        saved = PyKeePass(self.file, password=self.master).entries[0]
        self.assertTrue(saved.password == self.secret)
        self.assertTrue(saved.get_custom_property("KDA.Previous") == replacement)

    def test_terminal_totp_input_is_never_echoed(self):
        terminal = Terminal(["--owner", self.file, "totp", self.entry, ""], executable=CHILD)
        self.addCleanup(terminal.close)
        terminal.answer(CURRENT, self.master)
        seed = "JBSWY3DPEHPK3PXP"
        terminal.answer(b"Private value: ", "otpauth://totp/Example?secret=" + seed)
        reply, code = terminal.result()
        self.assertEqual((code, reply.get("ok")), (0, True))
        self.assertNotIn(seed.encode(), terminal.output)
        self.assertTrue(self.request("show", id=self.entry)["entry"]["has_otp"])
