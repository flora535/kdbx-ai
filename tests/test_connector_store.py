"""Synthetic tests for the administrator-only connector migration; no live files."""
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest import mock
from uuid import UUID

from pykeepass import PyKeePass, create_database

from kdbx_ai import connector_store
from kdbx_ai.connector_store import migrate, readblob, update
from kdbx_ai.protocol import Failure
from kdbx_fixture import add_fields, check_fields, check_sibling


VAULT_ID = "a" * 32
MASTER = "synthetic-master-42"
LEGACY = {
    "inbox": {"mailbox": "synthetic-box", "allowed_tools": ["get_email"]},
    "openseo": {"url": "https://openseo.invalid/mcp", "headers": {"X": "unchanged"}},
    "bing": {"site_url": "https://site.example/", "allowed_urls": ["https://site.example/"]},
}


class ConnectorStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.database = self.root / "vault.kdbx"
        create_database(str(self.database), password=MASTER).save()
        os.chmod(self.database, 0o600)
        (self.root / "credentials").mkdir(mode=0o700)
        self.master = self.write(self.root / "credentials" / ("master-" + VAULT_ID), MASTER, 0o600, raw=True)
        self.config = self.write(self.root / "config.json",
                                 {"vaults": [{"id": VAULT_ID, "name": "Synthetic", "database": str(self.database), "master_credential": "vaults_master-" + VAULT_ID}]}, 0o644)
        self.source = self.write(self.root / "connectors.json", LEGACY, 0o600)

    def write(self, path, value, mode, raw=False):
        path.write_text(value if raw else json.dumps(value))
        path.chmod(mode)
        return path

    def config_value(self):
        return json.loads(self.config.read_text())["vaults"][0]

    def entry(self, entry_id):
        return PyKeePass(str(self.database), password=MASTER).find_entries(
            uuid=UUID(entry_id), first=True)

    def backups(self):
        return list(self.root.glob(".vault.kdbx.backup-*"))

    def test_migrate_stores_one_json_entry_without_url_and_preserves_source(self):
        before = self.database.read_bytes()
        entry_id = migrate(self.config, self.source, VAULT_ID)
        config = self.config_value()
        self.assertEqual(config["connector_entry"], entry_id)
        self.assertEqual(readblob(self.config, VAULT_ID), LEGACY)
        self.assertEqual(self.source.read_text(), json.dumps(LEGACY))
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.database.stat().st_mode), 0o600)
        self.assertEqual(self.database.stat().st_uid, os.geteuid())
        self.assertEqual(self.config.stat().st_uid, os.geteuid())
        entry = self.entry(entry_id)
        self.assertEqual(json.loads(entry.password), LEGACY)
        self.assertFalse(entry.url)
        self.assertEqual(entry.title, "Connector credentials")
        self.assertLessEqual(len(entry.password.encode("ascii")), 48 * 1024)
        backups = self.backups()
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), before)
        self.assertNotIn(b"synthetic-box", backups[0].read_bytes())
        self.assertIsNotNone(PyKeePass(str(backups[0]), password=MASTER))
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)
        self.assertEqual(backups[0].stat().st_uid, os.geteuid())

    def test_connector_reference_and_writes_stay_in_the_selected_vault(self):
        other = self.root / "work.kdbx"
        create_database(other, password="synthetic-work-master").save()
        other.chmod(0o600)
        other_before = other.read_bytes()
        self.write(self.root / "credentials" / ("master-" + "b" * 32), "synthetic-work-master", 0o600, raw=True)
        document = json.loads(self.config.read_text())
        document["vaults"].append({"id": "b" * 32, "name": "Work", "database": str(other), "master_credential": "vaults_master-" + "b" * 32})
        self.write(self.config, document, 0o644)
        entry_id = migrate(self.config, self.source, VAULT_ID)
        records = json.loads(self.config.read_text())["vaults"]
        self.assertEqual(records[0]["connector_entry"], entry_id)
        self.assertNotIn("connector_entry", records[1])
        self.assertEqual(other.read_bytes(), other_before)
        with mock.patch.object(connector_store, "_read_master") as master:
            with self.assertRaisesRegex(Failure, "unknown_vault"):
                readblob(self.config, "f" * 32)
            master.assert_not_called()

    def test_update_changes_only_the_referenced_entry_and_creates_unique_backups(self):
        entry_id = migrate(self.config, self.source, VAULT_ID)
        config_before = self.config.read_bytes()

        def transform(config):
            return {**config, "bing": {**config["bing"], "key": "synthetic-key"}}

        self.assertEqual(update(self.config, VAULT_ID, transform), entry_id)
        self.assertEqual(update(self.config, VAULT_ID, lambda value: value), entry_id)
        stored = readblob(self.config, VAULT_ID)
        self.assertEqual(stored["bing"]["key"], "synthetic-key")
        self.assertEqual(stored["inbox"], LEGACY["inbox"])
        self.assertEqual(self.config.read_bytes(), config_before)
        self.assertFalse(self.entry(entry_id).url)
        backups = self.backups()
        self.assertEqual(len(backups), 3)
        self.assertEqual(len({path.name for path in backups}), 3)
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in backups))

    def test_update_preserves_history_fields_and_shared_attachments(self):
        entry_id = UUID(migrate(self.config, self.source, VAULT_ID))
        db = PyKeePass(self.database, password=MASTER)
        sibling = add_fields(db, db.find_entries(uuid=entry_id, first=True))
        db.save()
        before = set(self.backups())
        changed = {**LEGACY, "bing": {"key": "synthetic-key"}}
        update(self.config, VAULT_ID, lambda _: changed)
        backup, = set(self.backups()) - before
        for path, payload in ((self.database, changed), (backup, LEGACY)):
            with self.subTest(path=path.name):
                reopened = PyKeePass(path, password=MASTER)
                entry = reopened.find_entries(uuid=entry_id, first=True)
                self.assertTrue(json.loads(entry.password) == payload)
                check_fields(self, reopened, entry)
                check_sibling(self, reopened, sibling)
                if path == self.database:
                    previous, = entry.history
                    self.assertTrue(json.loads(previous.password) == LEGACY)
                    check_fields(self, reopened, previous)

    def test_replace_failure_keeps_original_and_readable_backup(self):
        migrate(self.config, self.source, VAULT_ID)
        original = self.database.read_bytes()
        before = set(self.backups())
        with mock.patch.object(connector_store.os, "replace", side_effect=OSError) as replace:
            with self.assertRaisesRegex(Failure, "^save_failed$"):
                update(self.config, VAULT_ID, lambda _: {"new": {}})
        self.assertEqual(replace.call_args.args[1], self.database)
        self.assertEqual(self.database.read_bytes(), original)
        self.assertEqual(readblob(self.config, VAULT_ID), LEGACY)
        backup, = set(self.backups()) - before
        self.assertEqual(backup.read_bytes(), original)
        self.assertFalse(list(self.root.glob(".connector-*")))

    def test_unreadable_stage_is_never_installed(self):
        migrate(self.config, self.source, VAULT_ID)
        original = self.database.read_bytes()
        with mock.patch.object(connector_store, "_save", side_effect=lambda db, path: path.write_bytes(b"broken")):
            with self.assertRaisesRegex(Failure, "^database_unreadable$"):
                update(self.config, VAULT_ID, lambda _: {"new": {}})
        self.assertEqual(self.database.read_bytes(), original)
        self.assertFalse(list(self.root.glob(".connector-*")))

    def test_change_after_replace_reports_uncertain_commit_without_overwriting_other_writer(self):
        migrate(self.config, self.source, VAULT_ID)
        original = self.database.read_bytes()
        before = set(self.backups())
        replace = os.replace

        def concurrent_replace(stage, target):
            replace(stage, target)
            if target == self.database:
                target.write_bytes(b"other writer")

        with mock.patch.object(connector_store.os, "replace", side_effect=concurrent_replace):
            with self.assertRaisesRegex(Failure, "^commit_uncertain$"):
                update(self.config, VAULT_ID, lambda _: {"new": {}})
        self.assertEqual(self.database.read_bytes(), b"other writer")
        backup, = set(self.backups()) - before
        self.assertEqual(backup.read_bytes(), original)

    def test_wrong_master_cannot_change_database_or_config(self):
        migrate(self.config, self.source, VAULT_ID)
        database_before = self.database.read_bytes()
        config_before = self.config.read_bytes()
        backups_before = self.backups()
        self.write(self.master, "wrong-master", 0o600, raw=True)
        with self.assertRaisesRegex(Failure, "^master_rejected$"):
            update(self.config, VAULT_ID, lambda config: config)
        with self.assertRaisesRegex(Failure, "^master_rejected$"):
            readblob(self.config, VAULT_ID)
        self.assertEqual(self.database.read_bytes(), database_before)
        self.assertEqual(self.config.read_bytes(), config_before)
        self.assertEqual(self.backups(), backups_before)

    def test_stale_external_writer_is_not_clobbered(self):
        entry_id = migrate(self.config, self.source, VAULT_ID)
        config_before = self.config.read_bytes()

        def stale(config):
            other = PyKeePass(str(self.database), password=MASTER)
            other.add_entry(other.root_group, "External writer", "", "", "")
            other.save()
            return config

        with self.assertRaisesRegex(Failure, "^database_changed$"):
            update(self.config, VAULT_ID, stale)
        self.assertEqual(self.config.read_bytes(), config_before)
        reopened = PyKeePass(str(self.database), password=MASTER)
        self.assertIsNotNone(reopened.find_entries(title="External writer", first=True))
        self.assertEqual(json.loads(self.entry(entry_id).password), LEGACY)

    def test_existing_connector_reference_is_never_replaced(self):
        migrate(self.config, self.source, VAULT_ID)
        database_before = self.database.read_bytes()
        backups_before = self.backups()
        with self.assertRaisesRegex(Failure, "^connector_entry_exists$"):
            migrate(self.config, self.source, VAULT_ID)
        self.write(self.config, {"vaults": [{**self.config_value(), "connector_entry": "not-an-id"}]}, 0o644)
        with self.assertRaisesRegex(Failure, "^connector_entry_exists$"):
            migrate(self.config, self.source, VAULT_ID)
        self.assertEqual(self.database.read_bytes(), database_before)
        self.assertEqual(self.backups(), backups_before)

    def test_loose_or_symlinked_source_master_and_config_are_rejected(self):
        for path, mode, code in ((self.source, 0o644, "unsafe_source"),
                                 (self.master, 0o644, "unsafe_master")):
            with self.subTest(path=path.name, mode=oct(mode)):
                path.chmod(mode)
                with self.assertRaisesRegex(Failure, "^" + code + "$"):
                    migrate(self.config, self.source, VAULT_ID)
                self.assertNotIn("connector_entry", self.config_value())
                path.chmod(0o600)
        actual = self.root / "actual"
        self.source.rename(actual)
        self.source.symlink_to(actual)
        with self.assertRaisesRegex(Failure, "^unsafe_source$"):
            migrate(self.config, self.source, VAULT_ID)
        self.source.unlink()
        actual.rename(self.source)
        self.master.rename(actual)
        self.master.symlink_to(actual)
        with self.assertRaisesRegex(Failure, "^unsafe_master$"):
            migrate(self.config, self.source, VAULT_ID)
        self.master.unlink()
        actual.rename(self.master)
        link = self.root / "config.link"
        link.symlink_to(self.config)
        with self.assertRaisesRegex(Failure, "^unsafe_config$"):
            migrate(link, self.source, VAULT_ID)
        self.config.chmod(0o666)
        with self.assertRaisesRegex(Failure, "^unsafe_config$"):
            migrate(self.config, self.source, VAULT_ID)

    def test_oversized_private_inputs_and_payload_are_rejected_before_write(self):
        database_before = self.database.read_bytes()
        source_before = self.source.read_bytes()
        self.write(self.source, {"x": "a" * (64 * 1024)}, 0o600)
        with self.assertRaisesRegex(Failure, "^source_too_large$"):
            migrate(self.config, self.source, VAULT_ID)
        self.write(self.source, LEGACY, 0o600)
        self.write(self.master, "m" * (16 * 1024 + 1), 0o600, raw=True)
        with self.assertRaisesRegex(Failure, "^master_too_large$"):
            migrate(self.config, self.source, VAULT_ID)
        self.write(self.master, MASTER, 0o600, raw=True)
        self.write(self.source, {"x": "a" * (48 * 1024)}, 0o600)
        with self.assertRaisesRegex(Failure, "^connector_payload_too_large$"):
            migrate(self.config, self.source, VAULT_ID)
        self.assertEqual(self.database.read_bytes(), database_before)
        self.assertNotIn("connector_entry", self.config_value())
        self.assertNotEqual(self.source.read_bytes(), source_before)
        self.assertTrue(self.source.exists())

    def test_database_owned_by_dynamic_runtime_uid_is_accepted_under_root(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=62345, st_gid=62345)
        with mock.patch.object(connector_store.os, "geteuid", return_value=0), \
                mock.patch.object(connector_store.os, "fstat", return_value=info):
            self.assertEqual(connector_store._metadata(self.database), info)
        with mock.patch.object(connector_store.os, "geteuid", return_value=0):
            self.assertTrue(connector_store._owned(SimpleNamespace(st_uid=0, st_gid=0)))
            self.assertFalse(connector_store._owned(SimpleNamespace(st_uid=0, st_gid=501)))
            self.assertFalse(connector_store._owned(SimpleNamespace(st_uid=501, st_gid=0)))

    def test_cli_requires_root_and_emits_fixed_fields_only(self):
        with mock.patch.object(connector_store.os, "geteuid", return_value=501), \
                mock.patch.object(connector_store, "migrate") as migration, \
                mock.patch("sys.argv", ["connector_store", "--vault", VAULT_ID]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                connector_store.main()
        self.assertEqual(caught.exception.code, 2)
        migration.assert_not_called()
        output = io.StringIO()
        with mock.patch.object(connector_store.os, "geteuid", return_value=0), \
                mock.patch.object(connector_store, "migrate", return_value="b" * 32), \
                mock.patch("sys.argv", ["connector_store", "--vault", VAULT_ID]), redirect_stdout(output):
            connector_store.main()
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": True, "status": "migrated", "entry_id": "b" * 32, "vault_id": VAULT_ID, "source_preserved": True})
        output = io.StringIO()
        with mock.patch.object(connector_store.os, "geteuid", return_value=0), \
                mock.patch.object(connector_store, "migrate",
                                  side_effect=Failure("unsafe_source")), \
                mock.patch("sys.argv", ["connector_store", "--vault", VAULT_ID]), redirect_stdout(output):
            with self.assertRaises(SystemExit) as caught:
                connector_store.main()
        self.assertEqual(caught.exception.code, 1)
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": False, "status": "unsafe_source", "source_preserved": True})


if __name__ == "__main__":
    unittest.main()
