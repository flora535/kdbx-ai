import os
import json
from pathlib import Path
import pwd
import secrets
import tempfile
import unittest

from pykeepass import create_database
from kdbx_ai.linux_enroll import enroll
from kdbx_ai.protocol import Failure


CHILD = Path("build/kdbx-ai-vault").resolve()


@unittest.skipUnless(CHILD.is_file() and os.geteuid() != 0, "nonroot synthetic enrollment needs a built child")
class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.source = self.work / "original.kdbx"
        self.master = secrets.token_urlsafe(32)
        create_database(self.source, password=self.master).save()
        self.config, self.state = self.work / "etc/config.json", self.work / "state"
        self.user = pwd.getpwuid(os.geteuid()).pw_name

    def test_enrolls_existing_copy_without_changing_source_or_creating_a_user(self):
        before = self.source.read_bytes()
        reply = enroll(self.source, self.master, self.user, CHILD, self.config, self.state)
        self.assertEqual(reply, {"ok": True, "status": "enrolled"})
        self.assertEqual((self.state / "vault.kdbx").read_bytes(), before)
        self.assertEqual(self.source.read_bytes(), before)
        record = json.loads(self.config.read_text())["vaults"][0]
        master = self.config.parent / "credentials" / ("master-" + record["id"])
        self.assertEqual(master.read_bytes(), self.master.encode())
        self.assertEqual(master.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.master, self.config.read_text())
        with self.assertRaisesRegex(Failure, "^existing_enrollment$"):
            enroll(self.source, self.master, self.user, CHILD, self.config, self.state)

    def test_second_enrollment_and_failed_third_preserve_first_grants(self):
        import shutil
        from pykeepass import PyKeePass
        enroll(self.source, self.master, self.user, CHILD, self.config, self.state)
        first = json.loads(self.config.read_text())["vaults"][0]
        second = self.work / "work.kdbx"
        shutil.copyfile(self.source, second)
        db = PyKeePass(second, password=self.master)
        db.password = "synthetic-other-master"; db.save()
        enroll(second, "synthetic-other-master", self.user, CHILD, self.config, self.state)
        records = json.loads(self.config.read_text())["vaults"]
        self.assertEqual(records[0], first)
        self.assertNotEqual(records[0]["id"], records[1]["id"])
        before = self.config.read_bytes()
        third = self.work / "third.kdbx"; shutil.copyfile(second, third)
        with self.assertRaisesRegex(Failure, "vault_authentication_failed"):
            enroll(third, "incorrect", self.user, CHILD, self.config, self.state)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(len(list((self.config.parent / "credentials").iterdir())), 2)

    def test_wrong_password_does_not_commit_any_enrollment_files(self):
        with self.assertRaisesRegex(Failure, "^vault_authentication_failed$"):
            enroll(self.source, "wrong-password", self.user, CHILD, self.config, self.state)
        self.assertFalse(self.config.exists())
        self.assertFalse((self.config.parent / "master").exists())
        self.assertEqual(list(self.state.iterdir()), [])
