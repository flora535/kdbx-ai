"""Terminal-only master rotation, using disposable encrypted databases."""
import errno
import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import tempfile
import termios
import time
import unittest
from unittest.mock import Mock, patch

from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import CredentialsError

from kdbx_ai import password
from kdbx_ai.protocol import Failure
from kdbx_fixture import add_fields, check_fields, check_sibling


CHILD = Path("build/keepassxc-test/kdbx-ai-password-test").resolve()
CURRENT = b"Current KDBX master password: "
NEW = b"New KDBX master password: "
CONFIRM = b"Confirm new KDBX master password: "


class Terminal:
    def __init__(self, arguments, executable=CHILD):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execv(str(executable), [str(executable), *map(str, arguments)])
        self.output = b""
        self.reaped = False

    def until(self, marker):
        deadline = time.monotonic() + 20
        while marker not in self.output:
            if time.monotonic() > deadline:
                raise AssertionError("terminal prompt timed out")
            self.read()

    def read(self):
        if select.select([self.fd], [], [], 0.2)[0]:
            try:
                data = os.read(self.fd, 65536)
            except OSError as error:
                if error.errno == errno.EIO:
                    return False
                raise
            self.output += data
            return bool(data)
        return True

    def answer(self, marker, value):
        self.until(marker)
        if termios.tcgetattr(self.fd)[3] & termios.ECHO:
            raise AssertionError("password prompt left terminal echo enabled")
        os.write(self.fd, value.encode() + b"\n")

    def result(self):
        deadline = time.monotonic() + 30
        while True:
            self.read()
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.reaped = True
                while self.read():
                    if not select.select([self.fd], [], [], 0)[0]:
                        break
                break
            if time.monotonic() > deadline:
                raise AssertionError("terminal command timed out")
        line = self.output[self.output.index(b'{"'):].strip()
        return json.loads(line), os.waitstatus_to_exitcode(status)

    def close(self):
        os.close(self.fd)
        if not self.reaped:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)


@unittest.skipUnless(CHILD.is_file(), "native password test tool not built")
class PasswordTerminalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.vault = self.folder / "synthetic.kdbx"
        self.old, self.new = "old-synthetic-鍵", "new-synthetic-密碼"
        database = create_database(self.vault, password=self.old)
        entry = database.add_entry(database.root_group, "fixture", "user", "entry-secret", url="https://example.com")
        self.entry_id = entry.uuid
        self.sibling = add_fields(database, entry)
        entry.save_history()
        entry.title = "Revised"
        database.save()
        self.vault.chmod(0o600)
        self.before = self.vault.read_bytes()

    def start(self, *options):
        terminal = Terminal([self.vault, *options])
        self.addCleanup(terminal.close)
        return terminal

    def answers(self, terminal, new=None, confirm=None):
        terminal.answer(CURRENT, self.old)
        terminal.answer(NEW, self.new if new is None else new)
        terminal.answer(CONFIRM, self.new if confirm is None else confirm)

    def assert_private_output(self, terminal):
        for secret in (self.old, self.new, "entry-secret"):
            self.assertNotIn(secret.encode(), terminal.output)

    def test_creates_a_private_empty_vault_with_confirmed_password(self):
        target = self.folder.resolve() / "new.kdbx"
        terminal = Terminal([target, "create"])
        self.addCleanup(terminal.close)
        terminal.answer(NEW, self.new)
        terminal.answer(CONFIRM, self.new)
        reply, code = terminal.result()
        self.assertEqual(code, 0)
        self.assertTrue(reply["vault_created"])
        self.assertEqual(PyKeePass(target, password=self.new).entries, [])
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assert_private_output(terminal)

    def test_creation_mismatch_leaves_no_vault(self):
        target = self.folder.resolve() / "new.kdbx"
        terminal = Terminal([target, "create"])
        self.addCleanup(terminal.close)
        terminal.answer(NEW, self.new)
        terminal.answer(CONFIRM, "different")
        reply, code = terminal.result()
        self.assertEqual((code, reply["error"]), (1, "password_confirmation_mismatch"))
        self.assertFalse(target.exists())

    def test_creation_never_replaces_existing_or_racing_files(self):
        target = self.folder.resolve() / "new.kdbx"
        terminal = Terminal([target, "create"])
        self.addCleanup(terminal.close)
        terminal.answer(NEW, self.new)
        target.write_bytes(b"created while prompting")
        terminal.answer(CONFIRM, self.new)
        reply, code = terminal.result()
        self.assertEqual((code, reply["error"]), (1, "vault_already_exists"))
        self.assertEqual(target.read_bytes(), b"created while prompting")
        another = Terminal([target, "create"])
        self.addCleanup(another.close)
        reply, code = another.result()
        self.assertEqual((code, reply["error"]), (1, "vault_already_exists"))
        self.assertNotIn(NEW, another.output)

    def test_changes_password_preserves_contents_and_verifiable_encrypted_backup(self):
        terminal = self.start()
        self.answers(terminal)
        reply, code = terminal.result()
        self.assertEqual(code, 0)
        self.assertTrue(reply["password_changed"])
        self.assertFalse(reply["credential_updated"])
        with self.assertRaises(CredentialsError):
            PyKeePass(self.vault, password=self.old)
        backup = Path(reply["backup"])
        self.assertEqual(backup.read_bytes(), self.before)
        for path, key in ((self.vault, self.new), (backup, self.old)):
            with self.subTest(path=path.name):
                database = PyKeePass(path, password=key)
                entry = database.find_entries(uuid=self.entry_id, first=True)
                previous, = entry.history
                self.assertEqual((entry.title, previous.title), ("Revised", "fixture"))
                for version in (entry, previous):
                    self.assertTrue(version.password == "entry-secret")
                    check_fields(self, database, version)
                check_sibling(self, database, self.sibling)
                self.assertCountEqual(database.binaries, [b"shared data", b"other data"])
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.vault.stat().st_mode & 0o777, 0o600)
        self.assert_private_output(terminal)

    def test_wrong_old_password_never_asks_for_new_or_writes(self):
        terminal = self.start()
        terminal.answer(CURRENT, "incorrect")
        reply, code = terminal.result()
        self.assertEqual(reply["error"], "vault_authentication_failed")
        self.assertEqual(code, 1)
        self.assertNotIn(NEW, terminal.output)
        self.assertEqual(self.vault.read_bytes(), self.before)
        self.assertFalse(list(self.folder.glob("*.before-passwd-*")))

    def test_corrupt_file_is_reported_without_rewriting_it(self):
        self.vault.write_bytes(b"not a KDBX file")
        terminal = self.start()
        terminal.answer(CURRENT, self.old)
        reply, code = terminal.result()
        self.assertEqual(reply["error"], "vault_open_failed")
        self.assertEqual(code, 1)
        self.assertFalse(reply["password_changed"])
        self.assertEqual(self.vault.read_bytes(), b"not a KDBX file")

    def test_mismatch_and_empty_new_password_leave_original_intact(self):
        for new, confirmation in ((self.new, "mismatch"), ("", "")):
            with self.subTest(new=bool(new)):
                terminal = self.start()
                terminal.answer(CURRENT, self.old)
                terminal.answer(NEW, new)
                if new:
                    terminal.answer(CONFIRM, confirmation)
                reply, code = terminal.result()
                self.assertFalse(reply["password_changed"])
                self.assertEqual(code, 1)
                self.assertEqual(self.vault.read_bytes(), self.before)
                self.assertFalse(list(self.folder.glob("*.before-passwd-*")))

    def test_long_password_is_not_truncated_and_oversize_input_is_rejected(self):
        long_password = "synthetic-" + "x" * 5000 + "密碼"
        terminal = self.start()
        self.answers(terminal, long_password, long_password)
        reply, code = terminal.result()
        self.assertEqual(code, 0)
        PyKeePass(self.vault, password=long_password)
        self.assertNotIn(long_password.encode(), terminal.output)
        self.old = long_password
        before = self.vault.read_bytes()
        terminal = self.start()
        terminal.answer(CURRENT, self.old)
        terminal.answer(NEW, "z" * 16500)
        reply, code = terminal.result()
        self.assertEqual(code, 1)
        self.assertFalse(reply["password_changed"])
        self.assertNotIn(b"z" * 100, terminal.output)
        self.assertEqual(self.vault.read_bytes(), before)

    def test_hidden_input_supports_unicode_backspace(self):
        terminal = self.start()
        self.answers(terminal, self.new + "多\x7f", self.new)
        reply, code = terminal.result()
        self.assertEqual(code, 0)
        PyKeePass(self.vault, password=self.new)

    def test_concurrent_change_is_preserved(self):
        terminal = self.start()
        terminal.answer(CURRENT, self.old)
        terminal.answer(NEW, self.new)
        terminal.until(CONFIRM)
        external = create_database(self.vault, password="external")
        external.save()
        changed = self.vault.read_bytes()
        terminal.answer(CONFIRM, self.new)
        reply, _ = terminal.result()
        self.assertEqual(reply["error"], "vault_changed")
        self.assertEqual(self.vault.read_bytes(), changed)

    def test_second_writer_is_refused_and_cancel_keeps_original(self):
        first = self.start()
        first.until(CURRENT)
        second = self.start()
        reply, _ = second.result()
        self.assertEqual(reply["error"], "writer_lock_unavailable")
        os.write(first.fd, b"\x03")
        reply, code = first.result()
        self.assertEqual(reply["error"], "password_change_cancelled")
        self.assertEqual(code, 1)
        self.assertTrue(termios.tcgetattr(first.fd)[3] & termios.ECHO)
        self.assertEqual(self.vault.read_bytes(), self.before)

    def test_credential_failure_reports_committed_password_and_old_backup(self):
        terminal = self.start("fail-credential")
        self.answers(terminal)
        reply, code = terminal.result()
        self.assertEqual(code, 1)
        self.assertEqual(reply["error"], "credential_update_failed")
        self.assertTrue(reply["password_changed"])
        PyKeePass(self.vault, password=self.new)
        self.assertEqual(Path(reply["backup"]).read_bytes(), self.before)
        self.assert_private_output(terminal)

    @unittest.skipIf(os.geteuid() == 0, "root bypasses directory write permissions")
    def test_failed_backup_does_not_change_password(self):
        terminal = self.start()
        terminal.answer(CURRENT, self.old)
        terminal.answer(NEW, self.new)
        terminal.until(CONFIRM)
        self.folder.chmod(0o500)
        try:
            terminal.answer(CONFIRM, self.new)
            reply, code = terminal.result()
            self.assertEqual(reply["error"], "backup_failed")
            self.assertFalse(reply["password_changed"])
            self.assertEqual(code, 1)
            self.assertEqual(self.vault.read_bytes(), self.before)
        finally:
            self.folder.chmod(0o700)

    def test_requires_a_terminal_and_refuses_symlink(self):
        result = subprocess.run([str(CHILD), str(self.vault)], capture_output=True, start_new_session=True, timeout=10)
        self.assertEqual(json.loads(result.stdout)["error"], "password_change_cancelled")
        link = self.folder / "linked.kdbx"
        link.symlink_to(self.vault)
        terminal = Terminal([link])
        self.addCleanup(terminal.close)
        reply, _ = terminal.result()
        self.assertEqual(reply["error"], "unsafe_vault")
        self.assertEqual(self.vault.read_bytes(), self.before)


class PasswordCommandTests(unittest.TestCase):
    def test_mac_invokes_owner_native_command_without_passwords_or_broker(self):
        with tempfile.TemporaryDirectory() as directory:
            vault, child = Path(directory) / "vault", Path(directory) / "child"
            vault.touch()
            child.touch()
            with patch.object(password.sys, "platform", "darwin"), patch.object(password.subprocess, "run",
                    return_value=Mock(returncode=0, stdout=b'{"ok":true,"credential_updated":true}')) as run, \
                    patch.object(password, "restart", return_value=False):
                reply = password.change(vault, child)
            self.assertTrue(reply["restart_required"])
            run.assert_called_once_with([str(child.resolve()), "--mac-passwd", str(vault.resolve())], stdout=subprocess.PIPE, check=False)

    def test_linux_managed_vault_requires_root(self):
        with tempfile.TemporaryDirectory() as directory:
            vault, child, config = [Path(directory) / name for name in ("vault", "child", "config")]
            for path in (vault, child, config):
                path.touch()
            with patch.object(password.sys, "platform", "linux"), patch("kdbx_ai.linux_service.load_config",
                    return_value={"vaults": [{"id": "a" * 32, "name": "Synthetic", "database": str(vault), "master_credential": "vaults_master-" + "a" * 32}]}), patch.object(password.os, "geteuid", return_value=501), \
                    patch.object(password.subprocess, "run") as run:
                with self.assertRaisesRegex(Failure, "^root_terminal_required$"):
                    password.change(vault, child, config)
                run.assert_not_called()

    def test_linux_routes_credential_file_and_restarts_only_after_success(self):
        with tempfile.TemporaryDirectory() as directory:
            vault, child, config = [Path(directory) / name for name in ("vault", "child", "config")]
            for path in (vault, child, config):
                path.touch()
            for success in (False, True):
                with self.subTest(success=success), patch.object(password.sys, "platform", "linux"), \
                        patch("kdbx_ai.linux_service.load_config", return_value={"vaults": [{"id": "a" * 32, "name": "Synthetic", "database": str(vault), "master_credential": "vaults_master-" + "a" * 32}]}), \
                        patch.object(password.os, "geteuid", return_value=0), patch.object(password, "restart", return_value=True) as restart, \
                        patch.object(password.subprocess, "run", return_value=Mock(returncode=0 if success else 1,
                            stdout=json.dumps({"ok": success, "credential_updated": success}).encode())) as run:
                    password.change(vault, child, config)
                    self.assertEqual(run.call_args.args[0], [str(child.resolve()), "--passwd", str(vault.resolve()), str(config.resolve().parent / "credentials" / ("master-" + "a" * 32))])
                    self.assertEqual(restart.call_count, int(success))

    def test_restart_targets_only_the_matching_mac_agent_or_default_linux_service(self):
        import plistlib
        with tempfile.TemporaryDirectory() as directory:
            vault = Path(directory).resolve() / "vault"
            agent = Path(directory) / "Library/LaunchAgents/com.kdbx-ai.agent.plist"
            agent.parent.mkdir(parents=True)
            agent.write_bytes(plistlib.dumps({"ProgramArguments": ["/child", "--mac-serve", str(vault)]}))
            with patch.object(password.sys, "platform", "darwin"), patch("pathlib.Path.home", return_value=Path(directory)), \
                    patch.object(password.subprocess, "run", return_value=Mock(returncode=0)) as run:
                self.assertTrue(password.restart(vault))
                self.assertEqual(run.call_args.args[0][:3], ["launchctl", "kickstart", "-k"])
                run.reset_mock()
                self.assertTrue(password.restart(vault.with_name("other")))
                run.assert_not_called()
        with patch.object(password.sys, "platform", "linux"), \
                patch.object(password.subprocess, "run", return_value=Mock(returncode=0)) as run:
            self.assertFalse(password.restart(Path("/vault"), Path("/custom/config.json")))
            run.assert_not_called()
            self.assertTrue(password.restart(Path("/vault"), Path("/etc/kdbx-ai/config.json")))
            self.assertEqual(run.call_args.args[0], ["systemctl", "try-restart", "kdbx-ai.service"])
