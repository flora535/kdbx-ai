import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from kdbx_ai import mac_setup
from kdbx_ai.config import load_sites
from kdbx_ai.protocol import Failure
from kdbx_ai.setup_chrome import prepare, unpacked_extension_id


class SetupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.folder = self.root / "KDBX AI"
        self.config = self.folder / "sites.json"
        self.key = self.folder / "native-host.key"
        self.child = self.root / "child"

    def run_setup(self, answers, native_reply=None, register_effect=None, command_results=None):
        with patch.object(mac_setup.sys, "platform", "darwin"), \
                patch.object(mac_setup.sys.stdin, "isatty", return_value=True), \
                patch.object(mac_setup.sys.stdout, "isatty", return_value=True), \
                patch.object(mac_setup, "installed_cli", return_value=Path("/installed/venv/bin/kdbx-ai")), \
                patch.object(mac_setup.Path, "home", return_value=self.root), \
                patch.object(mac_setup, "support_directory", return_value=self.folder), \
                patch.object(mac_setup.subprocess, "run", return_value=Mock(returncode=0), side_effect=command_results) as run, \
                patch.object(mac_setup, "broker_ready", return_value=True), \
                patch.object(mac_setup, "register", side_effect=register_effect) as register, \
                patch.object(mac_setup, "enroll", return_value=native_reply or {"ok": True}) as enroll, \
                patch("builtins.input", side_effect=answers):
            reply = mac_setup.setup(self.config, self.child, self.key)
            return reply, run, register, enroll

    def test_new_vault_uses_default_path_and_native_password_entry(self):
        reply, run, register, enroll = self.run_setup(["2", ""])
        self.assertTrue(reply["ok"])
        enroll.assert_called_once_with(self.folder / "vault.kdbx", self.config, self.child, self.key, create=True, reuse=False)
        self.assertEqual(run.call_args_list[0].args[0][:2], ["/usr/bin/sudo", "--"])
        self.assertEqual(run.call_args_list[-1].args[0][2], "/installed/venv/bin/kdbx-ai")
        self.assertEqual(json.loads(self.config.read_text()), {})
        self.assertEqual(self.folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(register.call_count, 1)

    def test_existing_vault_uses_selected_path_and_keeps_config(self):
        self.folder.mkdir()
        self.config.write_text("{}\n")
        vault = self.root / "existing with spaces.kdbx"
        vault.write_bytes(b"existing encrypted database")
        _, _, _, enroll = self.run_setup(["1", '"' + str(vault) + '"', ""])
        enroll.assert_called_once_with(vault, self.config, self.child, self.key, create=False, reuse=False)
        self.assertEqual(vault.read_bytes(), b"existing encrypted database")
        self.assertEqual(self.config.read_text(), "{}\n")

    def test_finder_escaped_path_and_literal_quotes_are_accepted(self):
        vault = self.root / 'vault with spaces.kdbx'
        vault.write_bytes(b"existing")
        _, _, _, enroll = self.run_setup(["1", str(vault).replace(" ", "\\ "), ""])
        self.assertEqual(enroll.call_args.args[0], vault)
        quoted = self.root / 'vault".kdbx'
        quoted.write_bytes(b"existing")
        _, _, _, enroll = self.run_setup(["1", str(quoted), ""])
        self.assertEqual(enroll.call_args.args[0], quoted)

    def test_writable_config_is_rejected_before_preparation(self):
        self.folder.mkdir()
        self.config.write_text("{}")
        self.config.chmod(0o664)
        with self.assertRaisesRegex(Failure, "unsafe_site_config"):
            self.run_setup(["2", ""])

    def test_user_writable_runtime_is_not_executed_as_root(self):
        prefix = self.root / "venv"
        (prefix / "bin").mkdir(parents=True)
        (prefix / "bin/kdbx-ai").write_text("fixture")
        with patch.object(mac_setup.sys, "prefix", str(prefix)), \
                self.assertRaisesRegex(Failure, "trusted_installation_required"):
            mac_setup.installed_cli()

    def test_failed_administrator_preparation_is_reported(self):
        with self.assertRaisesRegex(Failure, "extension_prepare_failed"):
            self.run_setup(["2", ""], command_results=[Mock(returncode=1)])

    def test_failed_enrollment_restores_previous_pairing(self):
        self.folder.mkdir()
        launcher = self.key.with_suffix("")
        identity = launcher.with_suffix(".identity.json")
        manifest = self.root / "Library/Application Support/Google/Chrome/NativeMessagingHosts" / f"{mac_setup.HOST}.json"
        manifest.parent.mkdir(parents=True)
        launcher.write_bytes(b"previous launcher")
        manifest.write_bytes(b"previous manifest")
        launcher.chmod(0o700)
        def replace_pairing(*args, **kwargs):
            for path in (launcher, identity, manifest):
                path.write_bytes(b"new pairing")
        reply, _, _, _ = self.run_setup(["2", ""], {"ok": False}, register_effect=replace_pairing)
        self.assertFalse(reply["ok"])
        self.assertEqual(launcher.read_bytes(), b"previous launcher")
        self.assertEqual(launcher.stat().st_mode & 0o777, 0o700)
        self.assertEqual(manifest.read_bytes(), b"previous manifest")
        self.assertFalse(identity.exists())

    def test_extension_failure_keeps_the_previous_manifest_and_assets(self):
        self.folder.mkdir()
        self.config.write_text("{}")
        extension = self.root / "extension"
        prepare(extension, version="0.3.6")
        before = {p.name: p.read_bytes() for p in extension.iterdir()}
        replace = os.replace
        def fail_worker(source, target):
            if target.name.startswith("worker-0.3.7"):
                raise OSError("synthetic interrupted installation")
            replace(source, target)
        with patch("kdbx_ai.setup_chrome.os.replace", side_effect=fail_worker), \
                self.assertRaises(OSError):
            prepare(extension, version="0.3.7")
        for name, contents in before.items():
            self.assertEqual((extension / name).read_bytes(), contents)

    def test_new_vault_refuses_existing_default_before_native_enrollment(self):
        self.folder.mkdir()
        vault = self.folder / "vault.kdbx"
        vault.write_bytes(b"existing")
        reply, run, _, enroll = self.run_setup(["2", "q"])
        self.assertEqual(reply["status"], "setup_paused")
        run.assert_not_called()
        enroll.assert_not_called()
        self.assertEqual(vault.read_bytes(), b"existing")

    def test_nonterminal_setup_is_refused_before_sudo(self):
        with patch.object(mac_setup.sys.stdin, "isatty", return_value=False), \
                patch.object(mac_setup.subprocess, "run") as run, \
                self.assertRaisesRegex(Failure, "setup_requires_user_terminal"):
            mac_setup.setup(self.config, self.child, self.key)
        run.assert_not_called()

    def test_created_vault_failure_explains_how_to_resume(self):
        with patch("builtins.print") as output:
            reply, _, _, _ = self.run_setup(["2", ""], {
                "ok": False, "error": "credential_update_failed", "vault_created": True})
            self.assertFalse(reply["ok"])
        lines = "\n".join(call.args[0] for call in output.call_args_list)
        self.assertIn("密码库已创建并保留在", lines)
        self.assertIn(str(self.folder / "vault.kdbx"), lines)
        self.assertIn("运行 kda 继续", lines)

    def test_pause_and_resume_after_vault_selection(self):
        vault = self.root / "resume.kdbx"
        vault.write_bytes(b"fixture")
        reply, run, _, enroll = self.run_setup(["1", str(vault), "q"])
        self.assertEqual(reply["status"], "setup_paused")
        run.assert_not_called()
        enroll.assert_not_called()
        checkpoint = self.folder / "setup-pending.json"
        self.assertEqual(json.loads(checkpoint.read_text())["vault"], str(vault))
        self.assertEqual(checkpoint.stat().st_mode & 0o777, 0o600)

        reply, _, _, enroll = self.run_setup(["", ""])
        self.assertTrue(reply["ok"])
        enroll.assert_called_once_with(vault, self.config, self.child, self.key, create=False, reuse=True)
        self.assertFalse(checkpoint.exists())

    def test_resuming_after_creation_uses_existing_vault(self):
        reply, _, _, _ = self.run_setup(["2", "q"])
        self.assertEqual(reply["status"], "setup_paused")
        vault = self.folder / "vault.kdbx"
        vault.write_bytes(b"created")
        _, _, _, enroll = self.run_setup(["", ""])
        enroll.assert_called_once_with(vault, self.config, self.child, self.key, create=False, reuse=True)
        self.assertEqual(vault.read_bytes(), b"created")

    def test_extension_has_no_sites_and_is_readable_with_private_umask(self):
        self.folder.mkdir()
        self.config.write_text("{}")
        self.assertEqual(load_sites(self.config), {})
        previous = os.umask(0o077)
        try:
            extension = self.root / "extension"
            prepare(extension)
        finally:
            os.umask(previous)
        self.assertEqual(json.loads((extension / "manifest.json").read_text())["host_permissions"],
                         ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"])
        self.assertFalse(list(extension.glob("sites-*.js")))
        self.assertEqual(extension.stat().st_mode & 0o777, 0o755)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o644 for p in extension.iterdir()))
        self.assertRegex(unpacked_extension_id(extension), r"^[a-p]{32}$")
