from pathlib import Path
import json
import plistlib
import tempfile
import unittest
from unittest.mock import Mock, patch

from kdbx_ai.mac_agent import install_agent, enroll
from kdbx_ai.protocol import Failure


class MacAgentTests(unittest.TestCase):
    def test_resume_reuses_verified_keychain_authorization(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            child, config, key, vault = [root / name for name in ("child", "sites.json", "pair.key", "vault.kdbx")]
            child.touch()
            config.write_text("{}")
            key.write_bytes(b"x" * 32)
            key.chmod(0o600)
            vault.touch()
            with patch("kdbx_ai.mac_agent.sys.platform", "darwin"), \
                    patch("kdbx_ai.mac_agent.subprocess.run", return_value=Mock(returncode=0)) as run, \
                    patch("kdbx_ai.mac_agent.install_agent") as install:
                self.assertTrue(enroll(vault, config, child, key, reuse=True)["ok"])
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][1], "--mac-check")
            install.assert_called_once_with(child, vault, config, key)

    def test_created_vault_survives_credential_or_agent_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            child, config, key = root / "child", root / "sites.json", root / "pair.key"
            child.write_bytes(b"fixture executable")
            config.write_text("{}")
            key.write_bytes(b"x" * 32)
            key.chmod(0o600)
            vault = root / "new.kdbx"
            for code in ("credential_update_failed", ["untrusted native output"]):
                with self.subTest(code=code), patch("kdbx_ai.mac_agent.sys.platform", "darwin"), \
                        patch("kdbx_ai.mac_agent.subprocess.run", return_value=Mock(returncode=1,
                            stdout=json.dumps({"ok": False, "error": code, "vault_created": True}).encode())), \
                        patch("kdbx_ai.mac_agent.install_agent") as install:
                    reply = enroll(vault, config, child, key, create=True)
                    self.assertTrue(reply["vault_created"])
                    self.assertFalse(reply["ok"])
                    self.assertIsInstance(reply["error"], str)
                    install.assert_not_called()
            with patch("kdbx_ai.mac_agent.sys.platform", "darwin"), \
                    patch("kdbx_ai.mac_agent.subprocess.run", return_value=Mock(returncode=0,
                        stdout=b'{"ok":true,"status":"enrolled","vault_created":true}')) as run, \
                    patch("kdbx_ai.mac_agent.install_agent", side_effect=Failure("launch_agent_failed")):
                reply = enroll(vault, config, child, key, create=True)
                self.assertEqual(reply["error"], "launch_agent_failed")
                self.assertTrue(reply["vault_created"])
                self.assertEqual(run.call_args.args[0][-1], "--create")

    def test_installs_current_user_agent_without_password_or_persistent_logs(self):
        with tempfile.TemporaryDirectory() as directory, patch("pathlib.Path.home", return_value=Path(directory)), \
                patch("kdbx_ai.mac_agent.subprocess.run", return_value=Mock(returncode=0)) as run:
            child = Path("/Library/Application Support/KDBX AI/runtime/releases/0.3.0/libexec/kdbx-ai-vault")
            install_agent(child, Path("/vault.kdbx"), Path("/sites.json"), Path("/pair.key"))
            target = Path(directory) / "Library/LaunchAgents/com.kdbx-ai.agent.plist"
            settings = plistlib.loads(target.read_bytes())
            self.assertEqual(settings["ProgramArguments"][0],
                             "/Library/Application Support/KDBX AI/runtime/current/libexec/kdbx-ai-vault")
            self.assertEqual(settings["ProgramArguments"][-1], "")
            self.assertEqual(settings["LimitLoadToSessionType"], "Aqua")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(run.call_count, 2)

    def test_rejects_symlink_target(self):
        with tempfile.TemporaryDirectory() as directory, patch("pathlib.Path.home", return_value=Path(directory)), \
                patch("kdbx_ai.mac_agent.subprocess.run") as run:
            folder = Path(directory) / "Library/LaunchAgents"
            folder.mkdir(parents=True)
            (folder / "com.kdbx-ai.agent.plist").symlink_to(Path(directory) / "unrelated")
            with self.assertRaisesRegex(Failure, "^unsafe_launch_agent_file$"):
                install_agent(Path("/child"), Path("/vault"), Path("/sites"), Path("/key"))
            run.assert_not_called()
