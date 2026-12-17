"""Signing isolation and release checks, including negative controls."""
from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import macos_identity as identity
from scripts import cloud_release as cloud


class IdentityTests(unittest.TestCase):
    def test_signing_never_uses_a_personal_runner(self):
        with patch.dict(os.environ, RUNNER_ENVIRONMENT="self-hosted", RUNNER_OS="macOS"), \
                patch.object(identity, "run") as run, self.assertRaises(RuntimeError):
            with identity.signing_identity("placeholder", ""):
                self.fail("unreachable")
        run.assert_not_called()

    def test_failed_signing_command_does_not_print_arguments(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)), \
                self.assertRaises(RuntimeError) as error:
            identity.run("security", "unlock-keychain", "-p", "do-not-print")
        self.assertNotIn("do-not-print", str(error.exception))

    def test_wrong_certificate_never_imported(self):
        with patch.dict(os.environ, RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS"), \
                patch.object(identity, "run", side_effect=[b"certificate", b"other-certificate"]) as run, \
                self.assertRaisesRegex(ValueError, "unexpected_signing_certificate"):
            with identity.signing_identity("pw.ZGF0YQ==", "0" * 64):
                self.fail("unreachable")
        self.assertTrue(all(c.args[0] == identity.OPENSSL for c in run.call_args_list))

    def test_ephemeral_keychain_cleaned_on_failure(self):
        import hashlib
        leaf = b"test certificate"
        def command(*args, **kwargs):
            if args[0] == identity.OPENSSL:
                return leaf
            if args[1] == "list-keychains" and len(args) == 4:
                return b'"original.keychain-db"'
            return b""
        with patch.dict(os.environ, RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS"), \
                patch.object(identity, "run", side_effect=command) as run, \
                self.assertRaisesRegex(ValueError, "interrupted"):
            with identity.signing_identity("pw.ZGF0YQ==", hashlib.sha256(leaf).hexdigest()) as (digest, path):
                self.assertEqual(digest, hashlib.sha1(leaf).hexdigest())
                raise ValueError("interrupted")
        self.assertFalse(path.parent.exists())
        self.assertEqual(run.call_args_list[-2].args[-1], "original.keychain-db")
        self.assertEqual(run.call_args_list[-1].args, ("security", "delete-keychain", path))

    def test_digest_mismatch_prevents_key_import(self):
        with patch.dict(os.environ, KDA_MACOS_IDENTITY="test", KDA_CERT_SHA256="a" * 64,
                        EXPECTED_ASSETS="wrong"), patch.object(identity, "signing_identity") as key, \
                self.assertRaisesRegex(ValueError, "changed_after_acceptance"):
            cloud.sign_verified(Path("dist"), "b" * 40, {})
        key.assert_not_called()

    def test_signing_can_only_change_macos_archive_and_checksum(self):
        archive = cloud.ARCHIVES[cloud.MACOS]
        assets = {archive: "a", archive + ".sha256": "b", "install.sh": "c"}
        signed = {archive: "x", archive + ".sha256": "y", "install.sh": "c"}
        def authorize(*args):
            self.assertNotIn("KDA_MACOS_IDENTITY", os.environ)
        with patch.object(cloud, "authorize", side_effect=authorize), \
                patch.object(cloud, "checked_archive", return_value=Path("test")), \
                patch.object(identity, "signing_identity", return_value=nullcontext("fixture")), \
                patch("sign_macos.sign") as sign, patch("scripts.package_release.build_artifact"), \
                patch.object(cloud, "inventory", return_value=signed):
            with patch.dict(os.environ, KDA_MACOS_IDENTITY="test", KDA_CERT_SHA256="a" * 64):
                self.assertEqual(cloud.sign_verified(Path("dist"), "b" * 40, assets), signed)
            self.assertEqual([c.args[0].name for c in sign.call_args_list], ["kda", "kdbx-ai-vault"])
            signed["install.sh"] = "unexpected"
            with patch.dict(os.environ, KDA_MACOS_IDENTITY="test", KDA_CERT_SHA256="a" * 64), \
                    self.assertRaisesRegex(ValueError, "unexpected_signing_changes"):
                cloud.sign_verified(Path("dist"), "b" * 40, assets)
