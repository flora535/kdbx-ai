import struct
from pathlib import Path
import tarfile
import tempfile
import unittest

from scripts.package_release import MACOS, LINUX, build_artifact
from scripts.release_macos import verify_package
from kdbx_ai.protocol import Failure


class PublishTests(unittest.TestCase):
    def test_both_platforms_require_the_expected_commit_and_intact_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            wheel = work / "kdbx_ai-1.0.0-py3-none-any.whl"
            wheel.write_bytes(b"test backend wheel")
            cli = work / "kda"
            cli.write_bytes(b"test Rust CLI")
            cli.chmod(0o755)
            for platform in (MACOS, LINUX):
                with self.subTest(platform=platform):
                    child = work / platform
                    child.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2)
                                      if platform == MACOS else b"test ELF backend")
                    child.chmod(0o755)
                    archive, _ = build_artifact(wheel, child, work / "out", "1.0.0", "b" * 40,
                                                platform, cli=cli, requirements=None)
                    verify_package(archive, work / (platform + "-good"), platform, "1.0.0", "b" * 40)
                    with self.assertRaisesRegex(ValueError, "release_metadata_mismatch"):
                        verify_package(archive, work / (platform + "-mixed"), platform, "1.0.0", "c" * 40)
                    archive.write_bytes(archive.read_bytes() + b"changed")
                    with self.assertRaisesRegex(Failure, "checksum_mismatch"):
                        verify_package(archive, work / (platform + "-corrupt"), platform, "1.0.0", "b" * 40)


class DraftGateTests(unittest.TestCase):
    def setUp(self):
        import json
        from unittest.mock import patch
        from scripts import release_macos as publisher

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        mac, linux = folder / 'mac.tar.gz', folder / 'linux.tar.gz'
        assets = [publisher.ROOT / 'install.sh']
        for archive in (mac, linux):
            archive.write_bytes(archive.name.encode())
            checksum = Path(str(archive) + '.sha256')
            checksum.write_text(publisher.sha256(archive))
            assets.extend([archive, checksum])
        self.publish = lambda: publisher.publish_accepted_draft('v1.2.3', 'c' * 40, mac, linux)
        self.draft = {'isDraft': True, 'assets': [
            {'name': item.name, 'digest': 'sha256:' + publisher.sha256(item)} for item in assets]}
        self.run_status = {'headSha': 'c' * 40, 'conclusion': 'success',
                           'jobs': [{'name': 'accept-draft', 'conclusion': 'success'}]}
        self.commands = []
        self.changed = False

        def invoke(cmd, **kwargs):
            self.commands.append(cmd)
            if cmd[1:3] == ['release', 'view']:
                return json.dumps(self.draft)
            if cmd[1:3] == ['api', '--method']:
                self.assertEqual(json.loads(kwargs['input']), {
                    'ref': 'v1.2.3', 'inputs': {'mac_sha256': publisher.sha256(mac)}})
                return '{"workflow_run_id": 405}'
            if cmd[1] == 'api':
                return 'c' * 40
            if cmd[1:3] == ['run', 'view']:
                if self.changed:
                    self.draft['assets'][1]['digest'] = 'sha256:' + '0' * 64
                return json.dumps(self.run_status)
            raise AssertionError(cmd)

        self.enterContext(patch.object(publisher.subprocess, 'check_output', side_effect=invoke))
        self.calls = self.enterContext(patch.object(publisher.subprocess, 'run'))

    def test_publish_waits_for_this_run_and_rechecks_assets(self):
        self.publish()
        wait, edit = self.calls.call_args_list
        self.assertEqual(wait.args[0][:4], ['gh', 'run', 'watch', '405'])
        self.assertIn('--exit-status', wait.args[0])
        self.assertTrue(wait.kwargs['check'])
        self.assertIn('--draft=false', edit.args[0])
        self.assertEqual(sum(cmd[1:3] == ['release', 'view'] for cmd in self.commands), 2)

    def test_skipped_job_does_not_publish(self):
        self.run_status['jobs'][0]['conclusion'] = 'skipped'
        with self.assertRaises(SystemExit):
            self.publish()
        self.calls.assert_called_once()

    def test_wrong_commit_does_not_publish(self):
        self.run_status['headSha'] = 'e' * 40
        with self.assertRaises(SystemExit):
            self.publish()
        self.calls.assert_called_once()

    def test_swapped_assets_do_not_publish(self):
        self.changed = True
        with self.assertRaises(SystemExit):
            self.publish()
        self.calls.assert_called_once()

    def test_failed_acceptance_keeps_draft(self):
        import subprocess
        self.calls.side_effect = subprocess.CalledProcessError(1, 'watch')
        with self.assertRaises(subprocess.CalledProcessError):
            self.publish()
        self.calls.assert_called_once()

    def test_incomplete_draft_does_not_even_dispatch(self):
        self.draft['assets'].pop()
        with self.assertRaises(SystemExit):
            self.publish()
        self.calls.assert_not_called()
