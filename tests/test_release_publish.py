import struct
from pathlib import Path
import tarfile
import tempfile
import unittest

from scripts.package_release import MACOS, LINUX, build_artifact
from scripts.cloud_release import verify_package
from scripts import cloud_release as cloud
from unittest.mock import patch
import json
import os
import zipfile
from kdbx_ai.protocol import Failure


class PublishTests(unittest.TestCase):
    def test_both_platforms_require_the_expected_commit_and_intact_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            wheel = work / "kdbx_ai-1.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("module.py", b"test backend wheel")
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


class CloudGateTests(unittest.TestCase):
    def setUp(self):
        self.commit = 'c' * 40
        self.assets = {'install.sh': '9' * 64}
        self.folder = Path('dist')
        self.digest = 'sha256:' + '9' * 64
        self.draft = dict(isDraft=True, body=f'[Release checks]({cloud.BASE}/actions/runs/7)',
                          assets=[dict(name='install.sh', digest=self.digest)])
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY=cloud.REPOSITORY,
            GITHUB_REF='refs/heads/main', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ID='7',
            GITHUB_ACTOR='flora535', GITHUB_TRIGGERING_ACTOR='flora535', KDA_PUBLISH='true',
            EXPECTED_ASSETS=json.dumps(self.assets), BASELINE='v0.1.0'))
        self.enterContext(patch.object(cloud, 'api', side_effect=self.api))
        self.commands = []
        self.enterContext(patch.object(cloud, 'gh', side_effect=self.gh))

    def api(self, path):
        if path == 'commits/main':
            return {'sha': self.commit}
        if path == 'releases/latest':
            return dict(tag_name=cloud.TAG if 'edit' in self.commands else 'v0.1.0', draft=False, prerelease=False)
        if path.startswith('git/matching-refs/'):
            return []
        if path == 'git/ref/tags/' + cloud.TAG:
            return {'object': {'sha': self.commit}}
        raise AssertionError(path)

    def gh(self, *args):
        self.commands.append(args[1])
        if args[1] == 'list':
            return '[]'
        if args[1] == 'view':
            return json.dumps(self.draft)
        return ''

    def test_owner_dispatch_publishes_verified_bytes_without_a_second_review(self):
        cloud.publish(self.folder, self.commit, self.assets)
        self.assertEqual(self.commands, ['--method', 'list', 'create', 'view', 'view', 'edit'])

    def test_rehearsal_or_foreign_dispatch_or_rerun_never_creates_tag(self):
        for changes in [dict(GITHUB_ACTOR='someone'), dict(GITHUB_TRIGGERING_ACTOR='someone'),
                        dict(GITHUB_EVENT_NAME='push'), dict(KDA_PUBLISH='false'), dict(KDA_PUBLISH='')]:
            with self.subTest(changes=changes), patch.dict(os.environ, changes), self.assertRaises(ValueError):
                cloud.publish(self.folder, self.commit, self.assets)
        self.assertFalse(self.commands)

    def test_changed_bytes_or_branch_never_creates_tag(self):
        for changes in [dict(EXPECTED_ASSETS='{}'), dict(GITHUB_REF='refs/heads/test'), dict(BASELINE='v1.1.0')]:
            with patch.dict(os.environ, changes), self.assertRaises(ValueError):
                cloud.publish(self.folder, self.commit, self.assets)
        self.assertFalse(self.commands)

    def test_refuses_replacement_or_mutated_draft(self):
        for changes in [dict(isDraft=False), dict(body='other'), dict(assets=[dict(name='install.sh', digest='x')])]:
            with patch.dict(self.draft, changes), self.assertRaises(ValueError):
                cloud.publish(self.folder, self.commit, self.assets)
        self.assertNotIn('edit', self.commands)

    def test_scan_compiled_files_and_compressed_wheel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / 'binary'
            binary.write_bytes(b'\x00/Users/' + b'developer/src/file.cpp')
            with self.assertRaises(ValueError):
                cloud.inspect_payload(root)
            binary.write_bytes(b'\x00/Users/' + b'runner/work/file.cpp')
            cloud.inspect_payload(root)
            with zipfile.ZipFile(root / 'test.whl', 'w', zipfile.ZIP_DEFLATED) as z:
                z.writestr('main.py', b'ghp_' + b'X' * 36)
            with self.assertRaises(ValueError):
                cloud.inspect_payload(root)
