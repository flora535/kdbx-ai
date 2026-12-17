import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import upstream as up


def fixture():
    return {
        up.LOCK: json.dumps({"version": "2.7.12", "sha256": "1" * 64}),
        "Cargo.toml": '[package]\nname = "kda"\nversion = "0.5.1"\n',
        "Cargo.lock": 'name = "kda"\nversion = "0.5.1"\n\nname = "other"\nversion = "0.5.1"\n',
        "kdbx_ai/__init__.py": '__version__ = "0.5.1"\n',
        "keepassxc/core-version.txt": "0.5.0\n",
    }


class UpstreamTests(unittest.TestCase):
    def test_stable_update_changes_only_version_fields(self):
        files = fixture()
        changed = up.candidate_files(files, "2.8.0", up.REVIEWED_2_8_0_SHA256)
        self.assertEqual(set(changed), set(files))
        self.assertIn('name = "other"\nversion = "0.5.1"', changed["Cargo.lock"])
        self.assertEqual(changed["keepassxc/core-version.txt"], "0.5.2\n")
        self.assertEqual(up.candidate_files(changed, "2.8.1", "2" * 64)["keepassxc/core-version.txt"], "0.5.3\n")
        for invalid in ["2.8.0-beta1", "../main", "2.7.12", "2.7.11"]:
            with self.assertRaises(ValueError):
                up.candidate_files(files, invalid, "2" * 64)
        with self.assertRaisesRegex(ValueError, "unexpected_source_digest"):
            up.candidate_files(files, "2.8.0", "2" * 64)
        with self.assertRaisesRegex(ValueError, "invalid_source_digest"):
            up.candidate_files(files, "3.0.0", "broken")

    def test_real_repository_versions_are_a_valid_discovery_input(self):
        root = Path(__file__).resolve().parents[1]
        files = {path: (root / path).read_text() for path in up.PATHS}
        major, minor, patch_number = up.version(json.loads(files[up.LOCK])["version"])
        changed = up.candidate_files(files, f"{major}.{minor}.{patch_number + 1}", "2" * 64)
        self.assertIn('name = "kda"', changed["Cargo.lock"])

    def test_latest_stable_release_across_patch_minor_and_major_versions(self):
        archive = b"synthetic archive"
        digest = hashlib.sha256(archive).hexdigest()
        for tag in ("2.7.13", "2.8.0", "2.10.0", "3.0.0"):
            with self.subTest(tag=tag), patch.object(subprocess, "check_output") as api, \
                    patch.object(up.urllib.request, "urlopen", return_value=io.BytesIO(archive)) as download:
                api.return_value = json.dumps(dict(draft=False, prerelease=False, tag_name=tag))
                self.assertEqual(up.discover("2.7.12"), (tag, digest))
                download.assert_called_once_with(f"https://codeload.github.com/{up.UPSTREAM}/tar.gz/refs/tags/{tag}",
                                                 timeout=120)

    def test_no_download_for_draft_prerelease_invalid_or_older_tag(self):
        with patch.object(subprocess, "check_output") as api, patch.object(up.urllib.request, "urlopen") as download:
            for draft, prerelease, tag in [(True, False, "3.0.0"), (False, True, "2.7.13"),
                                           (False, False, "3.0.0-beta1"), (False, False, "../main")]:
                api.return_value = json.dumps(dict(draft=draft, prerelease=prerelease, tag_name=tag))
                with self.assertRaises(ValueError):
                    up.discover("2.7.12")
            api.return_value = json.dumps(dict(draft=False, prerelease=False, tag_name="2.9.0"))
            self.assertIsNone(up.discover("2.9.0"))
            self.assertIsNone(up.discover("2.10.0"))
            download.assert_not_called()


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.git("init", "--template=", "-b", "main")
        for path, content in fixture().items():
            name = self.repo / path
            name.parent.mkdir(exist_ok=True)
            name.write_text(content)
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "Initial")
        self.base = self.git("rev-parse", "HEAD")
        self.commit = self.generate()
        self.run = dict(id=123, run_started_at="2026-01-01T00:00:00Z", run_attempt=1, path=up.WORKFLOW, event="workflow_dispatch",
                        head_sha=self.base, head_branch="main", conclusion="success")
        self.jobs = [dict(name=name, conclusion="success")
                     for name in ("prepare", "linux / build", "macos", "baseline", "Publish " + self.commit)]

    def git(self, *args):
        return up.git(self.repo, *args).strip()

    def generate(self):
        return up.candidate(self.repo, self.base, "3.0.0", "2" * 64, "123", "1", "1767225600")

    def verify(self):
        responses = {"actions/runs/123/attempts/1": self.run,
                     "actions/runs/123/attempts/1/jobs": {"jobs": self.jobs}}
        up.verify_update(self.repo, self.base, self.commit, responses.__getitem__)

    def test_deterministic_single_parent_and_no_worktree_changes(self):
        self.assertEqual(self.generate(), self.commit)
        self.assertEqual(self.git("show", "-s", "--format=%P", self.commit), self.base)
        self.assertEqual(set(self.git("diff", "--name-only", self.base, self.commit).splitlines()), set(up.PATHS))
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.verify()

    def test_all_acceptance_jobs_must_succeed(self):
        for job in self.jobs:
            for failed in ("failure", "cancelled", "skipped", None):
                with patch.dict(job, conclusion=failed), self.assertRaises(ValueError):
                    self.verify()
        self.jobs.pop()
        with self.assertRaises(ValueError):
            self.verify()

    def test_foreign_run_or_wrong_parent_rejected(self):
        for invalid in [dict(run_started_at="2026-01-02T00:00:00Z"), dict(event="push"), dict(path="other"), dict(head_branch="other"),
                        dict(head_sha=self.commit), dict(conclusion="failure"), dict(run_attempt=2)]:
            with patch.dict(self.run, invalid), self.assertRaises(ValueError):
                self.verify()

    def test_edited_tree_or_metadata_cannot_reuse_run(self):
        raw = self.git("cat-file", "commit", self.commit) + "\n"
        for modified in (raw.replace(self.git("rev-parse", self.commit + "^{tree}"),
                                     self.git("rev-parse", self.base + "^{tree}")),
                         raw.replace("Contributors", "Other")):
            with self.assertRaises(ValueError):
                bad = up.git(self.repo, "hash-object", "-t", "commit", "-w", "--stdin", data=modified.encode()).strip()
                up.verify_update(self.repo, self.base, bad, lambda _: self.fail("must reject locally"))

    def test_source_symlinks_refused(self):
        lock = self.repo / up.LOCK
        lock.unlink()
        lock.symlink_to("not-a-lock")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "Symlink")
        self.base = self.git("rev-parse", "HEAD")
        with self.assertRaises(ValueError):
            self.generate()
