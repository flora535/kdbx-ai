import argparse
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.upstream import LOCK, accepted, candidate_files, merge, validate_pr


BASE = "a" * 40
HEAD = "b" * 40
REPO = "owner/project"


def pull_request():
    return {"state": "open", "draft": False, "number": 2,
            "base": {"sha": BASE, "ref": "main", "repo": {"full_name": REPO}},
            "head": {"sha": HEAD, "ref": "codex/upstream-keepassxc-2.8.0", "repo": {"full_name": REPO}}}


class FakeGitHub:
    repository = REPO

    def __init__(self):
        self.pr = pull_request()
        self.base = BASE
        self.job_conclusion = "success"
        self.calls = []
        self.ref_race = False
        self.extra_file = False
        self.symlink = False

    def status(self, *args):
        self.calls.append(("status", args))

    def request(self, path, method="GET", data=None):
        self.calls.append((path, method, data))
        if path == "git/ref/heads/main":
            return {"object": {"sha": self.base}}
        if path == "pulls/2":
            return self.pr
        if path.startswith("compare/"):
            files = [LOCK, "Cargo.toml", "Cargo.lock", "kdbx_ai/__init__.py", "keepassxc/core-version.txt"]
            if self.extra_file: files.append(".github/workflows/evil.yml")
            return {"merge_base_commit": {"sha": BASE}, "status": "ahead",
                    "files": [{"filename": f, "status": "modified"} for f in files]}
        if path.startswith("git/trees/"):
            return {"tree": [{"path": f, "type": "blob", "mode": "120000" if self.symlink else "100644"}
                             for f in [LOCK, "Cargo.toml", "Cargo.lock", "kdbx_ai/__init__.py", "keepassxc/core-version.txt"]]}
        if path.startswith("actions/runs/"):
            return {"jobs": [{"name": name, "conclusion": self.job_conclusion}
                             for name in ["linux / build", "macos"]]}
        if path == "git/commits/" + HEAD:
            return {"tree": {"sha": "tested-tree"}}
        if path == "git/commits":
            return {"sha": "c" * 40}
        if path == "git/refs/heads/main" and self.ref_race:
            raise RuntimeError("non_fast_forward")


class UpstreamTests(unittest.TestCase):
    def test_stable_update_changes_only_lock_and_component_versions(self):
        files = {
            LOCK: json.dumps({"version": "2.7.12", "sha256": "1" * 64}),
            "Cargo.toml": '[package]\nname = "kda"\nversion = "0.5.1"\n',
            "Cargo.lock": 'name = "kda"\nversion = "0.5.1"\n\nname = "other"\nversion = "0.5.1"\n',
            "kdbx_ai/__init__.py": '__version__ = "0.5.1"\n',
            "keepassxc/core-version.txt": "0.5.0\n",
        }
        changed = candidate_files(files, "2.8.0", "2" * 64)
        self.assertEqual(set(changed), set(files))
        self.assertEqual(json.loads(changed[LOCK])["version"], "2.8.0")
        self.assertIn('name = "other"\nversion = "0.5.1"', changed["Cargo.lock"])
        self.assertEqual(changed["keepassxc/core-version.txt"], "0.5.2\n")
        for invalid in ["2.8.0-beta1", "../main", "2.7.12", "2.7.11"]:
            with self.assertRaises(ValueError):
                candidate_files(files, invalid, "2" * 64)

    def test_real_repository_versions_are_a_valid_discovery_input(self):
        root = Path(__file__).resolve().parents[1]
        files = {path: (root / path).read_text() for path in
                 [LOCK, "Cargo.toml", "Cargo.lock", "kdbx_ai/__init__.py", "keepassxc/core-version.txt"]}
        major, minor, patch = map(int, json.loads(files[LOCK])["version"].split("."))
        changed = candidate_files(files, f"{major}.{minor}.{patch + 1}", "2" * 64)
        self.assertIn('name = "kda"', changed["Cargo.lock"])

    def test_fork_draft_wrong_base_and_wrong_branch_are_rejected(self):
        for group, key, value in [("head", "repo", {"full_name": "attacker/fork"}),
                                  ("base", "ref", "other"), ("head", "ref", "feature"),
                                  ("base", "sha", "c" * 40)]:
            pr = pull_request()
            pr[group][key] = value
            with self.assertRaises(ValueError):
                validate_pr(pr, REPO, BASE)
        for key, value in [("draft", True), ("state", "closed")]:
            pr = pull_request(); pr[key] = value
            with self.assertRaises(ValueError):
                validate_pr(pr, REPO, BASE)

    def test_no_failure_cancellation_skip_or_missing_job_authorizes_merge(self):
        for result in ["failure", "cancelled", "skipped", "neutral", "", None]:
            with self.assertRaises(ValueError):
                accepted(result, "success", HEAD, BASE)
            with self.assertRaises(ValueError):
                accepted("success", result, HEAD, BASE)
            api = FakeGitHub(); api.job_conclusion = result
            with self.assertRaises(ValueError):
                self.run_merge(api)
            self.assertFalse(any(call[0] == "git/refs/heads/main" for call in api.calls))

    def run_merge(self, api):
        args = argparse.Namespace(pr=2, sha=HEAD, base=BASE, linux="success", mac="success", bootstrap=True)
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {
                "GITHUB_RUN_ID": "123", "GITHUB_OUTPUT": str(Path(temporary) / "output")}):
            merge(api, args)

    def test_changed_head_and_changed_main_cannot_merge(self):
        for changed in ["head", "base"]:
            api = FakeGitHub()
            if changed == "head": api.pr["head"]["sha"] = "d" * 40
            else: api.base = "e" * 40
            with self.assertRaises(ValueError): self.run_merge(api)
            self.assertFalse(any(call[0] == "git/refs/heads/main" for call in api.calls))

    def test_workflow_edits_and_symlinks_cannot_pass_the_merge_gate(self):
        for field in ["extra_file", "symlink"]:
            api = FakeGitHub(); setattr(api, field, True)
            with self.assertRaises(ValueError): self.run_merge(api)
            self.assertFalse(any(call[0] == "git/refs/heads/main" for call in api.calls))

    def test_success_merges_exact_tested_tree_without_forcing_or_publishing(self):
        api = FakeGitHub(); self.run_merge(api)
        created = next(call for call in api.calls if call[0] == "git/commits")
        self.assertEqual(created[2]["tree"], "tested-tree")
        self.assertEqual(created[2]["parents"], [BASE, HEAD])
        moved = next(call for call in api.calls if call[0] == "git/refs/heads/main")
        self.assertFalse(moved[2]["force"])
        self.assertFalse(any("releases" in call[0] or "tags" in call[0] for call in api.calls))

    def test_concurrent_main_update_fails_instead_of_overwriting(self):
        api = FakeGitHub(); api.ref_race = True
        with self.assertRaisesRegex(RuntimeError, "non_fast_forward"): self.run_merge(api)
        self.assertFalse(any(call[0] == "actions/workflows/release.yml/dispatches" for call in api.calls))


if __name__ == "__main__":
    unittest.main()
