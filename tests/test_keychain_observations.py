"""Simulate runner observations without starting a child or invoking security."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import smoke_keychain_macos as smoke


class StabilityTests(unittest.TestCase):
    def check(self, observation, unexpected):
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary"
            with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)), \
                    patch.object(smoke.time, "sleep"), \
                    patch.object(smoke, "observe", side_effect=[({"a"}, set(), True), observation, observation]):
                if unexpected:
                    with self.assertRaisesRegex(AssertionError, "securityd"):
                        with smoke.stability() as checkpoint:
                            checkpoint("sample")
                else:
                    with smoke.stability() as checkpoint:
                        checkpoint("sample")
            return summary.read_text()

    def test_restart_and_crash_fail_independently(self):
        for evidence in [({"b"}, set(), True), ({"a"}, {"new.ips"}, True)]:
            self.assertIn("restart or crash detected", self.check(evidence, True))

    def test_missing_evidence_is_inconclusive(self):
        # Do not emit a synthetic GitHub annotation in a real CI run.
        with redirect_stdout(io.StringIO()):
            self.assertIn("inconclusive", self.check((set(), set(), False), False))
        self.assertIn("no restart or new report observed", self.check(({"a"}, set(), True), False))
