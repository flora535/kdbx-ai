from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from kdbx_ai.__main__ import main
from kdbx_ai.protocol import Failure
from kdbx_ai.update import checked_archive


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.root = "kdbx-ai-0.3.0-macos-arm64"
        self.archive = self.work / (self.root + ".tar.gz")

    def archive_with(self, extra=None):
        with tarfile.open(self.archive, "w:gz") as bundle:
            content = json.dumps({"version": "0.3.0", "platform": "macos-arm64"}).encode()
            entry = tarfile.TarInfo(self.root + "/release.json")
            entry.mode, entry.size = 0o644, len(content)
            bundle.addfile(entry, io.BytesIO(content))
            if extra:
                bundle.addfile(extra, io.BytesIO(b""))
        checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.archive.with_name(self.archive.name + ".sha256").write_text(f"{checksum}  {self.archive.name}\n")

    @patch("kdbx_ai.update.release_platform", return_value="macos-arm64")
    def test_verified_archive_and_checksum_mismatch(self, platform):
        self.archive_with()
        self.assertEqual(checked_archive(self.archive, self.work / "good"), self.work / "good" / self.root)
        self.archive.write_bytes(self.archive.read_bytes() + b"corrupt")
        with self.assertRaisesRegex(Failure, "^checksum_mismatch$"):
            checked_archive(self.archive, self.work / "bad")
        self.assertFalse((self.work / "bad").exists())

    @patch("kdbx_ai.update.release_platform", return_value="macos-arm64")
    def test_update_subcommand_dispatches_on_mac_and_linux(self, platform):
        self.archive_with()
        arguments = ["kdbx-ai", "update", "--archive", str(self.archive), "--download-only", str(self.work)]
        for system in ("linux",):
            with self.subTest(system=system), patch.object(sys, "platform", system), \
                    patch.object(sys, "argv", arguments), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(), 0)
                self.assertEqual(json.loads(output.getvalue()), {
                    "ok": True, "status": "downloaded", "archive": str(self.archive.resolve()),
                })

    def test_rejects_escape_links_devices_and_writable_files_before_extraction(self):
        for name, kind, mode in (("../escape", tarfile.REGTYPE, 0o644),
                                 (self.root + "/link", tarfile.SYMTYPE, 0o644),
                                 (self.root + "/hardlink", tarfile.LNKTYPE, 0o644),
                                 (self.root + "/device", tarfile.CHRTYPE, 0o644),
                                 (self.root + "/writable", tarfile.REGTYPE, 0o666)):
            with self.subTest(name=name):
                entry = tarfile.TarInfo(name)
                entry.type, entry.mode = kind, mode
                entry.linkname = "/tmp/escape"
                self.archive_with(entry)
                output = self.work / "extract"
                with self.assertRaisesRegex(Failure, "^unsafe_archive$"):
                    checked_archive(self.archive, output)
                self.assertFalse(output.exists())
