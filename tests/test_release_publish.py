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
