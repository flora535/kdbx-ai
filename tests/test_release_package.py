import hashlib
import importlib.util
import json
import os
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.2.3"
COMMIT = "a" * 40
MACOS = "macos-arm64"
LINUX = "linux-x86_64-ubuntu24.04"


def load(name):
    spec = importlib.util.spec_from_file_location(f"kdbx_{name}", ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = load("package_release")


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class PackageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        self.wheel = self.tmp / "kdbx_ai-1.2.3-py3-none-any.whl"
        self.wheel.write_bytes(b"wheel bytes")
        self.child = self.tmp / "kdbx-ai-vault"
        self.child.write_bytes(b"child bytes")
        self.child.chmod(0o755)
        self.mac_child = self.tmp / "mac-child"
        self.mac_child.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2))
        self.mac_child.chmod(0o755)
        self.cli = self.tmp / "kda"
        self.cli.write_bytes(b"rust executable")
        self.cli.chmod(0o755)
        self.output = self.tmp / "out"

    def build(self, platform=MACOS, child=None, requirements=None):
        child = child or (self.mac_child if platform == MACOS else self.child)
        return release.build_artifact(
            self.wheel, child, self.output, VERSION, COMMIT,
            platform, requirements=requirements, cli=self.cli,
        )

    def top(self, artifact):
        destination = self.tmp / "extracted"
        if not destination.exists():
            with tarfile.open(artifact) as archive:
                archive.extractall(destination, filter="data")
        return destination / artifact.name.removesuffix(".tar.gz")

    def test_platform_allowlist(self):
        self.assertEqual(release.platform_from("Darwin", "arm64"), MACOS)
        self.assertEqual(
            release.platform_from("Linux", "x86_64", 'ID=ubuntu\nVERSION_ID="24.04"\n'), LINUX)
        for system, machine, os_release in (
            ("Darwin", "x86_64", ""),
            ("Linux", "aarch64", 'ID=ubuntu\nVERSION_ID="24.04"\n'),
            ("Linux", "x86_64", 'ID=debian\nVERSION_ID="12"\n'),
            ("Linux", "x86_64", 'ID=ubuntu\nVERSION_ID="22.04"\n'),
            ("Windows", "AMD64", ""),
        ):
            with self.subTest(system=system, machine=machine):
                with self.assertRaisesRegex(release.PackageError, "unsupported_platform"):
                    release.platform_from(system, machine, os_release)

    def test_macos_artifact_layout_and_manifest(self):
        artifact, checksum = self.build()
        self.assertEqual(artifact.name, f"kdbx-ai-{VERSION}-{MACOS}.tar.gz")
        with tarfile.open(artifact) as archive:
            names = archive.getnames()
        top = artifact.name.removesuffix(".tar.gz")
        self.assertTrue(all(name == top or name.startswith(f"{top}/") for name in names))
        self.assertEqual(sum(name == top for name in names), 1)

        top_dir = self.top(artifact)
        manifest = json.loads((top_dir / "release.json").read_text())
        self.assertEqual(manifest["version"], VERSION)
        self.assertEqual(manifest["native_version"], release.CORE_VERSION)
        self.assertEqual(manifest["platform"], MACOS)
        self.assertEqual(manifest["commit"], COMMIT)
        self.assertEqual(set(manifest["files"]), {
            "kda", "README.md", "libexec/kdbx-ai-vault",
        })
        for relative, expected in manifest["files"].items():
            self.assertEqual(digest(top_dir / relative), expected, relative)
        self.assertTrue(os.access(top_dir / "kda", os.X_OK))
        self.assertIn("./kda install", (top_dir / "README.md").read_text())
        executable = top_dir / "libexec/kdbx-ai-vault"
        self.assertTrue(os.access(executable, os.X_OK))
        self.assertEqual(executable.read_bytes(), self.mac_child.read_bytes())
        self.assertEqual(
            (self.output / f"{artifact.name}.sha256").read_text(),
            f"{checksum}  {artifact.name}\n",
        )
        self.assertEqual(checksum, digest(artifact))

    def test_linux_artifact_layout_and_requirements(self):
        requirements = self.tmp / "requirements-linux.txt"
        requirements.write_text("pykeepass==4.2.0 --hash=sha256:" + "0" * 64 + "\n")
        artifact, _ = self.build(platform=LINUX, requirements=requirements)
        top_dir = self.top(artifact)
        manifest = json.loads((top_dir / "release.json").read_text())
        self.assertEqual(set(manifest["files"]), {
            "kda", "README.md", "libexec/kdbx-ai-vault",
            "requirements-linux.txt", self.wheel.name,
            "deploy/kdbx-ai.service", "deploy/kdbx-ai.socket", "deploy/config.example.json",
        })
        self.assertEqual((top_dir / "libexec/kdbx-ai-vault").read_bytes(), b"child bytes")
        self.assertTrue(os.access(top_dir / "libexec/kdbx-ai-vault", os.X_OK))

    def test_linux_artifact_omits_missing_requirements(self):
        artifact, _ = self.build(platform=LINUX, requirements=self.tmp / "absent.txt")
        manifest = json.loads((self.top(artifact) / "release.json").read_text())
        self.assertNotIn("requirements-linux.txt", manifest["files"])

    def test_macos_rejects_shell_wrapper_and_non_arm64_executable(self):
        for payload in (b"#!/bin/sh\nexit 0\n", struct.pack("<IIII", 0xFEEDFACF, 0x01000007, 0, 2)):
            with self.subTest(payload=payload):
                self.mac_child.write_bytes(payload)
                with self.assertRaisesRegex(release.PackageError, "invalid_macos_executable"):
                    self.build()

    def test_input_symlinks_and_executable_bits(self):
        linked_wheel = self.tmp / "kdbx_ai-1.2.3-py3-none-any.whl.link"
        linked_wheel.symlink_to(self.wheel)
        with self.assertRaisesRegex(release.PackageError, "wheel_symlink"):
            release.build_artifact(linked_wheel, self.child, self.output, VERSION, COMMIT, LINUX, cli=self.cli)
        linked_child = self.tmp / "linked-child"
        linked_child.symlink_to(self.child)
        with self.assertRaisesRegex(release.PackageError, "child_symlink"):
            self.build(platform=LINUX, child=linked_child)
        self.child.chmod(0o644)
        with self.assertRaisesRegex(release.PackageError, "child_not_executable"):
            self.build(platform=LINUX)

    def test_invalid_names_are_rejected(self):
        for version in ("1.2", "1.2.3.4", "v1.2.3", "1.2.3-rc1", "01.2.3"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(release.PackageError, "invalid_version"):
                    release.build_artifact(self.wheel, self.child, self.output, version, COMMIT, LINUX, cli=self.cli)
        for commit in ("a" * 39, "A" * 40, "g" * 40):
            with self.subTest(commit=commit):
                with self.assertRaisesRegex(release.PackageError, "invalid_commit"):
                    release.build_artifact(self.wheel, self.child, self.output, VERSION, commit, LINUX, cli=self.cli)
        wrong = self.tmp / "kdbx_ai-9.9.9-py3-none-any.whl"
        wrong.write_bytes(b"other")
        with self.assertRaisesRegex(release.PackageError, "wheel_version_mismatch"):
            release.build_artifact(wrong, self.child, self.output, VERSION, COMMIT, LINUX, cli=self.cli)
        with self.assertRaisesRegex(release.PackageError, "invalid_wheel"):
            release.build_artifact(self.child, self.child, self.output, VERSION, COMMIT, LINUX, cli=self.cli)

    def test_build_is_deterministic(self):
        first, first_digest = self.build(platform=LINUX)
        second, second_digest = self.build(platform=LINUX)
        self.assertEqual(first, second)
        self.assertEqual(first_digest, second_digest)


if __name__ == "__main__":
    unittest.main()
