import fcntl
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
MACOS = "macos-arm64"
LINUX = "linux-x86_64-ubuntu24.04"
ENTRYPOINTS = ("kdbx-ai", "kda")


def load(name):
    spec = importlib.util.spec_from_file_location(f"kdbx_{name}", SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installer = load("install")
verify_mac_runtime = installer.verify_mac_runtime


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fake_venv(path):
    path = Path(path)
    binaries = path / "bin"
    binaries.mkdir(parents=True)
    for name in ("python", "kdbx-ai"):
        script = binaries / name
        script.write_text("#!/bin/sh\n")
        script.chmod(0o755)


def make_artifact(root, version="1.0.0", commit="b" * 40, platform=MACOS, requirements=False):
    top = Path(root) / f"kdbx-ai-{version}-{platform}"
    libexec = top / "libexec"
    libexec.mkdir(parents=True)
    (top / "README.md").write_text("readme")
    shutil.copyfile(SCRIPTS / "install.py", top / "install.py")
    (top / f"kdbx_ai-{version}-py3-none-any.whl").write_bytes(b"wheel")
    child = libexec / "kdbx-ai-vault"
    child.write_bytes(b"native executable" if platform == MACOS else b"elf child")
    child.chmod(0o755)
    if requirements:
        (top / "requirements-linux.txt").write_text(
            "pykeepass==4.2.0 --hash=sha256:" + "0" * 64 + "\n")
    files = {}
    for path in sorted(top.rglob("*")):
        if path.is_file():
            files[path.relative_to(top).as_posix()] = digest(path)
    manifest = {"version": version, "platform": platform, "commit": commit, "files": files}
    (top / "release.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return top


class InstallTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        self.prefix = self.tmp / "prefix"
        self.bin = self.tmp / "bin"
        self.real_validate_prefix = installer.validate_prefix
        self.real_validate_bin_dir = installer.validate_bin_dir
        self.venv = Mock(side_effect=fake_venv)
        self.mocks = {
            "validate_prefix": Mock(
                side_effect=lambda prefix, platform_name=None: Path(prefix).mkdir(
                    parents=True, exist_ok=True)),
            "validate_bin_dir": Mock(side_effect=lambda path: Path(path).mkdir(parents=True, exist_ok=True)),
            "create_venv": self.venv,
            "pip_install_requirements": Mock(),
            "pip_install_wheel": Mock(),
            "prepare_browser_model": Mock(),
            "verify_version": Mock(),
            "verify_mac_runtime": Mock(),
        }
        for name, mock in self.mocks.items():
            patcher = patch.object(installer, name, mock)
            patcher.start()
            self.addCleanup(patcher.stop)

    def install(self, artifact, platform=MACOS):
        return installer.install_artifact(artifact, self.prefix, self.bin, platform_name=platform)

    def current(self):
        path = self.prefix / "current"
        return os.readlink(path) if path.is_symlink() else None

    def test_macos_success(self):
        artifact = make_artifact(self.tmp / "artifact")
        result = self.install(artifact)
        self.assertEqual(result["status"], "installed")
        self.assertEqual(result["version"], "1.0.0")
        self.assertEqual(self.current(), "releases/1.0.0")
        self.assertFalse((self.prefix / "previous").exists())
        release = self.prefix / "releases/1.0.0"
        self.assertTrue((release / "release.json").is_file())
        self.assertEqual((release / "libexec/kdbx-ai-vault").read_bytes(),
                         (artifact / "libexec/kdbx-ai-vault").read_bytes())
        self.assertTrue(os.access(release / "libexec/kdbx-ai-vault", os.X_OK))
        for name in ENTRYPOINTS:
            link = self.bin / name
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), str(self.prefix / "current/venv/bin/kdbx-ai"))
        self.venv.assert_called_once()
        self.mocks["verify_version"].assert_called_once()
        self.mocks["verify_mac_runtime"].assert_called_once_with(
            release, "1.0.0")
        self.mocks["pip_install_requirements"].assert_not_called()
        self.mocks["prepare_browser_model"].assert_not_called()

    def test_linux_success_installs_hashed_requirements_then_wheel(self):
        artifact = make_artifact(self.tmp / "artifact", platform=LINUX, requirements=True)
        self.install(artifact, platform=LINUX)
        release = self.prefix / "releases/1.0.0"
        python = release / "venv/bin/python"
        requirements = release / "requirements-linux.txt"
        self.mocks["pip_install_requirements"].assert_called_once_with(python, requirements)
        self.mocks["prepare_browser_model"].assert_called_once_with(python)
        self.mocks["pip_install_wheel"].assert_called_once_with(
            python, release / "kdbx_ai-1.0.0-py3-none-any.whl")
        self.mocks["verify_mac_runtime"].assert_not_called()
        self.assertEqual(self.current(), "releases/1.0.0")

    def test_linux_without_requirements_skips_hashed_install(self):
        artifact = make_artifact(self.tmp / "artifact", platform=LINUX)
        self.install(artifact, platform=LINUX)
        self.mocks["pip_install_requirements"].assert_not_called()
        self.mocks["pip_install_wheel"].assert_called_once()

    def test_browser_model_failure_does_not_publish_partial_release(self):
        artifact = make_artifact(self.tmp / "artifact", platform=LINUX, requirements=True)
        self.mocks["prepare_browser_model"].side_effect = installer.InstallError("model_failed")
        with self.assertRaisesRegex(installer.InstallError, "model_failed"):
            self.install(artifact, platform=LINUX)
        self.assertIsNone(self.current())
        self.assertFalse((self.prefix / "releases/1.0.0").exists())

    def test_native_executable_is_checked_before_switching_current(self):
        artifact = make_artifact(self.tmp / "artifact")
        seen = []

        def version_check(release, version):
            self.assertTrue((release / "libexec/kdbx-ai-vault").is_file())
            seen.append(("version", self.current()))

        def runtime_check(release, version):
            self.assertTrue((release / "libexec/kdbx-ai-vault").is_file())
            seen.append(("signature", self.current()))

        self.mocks["verify_version"].side_effect = version_check
        self.mocks["verify_mac_runtime"].side_effect = runtime_check
        self.install(artifact)
        self.assertEqual(seen, [("version", None), ("signature", None)])
        self.assertEqual(self.current(), "releases/1.0.0")

    def test_digest_corruption_is_rejected_before_mutation(self):
        artifact = make_artifact(self.tmp / "artifact")
        (artifact / "kdbx_ai-1.0.0-py3-none-any.whl").write_bytes(b"tampered")
        with self.assertRaisesRegex(installer.InstallError, "digest_mismatch"):
            self.install(artifact)
        self.assertFalse(self.prefix.exists())
        self.venv.assert_not_called()

    def test_platform_mismatch_is_rejected_before_mutation(self):
        artifact = make_artifact(self.tmp / "artifact")
        with self.assertRaisesRegex(installer.InstallError, "platform_mismatch"):
            self.install(artifact, platform=LINUX)
        self.assertFalse(self.prefix.exists())
        self.venv.assert_not_called()

    def test_failed_install_leaves_current_untouched(self):
        first = make_artifact(self.tmp / "first", version="1.0.0")
        self.install(first)
        second = make_artifact(self.tmp / "second", version="2.0.0", commit="c" * 40)
        self.mocks["pip_install_wheel"].side_effect = installer.InstallError("pip_failed")
        with self.assertRaisesRegex(installer.InstallError, "pip_failed"):
            self.install(second)
        self.assertEqual(self.current(), "releases/1.0.0")
        self.assertFalse((self.prefix / "releases/2.0.0").exists())
        self.assertFalse((self.prefix / "previous").exists())
        for name in ENTRYPOINTS:
            self.assertEqual(os.readlink(self.bin / name),
                             str(self.prefix / "current/venv/bin/kdbx-ai"))

    def test_upgrade_keeps_previous_symlink_for_rollback(self):
        first = make_artifact(self.tmp / "first", version="1.0.0")
        second = make_artifact(self.tmp / "second", version="2.0.0", commit="c" * 40)
        self.install(first)
        self.install(second)
        self.assertEqual(self.current(), "releases/2.0.0")
        self.assertEqual(os.readlink(self.prefix / "previous"), "releases/1.0.0")
        self.assertEqual(self.venv.call_count, 2)

    def test_same_version_is_idempotent_and_not_rewritten(self):
        artifact = make_artifact(self.tmp / "artifact")
        self.install(artifact)
        result = self.install(artifact)
        self.assertEqual(result["status"], "already_installed")
        self.assertEqual(self.current(), "releases/1.0.0")
        self.assertEqual(self.venv.call_count, 1)
        self.assertEqual(self.mocks["pip_install_wheel"].call_count, 1)
        self.assertFalse((self.prefix / "previous").exists())

    def test_same_version_with_different_commit_is_refused(self):
        first = make_artifact(self.tmp / "first", version="1.0.0", commit="b" * 40)
        second = make_artifact(self.tmp / "second", version="1.0.0", commit="d" * 40)
        self.install(first)
        with self.assertRaisesRegex(installer.InstallError, "release_conflict"):
            self.install(second)
        self.assertEqual(self.current(), "releases/1.0.0")
        self.assertEqual(self.venv.call_count, 1)
        self.assertEqual((self.prefix / "releases/1.0.0/release.json").read_text(),
                         (first / "release.json").read_text())

    def test_signature_failure_leaves_current_untouched(self):
        first = make_artifact(self.tmp / "first", version="1.0.0")
        second = make_artifact(self.tmp / "second", version="2.0.0", commit="c" * 40)
        self.install(first)
        self.mocks["verify_mac_runtime"].side_effect = installer.InstallError("signature_invalid")
        with self.assertRaisesRegex(installer.InstallError, "signature_invalid"):
            self.install(second)
        self.assertEqual(self.current(), "releases/1.0.0")
        self.assertFalse((self.prefix / "releases/2.0.0").exists())
        self.assertFalse((self.prefix / "previous").exists())

    def test_mac_runtime_validates_signature_before_native_version(self):
        release = self.tmp / "release"
        child = str(release / "libexec/kdbx-ai-vault")
        responses = [None, SimpleNamespace(stdout="kdbx-ai-vault 2.0.0")]
        with patch.object(installer, "run", side_effect=responses) as run:
            with self.assertRaisesRegex(installer.InstallError, "native_version_mismatch"):
                verify_mac_runtime(release, "1.0.0")
        self.assertEqual(run.call_args_list[0].args[0], ["/usr/bin/codesign", "--verify", "--strict", child])
        self.assertEqual(run.call_args_list[1].args[0], [child, "--version"])

    def test_artifact_allowlist_rejects_extra_files_and_symlinks(self):
        artifact = make_artifact(self.tmp / "extra")
        (artifact / "unexpected.txt").write_text("extra")
        with self.assertRaisesRegex(installer.InstallError, "unexpected_file"):
            self.install(artifact)

        artifact = make_artifact(self.tmp / "symlink")
        (artifact / "link").symlink_to(artifact / "README.md")
        with self.assertRaisesRegex(installer.InstallError, "unsafe_symlink"):
            self.install(artifact)

        artifact = make_artifact(self.tmp / "symlink-dir")
        (artifact / "linked-dir").symlink_to(artifact / "libexec")
        with self.assertRaisesRegex(installer.InstallError, "unsafe_symlink"):
            self.install(artifact)

    def test_artifact_rejects_writable_special_and_missing_assets(self):
        artifact = make_artifact(self.tmp / "writable")
        (artifact / "README.md").chmod(0o666)
        with self.assertRaisesRegex(installer.InstallError, "writable_release_asset"):
            self.install(artifact)

        artifact = make_artifact(self.tmp / "setuid")
        (artifact / "libexec/kdbx-ai-vault").chmod(0o4755)
        with self.assertRaisesRegex(installer.InstallError, "unsafe_release_asset"):
            self.install(artifact)

        artifact = make_artifact(self.tmp / "missing")
        (artifact / "kdbx_ai-1.0.0-py3-none-any.whl").unlink()
        with self.assertRaisesRegex(installer.InstallError, "missing_file"):
            self.install(artifact)

        artifact = make_artifact(self.tmp / "manifest-mode")
        (artifact / "release.json").chmod(0o666)
        with self.assertRaisesRegex(installer.InstallError, "writable_release_asset"):
            self.install(artifact)

    def test_prefix_must_be_root_owned_and_not_writable(self):
        self.prefix.mkdir()
        with patch.object(installer.os, "geteuid", return_value=501):
            with self.assertRaisesRegex(installer.InstallError, "install_requires_root"):
                self.real_validate_prefix(self.prefix)
        with patch.object(installer.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(installer.InstallError, "prefix_not_root_owned"):
                self.real_validate_prefix(self.prefix)
        self.assertEqual(installer.prefix_problem(0, 0o755), None)
        self.assertEqual(installer.prefix_problem(0, 0o775), "unsafe_prefix_permissions")
        self.assertEqual(installer.prefix_problem(501, 0o755), "prefix_not_root_owned")

    def test_prefix_symlink_is_rejected(self):
        real = self.tmp / "real"
        real.mkdir()
        link = self.tmp / "linked-prefix"
        link.symlink_to(real)
        with patch.object(installer.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(installer.InstallError, "unsafe_prefix"):
                self.real_validate_prefix(link)

    def test_root_owned_prefix_with_unprotected_parent_is_rejected(self):
        safe = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        for owner, mode in ((501, 0o755), (0, 0o777)):
            unsafe = SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=owner)
            with self.subTest(owner=owner, mode=mode), \
                    patch.object(installer.os, "geteuid", return_value=0), \
                    patch.object(Path, "lstat", lambda path: unsafe if path == self.tmp else safe):
                with self.assertRaisesRegex(installer.InstallError, "unsafe_parent_directory"):
                    self.real_validate_prefix(self.prefix)

    def test_bin_directory_must_be_safe(self):
        writable = self.tmp / "writable-bin"
        writable.mkdir()
        writable.chmod(0o777)
        with self.assertRaisesRegex(installer.InstallError, "unsafe_bin_directory"):
            self.real_validate_bin_dir(writable)
        link = self.tmp / "linked-bin"
        link.symlink_to(writable)
        with self.assertRaisesRegex(installer.InstallError, "unsafe_bin_directory"):
            self.real_validate_bin_dir(link)

    def test_installation_lock_is_exclusive(self):
        self.prefix.mkdir()
        descriptor = os.open(self.prefix / ".install.lock", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, descriptor)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        artifact = make_artifact(self.tmp / "artifact")
        with self.assertRaisesRegex(installer.InstallError, "install_locked"):
            self.install(artifact)
        self.assertFalse((self.prefix / "releases").exists())

    def test_existing_data_is_not_overwritten(self):
        self.prefix.mkdir()
        data = self.prefix / "sites.local.json"
        data.write_text("keep me")
        artifact = make_artifact(self.tmp / "artifact")
        self.install(artifact)
        self.assertEqual(data.read_text(), "keep me")
        self.assertEqual(sorted(path.name for path in self.prefix.iterdir()),
                         [".install.lock", "current", "releases", "sites.local.json"])

    def test_bin_conflict_rolls_back_current(self):
        artifact = make_artifact(self.tmp / "artifact")
        self.bin.mkdir()
        existing = self.bin / "kdbx-ai"
        existing.write_text("user file")
        with self.assertRaisesRegex(installer.InstallError, "bin_conflict"):
            self.install(artifact)
        self.assertFalse((self.prefix / "current").is_symlink())
        self.assertEqual(existing.read_text(), "user file")

    def test_short_alias_conflict_leaves_other_command_and_current_untouched(self):
        artifact = make_artifact(self.tmp / "artifact")
        self.bin.mkdir()
        existing = self.bin / "kda"
        existing.write_text("existing command")
        with self.assertRaisesRegex(installer.InstallError, "bin_conflict"):
            self.install(artifact)
        self.assertIsNone(self.current())
        self.assertFalse((self.bin / "kdbx-ai").is_symlink())
        self.assertEqual(existing.read_text(), "existing command")

    def test_upgrade_removes_only_the_previous_installer_update_link(self):
        self.install(make_artifact(self.tmp / "first"))
        legacy = self.bin / "kdbx-ai-update"
        legacy.symlink_to(self.prefix / "current/venv/bin/kdbx-ai-update")
        self.install(make_artifact(self.tmp / "second", version="1.1.0"))
        self.assertFalse(legacy.is_symlink())
        self.assertTrue((self.bin / "kdbx-ai").is_symlink())

        legacy.symlink_to(self.tmp / "other-update-command")
        self.install(make_artifact(self.tmp / "third", version="1.2.0"))
        self.assertEqual(os.readlink(legacy), str(self.tmp / "other-update-command"))

    def test_defaults(self):
        self.assertEqual(installer.defaults(MACOS), (
            Path("/Library/Application Support/KDBX AI/runtime"), Path("/usr/local/bin")))
        self.assertEqual(installer.defaults(LINUX), (Path("/opt/kdbx-ai"), Path("/usr/local/bin")))
        with self.assertRaisesRegex(installer.InstallError, "unsupported_platform"):
            installer.defaults("windows")

    def test_platform_allowlist(self):
        self.assertEqual(installer.platform_from("Darwin", "arm64"), MACOS)
        self.assertEqual(
            installer.platform_from("Linux", "x86_64", 'ID=ubuntu\nVERSION_ID="24.04"\n'), LINUX)
        for system, machine, os_release in (
            ("Darwin", "x86_64", ""),
            ("Linux", "aarch64", 'ID=ubuntu\nVERSION_ID="24.04"\n'),
            ("Linux", "x86_64", 'ID=debian\nVERSION_ID="12"\n'),
            ("Linux", "x86_64", 'ID=ubuntu\nVERSION_ID="22.04"\n'),
        ):
            with self.subTest(system=system, machine=machine):
                with self.assertRaisesRegex(installer.InstallError, "unsupported_platform"):
                    installer.platform_from(system, machine, os_release)


if __name__ == "__main__":
    unittest.main()
