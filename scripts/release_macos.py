#!/usr/bin/env python3
"""Build the Mac package locally and publish a matching Linux release draft."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kdbx_ai import __version__
from kdbx_ai.update import REPOSITORY, checked_archive, release_platform
from scripts.package_release import LINUX, MACOS


def verify_package(archive, destination, platform_name, version, commit):
    release = checked_archive(archive, destination, expected_platform=platform_name)
    result = subprocess.check_output([str(ROOT / "target/release/kda"), "verify", str(release)], text=True)
    manifest = json.loads(result)["manifest"]
    if manifest["version"] != version or manifest["commit"] != commit:
        raise ValueError("release_metadata_mismatch")


def main():
    if release_platform() != MACOS:
        raise SystemExit("Run this publisher on the arm64 Mac.")
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT).strip():
        raise SystemExit("Commit all source changes before building a release.")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tag = "v" + __version__
    tagged = subprocess.check_output(["git", "rev-parse", tag + "^{commit}"], cwd=ROOT, text=True).strip()
    if tagged != commit:
        raise SystemExit("The release tag must point to this checkout.")
    environment = os.environ.copy()
    environment["MACOSX_DEPLOYMENT_TARGET"] = "13.0"
    draft = subprocess.check_output(["gh", "release", "view", tag, "--repo", REPOSITORY,
                                     "--json", "isDraft"], env=environment, text=True)
    if json.loads(draft)["isDraft"] is not True:
        raise SystemExit("The Linux workflow must prepare a draft first.")

    commands = [
        ["uv", "sync", "--frozen", "--group", "test"],
        ["cargo", "build", "--locked", "--release"],
        ["cargo", "test", "--locked"],
        ["bash", "keepassxc/build.sh"],
        ["bash", "keepassxc/build.sh", "--test"],
        ["uv", "run", "python", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
        ["node", "--test", "tests/chrome-guard.test.mjs", "tests/chrome-login.test.mjs"],
        ["uv", "run", "--with", "playwright==1.65.3", "python", "tests/smoke_form.py"],
        ["uv", "run", "--with", "playwright==1.65.3", "python", "tests/smoke_mac_native.py", "--child",
         "build/keepassxc-test/kdbx-ai-mac-broker-test"],
        ["uv", "run", "python", "scripts/sign_macos.py", "target/release/kda"],
        ["uv", "run", "python", "scripts/sign_macos.py", "build/kdbx-ai-vault"],
        ["uv", "run", "python", "scripts/package_release.py", "--cli", "target/release/kda", "--child", "build/kdbx-ai-vault",
         "--output", "dist", "--version", __version__, "--commit", commit],
    ]
    for command in commands:
        subprocess.run(command, cwd=ROOT, env=environment, check=True)

    mac = ROOT / "dist" / f"kdbx-ai-{__version__}-{MACOS}.tar.gz"
    linux_name = f"kdbx-ai-{__version__}-{LINUX}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="kdbx-ai-publish-") as temporary:
        work = Path(temporary)
        subprocess.run(["gh", "release", "download", tag, "--repo", REPOSITORY, "--dir", str(work),
                        "--pattern", linux_name, "--pattern", linux_name + ".sha256"],
                       env=environment, check=True)
        verify_package(mac, work / "mac", MACOS, __version__, commit)
        verify_package(work / linux_name, work / "linux", LINUX, __version__, commit)
        subprocess.run(["gh", "release", "upload", tag, str(mac), str(mac) + ".sha256",
                        "--repo", REPOSITORY], env=environment, check=True)
        subprocess.run(["gh", "release", "edit", tag, "--repo", REPOSITORY, "--draft=false"],
                       env=environment, check=True)
    subprocess.run(["gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "url", "--jq", ".url"],
                   env=environment, check=True)


if __name__ == "__main__":
    main()
