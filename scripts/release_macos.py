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
from scripts.package_release import LINUX, MACOS, sha256


def verify_package(archive, destination, platform_name, version, commit):
    release = checked_archive(archive, destination, expected_platform=platform_name)
    result = subprocess.check_output([str(ROOT / "target/release/kda"), "verify", str(release)], text=True)
    manifest = json.loads(result)["manifest"]
    if manifest["version"] != version or manifest["commit"] != commit:
        raise ValueError("release_metadata_mismatch")


def publish_accepted_draft(tag, commit, mac, linux):
    """Accept the exact uploaded draft. A failed or skipped run leaves it private."""
    assets = [ROOT / "install.sh", mac, linux, Path(str(mac) + ".sha256"), Path(str(linux) + ".sha256")]
    expected = {p.name: "sha256:" + sha256(p) for p in assets}

    def check_draft():
        draft = json.loads(subprocess.check_output([
            "gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "isDraft,assets",
        ]))
        if draft["isDraft"] is not True or {a["name"]: a["digest"] for a in draft["assets"]} != expected:
            raise SystemExit("Release draft does not match the verified assets.")
        if remote_commit(tag) != commit:
            raise SystemExit("The remote release tag moved.")

    check_draft()
    request = {"ref": tag, "inputs": {"mac_sha256": expected[mac.name].removeprefix("sha256:")}}
    response = json.loads(subprocess.check_output([
        "gh", "api", "--method", "POST", "-H", "X-GitHub-Api-Version: 2026-03-10",
        f"repos/{REPOSITORY}/actions/workflows/release-acceptance.yml/dispatches", "--input", "-",
    ], input=json.dumps(request).encode()))
    run_id = str(int(response["workflow_run_id"]))
    subprocess.run(["gh", "run", "watch", run_id, "--repo", REPOSITORY, "--exit-status"], check=True)
    run = json.loads(subprocess.check_output([
        "gh", "run", "view", run_id, "--repo", REPOSITORY, "--json", "headSha,conclusion,jobs",
    ]))
    if (run["headSha"] != commit or run["conclusion"] != "success"
            or not any(job["name"] == "accept-draft" and job["conclusion"] == "success"
                       for job in run["jobs"])):
        raise SystemExit("The release candidate did not pass acceptance.")
    check_draft()
    subprocess.run(["gh", "release", "edit", tag, "--repo", REPOSITORY, "--draft=false"], check=True)


def remote_commit(tag):
    return subprocess.check_output([
        "gh", "api", f"repos/{REPOSITORY}/commits/{tag}", "--jq", ".sha",
    ], text=True).strip()


def main():
    if release_platform() != MACOS:
        raise SystemExit("Run this publisher on the arm64 Mac.")
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT).strip():
        raise SystemExit("Commit all source changes before building a release.")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tag = "v" + __version__
    tagged = subprocess.check_output(["git", "rev-parse", tag + "^{commit}"], cwd=ROOT, text=True).strip()
    if tagged != commit or remote_commit(tag) != commit:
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
        # An interrupted acceptance can be retried without replacing an asset.
        uploaded = json.loads(subprocess.check_output([
            "gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "assets",
        ]))
        names = {asset["name"] for asset in uploaded["assets"]}
        missing = [p for p in (str(mac), str(mac) + ".sha256") if Path(p).name not in names]
        if missing:
            subprocess.run(["gh", "release", "upload", tag, *missing, "--repo", REPOSITORY], check=True)
        publish_accepted_draft(tag, commit, mac, work / linux_name)
    subprocess.run(["gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "url", "--jq", ".url"],
                   env=environment, check=True)


if __name__ == "__main__":
    main()
