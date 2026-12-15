"""Hosted-runner integration test using two pinned upstream releases, never production keys."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from macos_identity import issue, signing_identity, certificate
from package_release import build_artifact, MACOS
from sign_macos import sign
from smoke_rust_macos import record

SOURCES = {
    "2.7.11": "ffde0a566d20587ef076229468631c27e62baffe0a21eb2438d374dd2e5b5148",
    "2.7.12": "8a6812a6e24484af77a75bdc9cf36aaa4c5f6852c2ea664180fe6a5c0dbada6e",
}


def run(*args):
    subprocess.run(args, check=True)


def build(version, digest, folder):
    # Use the upstream versions as test-only package coordinates. The worktree
    # is disposable and the resulting executables are never uploaded.
    (ROOT / "keepassxc/upstream.json").write_text(json.dumps(dict(version=version, sha256=digest)))
    (ROOT / "keepassxc/core-version.txt").write_text(version + "\n")
    for name, pattern in [("Cargo.toml", r'(?m)^(version = ")[0-9.]+(")$'),
                          ("Cargo.lock", r'(name = "kda"\nversion = ")[0-9.]+(")')]:
        path = ROOT / name
        content, count = re.subn(pattern, lambda m: m[1] + version + m[2], path.read_text(), count=1)
        assert count == 1
        path.write_text(content)
    run("cargo", "build", "--locked", "--release")
    run("bash", "keepassxc/build.sh")
    dest = folder / version
    dest.mkdir()
    for source in [Path("build/kdbx-ai-vault"), Path("target/release/kda")]:
        shutil.copy2(source, dest / source.name)
    return dest


def main():
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.environ["RUNNER_OS"] == "macOS"
    folder = Path(os.environ["RUNNER_TEMP"])
    first, second = [build(v, d, folder) for v, d in SOURCES.items()]
    child = "kdbx-ai-vault"
    other = folder / child
    shutil.copy2(second / child, other)
    with signing_identity(*issue("KDA Integration")) as identity:
        for dest in [first, second]:
            sign(dest / "kda", identity)
            sign(dest / child, identity)
    with signing_identity(*issue("KDA Integration")) as identity:
        sign(other, identity)
    assert certificate(first / child) == certificate(second / child) != certificate(other)
    packages = []
    for dest in [first, second]:
        archive, _ = build_artifact(None, dest / child, folder, dest.name, os.environ["GITHUB_SHA"],
                                    MACOS, cli=dest / "kda", native_version=dest.name)
        packages.append(archive)
    run("tar", "-xzf", packages[0], "-C", folder)
    output = folder / "evidence"
    vaults = [folder / "existing vault.kdbx", folder / "work vault.kdbx"]
    record(folder / f"kdbx-ai-{first.name}-{MACOS}", output, packages[1],
           existing_vault=vaults[0], second_vault=vaults[1], expect_reuse=True)
    result = json.loads((output / "verified.json").read_text())
    assert not result["reauthorized_vault_ids"] and result["initial_version"] == first.name
    assert result["updated_version"] == second.name
    assert result["native_sha256"] == hashlib.sha256((second / child).read_bytes()).hexdigest()
    support = Path.home() / "Library/Application Support/KDBX AI"
    foreign = Path("/Library/Application Support/KDBX AI/probe") / child
    run("sudo", "install", "-d", "-m", "755", foreign.parent)
    run("sudo", "install", "-m", "755", other, foreign)
    for path, vault_id in zip(vaults, result["multi_vault_ids"], strict=True):
        reply = subprocess.run([foreign, "--mac-check", path, support / "sites.json", support / "native-host.key",
                                vault_id], capture_output=True, timeout=20)
        assert reply.returncode and json.loads(reply.stdout)["error"] == "keychain_authorization_required"
    print("Another certificate with the same name and broker ID was denied for both vaults.")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(f"## KeePassXC {first.name} → {second.name}\n", file=out)
        print("Two vaults reopened in fresh processes. Zero upgrade prompts. Different signer denied twice.", file=out)
        for name in ("initial_native_sha256", "native_sha256"):
            print(f"- {name} `{result[name]}`", file=out)


if __name__ == "__main__":
    main()
