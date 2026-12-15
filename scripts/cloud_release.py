"""Check cloud-built release artifacts and publish only the exact approved set."""
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kdbx_ai import __version__ as VERSION
from kdbx_ai.update import REPOSITORY, checked_archive
from scripts.check_public_snapshot import HOME, SECRET
from scripts.package_release import CORE_VERSION, LINUX, MACOS, sha256

TAG = "v" + VERSION
BASE = "https://github.com/" + REPOSITORY
ARCHIVES = {p: f"kdbx-ai-{VERSION}-{p}.tar.gz" for p in (MACOS, LINUX)}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def scan_bytes(data):
    # Only the standard disposable runner homes may appear in compiled diagnostics.
    normalized = data
    for base in (b"/Users/", b"/home/"):
        normalized = normalized.replace(base + b"runner/", b"/build/")
    require(not HOME.search(normalized) and not SECRET.search(data)
            and b"/var/folders/" not in data and b"/.ssh/" not in data, "private_build_data")


def inspect_payload(directory):
    for item in directory.rglob("*"):
        if not item.is_file():
            continue
        scan_bytes(item.relative_to(directory).as_posix().encode())
        data = item.read_bytes()
        scan_bytes(data)
        if item.suffix == ".whl":
            with zipfile.ZipFile(io.BytesIO(data)) as wheel:
                require(sum(f.file_size for f in wheel.infolist()) < 100 * 1024**2, "oversized_wheel")
                for member in wheel.infolist():
                    scan_bytes(member.filename.encode())
                    scan_bytes(wheel.read(member))


def verify_package(archive, destination, platform, version, commit):
    directory = checked_archive(archive, destination, expected_platform=platform)
    manifest = json.loads((directory / "release.json").read_text())
    require(manifest["version"] == version and manifest["commit"] == commit
            and manifest["native_version"] == CORE_VERSION, "release_metadata_mismatch")
    files = {p.relative_to(directory).as_posix(): sha256(p) for p in directory.rglob("*")
             if p.is_file() and p != directory / "release.json"}
    require(files == manifest["files"] and {"kda", "libexec/kdbx-ai-vault"} <= files.keys(), "invalid_payload")
    inspect_payload(directory)


def inventory(folder, commit, platforms):
    require(re.fullmatch("[0-9a-f]{40}", commit), "invalid_commit")
    assets = {}
    for platform in platforms:
        path = folder / ARCHIVES[platform]
        with tempfile.TemporaryDirectory() as tmp:
            verify_package(path, Path(tmp), platform, VERSION, commit)
        for asset in [path, Path(str(path) + ".sha256")]:
            assets[asset.name] = sha256(asset)
    require({p.name for p in folder.iterdir() if p.name.endswith((".tar.gz", ".sha256"))} == set(assets),
            "unexpected_artifacts")
    if len(platforms) == 2:
        scan_bytes((ROOT / "install.sh").read_bytes())
        assets["install.sh"] = sha256(ROOT / "install.sh")
    return assets


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def api(path):
    return json.loads(gh("api", f"repos/{REPOSITORY}/{path}"))


def guard(commit):
    require(os.environ["GITHUB_REPOSITORY"] == REPOSITORY and os.environ["GITHUB_REF"] == "refs/heads/main"
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch", "main_dispatch_only")
    require(api("commits/main")["sha"] == commit, "public_main_advanced")
    previous = api("releases/latest")
    require(not previous["draft"] and not previous["prerelease"]
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", previous["tag_name"]), "invalid_baseline")
    require(tuple(map(int, VERSION.split("."))) > tuple(map(int, previous["tag_name"][1:].split("."))),
            "version_already_published")
    return previous["tag_name"]


def authorize(commit, assets):
    require(os.environ["EXPECTED_ASSETS"] == json.dumps(assets, sort_keys=True), "changed_after_acceptance")
    require(guard(commit) == os.environ["BASELINE"], "baseline_changed")
    run = str(int(os.environ["GITHUB_RUN_ID"]))
    reviews = api(f"actions/runs/{run}/approvals")
    require(any(review["state"].lower() == "approved" and review["user"]["login"] == REPOSITORY.split("/")[0]
                and any(env["name"] == "production" for env in review["environments"]) for review in reviews),
            "owner_approval_required")
    return run


def sign_approved(folder, commit, assets):
    from macos_identity import signing_identity
    from sign_macos import sign
    from scripts.package_release import build_artifact

    # Neither gh nor any subprocess inherits the long-lived environment secret.
    secret = os.environ.pop("KDA_MACOS_IDENTITY")
    fingerprint = os.environ["KDA_CERT_SHA256"]
    require(secret and re.fullmatch("[0-9a-f]{64}", fingerprint), "missing_signing_identity")
    authorize(commit, assets)
    with tempfile.TemporaryDirectory() as tmp:
        root = checked_archive(folder / ARCHIVES[MACOS], Path(tmp), expected_platform=MACOS)
        cli, core = root / "kda", root / "libexec/kdbx-ai-vault"
        with signing_identity(secret, fingerprint) as identity:
            sign(cli, identity)
            sign(core, identity)
        build_artifact(None, core, folder, VERSION, commit, MACOS, cli=cli)
    signed = inventory(folder, commit, [MACOS, LINUX])
    changed = {name for name in signed if signed[name] != assets[name]}
    require(changed == {ARCHIVES[MACOS], ARCHIVES[MACOS] + ".sha256"}, "unexpected_signing_changes")
    return signed


def publish(folder, commit, assets):
    run = authorize(commit, assets)
    # Never edit a published release or replace a tag. Retry only this run's draft.
    ref = "refs/tags/" + TAG
    matches = [r for r in api("git/matching-refs/tags/" + TAG) if r["ref"] == ref]
    if not matches:
        gh("api", "--method", "POST", f"repos/{REPOSITORY}/git/refs", "-f", "ref=" + ref, "-f", "sha=" + commit)
    require(api("git/ref/tags/" + TAG)["object"]["sha"] == commit, "foreign_tag")
    marker = f"[Release checks]({BASE}/actions/runs/{run})"
    releases = json.loads(gh("release", "list", "-R", REPOSITORY, "--limit", "100", "--json", "tagName"))
    if not any(item["tagName"] == TAG for item in releases):
        notes = (f"### Homebrew on Apple Silicon\n\n```sh\nbrew install flora535/kda/kdbx-ai\nkda\n```\n\n"
                 f"### Shell installer\n\n```sh\ncurl -fsSL {BASE}/releases/download/{TAG}/install.sh | bash\n```\n\n"
                 "macOS 13+ on Apple Silicon or Ubuntu 24.04 x86_64 with Python 3.12. "
                 "macOS binaries use a project signing certificate without Apple notarization. "
                 "The tap updates after publication.\n\n" + marker)
        gh("release", "create", TAG, "-R", REPOSITORY, "--draft", "--verify-tag", "--target", commit,
           "--title", "KDBX AI " + TAG, "--notes", notes)

    def missing():
        draft = json.loads(gh("release", "view", TAG, "-R", REPOSITORY, "--json", "isDraft,body,assets"))
        require(draft["isDraft"] and marker in draft["body"], "different_release")
        names = set()
        for asset in draft["assets"]:
            name = asset["name"]
            require(name not in names and name in assets and asset["digest"] == "sha256:" + assets[name],
                    "unexpected_draft_asset")
            names.add(name)
        return sorted(assets.keys() - names)

    remaining = missing()
    if remaining:
        paths = [str((ROOT if name == "install.sh" else folder) / name) for name in remaining]
        gh("release", "upload", TAG, "-R", REPOSITORY, *paths)
    require(not missing() and guard(commit) == os.environ["BASELINE"]
            and api("git/ref/tags/" + TAG)["object"]["sha"] == commit, "release_changed")
    gh("release", "edit", TAG, "-R", REPOSITORY, "--draft=false")
    require(api("releases/latest")["tag_name"] == TAG, "release_not_latest")


def main(mode):
    folder = ROOT / "dist"
    commit = os.environ.get("BUILD_COMMIT") or os.environ["GITHUB_SHA"]
    if mode == "plan":
        previous = guard(commit)
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print(f"baseline={previous}\ntag={TAG}", file=out)
        return
    platforms = [mode] if mode in ARCHIVES else [MACOS, LINUX]
    assets = inventory(folder, commit, platforms)
    if mode == "publish":
        publish(folder, commit, assets)
    elif mode in {"review", "sign"}:
        if mode == "sign":
            assets = sign_approved(folder, commit, assets)
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("assets=" + json.dumps(assets, sort_keys=True), file=out)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(f"## {TAG} · {commit}\n\nVerified artifacts and SHA-256 digests\n", file=summary)
            for name, digest in assets.items():
                print(f"- {name} `{digest}`", file=summary)
    else:
        require(mode in ARCHIVES, "invalid_mode")
    print("Verified", TAG, commit, mode)


if __name__ == "__main__":
    main(sys.argv[1])
