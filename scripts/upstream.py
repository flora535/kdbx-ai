"""Track stable KeePassXC releases and merge only an accepted, unchanged candidate."""
import subprocess
import tempfile
import sys
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request
from datetime import datetime

UPSTREAM = "keepassxreboot/keepassxc"
LOCK = "keepassxc/upstream.json"
VERSION_FILES = ("Cargo.toml", "Cargo.lock", "kdbx_ai/__init__.py", "keepassxc/core-version.txt")
PATHS = (LOCK, *VERSION_FILES)
BOOTSTRAP = ("2.7.12", "2.8.0", "ea44ba7ced55c8437eade22e6ed22b3c48950220a789d63f422b23c401f95db8")
WORKFLOW = ".github/workflows/upstream.yml"
IDENTITY = "KDBX AI Contributors <contributors@kdbx-ai.invalid>"
MESSAGE = r"Update KeePassXC to ([0-9.]+) \(Actions ([1-9][0-9]*)/([1-9][0-9]*)\)\n"


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("stable_version_required")
    return tuple(map(int, value.split(".")))


def candidate_files(files, release, digest):
    """The unattended updater can change only the source lock and component versions."""
    version(release)
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid_source_digest")
    current = json.loads(files[LOCK])
    if version(release) <= version(current["version"]):
        raise ValueError("upstream_downgrade_or_unchanged")
    if (version(release)[:2] != version(current["version"])[:2]
            and (current["version"], release, digest) != BOOTSTRAP):
        raise ValueError("manual_core_migration_required")
    matches = re.findall(r'^version = "(\d+\.\d+\.\d+)"$', files["Cargo.toml"], re.M)
    if len(matches) != 1:
        raise ValueError("invalid_frontend_version")
    old = matches[0]
    major, minor, patch = version(old)
    new = f"{major}.{minor}.{patch + 1}"
    result = {LOCK: json.dumps({"version": release, "sha256": digest}, indent=2) + "\n"}
    result["Cargo.toml"] = files["Cargo.toml"].replace(f'version = "{old}"', f'version = "{new}"', 1)
    pattern = r'(name = "kda"\nversion = ")' + re.escape(old) + '"'
    result["Cargo.lock"], count = re.subn(pattern, lambda m: m[1] + new + '"', files["Cargo.lock"])
    if count != 1 or files["kdbx_ai/__init__.py"].strip() != f'__version__ = "{old}"':
        raise ValueError("component_version_mismatch")
    result["kdbx_ai/__init__.py"] = f'__version__ = "{new}"\n'
    result["keepassxc/core-version.txt"] = new + "\n"
    return result


def git(repo, *args, data=None, index=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    if index:
        env["GIT_INDEX_FILE"] = index
    return subprocess.check_output(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *args],
                                   input=data or b"",
                                   stderr=subprocess.DEVNULL, env=env).decode()


def files_at(repo, ref):
    return {path: git(repo, "show", f"{ref}:{path}") for path in PATHS}


def candidate(repo, base, release, digest, run, attempt, timestamp):
    """Reproduce the exact commit in every job and again during local import."""
    if not re.fullmatch("[0-9a-f]{40}", base):
        raise ValueError("invalid_base")
    message = f"Update KeePassXC to {release} (Actions {run}/{attempt})\n"
    if not re.fullmatch(MESSAGE, message):
        raise ValueError("invalid_receipt")
    changes = candidate_files(files_at(repo, base), release, digest)
    with tempfile.TemporaryDirectory() as folder:
        index = str(Path(folder) / "index")
        git(repo, "read-tree", base, index=index)
        for path, text in changes.items():
            if not git(repo, "ls-tree", base, "--", path).startswith("100644 blob "):
                raise ValueError("unexpected_mode")
            blob = git(repo, "hash-object", "-w", "--stdin", data=text.encode()).strip()
            git(repo, "update-index", "--cacheinfo", f"100644,{blob},{path}", index=index)
        tree = git(repo, "write-tree", index=index).strip()
    if not re.fullmatch(r"[1-9][0-9]{9}", timestamp):
        raise ValueError("invalid_timestamp")
    identity = f"{IDENTITY} {timestamp} +0000"
    raw = f"tree {tree}\nparent {base}\nauthor {identity}\ncommitter {identity}\n\n{message}"
    return git(repo, "hash-object", "-w", "-t", "commit", "--stdin", data=raw.encode()).strip()


def verify_update(repo, parent, commit, lookup):
    message = git(repo, "show", "-s", "--format=%B", commit).rstrip("\n") + "\n"
    match = re.fullmatch(MESSAGE, message)
    if not match:
        raise ValueError("not_an_upstream_snapshot")
    release, run, attempt = match.groups()
    digest = json.loads(git(repo, "show", commit + ":" + LOCK))["sha256"]
    timestamp = git(repo, "show", "-s", "--format=%at", commit).strip()
    if candidate(repo, parent, release, digest, run, attempt, timestamp) != commit:
        raise ValueError("unexpected_snapshot_content")
    endpoint = f"actions/runs/{run}/attempts/{attempt}"
    info = lookup(endpoint)
    if (timestamp != run_timestamp(info) or info["path"] != WORKFLOW
            or info["head_sha"] != parent or info["head_branch"] != "main"
            or info["event"] not in ("schedule", "workflow_dispatch") or info["conclusion"] != "success"
            or str(info["id"]) != run or str(info["run_attempt"]) != attempt):
        raise ValueError("unverified_workflow")
    jobs = lookup(endpoint + "/jobs")["jobs"]
    for name in ("prepare", "linux / build", "baseline", "macos", "Publish " + commit):
        if [job["conclusion"] for job in jobs if job["name"] == name] != ["success"]:
            raise ValueError("acceptance_incomplete")


def run_timestamp(info):
    # Every job must reproduce the same commit even across a UTC midnight.
    return str(int(datetime.fromisoformat(info["run_started_at"].replace("Z", "+00:00")).timestamp()))


def discover(current, bootstrap):
    if bootstrap:
        if current != BOOTSTRAP[0]:
            raise ValueError("unexpected_bootstrap_base")
        return BOOTSTRAP[1:]
    latest = json.loads(subprocess.check_output(["gh", "api", f"repos/{UPSTREAM}/releases/latest"]))
    if latest["draft"] or latest["prerelease"]:
        raise ValueError("stable_release_required")
    release = latest["tag_name"]
    if version(release) <= version(current):
        return None
    if version(release)[:2] != version(current)[:2]:
        raise ValueError("manual_core_migration_required")
    digest = hashlib.sha256()
    total = 0
    url = f"https://codeload.github.com/{UPSTREAM}/tar.gz/refs/tags/{release}"
    with urllib.request.urlopen(url, timeout=120) as response:
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > 256 * 1024 * 1024:
                raise ValueError("upstream_archive_too_large")
            digest.update(chunk)
    return release, digest.hexdigest()


def main(mode):
    env = os.environ
    base = env["GITHUB_SHA"]
    if (env["GITHUB_REF"] != "refs/heads/main" or git(".", "rev-parse", "HEAD").strip() != base
            or env["GITHUB_EVENT_NAME"] not in ("schedule", "workflow_dispatch")):
        raise ValueError("expected_public_main")
    if mode == "prepare":
        found = discover(json.loads(Path(LOCK).read_text())["version"], env.get("BOOTSTRAP") == "true")
        if not found:
            print("Already tracking the latest stable release.")
            return
        release, digest = found
        endpoint = f"repos/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}/attempts/{env['GITHUB_RUN_ATTEMPT']}"
        timestamp = run_timestamp(json.loads(subprocess.check_output(["gh", "api", endpoint])))
    else:
        release, digest = env["UPSTREAM_VERSION"], env["UPSTREAM_DIGEST"]
        timestamp = env["UPSTREAM_TIMESTAMP"]
    sha = candidate(".", base, release, digest, env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"], timestamp)
    if mode == "prepare":
        with open(env["GITHUB_OUTPUT"], "a") as out:
            print(f"sha={sha}\nversion={release}\ndigest={digest}\ntimestamp={timestamp}", file=out)
    elif mode == "checkout" and sha == env["EXPECTED_SHA"]:
        git(".", "checkout", "--detach", sha)
        if git(".", "status", "--porcelain", "--untracked-files=no"):
            raise ValueError("dirty_candidate")
    else:
        raise ValueError("candidate_mismatch")
    print(f"KeePassXC {release} candidate {sha}")


if __name__ == "__main__":
    main(sys.argv[1])
