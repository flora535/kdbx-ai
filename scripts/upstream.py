"""Track stable KeePassXC releases and merge only an accepted, unchanged candidate."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.request

UPSTREAM = "keepassxreboot/keepassxc"
LOCK = "keepassxc/upstream.json"
VERSION_FILES = ("Cargo.toml", "Cargo.lock", "kdbx_ai/__init__.py", "keepassxc/core-version.txt")
CONTEXT = "upstream/acceptance"
BOOTSTRAP_FILES = {"README.md", "keepassxc/CMakeLists.txt", "keepassxc/build.sh", "keepassxc/YubiKeyStub.cpp"}


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+\.\d+", value):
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


class GitHub:
    def __init__(self, repository):
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository):
            raise ValueError("invalid_repository")
        self.repository = repository

    def request(self, path, method="GET", data=None, absolute=False):
        url = "https://api.github.com/" + (path if absolute else f"repos/{self.repository}/{path}")
        body = None if data is None else json.dumps(data).encode()
        request = urllib.request.Request(url, data=body, method=method, headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json", "User-Agent": "kda-upstream",
        })
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
        return json.loads(raw) if raw else None

    def read(self, path, ref):
        response = self.request(f"contents/{path}?ref={ref}")
        return base64.b64decode(response["content"]).decode()

    def status(self, sha, state, description):
        self.request(f"statuses/{sha}", "POST", {
            "state": state, "context": CONTEXT, "description": description,
            "target_url": os.environ["GITHUB_SERVER_URL"] + "/" + self.repository
                          + "/actions/runs/" + os.environ["GITHUB_RUN_ID"],
        })


def validate_pr(pr, repository, base):
    if (pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "main"
            or pr["base"]["repo"]["full_name"] != repository
            or pr["head"]["repo"]["full_name"] != repository
            or pr["base"]["sha"] != base
            or not pr["head"]["ref"].startswith("codex/upstream-")):
        raise ValueError("candidate_pr_changed_or_untrusted")
    if not re.fullmatch(r"[a-f0-9]{40}", pr["head"]["sha"]):
        raise ValueError("invalid_candidate_sha")


def verify_scope(api, base, sha, bootstrap=False):
    compare = api.request(f"compare/{base}...{sha}")
    if compare["merge_base_commit"]["sha"] != base or compare["status"] != "ahead":
        raise ValueError("candidate_must_include_current_main")
    required = {LOCK, *VERSION_FILES}
    allowed = required | (BOOTSTRAP_FILES if bootstrap else set())
    changed = {item["filename"] for item in compare["files"]}
    if not required <= changed <= allowed or any(
            item["status"] not in ("added", "modified") for item in compare["files"]):
        raise ValueError("unexpected_candidate_files")
    tree = api.request(f"git/trees/{sha}?recursive=1")
    modes = {item["path"]: (item["type"], item["mode"]) for item in tree["tree"]}
    if tree.get("truncated") or any(modes.get(path) != ("blob", "100644") for path in changed):
        raise ValueError("candidate_files_must_be_regular")
    if not bootstrap:
        files = {path: api.read(path, base) for path in required}
        locked = json.loads(api.read(LOCK, sha))
        expected = candidate_files(files, locked["version"], locked["sha256"])
        if any(api.read(path, sha) != value for path, value in expected.items()):
            raise ValueError("candidate_patch_was_modified")


def output(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        for key, value in values.items():
            text = str(value)
            if "\n" in text or "\r" in text:
                raise ValueError("invalid_action_output")
            stream.write(f"{key}={text}\n")


def prepare(api, number):
    base = api.request("git/ref/heads/main")["object"]["sha"]
    if os.environ["GITHUB_REF"] != "refs/heads/main" or base != os.environ["GITHUB_SHA"]:
        raise ValueError("privileged_workflow_requires_current_main")
    if number:
        # Only a repository operator can dispatch the bounded initial integration PR.
        if os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch":
            raise ValueError("bootstrap_requires_manual_dispatch")
        pr = api.request(f"pulls/{number}")
        validate_pr(pr, api.repository, base)
    else:
        if os.environ["GITHUB_REF"] != "refs/heads/main" or base != os.environ["GITHUB_SHA"]:
            raise ValueError("discovery_requires_current_main")
        # Do not discover while the one-time integration deployment is incomplete.
        for path in ("keepassxc/build.sh", "keepassxc/CMakeLists.txt"):
            if "upstream.json" not in api.read(path, base):
                raise ValueError("source_lock_integration_required")
        release = api.request(f"repos/{UPSTREAM}/releases/latest", absolute=True)
        if release["draft"] or release["prerelease"]:
            raise ValueError("stable_release_required")
        latest = release["tag_name"]
        version(latest)
        files = {path: api.read(path, base) for path in (LOCK, *VERSION_FILES)}
        if version(latest) <= version(json.loads(files[LOCK])["version"]):
            output(changed="false")
            print("Already tracking the latest stable release.")
            return
        # No arbitrary release-provided URL is executed or downloaded.
        url = f"https://codeload.github.com/{UPSTREAM}/tar.gz/refs/tags/{latest}"
        digest = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(url, timeout=120) as response:
            while chunk := response.read(1024 * 1024):
                total += len(chunk)
                if total > 256 * 1024 * 1024:
                    raise ValueError("upstream_archive_too_large")
                digest.update(chunk)
        changes = candidate_files(files, latest, digest.hexdigest())
        branch = f"codex/upstream-keepassxc-{latest}-{base[:8]}"
        prs = api.request(f"pulls?state=open&base=main&head={api.repository.split('/')[0]}:{branch}")
        if prs:
            pr = prs[0]
            # Reuse only an unmodified bot patch derived from the same base.
            for path, expected in changes.items():
                if api.read(path, pr["head"]["sha"]) != expected:
                    raise ValueError("existing_candidate_was_modified")
            compare = api.request(f"compare/{base}...{pr['head']['sha']}")
            if {f["filename"] for f in compare["files"]} != set(changes):
                raise ValueError("unexpected_candidate_files")
        else:
            tree = []
            for path, content in changes.items():
                blob = api.request("git/blobs", "POST", {"content": content, "encoding": "utf-8"})
                tree.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})
            parent = api.request(f"git/commits/{base}")
            updated = api.request("git/trees", "POST", {"base_tree": parent["tree"]["sha"], "tree": tree})
            commit = api.request("git/commits", "POST", {
                "message": f"Follow KeePassXC {latest}", "tree": updated["sha"], "parents": [base]})
            api.request("git/refs", "POST", {"ref": "refs/heads/" + branch, "sha": commit["sha"]})
            pr = api.request("pulls", "POST", {
                "title": f"Follow KeePassXC {latest}", "head": branch, "base": "main",
                "body": "Update the pinned stable source and component versions.\n\n"
                        "Linux installation, macOS standalone packages, multiple vaults and Keychain "
                        "upgrade acceptance must pass before automatic merge. This does not publish a release.",
            })
        validate_pr(pr, api.repository, base)
    sha = pr["head"]["sha"]
    verify_scope(api, base, sha, bootstrap=bool(number))
    locked = json.loads(api.read(LOCK, sha))
    version(locked["version"])
    api.status(sha, "pending", "Linux and macOS package acceptance is running")
    output(changed="true", sha=sha, base=base, pr=pr["number"], version=locked["version"])
    print(pr["html_url"])


def accepted(linux, mac, sha, base):
    if linux != "success" or mac != "success":
        raise ValueError("all_acceptance_jobs_must_succeed")
    if not all(re.fullmatch(r"[a-f0-9]{40}", s) for s in (sha, base)):
        raise ValueError("invalid_acceptance_identity")


def merge(api, args):
    accepted(args.linux, args.mac, args.sha, args.base)
    base = api.request("git/ref/heads/main")["object"]["sha"]
    if base != args.base:
        raise ValueError("main_changed_retest_required")
    pr = api.request(f"pulls/{args.pr}")
    validate_pr(pr, api.repository, base)
    if pr["head"]["sha"] != args.sha:
        raise ValueError("candidate_changed_retest_required")
    verify_scope(api, base, args.sha, bootstrap=args.bootstrap)
    # Only our successful jobs from this run authorize a merge, never a PR label or body.
    jobs = api.request(f"actions/runs/{os.environ['GITHUB_RUN_ID']}/jobs?per_page=100")["jobs"]
    for name in ("linux / build", "macos"):
        matches = [job for job in jobs if job["name"] == name]
        if len(matches) != 1 or matches[0]["conclusion"] != "success":
            raise ValueError("missing_successful_acceptance_job")
    api.status(args.sha, "success", "Linux and macOS real package acceptance passed")
    commit = api.request(f"git/commits/{args.sha}")
    merged = api.request("git/commits", "POST", {
        "message": f"Merge accepted KeePassXC update (#{args.pr})",
        "tree": commit["tree"]["sha"], "parents": [base, args.sha],
    })
    # Atomic fast-forward rejects a concurrent main update.
    # main receives exactly the tree which the two read-only jobs tested.
    api.request("git/refs/heads/main", "PATCH", {"sha": merged["sha"], "force": False})
    output(merged_sha=merged["sha"])
    print("Merged accepted candidate: " + merged["sha"])
    # Token-created pushes do not trigger push workflows. Reuse the existing build,
    # explicitly, without creating a tag or invoking the release publisher.
    api.request("actions/workflows/release.yml/dispatches", "POST", {"ref": "main"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["prepare", "merge", "failed"])
    parser.add_argument("--pr", type=int, default=0)
    parser.add_argument("--sha", default="")
    parser.add_argument("--base", default="")
    parser.add_argument("--linux", default="")
    parser.add_argument("--mac", default="")
    parser.add_argument("--bootstrap", action="store_true")
    args = parser.parse_args()
    api = GitHub(os.environ["GITHUB_REPOSITORY"])
    if args.operation == "prepare":
        prepare(api, args.pr)
    elif args.operation == "merge":
        merge(api, args)
    else:
        if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
            raise ValueError("invalid_failure_identity")
        api.status(args.sha, "failure", "Acceptance failed or was cancelled; automatic merge refused")


if __name__ == "__main__":
    main()
