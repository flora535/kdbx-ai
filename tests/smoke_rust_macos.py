"""Record a genuine release install in a disposable GitHub macOS login session."""
import argparse
import codecs
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import signal
import struct
import subprocess
import termios
import time


def record(package, output, update_archive=None, update_release=None, existing_vault=None,
           bootstrap_ref=None, brew=False, second_vault=None,
           expect_core_change=False, expect_reuse=False):
    assert os.environ.get("GITHUB_ACTIONS") == "true", "Use a disposable macOS runner"
    assert not Path("/Library/Application Support/KDBX AI/runtime").exists(), "Fresh runtime required"
    subprocess.run(["sudo", "-n", "true"], check=True)
    subprocess.run(["launchctl", "print", f"gui/{os.getuid()}"], check=True, stdout=subprocess.DEVNULL)
    if bootstrap_ref:
        assert re.fullmatch(r"[0-9a-f]{40}", bootstrap_ref), "Invalid bootstrap commit"
    formula = os.environ.get("KDA_HOMEBREW_FORMULA", "flora535/tap/kdbx-ai")
    assert re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/kdbx-ai", formula)
    package = package.resolve(strict=True)
    output.mkdir(parents=True)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(package)
        os.environ.update(TERM="xterm-256color", PS1="demo$ ", BASH_SILENCE_DEPRECATION_WARNING="1")
        os.execv("/bin/bash", ["bash", "--noprofile", "--norc", "-i"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 104, 0, 0))
    started = time.monotonic()
    pending = b""
    transcript = b""
    password = "synthetic-vault-only"
    milestones = []
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    with (output / "install.cast").open("w") as log:
        log.write(json.dumps({"version": 2, "width": 104, "height": 30,
                              "env": {"TERM": "xterm-256color"}}) + "\n")

        def capture(timeout):
            nonlocal pending, transcript
            if not select.select([fd], [], [], max(0, timeout))[0]:
                return False
            try:
                chunk = os.read(fd, 65536)
            except OSError as error:
                if error.errno == errno.EIO:
                    raise RuntimeError("Terminal exited before completion") from error
                raise
            if not chunk:
                raise RuntimeError("Terminal closed")
            transcript += chunk
            pending += chunk
            log.write(json.dumps([round(time.monotonic() - started, 3), "o",
                                  decoder.decode(chunk)], ensure_ascii=False) + "\n")
            log.flush()
            return True

        def pause(seconds):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                capture(deadline - time.monotonic())

        def until_any(texts, timeout=60):
            nonlocal pending
            deadline = time.monotonic() + timeout
            def visible(value):
                value = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", value)
                return re.sub(rb"\s+", b"", value)
            needles = [visible(text.encode()) for text in texts]
            while not any(needle in visible(pending) for needle in needles):
                remain = deadline - time.monotonic()
                if remain <= 0 or not capture(remain):
                    raise TimeoutError(f"Unreached screens {texts!r}")
            needle = next(needle for needle in needles if needle in visible(pending))
            text = texts[needles.index(needle)]
            pending = visible(pending).split(needle, 1)[1]
            milestones.append({"screen": text, "seconds": round(time.monotonic() - started, 3)})
            print(f"Reached {text}", flush=True)
            return text

        def until(text, timeout=60):
            return until_any([text], timeout)

        def key(value):
            pause(1.2)
            os.write(fd, value)

        def command(value):
            key(value.encode() + b"\n")

        try:
            until("demo$ ")
            if brew:
                command("brew install " + shlex.quote(formula))
                until("demo$ ", timeout=300)
                command("kda")
            elif bootstrap_ref:
                command("curl -fsSL https://raw.githubusercontent.com/flora535/kdbx-ai/"
                        + bootstrap_ref + "/install.sh | bash")
            else:
                command("./kda install")
            until("Install and configure")
            key(b"\r")
            until("Choose a vault")
            until("Create a new vault")
            if existing_vault:
                before_vault = hashlib.sha256(existing_vault.read_bytes()).hexdigest()
                key(b"\r")
                until("Vault path")
                key(str(existing_vault).encode() + b"\r")
            else:
                key(b"\x1b[B")
                key(b"\r")
            until("Authorize background unlock")
            key(b"q")
            until("Setup paused")
            until("demo$ ")
            command("kda")
            until("Resume setup")
            key(b"\r")
            until("Authorize background unlock")
            key(b"\r")
            until("KDBX master password:" if existing_vault else "New KDBX master password:")
            assert not termios.tcgetattr(fd)[3] & termios.ECHO
            command(password)
            if not existing_vault:
                until("Confirm new KDBX master password:")
                assert not termios.tcgetattr(fd)[3] & termios.ECHO
                command(password)
            until("Background unlock is ready")
            runtime = Path("/Library/Application Support/KDBX AI/runtime/current")
            initial = json.loads((runtime / "release.json").read_text())
            assert initial["version"] == json.loads((package / "release.json").read_text())["version"]
            native_hash = hashlib.sha256((runtime / "libexec/kdbx-ai-vault").read_bytes()).hexdigest()
            if expect_reuse:
                assert second_vault and existing_vault and not expect_core_change
                original_signer = signing_info(runtime / "libexec/kdbx-ai-vault")
            pause(2)
            key(b"\r")
            until("demo$ ")
            command("kda status")
            until('"status":"ready"')
            until("demo$ ")
            command("launchctl kickstart -k gui/$(id -u)/com.kdbx-ai.agent")
            until("demo$ ")
            pause(3)
            command("kda status")
            until('"status":"ready"')
            until("demo$ ")
            command("kda entries")
            until('"listed"')
            until("demo$ ")
            command("kda")
            until("Background unlock is ready")
            key(b"\r")
            until("demo$ ")
            vault_ids = []
            if second_vault:
                support = Path.home() / "Library/Application Support/KDBX AI"
                first_registry = json.loads((support / "vaults.json").read_text())
                first_id = first_registry["vaults"][0]["id"]
                second_hash = hashlib.sha256(second_vault.read_bytes()).hexdigest()
                command("kda")
                until("Add a vault")
                key(b"\x1b[B"); key(b"\r")
                until("Choose a vault"); key(b"\r")
                until("Vault path"); key(str(second_vault).encode() + b"\r")
                until("Authorize background unlock"); key(b"q")
                until("Setup paused"); until("demo$ ")
                command("kda vaults"); until('needs_authorization'); until("demo$ ")
                child = runtime / "libexec/kdbx-ai-vault"
                check = subprocess.run([str(child), "--mac-check", str(second_vault), str(support / "sites.json"),
                    str(support / "native-host.key"), json.loads((support / "vaults.json").read_text())["vaults"][1]["id"]], stdout=subprocess.DEVNULL)
                assert check.returncode != 0, "One vault grant must not authorize another vault"
                command("kda"); until("Resume setup"); key(b"\r")
                until("Authorize background unlock"); key(b"\r")
                until("KDBX master password:")
                assert not termios.tcgetattr(fd)[3] & termios.ECHO
                command("synthetic-work-only")
                until("Background unlock is ready"); key(b"\r"); until("demo$ ")
                registry = json.loads((support / "vaults.json").read_text())
                assert len(registry["vaults"]) == 2 and registry["vaults"][0]["id"] == first_id
                vault_ids = [row["id"] for row in registry["vaults"]]
                assert len(set(vault_ids)) == 2
                command("kda")
                until("work vault"); until("Add a vault"); pause(2)
                key(b"\r"); until("demo$ ")
                command("kda vaults"); until(vault_ids[1]); until("demo$ ")
                command('kda entries --query "Shared account"'); until('listed'); until("demo$ ")
                listed = json.loads(subprocess.check_output(["kda", "entries", "--query", "Shared account"]))
                assert len(listed["entries"]) == 2 and not listed["partial"]
                assert len({row["id"] for row in listed["entries"]}) == 1
                assert {row["vault_id"] for row in listed["entries"]} == set(vault_ids)
                command('kda entries --vault ' + vault_ids[1] + ' --query "Shared account"')
                until('listed'); until("demo$ ")
                scoped = json.loads(subprocess.check_output(["kda", "entries", "--vault", vault_ids[1]]))
                assert len(scoped["entries"]) == 1 and scoped["entries"][0]["vault_id"] == vault_ids[1]
                # The vault ID is part of the Keychain policy, not just a routing label.
                saved_registry = (support / "vaults.json").read_bytes()
                registry["vaults"][0]["id"], registry["vaults"][1]["id"] = registry["vaults"][1]["id"], registry["vaults"][0]["id"]
                (support / "vaults.json").write_text(json.dumps(registry))
                command("launchctl kickstart -k gui/$(id -u)/com.kdbx-ai.agent"); until("demo$ "); pause(3)
                command("kda entries"); until('vault_unavailable'); until("demo$ ")
                (support / "vaults.json").write_bytes(saved_registry)
                command("launchctl kickstart -k gui/$(id -u)/com.kdbx-ai.agent"); until("demo$ "); pause(3)
                offline = second_vault.with_suffix(".offline")
                second_vault.rename(offline)
                command("launchctl kickstart -k gui/$(id -u)/com.kdbx-ai.agent"); until("demo$ "); pause(3)
                command("kda entries"); until('partial'); until("demo$ ")
                partial = json.loads(subprocess.check_output(["kda", "entries"]))
                assert partial["partial"] and len(partial["entries"]) == 1
                assert partial["unavailable_vaults"][0]["id"] == vault_ids[1]
                offline.rename(second_vault)
                command("launchctl kickstart -k gui/$(id -u)/com.kdbx-ai.agent"); until("demo$ "); pause(3)
                assert hashlib.sha256(second_vault.read_bytes()).hexdigest() == second_hash
                assert b"synthetic-work-only" not in transcript
            archive = (update_archive or package.with_name(package.name + ".tar.gz")).resolve(strict=True)
            if brew:
                command("kda update")
            else:
                command("kda update --release " + shlex.quote(update_release) if update_release
                        else "kda update --archive " + shlex.quote(str(archive)))
            until("Install and configure", timeout=300 if brew else 60)
            key(b"\r")
            until("Resume setup")
            key(b"\r")
            until("Authorize background unlock")
            key(b"\r")
            reauthorized_ids = []
            while until_any(["KDBX master password:", "Background unlock is ready"]) == "KDBX master password:":
                assert not termios.tcgetattr(fd)[3] & termios.ECHO
                assert expect_core_change, "The trusted update unexpectedly requested a master password"
                policy_ids = re.findall(rb'"vault_id":\s*"([a-f0-9]{32})"', transcript)
                selected = policy_ids[-1].decode()
                assert selected in vault_ids and selected not in reauthorized_ids
                reauthorized_ids.append(selected)
                command("synthetic-work-only" if second_vault and selected == vault_ids[1] else password)
            reauthorized = bool(reauthorized_ids)
            key(b"\r")
            until("demo$ ")
            command("kda status")
            until('"status":"ready"')
            until("demo$ ")
            if second_vault:
                assert [v["id"] for v in json.loads((support / "vaults.json").read_text())["vaults"]] == vault_ids
                final = json.loads(subprocess.check_output(["kda", "entries", "--query", "Shared account"]))
                assert len(final["entries"]) == 2 and not final["partial"]
            updated = json.loads((runtime / "release.json").read_text())
            updated_native_hash = hashlib.sha256((runtime / "libexec/kdbx-ai-vault").read_bytes()).hexdigest()
            if expect_core_change:
                assert updated_native_hash != native_hash
                assert set(reauthorized_ids) == set(vault_ids), "Every independent grant must be reauthorized"
            elif expect_reuse:
                assert updated["version"] != initial["version"]
                assert not reauthorized
                assert updated_native_hash == updated["files"]["libexec/kdbx-ai-vault"]
                signer = signing_info(child)
                assert original_signer[0] == signer[0]
                if updated["native_version"] != initial["native_version"]:
                    assert updated_native_hash != native_hash and original_signer[1] != signer[1]
                # Do not let a live agent or a cached master password mask a failed upgrade.
                for path, vault_id in zip([existing_vault, second_vault], vault_ids):
                    subprocess.run([child, "--mac-check", path, support / "sites.json",
                                    support / "native-host.key", vault_id], check=True, timeout=20)
                command("launchctl kickstart -k gui/$(id -u)/com.kdbx-ai.agent")
                until("demo$ "); pause(3)
                fresh = json.loads(subprocess.check_output(["kda", "entries", "--query", "Shared account"]))
                assert not fresh["partial"] and {v["vault_id"] for v in fresh["entries"]} == set(vault_ids)
                print("Keychain reuse verified in fresh processes for both vaults.",
                      initial["native_version"], "->", updated["native_version"],
                      "CDHashes", original_signer[1], signer[1], "signer SHA256", signer[0], flush=True)
            else:
                assert updated["native_version"] == initial["native_version"]
                assert updated_native_hash == native_hash
                assert not reauthorized, "Unchanged native core must retain Keychain access"
            command("kda --version")
            until("kda " + updated["version"])
            until("demo$ ")
            if brew:
                assert initial["version"] != updated["version"]
                assert (runtime / "kda").stat().st_uid == 0
                assert (runtime / "libexec/kdbx-ai-vault").stat().st_uid == 0
                command("brew list --versions kdbx-ai")
                until(updated["version"])
                until("demo$ ")
                versions = subprocess.check_output(["brew", "list", "--versions", "kdbx-ai"], text=True).split()
                assert versions[0] == "kdbx-ai" and updated["version"] in versions[1:]
                command("brew upgrade " + shlex.quote(formula))
                until("demo$ ", timeout=300)
                command("kda update")
                until("KDBX AI " + updated["version"] + " is up to date.", timeout=300)
                until("demo$ ")
                manager = json.loads((runtime.parent / "install-manager.json").read_text())
                assert manager["formula"] == formula
            command("exit")
            while select.select([fd], [], [], 1)[0]:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                transcript += chunk
                log.write(json.dumps([round(time.monotonic() - started, 3), "o", decoder.decode(chunk)]) + "\n")
            assert password.encode() not in transcript, "Secret echoed in recording"
            for name in ("GH_TOKEN", "GITHUB_TOKEN"):
                token = os.environ.get(name, "")
                assert not token or token.encode() not in transcript, "GitHub token echoed in recording"
            assert transcript.count(b"New KDBX master password:") == (0 if existing_vault else 1)
            assert transcript.count(b"KDBX master password:") == (1 if existing_vault else 2) + len(reauthorized_ids) + bool(second_vault)
            if existing_vault:
                assert hashlib.sha256(existing_vault.read_bytes()).hexdigest() == before_vault
            _, status = os.waitpid(pid, 0)
            pid = 0
            assert os.waitstatus_to_exitcode(status) == 0
            (output / "verified.json").write_text(json.dumps({
                "package": package.name, "milestones": milestones,
                "update_archive": archive.name, "update_required_reauthorization": reauthorized,
                "update_release": update_release,
                "initial_version": initial["version"], "updated_version": updated["version"],
                "native_version": updated["native_version"], "native_sha256": updated_native_hash,
                "initial_native_sha256": native_hash, "reauthorized_vault_ids": reauthorized_ids,
                "vault_mode": "existing" if existing_vault else "new",
                "multi_vault_ids": vault_ids,
                "administrator_password_prompt": b"Password:" in transcript,
                "bootstrap_ref": bootstrap_ref,
                "bootstrap_transport": "public_https" if bootstrap_ref else None,
                "homebrew": brew,
                "homebrew_formula": manager["formula"] if brew else None,
                "homebrew_commands": ["brew install " + formula, "kda update",
                                      "brew upgrade " + formula] if brew else [],
                "verified": ["real_install", "pause", "resume", "keychain_enrollment",
                             "launchagent", "fresh_process_unlock", "entries", "ready",
                             "homebrew_upgrade" if brew else "archive_update", "updated_process_unlock"],
            }, ensure_ascii=False, indent=2))
        except BaseException:
            capture = Path("logs/wide-events.log")
            capture.parent.mkdir(exist_ok=True)
            with capture.open("w") as diagnostic:
                commands = [
                    ["launchctl", "print", f"gui/{os.getuid()}/com.kdbx-ai.agent"],
                    ["plutil", "-p", str(Path.home() / "Library/LaunchAgents/com.kdbx-ai.agent.plist")],
                    ["/usr/bin/log", "show", "--last", "1m", "--style", "compact", "--predicate",
                     'process == "launchd" AND eventMessage CONTAINS "com.kdbx-ai.agent"'],
                ]
                for args in commands:
                    diagnostic.write(json.dumps(args) + "\n")
                    diagnostic.flush()
                    try:
                        subprocess.run(args, stdout=diagnostic, stderr=subprocess.STDOUT, timeout=10)
                    except subprocess.TimeoutExpired:
                        diagnostic.write("Diagnostic command timed out\n")
            shutil.copyfile(capture, output / "wide-events.log")
            raise
        finally:
            os.close(fd)
            if pid:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)


def signing_info(child):
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        prefix = Path(tmp) / "cert"
        signature = subprocess.run(["codesign", "-dvvv", "--extract-certificates=" + str(prefix), child],
                                   capture_output=True, check=True)
        leaf = Path(str(prefix) + "0").read_bytes()
        rule = f'identifier "com.kdbx-ai.broker" and certificate leaf = H"{hashlib.sha1(leaf).hexdigest()}"'
        subprocess.run(["codesign", "--verify", "--strict", "-R", "=" + rule, child], check=True)
        return hashlib.sha256(leaf).hexdigest(), re.search(rb"^CDHash=([a-f0-9]+)$", signature.stderr, re.M)[1].decode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--update-archive", type=Path)
    parser.add_argument("--update-release")
    parser.add_argument("--existing-vault", type=Path)
    parser.add_argument("--second-vault", type=Path)
    parser.add_argument("--bootstrap-ref")
    parser.add_argument("--brew", action="store_true")
    parser.add_argument("--expect-core-change", action="store_true")
    parser.add_argument("--expect-reuse", action="store_true")
    args = parser.parse_args()
    record(args.package, args.output, args.update_archive, args.update_release, args.existing_vault,
           args.bootstrap_ref, args.brew, args.second_vault, args.expect_core_change, args.expect_reuse)
