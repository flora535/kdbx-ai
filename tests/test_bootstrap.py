"""Bounded integration tests for the root install.sh bootstrap.

Fake public downloads serve a synthetic package whose kda is a stub, and the script is
piped into bash on a controlling pty, so no real installer, sudo, Keychain,
network or authenticated GitHub request ever runs.
"""

import errno, hashlib, io, json, os, pty, select, shutil, signal, sys, tarfile, tempfile, time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "install.sh"
VERSION = "1.2.3"
TOP = f"kdbx-ai-{VERSION}-macos-arm64"
ARCHIVE = f"{TOP}.tar.gz"

FAKE_CURL = """#!/bin/bash
set -u
{ printf 'ARGV'; printf ' %s' "$@"; printf '\\n'; } >> "$FAKE_ROOT/curl.log"
out= url= prev=
for arg in "$@"; do
  [[ $prev == --output ]] && out=$arg; [[ -n $arg ]] && url=$arg; prev=$arg
done
[[ -n ${FAKE_FAIL:-} && $url == *"$FAKE_FAIL"* ]] && exit 22
case $url in
  https://api.github.com/repos/flora535/kdbx-ai/releases/latest) src=$FAKE_ROOT/fixtures/latest.json ;;
  https://github.com/flora535/kdbx-ai/releases/download/v1.2.3/*) src=$FAKE_ROOT/fixtures/${url##*/} ;;
  *) exit 3 ;;
esac
/bin/cp "$src" "$out"
"""

# Like crossterm 0.29, the stub polls its own stdin through kqueue before
# reading it, so a stdin the selector cannot register fails the way the TUI did.
FAKE_KDA = """#!/bin/bash
set -u
log=$FAKE_ROOT/kda.log
{ printf 'ARGV'; printf ' %s' "$@"; printf '\\n'; } >> "$log"
if [[ -t 0 ]]; then echo 'STDIN tty' >> "$log"; else echo 'STDIN notty' >> "$log"; fi
echo "MODE $(/usr/bin/stat -f '%Lp' "$0")" >> "$log"
case ${1:-} in
  verify) exit 0 ;;
  install)
    "$FAKE_PYTHON" "$FAKE_ROOT/probe.py" >> "$log" 2>&1 || exit 9
    IFS= read -r -t 10 answer || answer=
    printf 'ANSWER %s\\n' "$answer" >> "$log"
    printf 'installed\\n' > "$FAKE_ROOT/installed.marker"
    exit "${FAKE_KDA_EXIT:-0}" ;;
  *) exit 5 ;;
esac
"""

PROBE = """import select, sys
try:
    queue = select.kqueue()
    queue.control([select.kevent(0, filter=select.KQ_FILTER_READ,
                                flags=select.KQ_EV_ADD | select.KQ_EV_ENABLE)], 0, 0)
    print("KQUEUE ready" if queue.control(None, 1, 5) else "KQUEUE idle")
except OSError as error:
    print(f"KQUEUE error {error.errno} {error.strerror}")
    sys.exit(9)
"""


class Bootstrap:
    """A disposable public release, served to install.sh by fake curl."""

    def __init__(self, case):
        self.start = Path(tempfile.mkdtemp(prefix="kda-bootstrap-test-"))
        case.addCleanup(shutil.rmtree, self.start, True)
        self.bin, self.fixtures, self.tmp = (self.start / name for name in ("bin", "fixtures", "tmp"))
        for directory in (self.bin, self.fixtures, self.tmp):
            directory.mkdir()
        for name, body in (("curl", FAKE_CURL),):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        (self.start / "probe.py").write_text(PROBE)
        self.release = {"tag_name": f"v{VERSION}", "draft": False, "prerelease": False}
        self.archive = self.build()
        self.publish(self.archive)

    def build(self, members=()):
        stage = self.start / "stage"
        shutil.rmtree(stage, ignore_errors=True)
        top = stage / TOP
        top.mkdir(parents=True)
        (top / "kda").write_text(FAKE_KDA)
        (top / "kda").chmod(0o755)
        archive = self.start / ARCHIVE
        with tarfile.open(archive, "w:gz") as tar:
            for path in sorted(top.rglob("*")):
                tar.add(path, arcname=path.relative_to(stage).as_posix())
            for info, data in members:
                tar.addfile(info, io.BytesIO(data) if data else None)
        return archive

    def publish(self, archive, digest=None):
        digest = digest or hashlib.sha256(archive.read_bytes()).hexdigest()
        checksum = self.fixtures / f"{ARCHIVE}.sha256"
        checksum.write_text(f"{digest}  {ARCHIVE}\n")
        (self.fixtures / ARCHIVE).write_bytes(archive.read_bytes())
        (self.fixtures / "latest.json").write_text(json.dumps(self.release))

    def log(self, name):
        path = self.start / name
        return path.read_text() if path.exists() else ""

    def run(self, extra=None, timeout=90):
        env = {"PATH": f"{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C",
               "HOME": str(self.start), "TMPDIR": str(self.tmp), "FAKE_ROOT": str(self.start),
               "FAKE_PYTHON": sys.executable, "KDA_SCRIPT": str(SCRIPT)}
        env.update(extra or {})
        pid, master = pty.fork()
        if pid == 0:  # pragma: no cover - child process
            os.chdir(self.start)
            os.environ.clear()
            os.environ.update(env)
            os.execv("/bin/bash", ["/bin/bash", "-c", 'exec /bin/cat "$KDA_SCRIPT" | /bin/bash'])
        output, deadline = b"", time.monotonic() + timeout
        try:
            os.write(master, b"proceed\n")
            os.set_blocking(master, False)
            while time.monotonic() < deadline:
                if not select.select([master], [], [], 0.1)[0]:
                    continue
                try:
                    chunk = os.read(master, 65536)
                except OSError as error:  # macOS reports EIO once the pty is gone
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output += chunk
            else:
                os.killpg(pid, signal.SIGKILL)
                self.case.fail(f"install.sh timed out: {output.decode(errors='replace')}")
        finally:
            os.close(master)
        deadline, status = time.monotonic() + 10, 0
        while not status:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                break
            if time.monotonic() > deadline:
                os.killpg(pid, signal.SIGKILL)
                status = os.waitpid(pid, 0)[1]
                break
            time.sleep(0.02)
        return os.waitstatus_to_exitcode(status), output.decode(errors="replace")


@unittest.skipUnless(os.uname().sysname == "Darwin" and os.uname().machine == "arm64",
                     "macOS-specific terminal event and plutil integration tests")
class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.h = Bootstrap(self)

    def assert_clean(self):
        self.assertEqual(list(self.h.tmp.iterdir()), [], "temporary directory left behind")

    def assert_blocked(self, code, output):
        self.assertEqual(code, 1, output)
        self.assertIn("KDBX AI:", output)
        self.assertNotIn("ARGV install", self.h.log("kda.log"))
        self.assertFalse((self.h.start / "installed.marker").exists())
        self.assert_clean()

    def test_anonymous_install_has_a_pollable_terminal(self):
        code, output = self.h.run()
        self.assertEqual(code, 0, output)
        self.assertTrue((self.h.start / "installed.marker").exists())
        kda = self.h.log("kda.log")
        self.assertIn("ARGV install\nSTDIN tty", kda)
        self.assertIn("KQUEUE ready", kda)
        self.assertIn("ANSWER proceed", kda)
        self.assertNotIn("Authorization", self.h.log("curl.log"))
        self.assert_clean()

    def test_explicit_version_skips_latest_lookup(self):
        code, output = self.h.run({"KDA_VERSION": VERSION})
        self.assertEqual(code, 0, output)
        self.assertNotIn("releases/latest", self.h.log("curl.log"))
        self.assertIn(f"releases/download/v{VERSION}/", self.h.log("curl.log"))
        self.assert_clean()

    def test_invalid_version_never_starts_a_download(self):
        code, output = self.h.run({"KDA_VERSION": "../bad"})
        self.assert_blocked(code, output)
        self.assertEqual(self.h.log("curl.log"), "")

    def test_packaged_installer_keeps_its_mode_through_the_bootstrap_umask(self):
        code, output = self.h.run()
        self.assertEqual(code, 0, output)
        modes = {line for line in self.h.log("kda.log").splitlines() if line.startswith("MODE ")}
        self.assertEqual(modes, {"MODE 755"})
        self.assert_clean()

    def test_checksum_mismatch_installs_nothing(self):
        self.h.publish(self.h.archive, digest="0" * 64)
        code, output = self.h.run()
        self.assert_blocked(code, output)
        self.assertNotIn("Starting installer", output)
        self.assertNotIn("ARGV verify", self.h.log("kda.log"))

    def test_draft_release_installs_nothing(self):
        self.h.release["draft"] = True
        self.h.publish(self.h.archive)
        code, output = self.h.run()
        self.assert_blocked(code, output)
        self.assertNotIn("ARGV verify", self.h.log("kda.log"))

    def test_failed_public_download_installs_nothing(self):
        for suffix in ("releases/latest", ".tar.gz", ".sha256"):
            with self.subTest(suffix):
                code, output = self.h.run({"FAKE_FAIL": suffix})
                self.assert_blocked(code, output)

    def test_unsafe_archive_paths_and_links_install_nothing(self):
        def entry(name, link=None, kind=tarfile.REGTYPE):
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.size, info.linkname = kind, 0o755, 1, link or ""
            return info, None if link else b"x"

        for name, member in (
            ("traversal", entry("../evil")),
            ("absolute", entry("/tmp/evil")),
            ("symlink", entry(f"{TOP}/link", "/etc/passwd", tarfile.SYMTYPE)),
            ("hardlink", entry(f"{TOP}/link", f"{TOP}/kda", tarfile.LNKTYPE)),
        ):
            with self.subTest(name):
                self.h = Bootstrap(self)
                self.h.publish(self.h.build([member]))
                code, output = self.h.run()
                self.assert_blocked(code, output)
                self.assertFalse((self.h.start / "evil").exists())

    def test_installer_failure_status_is_preserved(self):
        code, output = self.h.run({"FAKE_KDA_EXIT": "7"})
        self.assertEqual(code, 7, output)
        self.assertIn("ARGV install", self.h.log("kda.log"))
        self.assert_clean()
