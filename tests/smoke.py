"""Run a synthetic vault against two loopback sites and a real Chrome extension."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import shutil
import tempfile
import subprocess
import sys
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs

import pyotp
from pykeepass import PyKeePass, create_database

from kdbx_ai.broker import CHROME_ERRORS
from kdbx_ai.setup_chrome import prepare, register
from kdbx_ai.chrome_info import CODEX_EXTENSION


class SiteFixture:
    def __init__(self, key, split):
        self.key = key
        self.split = split
        self.username = key + "-account"
        self.password = secrets.token_urlsafe(36)
        self.seed = base64.b32encode(secrets.token_bytes(20)).decode()
        self.protected = secrets.token_urlsafe(30)
        self.totp = pyotp.TOTP(self.seed, issuer="kdbx-ai smoke")
        self.session = secrets.token_urlsafe(30)
        self.cookie = "kdbx_smoke_" + key
        self.sign_ins = 0
        self.visits = 0
        self.codes = []
        self.posts = []
        self.failure = None
        self.email_verified = False
        self.rejected_field = None
        self.registration = False
        fixture = self

        class SiteHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def page(self, body):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(f"<title>KDBX smoke / {fixture.key}</title>{body}".encode())

            def redirect(self, location, cookie=None):
                self.send_response(303)
                self.send_header("Location", location)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()

            def do_GET(self):
                if self.path in ("/create-account", "/change-password"):
                    account = ('<input name="user" autocomplete="username">' if self.path == "/create-account"
                               else '<input type="password" name="old" autocomplete="current-password">')
                    self.page('<form method="post">' + account
                              + '<input type="password" name="new" autocomplete="new-password">'
                              + '<input type="password" name="repeat" autocomplete="new-password">'
                              + '<button type="submit">Save</button></form>')
                    return
                if self.path == "/login":
                    if fixture.split:
                        blocked = '<input required name="required">' if fixture.failure == "username_submit" else ""
                        self.page('<form method="post" action="/login"><input id="user" name="user" autocomplete="username">'
                                  + blocked + '<button type="submit">Continue</button></form>')
                    else:
                        form = ('<form method="post" action="/login"><input id="user" name="user">'
                                  '<input type="password" name="password" id="password">'
                                  '<input id="otp" name="otp" autocomplete="one-time-code">'
                                  '<button type="submit">Sign in</button></form>')
                        if fixture.registration:
                            form = form.replace('<input id="user"', '<input id="name" name="name" required><input id="user"')
                            form = form.replace('type="password"', 'type="password" autocomplete="new-password"')
                        if fixture.failure in ("captcha", "captcha_native"):
                            form = form.replace('<button type="submit">', '<input type="hidden" name="cf-turnstile-response"><button disabled type="submit">')
                        if fixture.failure == "form_validation":
                            form = form.replace(' method="post" action="/login"', "")
                            form += """<script>
                                document.querySelector('form').addEventListener('submit', event => {
                                    event.preventDefault();
                                    const error = document.createElement('p');
                                    error.setAttribute('role', 'alert');
                                    error.textContent = 'Password must be at least 8 characters';
                                    event.target.append(error);
                                });
                            </script>"""
                        elif fixture.failure in ("same_document", "javascript", "captcha"):
                            if fixture.failure in ("javascript", "captcha"):
                                form = form.replace(' method="post" action="/login"', "")
                            form += """<script>
                                document.querySelector('form').addEventListener('submit', async event => {
                                    event.preventDefault();
                                    const form = event.target;
                                    const result = await fetch(form.action, {
                                        method: 'POST', body: new URLSearchParams(new FormData(form))
                                    });
                                    if (result.ok) {
                                        history.pushState({}, '', '/dashboard');
                                        document.body.innerHTML = '<main id="signed-in">Standalone synthetic login complete</main>';
                                    }
                                });
                            </script>"""
                        elif fixture.failure == "email":
                            # Keep the password document visible briefly after click.
                            # Handoff must wait for submission, never reload this form.
                            form += """<script>
                                document.querySelector('form').addEventListener('submit', event => {
                                    event.preventDefault();
                                    const form = event.target;
                                    setTimeout(() => HTMLFormElement.prototype.submit.call(form), 300);
                                });
                            </script>"""
                        self.page(form)
                elif self.path == "/password" and fixture.split:
                    blocked = '<input required name="required">' if fixture.failure == "password_submit" else ""
                    self.page('<form method="post" action="/password">'
                              '<input type="password" name="password" id="password">'
                              + blocked + '<button type="submit">Sign in</button></form>')
                elif self.path == "/challenge" and fixture.split:
                    form = ('<form method="post" action="/challenge"><input id="otp" name="otp" autocomplete="one-time-code">'
                            '<button type="submit">Verify</button></form>')
                    if fixture.failure == "otp_then_continue":
                        form += """<script>
                            const form = document.querySelector('form');
                            form.addEventListener('submit', async event => {
                                event.preventDefault();
                                const result = await fetch(form.action, {
                                    method: 'POST', body: new URLSearchParams(new FormData(form))
                                });
                                if (result.ok) {
                                    form.hidden = true;
                                    document.body.append('Continue in this tab');
                                }
                            });
                        </script>"""
                    self.page(form)
                elif self.path == "/email-check" and fixture.failure == "email":
                    self.page('<main>Fixture email verification</main><form method="post" action="/email-check">'
                              '<label>Email code <input name="email_code" autocomplete="one-time-code"></label>'
                              '<button>Verify email</button></form>')
                elif self.path == "/dashboard":
                    expected = f"{fixture.cookie}={fixture.session}"
                    if expected in self.headers.get("Cookie", "").split("; "):
                        fixture.visits += 1
                        self.page(f'<main id="signed-in">Signed in to synthetic site {fixture.key}</main>')
                    else:
                        self.redirect("/login")
                else:
                    self.send_error(404)

            def do_POST(self):
                fixture.posts.append(self.path)
                data = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode(), keep_blank_values=True)
                if self.path in ("/create-account", "/change-password"):
                    if (not data.get("new") or len(data["new"][0]) < 20 or data.get("repeat") != data["new"]
                            or (self.path == "/change-password" and data.get("old") != [fixture.password])
                            or (self.path == "/create-account" and data.get("user") != ["generated-user"])):
                        self.send_error(403)
                        return
                    fixture.password = data["new"][0]
                    fixture.sign_ins += 1
                    self.redirect("/dashboard", f"{fixture.cookie}={fixture.session}; Path=/; HttpOnly; SameSite=Lax")
                    return
                if self.path == "/email-check" and fixture.failure == "email":
                    if data.get("email_code") != ["193524"]:
                        self.send_error(403)
                        return
                    fixture.email_verified = True
                    fixture.sign_ins += 1
                    self.redirect("/dashboard")
                    return
                if self.path == "/login":
                    if fixture.registration and data.get("name") != ["Synthetic Company"]:
                        fixture.rejected_field = "name"
                        self.send_error(403)
                        return
                    if data.get("user") != [fixture.username]:
                        fixture.rejected_field = ("username_missing" if "user" not in data
                                                  else "username_empty" if data["user"] == [""]
                                                  else "username_mismatch")
                        self.send_error(403)
                        return
                    if fixture.split:
                        self.redirect("/password")
                        return
                    if data.get("password") != [fixture.password]:
                        fixture.rejected_field = "password"
                        self.send_error(403)
                        return
                elif self.path == "/password" and fixture.split:
                    if data.get("password") != [fixture.password]:
                        fixture.rejected_field = "password"
                        self.send_error(403)
                        return
                    self.redirect("/challenge", f"pending_{fixture.key}=1; Path=/; HttpOnly; SameSite=Lax")
                    return
                elif self.path != "/challenge" or f"pending_{fixture.key}=1" not in self.headers.get("Cookie", ""):
                    self.send_error(403)
                    return
                code = data.get("otp", [""])[0]
                if not fixture.totp.verify(code, valid_window=1):
                    fixture.rejected_field = "otp"
                    self.send_error(403)
                    return
                fixture.codes.append(code)
                if fixture.failure == "result":
                    self.redirect("/login")
                    return
                cookie = f"{fixture.cookie}={fixture.session}; Path=/; HttpOnly; SameSite=Lax"
                if fixture.failure == "late_result":
                    self.send_response(200)
                    self.send_header("Set-Cookie", cookie)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b'<meta http-equiv="refresh" content="15;url=/dashboard"><main>Pending</main>')
                    return
                if fixture.failure == "email":
                    self.redirect("/email-check", cookie)
                    return
                fixture.sign_ins += 1
                self.redirect("/dashboard", cookie)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
        self.server.handle_error = lambda *_: None
        hostname = "localhost" if self.split else "127.0.0.1"
        self.url = f"http://{hostname}:{self.server.server_port}"
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def config(self, vault):
        group = vault.add_group(vault.root_group, "Work")
        url = self.url + "/login" if self.split else None
        entry = vault.add_entry(group, self.key, self.username, self.password, url)
        entry.otp = self.totp.provisioning_uri(name=self.username)
        entry.set_custom_property("test-protected", self.protected, protect=True)
        if self.split:
            forms = [("/login", {"username": None}), ("/password", {"password": None}),
                     ("/challenge", {"otp": None})]
        else:
            forms = [("/login", {"username": None, "password": None, "otp": None})]
        return {
            "steps": [{"url": self.url + path, "post_url": self.url + path,
                       "fields": fields} for path, fields in forms],
            "success_url": self.url + "/dashboard",
            "success_selector": "#signed-in",
        }


def expect(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def cli(work, *args):
    process = subprocess.run([sys.executable, "-I", "-m", "kdbx_ai", *args], cwd=work,
                             capture_output=True, timeout=125)
    expect(not process.stderr, "CLI stderr")
    try:
        result = json.loads(process.stdout)
    except (ValueError, TypeError):
        raise RuntimeError("CLI response format") from None
    return process.stdout, result


def wait_for_file(path, timeout=15):
    deadline = time.monotonic() + timeout
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(.1)
    expect(path.exists(), "fixture startup")


def exercise(work, child, master, sites, pause):
    from playwright.sync_api import sync_playwright

    expect(cli(work, "status")[1].get("status") != "ready", "refuse to test while another vault task is active")
    with sync_playwright() as playwright:
        chrome_data = work / "chrome-profile"
        context = playwright.chromium.launch_persistent_context(
            str(chrome_data),
            executable_path="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            args=["--enable-unsafe-extension-debugging"],
            ignore_default_args=["--disable-extensions", "--disable-back-forward-cache"],
        )
        try:
            context.new_page()
            cdp = context.browser.new_browser_cdp_session() if context.browser else context.new_cdp_session(context.pages[0])
            settings_page = context.new_page()
            settings_page.goto("chrome://extensions")
            settings_page.evaluate("chrome.developerPrivate.updateProfileConfiguration({inDeveloperMode: true})")
            expect(settings_page.evaluate("chrome.developerPrivate.getProfileConfiguration().then(p => p.inDeveloperMode)"),
                   "developer mode for reloading the unpacked extension")
            settings_page.close()
            native_hosts = chrome_data / "NativeMessagingHosts"
            native_hosts.mkdir(exist_ok=True)
            unpacked = (work / "chrome-extension").resolve()
            digest = hashlib.sha256(os.fsencode(unpacked)).hexdigest()[:32]
            extension_id = digest.translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
            launcher = work / "native-host"
            register(extension_id, launcher, chrome_data)
            expect(cdp.send("Extensions.loadUnpacked", {"path": str(unpacked)})["id"] == extension_id,
                   "test extension ID")
            cdp.send("Target.createTarget", {"url": "about:blank"})

            command = (
                "import sys; from pathlib import Path; from kdbx_ai.broker import start; "
                "start(Path('fixture.kdbx'),Path('sites.local.json'),Path(sys.argv[1]),"
                "Path('logs/wide-events.log'),Path('native-host.key'),test_unlock=sys.stdin.readline().rstrip('\\n'))"
            )
            process = subprocess.Popen([sys.executable, "-I", "-c", command, str(child)], cwd=work,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       env={**os.environ, "QT_QPA_PLATFORM": "offscreen"})
            observations = []
            try:
                process.stdin.write(master.encode() + b"\n")
                process.stdin.close()

                def invoke(*args):
                    raw, reply = cli(work, *args)
                    observations.append(raw)
                    return reply

                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError("broker exited during synthetic native unlock")
                    _, status = cli(work, "status")
                    if status == {"ok": True, "status": "ready"}:
                        break
                    time.sleep(.2)
                else:
                    raise RuntimeError("synthetic native unlock timeout")

                check_standalone(invoke, sites[0], context, extension_id)
                installed = Path.home() / "Library/Application Support/Google/Chrome/Default/Extensions" / CODEX_EXTENSION
                official = work / "official"
                source = max(installed.glob("*/manifest.json"), key=lambda path: path.stat().st_mtime).parent
                shutil.copytree(source, official, ignore=shutil.ignore_patterns("_metadata"))
                real_manifest = Path.home() / "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.openai.codexextension.json"
                shutil.copyfile(real_manifest, native_hosts / real_manifest.name)
                expect(cdp.send("Extensions.loadUnpacked", {"path": str(official)})["id"] == CODEX_EXTENSION,
                       "official extension ID")
                worker = test_worker(context, extension_id)
                row, = invoke("entries", "--query", sites[0].key + " Work")["entries"]
                posts_before = len(sites[0].posts)
                expect(invoke("login", sites[0].key, "--entry", row["id"]) ==
                       {"ok": False, "error": "agent_extension_enabled"}, "default login rejects known observer")
                expect(len(sites[0].posts) == posts_before, "observer refusal precedes submission")
                worker.evaluate("codex => chrome.management.setEnabled(codex, false)", CODEX_EXTENSION)
                expect(invoke("login", sites[0].key, "--entry", row["id"]).get("status") == "signed_in",
                       "standalone login with disabled Codex")
                expect(worker.evaluate("async codex => !(await chrome.management.get(codex)).enabled", CODEX_EXTENSION),
                       "standalone login leaves Codex disabled")
                worker.evaluate("codex => chrome.management.setEnabled(codex, true)", CODEX_EXTENSION)
                check_same_document_handoff(invoke, sites[0], row["id"], worker)
                sites[0].sign_ins = 0

                for site in sites:
                    expect(site.sign_ins == 0, "login was not on demand")
                    metadata = invoke("entries", "--query", site.key + " Work")
                    expect(metadata.get("status") == "listed" and len(metadata["entries"]) == 1, "metadata lookup")
                    row, = metadata["entries"]
                    expect(set(row) == {"id", "title", "groups", "domain"}
                           and row["title"] == site.key and row["groups"][-1] == "Work"
                           and row["domain"] == ("localhost" if site.split else None),
                           "metadata schema and empty URL")
                    if site.split:
                        check_failures(invoke, site, row["id"])
                        check_late_result(invoke, site, row["id"], cdp, test_worker(context, extension_id))
                        site.failure = "otp_then_continue"
                        expect(invoke("login", site.key, "--entry", row["id"], "--handoff", "codex").get("status") == "agent_ready",
                               "a submitted OTP may remain in an otherwise safe document")
                        site.failure = None
                        site.sign_ins = 0
                    else:
                        check_email_handoff(invoke, site, row["id"], context, extension_id)
                        expect(site.email_verified, "email login completed")
                        continue
                    visibility = ("--show-login",) if site.split else ()
                    reply = invoke("login", site.key, "--entry", row["id"], "--handoff", "codex", *visibility)
                    if reply.get("status") != "signed_in":
                        error = reply.get("error")
                        safe = CHROME_ERRORS | {"chrome_bridge_unavailable", "entry_not_found", "otp_unavailable",
                                               "operation_failed", "task_unavailable", "vault_child_failed"}
                        print(f"Fixture reached posts={len(site.posts)}, sign-ins={site.sign_ins}, "
                              f"dashboard visits={site.visits}, rejected field={site.rejected_field}.", flush=True)
                        raise RuntimeError("login " + (error if error in safe else "failed"))
                    expect(site.sign_ins == 1 and site.visits >= 1 and type(reply.get("tab_id")) is int,
                           "single Chrome profile authentication")
                    expect(set(reply) == {"ok", "status", "tab_id", "url"}, "success schema")
                    print(f"Verified {site.key} in one Chrome profile, including OTP.", flush=True)
                expect(invoke("login", sites[0].key) ==
                       {"ok": False, "error": "invalid_arguments"}, "login requires an explicit entry")
                before = (work / "fixture.kdbx").read_bytes()
                result = invoke("create-entry", sites[0].key, "--title", "Generated fixture", "--username", "new-account")
                expect(result == {"ok": False, "error": "invalid_arguments"}, "Agent creation disabled")
                expect((work / "fixture.kdbx").read_bytes() == before, "Agent cannot change the database")
                manifest_path = unpacked / "manifest.json"
                manifest = json.loads(manifest_path.read_text())
                parts = manifest["version"].split(".")
                parts[-1] = str(int(parts[-1]) + 1)
                next_version = ".".join(parts)
                prepare(work / "sites.local.json", unpacked, version=next_version)
                reload_args = ("reload-extension", "--expect-version", next_version, "--pair-key", str(launcher.with_suffix(".key")))
                during = invoke(*reload_args)
                expect(during.get("ok") or during.get("error") == "task_already_active",
                       "reload during an open vault is handled: " + str(during))
                expect(invoke("finish") == {"ok": True, "status": "closed"}, "finish")
                expect(process.wait(timeout=5) == 0, "broker shutdown")
                reply = invoke(*reload_args)
                if not reply.get("ok"):
                    error = reply.get("error")
                    safe = {"chrome_bridge_unavailable", "login_inspection_pending", "extension_reload_unconfirmed",
                            "extension_reload_protocol_unavailable", "extension_version_mismatch",
                            "extension_reload_disconnect_unconfirmed", "extension_reload_reconnect_unconfirmed",
                            "extension_reload_instance_unconfirmed"}
                    raise RuntimeError("reload " + (error if error in safe else "failed"))
                expect(reply == {"ok": True, "status": "extension_reloaded", "version": next_version},
                       "verified the newly loaded version without an unlocked vault")
                print("Verified paired extension reload and version check with the vault closed.", flush=True)
                observations.append(process.stdout.read())
                log = (work / "logs/wide-events.log").read_bytes()
                observations.append(log)
                reopened = PyKeePass(work / "fixture.kdbx", password=master)
                expect(reopened.find_entries(title="Generated fixture", first=True) is None, "no Agent write")
                secrets_to_check = [master]
                for site in sites:
                    original = reopened.find_entries(title=site.key, first=True)
                    expect(original.get_custom_property("test-protected") == site.protected, "protected-field preservation")
                    expect((original.url or None) == (site.url + "/login" if site.split else None),
                           "login does not write URL metadata")
                    secrets_to_check.extend([site.username, site.password, site.seed, site.protected, site.session,
                                             *site.codes])
                visible = b"".join(observations)
                for secret in secrets_to_check:
                    expect(secret.encode() not in visible, "secret surfaced in output or log")
                expect(all(set(json.loads(line)) == {"time", "operation", "outcome", "duration_ms"}
                           for line in log.splitlines()), "log schema")
                failed = {json.loads(line)["outcome"] for line in log.splitlines()}
                expect(all(code in failed for _, code, _ in DIAGNOSTIC_CASES), "logged diagnostic codes")
                print("Verified synthetic native unlock, read-only Agent access and secret-free output/logs.", flush=True)
                if pause:
                    print("Chrome dashboards ready", *(site.url + "/dashboard" for site in sites), flush=True)
                    input("Press Enter after checking the dashboards: ")
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=8)
                process.stdout.close()
                log = work / "logs/wide-events.log"
                if log.exists():
                    Path("logs").mkdir(exist_ok=True)
                    shutil.copyfile(log, "logs/wide-events.log")
        finally:
            context.close()


DIAGNOSTIC_CASES = (
    ("username_submit", "username_submit_failed", []),
    ("password_submit", "password_submit_failed", ["/login"]),
    ("result", "login_result_returned_to_username", ["/login", "/password", "/challenge"]),
)


def check_standalone(invoke, site, context, extension_id):
    worker = test_worker(context, extension_id)
    expect(worker.evaluate("async codex => !(await chrome.management.getAll()).some(item => item.id === codex)",
                           CODEX_EXTENSION), "standalone profile has no Codex extension")
    row, = invoke("entries", "--query", site.key + " Work")["entries"]
    screenshots = Path("logs")
    screenshots.mkdir(exist_ok=True)
    for scenario, expected, path, screenshot in (
        ("same_document", "signed_in", "/dashboard", "standalone-signed-in.png"),
        ("email", "user_action_required", "/email-check", "standalone-user-action.png"),
    ):
        site.failure = scenario
        reply = invoke("login", site.key, "--entry", row["id"])
        wanted = {"ok": True, "status": expected}
        if expected == "signed_in":
            wanted["url"] = site.url + "/dashboard"
        expect(reply == wanted, "standalone result without browser handoff")
        # CLI subprocess calls block Playwright's event delivery until its next round trip.
        worker.evaluate("() => true")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pages = [page for page in context.pages if page.url == site.url + path]
            if len(pages) == 1:
                break
            context.pages[0].wait_for_timeout(100)
        expect(len(pages) == 1, "standalone result tab visible to test driver")
        page, = pages
        history = context.new_cdp_session(page).send("Page.getNavigationHistory")
        expect(any(entry["url"] == site.url + "/login" for entry in history["entries"]),
               "standalone execution does not seal navigation history")
        expect(worker.evaluate("async () => !(await chrome.storage.session.get('pendingPrivateLogin')).pendingPrivateLogin"),
               "standalone execution creates no Codex recovery journal")
        page.screenshot(path=str(screenshots / screenshot))
        page.close()
    site.failure = None
    site.sign_ins = 0
    print("Verified login and manual verification without Codex, without browser handoff or history pruning.", flush=True)


def check_same_document_handoff(invoke, site, entry_id, worker):
    site.failure = "same_document"
    reply = invoke("login", site.key, "--entry", entry_id, "--handoff", "codex")
    expect(reply.get("status") == "signed_in", "same-document success sealed before Codex handoff")
    history = worker.evaluate("""async tabId => {
        const target = {tabId};
        await chrome.debugger.attach(target, '1.3');
        try { return await chrome.debugger.sendCommand(target, 'Page.getNavigationHistory'); }
        finally { await chrome.debugger.detach(target); }
    }""", reply["tab_id"])
    expect(history["currentIndex"] == 0 and len(history["entries"]) == 1
           and history["entries"][0]["url"] == site.url + "/dashboard", "same-document handoff history sealed")
    worker.evaluate("id => chrome.tabs.remove(id)", reply["tab_id"])
    site.failure = None
    print("Verified same-document login stays lightweight without handoff, and is sealed for Codex.", flush=True)


def check_failures(invoke, site, entry_id):
    for scenario, code, posts in DIAGNOSTIC_CASES:
        site.failure = scenario
        site.posts.clear()
        reply = invoke("login", site.key, "--entry", entry_id, "--handoff", "codex")
        expect(reply == {"ok": False, "error": code}, code)
        expect(site.posts == posts, "server requests at " + scenario)
    site.failure = None
    print("Verified separate username submission, password submission and login result failures.", flush=True)


def check_late_result(invoke, site, entry_id, cdp, worker):
    site.failure = "late_result"
    result = invoke("login", site.key, "--entry", entry_id, "--handoff", "codex", "--keep-timeout-page")
    print(f"Delayed POST status: {result.get('status') or result.get('error')}, private={result.get('inspection_open', False)}", flush=True)
    expect(result == {"ok": False, "error": "login_handoff_navigation_unconfirmed", "inspection_open": True},
           "timeout held for inspection")
    expect(worker.evaluate("""async () => {
        const {pendingPrivateLogin: pending} = await chrome.storage.session.get('pendingPrivateLogin');
        return (await chrome.tabs.get(pending.tabId)).active === false;
    }"""), "retaining the private tab does not bring Chrome to the front")
    existing = cdp.send("Target.getTargets")["targetInfos"]
    retained, = [tab["targetId"] for tab in existing if tab["url"] == site.url + "/challenge"]
    expect(invoke("login", site.key, "--entry", entry_id, "--handoff", "codex") ==
           {"ok": False, "error": "login_inspection_pending"}, "blocked during inspection")
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        latest = cdp.send("Target.getTargets")["targetInfos"]
        if (any(tab["url"] == site.url + "/dashboard" and tab["targetId"] == retained for tab in latest)
                and worker.evaluate("""async codex => (await chrome.management.get(codex)).enabled
                    && !(await chrome.storage.session.get("pendingPrivateLogin")).pendingPrivateLogin""", CODEX_EXTENSION)):
            break
        time.sleep(.2)
    else:
        raise RuntimeError("late original-tab handoff")
    site.failure = None
    print("Verified retention of a POST response, followed by a safe original-tab handoff.", flush=True)


def test_worker(context, extension_id):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        worker = next((worker for worker in context.service_workers
                       if worker.url.startswith(f"chrome-extension://{extension_id}/")), None)
        if worker:
            return worker
        context.pages[0].wait_for_timeout(100)
    raise RuntimeError("test extension worker unavailable")


def check_email_handoff(invoke, site, entry_id, context, extension_id):
    site.failure = "email"
    reply = invoke("login", site.key, "--entry", entry_id, "--handoff", "codex")
    print(f"Email handoff status: {reply.get('status') or reply.get('error')}", flush=True)
    if reply.get("status") != "agent_ready":
        print(f"Email fixture requests={site.posts}, rejected field={site.rejected_field}, sign-ins={site.sign_ins}.", flush=True)
    expect(reply.get("status") == "agent_ready" and set(reply) == {"ok", "status", "tab_id"}
           and not site.email_verified, "early handoff to agent")
    worker = test_worker(context, extension_id)
    expect(worker.evaluate("""async ([id, codex, url]) => {
        return (await chrome.management.get(codex)).enabled && (await chrome.tabs.get(id)).url === url;
    }""", [reply["tab_id"], CODEX_EXTENSION, site.url + "/email-check"]), "Codex restored on original email tab")
    page, = [page for page in context.pages if page.url == site.url + "/email-check"]
    session = context.new_cdp_session(page)
    history = session.send("Page.getNavigationHistory")
    expect(history["currentIndex"] == 0 and len(history["entries"]) == 1, "private history pruned")
    page.get_by_label("Email code").fill("193524")
    page.get_by_role("button", name="Verify email").click()
    page.wait_for_url(site.url + "/dashboard", wait_until="commit")
    expect(site.email_verified, "agent finished email verification")
    history = session.send("Page.getNavigationHistory")
    expect(all(entry["url"] != site.url + "/login" for entry in history["entries"]), "no return to password form")
    session.send("Page.navigateToHistoryEntry", {"entryId": history["entries"][0]["id"]})
    page.wait_for_url(site.url + "/email-check", wait_until="commit", timeout=5000)
    expect(page.locator('input[type="password"]').count() == 0, "back has no password form")
    page.close()
    expect(worker.evaluate("""async url => {
        const previous = (await chrome.sessions.getRecentlyClosed()).find(entry => entry.tab?.url === url);
        return !!(previous && (await chrome.sessions.restore(previous.tab.sessionId)).tab);
    }""", site.url + "/email-check"), "closed tab restored")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        restored = next((page for page in context.pages if page.url == site.url + "/email-check"), None)
        if restored:
            break
        context.pages[0].wait_for_timeout(100)
    else:
        raise RuntimeError("restored email tab unavailable")
    history = context.new_cdp_session(restored).send("Page.getNavigationHistory")
    expect(all(entry["url"] != site.url + "/login" for entry in history["entries"]), "restored tab has no private history")
    restored.close()
    site.failure = None
    site.sign_ins = 0
    print("Verified original-tab handoff before email verification, and agent completion.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", type=Path, required=True, help="Test build with synthetic unlock enabled")
    parser.add_argument("--pause", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kdbx-ai-smoke.", dir="/private/tmp") as scratch:
        work = Path(scratch)
        master = secrets.token_urlsafe(35)
        os.umask(0o077)
        db = create_database(work / "fixture.kdbx", password=master)
        sites = [SiteFixture("alpha", False), SiteFixture("beta", True)]
        try:
            config = {site.key: site.config(db) for site in sites}
            db.save()
            settings = work / "sites.local.json"
            settings.write_text(json.dumps(config))
            prepare(work / "chrome-extension")
            manifest_path = work / "chrome-extension/manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["permissions"].append("sessions")
            manifest_path.write_text(json.dumps(manifest))
            exercise(work, args.child.resolve(), master, sites, args.pause)
        finally:
            for site in sites:
                site.server.shutdown()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as error:
        stage = error.args[0] if type(error) is RuntimeError else type(error).__name__
        if type(error).__name__ == "Error" and "Protocol error" in str(error):
            stage = str(error).split(":", 1)[1].strip()
        line = next((frame.lineno for frame in reversed(traceback.extract_tb(error.__traceback__))
                     if frame.filename == __file__), None)
        print(f"Synthetic smoke failed ({stage}).", file=sys.stderr)
        if line:
            print(f"Fixture stage line {line}.", file=sys.stderr)
        sys.exit(1)
