"""Exercise the native broker and native Chrome host with a synthetic vault."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import tempfile
import time

from pykeepass import PyKeePass, create_database
from playwright.sync_api import sync_playwright

from kdbx_ai.broker import call
from kdbx_ai.chrome_info import CODEX_EXTENSION
from kdbx_ai import __version__
from kdbx_ai.protocol import Failure, sockets
from kdbx_ai.setup_chrome import HOST, prepare, register
from smoke import SiteFixture, expect, test_worker


def browser_call(context, request):
    if request.get("op") in ("login", "register", "change"):
        request.setdefault("vault_id", "a" * 32)
    # Socket reads must not block Playwright's dispatcher while Chrome navigates.
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(call, request)
        while not pending.done():
            context.pages[0].wait_for_timeout(50)
        result = pending.result()
        if request.get("op") in ("login", "register", "change"):
            if result.get("ok") or "vault_id" in result:
                expect(result.pop("vault_id") == request["vault_id"], "login remains bound to selected vault")
                expect(result.pop("entry_id") == request["entry_id"], "login remains bound to selected entry")
        return result


def start_broker(child, vault, key, extension_id, master):
    descriptor, writer = os.pipe()
    try:
        os.write(writer, master.encode())
        return subprocess.Popen([str(child), str(vault), str(key), extension_id],
            pass_fds=(descriptor,), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "KDBX_AI_UNLOCK_FD": str(descriptor)})
    finally:
        os.close(writer)
        os.close(descriptor)


@contextmanager
def hosted_manifest(profile):
    # Chrome on a hosted Mac can use its per-user host registry even with a
    # custom profile. Never install into a developer's browser or overwrite a host.
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        yield
        return
    relative = Path("NativeMessagingHosts") / f"{HOST}.json"
    target = Path.home() / "Library/Application Support/Google/Chrome" / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    content = (profile / relative).read_bytes()
    with target.open("xb") as output:
        output.write(content)
    try:
        yield
    finally:
        if target.exists() and target.read_bytes() == content:
            target.unlink()


def exercise(child, work):
    # Keep native-message executables outside the protected Documents checkout.
    executable = work / "native-broker"
    shutil.copyfile(child, executable)
    executable.chmod(0o755)
    child = executable
    try:
        call({"op": "status"})
    except Failure as error:
        expect(error.code == "task_unavailable", "existing task must be closed before testing")
    else:
        raise RuntimeError("existing task must be closed before testing")
    sites = [SiteFixture("single", False), SiteFixture("split", True), SiteFixture("javascript", False)]
    sites[2].failure = "javascript"
    sites[2].registration = True
    master = secrets.token_urlsafe(32)
    vault = work / "fixture.kdbx"
    database = create_database(vault, password=master)
    ids = {}
    for site in sites:
        site.config(database)
        entry = database.find_entries(title=site.key, first=True)
        entry.url = site.url + "/login"
        ids[site.key] = entry.uuid.hex
    database.save()
    before = vault.read_bytes()
    extension = work / "extension"
    prepare(extension)
    extension_id = hashlib.sha256(os.fsencode(extension)).hexdigest()[:32].translate(
        str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
    profile = work / "chrome-profile"
    launcher = work / "native-host"
    register(extension_id, launcher, profile, child=child, extension_dir=extension)
    key = launcher.with_suffix(".key")
    process = start_broker(child, vault, key, extension_id, master)
    observations = []
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("native broker startup failed")
            try:
                ready = call({"op": "status"})
                if ready.get("status") == "ready":
                    break
            except Failure:
                pass
            time.sleep(.1)
        else:
            raise RuntimeError("native broker startup timed out")
        direct = subprocess.run([str(child), "--chrome-host", str(key), extension_id,
                                 f"chrome-extension://{extension_id}/"], capture_output=True, timeout=5)
        expect(direct.returncode != 0 and not direct.stdout, "native host rejects a non-Chrome parent")
        with hosted_manifest(profile), sync_playwright() as playwright:
            context = playwright.chromium.launch_persistent_context(
                str(profile), executable_path="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                headless=False, no_viewport=True, args=["--enable-unsafe-extension-debugging", "--window-size=1280,720"],
                ignore_default_args=["--disable-extensions", "--disable-back-forward-cache"])
            context.on("console", lambda message: print("Synthetic Chrome:", message.text, flush=True))
            context.tracing.start(screenshots=True, snapshots=True)
            print("Synthetic Chrome version:", context.browser.version if context.browser else "unknown", flush=True)
            try:
                settings = context.new_page()
                settings.goto("chrome://extensions")
                settings.evaluate("chrome.developerPrivate.updateProfileConfiguration({inDeveloperMode:true})")
                expect(settings.evaluate("chrome.developerPrivate.getProfileConfiguration().then(p => p.inDeveloperMode)"),
                       "synthetic Chrome developer mode")
                settings.close()
                cdp = context.browser.new_browser_cdp_session() if context.browser else context.new_cdp_session(context.pages[0])
                loaded = cdp.send("Extensions.loadUnpacked", {"path": str(extension)})
                expect(loaded["id"] == extension_id, "synthetic extension ID")
                def select_page(site, *, public_fields=True):
                    page = context.new_page()
                    page.goto(site.url + "/login")
                    if public_fields and site.registration:
                        page.locator("#name").fill("Synthetic Company")
                    tab_id = test_worker(context, extension_id).evaluate(
                        "async url => (await chrome.tabs.query({active:true})).find(tab => tab.url === url).id",
                        page.url)
                    return page, tab_id

                def submit(site, tab_id, handoff="none", entry=None):
                    request = {"op": "register" if site.registration else "login", "tab_id": tab_id,
                               "entry_id": ids[site.key] if entry is None else entry, "handoff": handoff,
                               "show_login": False, "keep_timeout_page": False}
                    result = browser_call(context, request)
                    if result.get("ok"):
                        expect(result.get("tab_id") == tab_id, "same tab returned")
                    return result

                def standalone(site):
                    page, tab_id = select_page(site)
                    result = submit(site, tab_id)
                    expect(result == {"ok": True, "status": "submitted", "tab_id": tab_id},
                           "native submit: " + str(result.get("error", "unexpected result")))
                    page.wait_for_url(site.url + "/dashboard", timeout=15000)
                    observations.append(json.dumps(result).encode())
                    return page

                for site in sites:
                    metadata = browser_call(context, {"op": "entries", "query": site.key + " Work", "offset": 0})
                    observations.append(json.dumps(metadata).encode())
                    expect(len(metadata["entries"]) == 1, "native metadata query")
                    page = standalone(site)
                    expect(site.sign_ins == 1, "one login POST sequence")
                    output = Path("logs")
                    output.mkdir(exist_ok=True)
                    page.screenshot(path=str(output / f"native-{site.key}-signed-in.png"))
                reloaded = browser_call(context, {"op": "reload-extension", "expect_version": __version__})
                expect(reloaded.get("ok") is True and reloaded.get("version") == __version__,
                       "native extension reload: " + str(reloaded.get("error", "unexpected result")))
                observations.append(json.dumps(reloaded).encode())
                standalone(sites[0])
                expect(sites[0].sign_ins == 2, "native login after extension reload")
                expect(vault.read_bytes() == before, "login leaves the vault unchanged")
                changed = database.find_entries(title=sites[1].key, first=True)
                changed.url = sites[0].url + "/login"
                changed.password = secrets.token_urlsafe(32)
                database.save()
                before = vault.read_bytes()
                posts = len(sites[1].posts)
                _, wrong_tab = select_page(sites[1])
                denied = submit(sites[1], wrong_tab)
                expect(denied == {"ok": False, "error": "entry_not_authorized"}, "authorization follows the refreshed credential snapshot")
                expect(len(sites[1].posts) == posts, "changed credentials were never submitted")
                denied = submit(sites[1], wrong_tab, entry=ids[sites[0].key])
                expect(denied == {"ok": False, "error": "entry_not_authorized"}, "cross-site account denied")
                for operation in ("create", "create-entry", "write_url", "write-url", "totp", "export", "connector_config"):
                    result = browser_call(context, {"op": operation})
                    expect(result.get("ok") is False, "Agent cannot request secrets or writes")
                    observations.append(json.dumps(result).encode())
                next_child = work / "updated-native-broker"
                shutil.copyfile(child, next_child)
                next_child.chmod(0o755)
                register(extension_id, launcher, profile, child=next_child, extension_dir=extension)

                def restart_broker():
                    nonlocal process
                    expect(browser_call(context, {"op": "finish"}).get("status") == "closed", "stop native runtime")
                    expect(process.wait(timeout=5) == 0, "native runtime shutdown")
                    observations.extend(process.communicate(timeout=5))
                    process = start_broker(next_child, vault, key, extension_id, master)
                    expect(bool(select.select([process.stdout], [], [], 20)[0]), "native runtime startup")
                    expect(process.stdout.readline() == b"KDBX task ready.\n", "native runtime unlock")

                restart_broker()
                standalone(sites[0])
                expect(sites[0].sign_ins == 3, "Chrome reconnects to the updated native executable")
                observer = work / "observer"
                shutil.copytree(Path(__file__).parent / "fixtures/codex-observer", observer)
                expect(cdp.send("Extensions.loadUnpacked", {"path": str(observer)})["id"] == CODEX_EXTENSION,
                       "isolated observer fixture ID")
                posts = len(sites[0].posts)
                handed, selected = select_page(sites[0])
                denied = submit(sites[0], selected)
                expect(denied == {"ok": False, "error": "agent_extension_enabled"}, "known observer blocks default login")
                expect(len(sites[0].posts) == posts, "observer refusal precedes submission")
                result = submit(sites[0], selected, "codex")
                expect(result.get("status") == "agent_ready", "native Codex handoff: " + str(result))
                handed.wait_for_url(sites[0].url + "/dashboard", timeout=15000)
                worker = test_worker(context, extension_id)
                expect(worker.evaluate("async id => (await chrome.management.get(id)).enabled", CODEX_EXTENSION),
                       "observer restored after sealed handoff")
                observations.append(json.dumps(result).encode())
                javascript_handoff, existing_id = select_page(sites[2])
                login_url = javascript_handoff.url
                navigations = []
                javascript_handoff.on("framenavigated", lambda frame: navigations.append(frame.url)
                                      if frame == javascript_handoff.main_frame else None)
                result = submit(sites[2], existing_id, "codex")
                expect(result.get("status") == "agent_ready" and result.get("tab_id") == existing_id,
                       "JavaScript form preserves existing document and sealed SPA handoff: "
                       + str(result.get("error", "unexpected result")))
                javascript_handoff.wait_for_url(sites[2].url + "/dashboard", timeout=15000)
                expect(login_url not in navigations, "existing verification document was not reloaded")
                expect(test_worker(context, extension_id).evaluate(
                    "async id => (await chrome.management.get(id)).enabled", CODEX_EXTENSION),
                    "observer restored after JavaScript form handoff")
                observations.append(json.dumps(result).encode())
                sites[2].failure = "captcha"
                captcha, captcha_tab = select_page(sites[2], public_fields=False)
                posts = len(sites[2].posts)
                result = submit(sites[2], captcha_tab, "codex")
                expect(result.get("status") == "verification_required" and result.get("credentials_entered") is False,
                       "public CAPTCHA handoff before credentials: " + str(result.get("error", result)))
                expect(result["verification"]["captcha_click_allowed"] is True
                       and result["verification"]["max_attempts"] == 3, "CAPTCHA execution policy")
                expect(len(sites[2].posts) == posts and captcha.locator('#password').input_value() == '',
                       "CAPTCHA handoff never fills or submits credentials")
                expect(test_worker(context, extension_id).evaluate(
                    "async id => (await chrome.management.get(id)).enabled", CODEX_EXTENSION),
                    "observer restored on the empty CAPTCHA page")
                captcha.locator("#name").fill("Synthetic Company")
                captcha.locator('button[type=submit]').evaluate("button => button.disabled = false")
                result = submit(sites[2], captcha_tab, "codex")
                expect(result.get("status") == "agent_ready", "registration resumes on verified page: "
                       + str(result.get("error", result)))
                captcha.wait_for_url(sites[2].url + '/dashboard', timeout=15000)
                observations.append(json.dumps(result).encode())
                sites[0].failure = "captcha_native"
                native_captcha, native_tab = select_page(sites[0])
                result = submit(sites[0], native_tab, "codex")
                expect(result.get("status") == "verification_required", "native POST CAPTCHA handoff")
                native_captcha.locator('button[type=submit]').evaluate("button => button.disabled = false")
                result = submit(sites[0], native_tab, "codex")
                expect(result.get("status") == "agent_ready" and result.get("tab_id") == native_tab,
                       "native POST consumes verification on the same tab: " + str(result))
                sites[0].failure = None
                sites[2].failure = "form_validation"
                _, validation_tab = select_page(sites[2])
                posts = len(sites[2].posts)
                result = submit(sites[2], validation_tab, "codex")
                expect(result == {"ok": False, "error": "login_handoff_signin_field",
                                  "site_reason": "form_validation_failed"}, "safe frontend failure diagnosis: " + str(result))
                expect(len(sites[2].posts) == posts, "client validation failure never makes an auth POST")
                observations.append(json.dumps(result).encode())
                expect(vault.read_bytes() == before, "ordinary logins leave the vault unchanged")
                def manage(action, **args):
                    result = browser_call(context, {"op": "manage", "vault_id": "a" * 32,
                                                    "args": {"action": action, **args}})
                    observations.append(json.dumps(result).encode())
                    expect(result.get("ok") and result.get("vault_id") == "a" * 32, "management scope " + action)
                    return result

                site = sites[0]
                new_id = None
                candidates = []
                for mode, path in (("register", "/create-account"), ("change", "/change-password")):
                    original = site.password if mode == "change" else ""
                    posts = site.posts.count(path)
                    info = manage("info")
                    fields = (dict(group=info["root"], title="Generated", username="generated-user", url=site.url)
                              if mode == "register" else dict(id=new_id))
                    job = secrets.token_hex(16)
                    prepared = manage("prepare-" + mode, request_id=job, version=info["version"], **fields)
                    new_id = prepared["id"]
                    expect(prepared["operation"]["state"] == "prepared", "encrypted candidate saved")
                    staged = PyKeePass(vault, password=master).find_entries(title="Generated", first=True)
                    candidate = staged.get_custom_property("KDA.Candidate")
                    expect(candidate and candidate != original and staged.is_custom_property_protected("KDA.Candidate"),
                           "protected candidate on disk before submission")
                    candidates.append(candidate)
                    page = context.new_page()
                    page.goto(site.url + path)
                    tab = test_worker(context, extension_id).evaluate(
                        "async url => (await chrome.tabs.query({active:true})).find(tab => tab.url === url).id", page.url)
                    submitted = browser_call(context, {"op": mode, "entry_id": new_id, "operation": job,
                        "vault_id": "a" * 32, "show_login": False, "keep_timeout_page": False,
                        "handoff": "codex", "tab_id": tab})
                    observations.append(json.dumps(submitted).encode())
                    expect(submitted.get("status") == "agent_ready" and submitted.get("state") == "pending",
                           "handoff precedes confirmation")
                    page.wait_for_url(site.url + "/dashboard", timeout=15000)
                    if mode == "change":
                        # The site accepted the new password, but no local confirmation ran yet.
                        restart_broker()
                    check = manage("operation", operation=job)
                    expect(check["operation"]["state"] == "pending", "business result still unknown")
                    pending = PyKeePass(vault, password=master).find_entries(title="Generated", first=True)
                    expect((pending.password or "") == original and pending.is_custom_property_protected("KDA.Candidate")
                           and pending.get_custom_property("KDA.Candidate") == candidate == site.password,
                           "unconfirmed submission preserves the original and the exact submitted candidate")
                    commit = dict(operation=job, request_id=secrets.token_hex(16), version=check["version"])
                    manage("confirm", **commit)
                    expect(manage("confirm", **commit).get("replayed"), "idempotent confirmation")
                    saved = PyKeePass(vault, password=master).find_entries(title="Generated", first=True)
                    expect(site.posts.count(path) == posts + 1, "replaying confirmation never resubmits the form")
                    expect(saved.password == candidate and "KDA.Candidate" not in saved.custom_properties,
                           "confirmation promoted the candidate")
                    if mode == "change":
                        expect(len(saved.history) == 1 and saved.history[0].password == original
                               and "KDA.Candidate" not in saved.history[0].custom_properties
                               and saved.is_custom_property_protected("KDA.Previous")
                               and saved.get_custom_property("KDA.Previous") == original,
                               "one history item and one protected recovery value after repeated confirmation")
                expect(browser_call(context, {"op": "finish"}) == {"ok": True, "status": "closed"}, "native broker finish")
                expect(process.wait(timeout=5) == 0, "native broker shutdown")
            finally:
                Path("logs").mkdir(exist_ok=True)
                context.tracing.stop(path="logs/native-trace.zip")
                context.close()
        output, diagnostics = process.communicate(timeout=5)
        visible = b"".join(observations) + output + diagnostics
        for secret in [master, *candidates, *(secret for site in sites for secret in (site.username, site.password, site.seed))]:
            expect(secret.encode() not in visible, "credential escaped native broker")
        print("Verified native Chrome pairing, metadata, native and JavaScript forms, TOTP, extension reload, runtime replacement, Codex and SPA handoff, refreshed authorization and generated registration plus password change.")
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()
        for site in sites:
            site.server.shutdown()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kdbx-native-smoke-") as temporary:
        exercise(args.child.resolve(strict=True), Path(temporary).resolve())


if __name__ == "__main__":
    main()
