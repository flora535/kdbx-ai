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

from pykeepass import create_database
from playwright.sync_api import sync_playwright

from kdbx_ai.broker import call
from kdbx_ai.chrome_info import CODEX_EXTENSION
from kdbx_ai import __version__
from kdbx_ai.protocol import Failure, sockets
from kdbx_ai.setup_chrome import HOST, prepare, register
from smoke import SiteFixture, expect, test_worker


def browser_call(context, request):
    if request.get("op") in ("login", "register"):
        request.setdefault("vault_id", "a" * 32)
    # Socket reads must not block Playwright's dispatcher while Chrome navigates.
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(call, request)
        while not pending.done():
            context.pages[0].wait_for_timeout(50)
        result = pending.result()
        if request.get("op") in ("login", "register"):
            if result.get("ok") or "vault_id" in result:
                expect(result.pop("vault_id") == request["vault_id"], "login remains bound to selected vault")
                expect(result.pop("entry_id") == request["entry_id"], "login remains bound to selected entry")
        return result


def start_broker(child, vault, config, key, extension_id, master):
    descriptor, writer = os.pipe()
    try:
        os.write(writer, master.encode())
        return subprocess.Popen([str(child), str(vault), str(config), str(key), extension_id],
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
    configuration = {site.key: site.config(database) for site in sites}
    configuration[sites[2].key]["steps"][0]["javascript"] = True
    configuration[sites[2].key]["mode"] = "register"
    configuration[sites[2].key]["steps"][0]["fixed_fields"] = [{"selector": "#name", "value": "Synthetic Company"}]
    ids = {site.key: database.find_entries(title=site.key, first=True).uuid.hex for site in sites}
    configuration[sites[0].key]["entry_ids"] = [{"vault_id": "a" * 32, "entry_id": ids[sites[0].key]}]
    configuration[sites[2].key]["entry_ids"] = [{"vault_id": "a" * 32, "entry_id": ids[sites[2].key]}]
    database.save()
    before = vault.read_bytes()
    config = work / "sites.json"
    config.write_text(json.dumps(configuration))
    extension = work / "extension"
    prepare(config, extension)
    # Test-only diagnostics contain synthetic page metadata, never field values.
    script = extension / json.loads((extension / "manifest.json").read_text())["background"]["service_worker"]
    script.write_text(script.read_text().replace(
        'if (current.url !== step.url || current.status !== "complete") return false;',
        'globalThis.__syntheticProbe={url:current.url,pendingUrl:current.pendingUrl,status:current.status,discarded:current.discarded,frozen:current.frozen,autoDiscardable:current.autoDiscardable,expected:step.url}; if (current.url !== step.url || current.status !== "complete") return false;').replace(
        'if (probe?.result !== true || !probe.documentId) return false;',
        'globalThis.__syntheticProbe.probe=probe; if (probe?.result !== true || !probe.documentId) { console.warn("synthetic probe", JSON.stringify(probe)); return false; }').replace(
        'if (errors.has(error?.message)) throw error;',
        'globalThis.__syntheticError={name:error?.name,message:error?.message}; if (errors.has(error?.message)) throw error;'))
    form = next(extension.glob("keepassxc-form-*.mjs"))
    form.write_text(form.read_text().replace(
        'if (matches.length !== 1) return false;',
        '''if (matches.length !== 1) {
          console.warn("synthetic form", JSON.stringify({url:location.href, step,
            forms:Array.from(document.forms).map(form=>({action:form.action, method:form.method,
              fields:Array.from(form.elements).map(field=>({name:field.name,type:field.type,
                rects:field.getClientRects().length,visibility:getComputedStyle(field).visibility}))}))}));
          return false;
        }'''))
    extension_id = hashlib.sha256(os.fsencode(extension)).hexdigest()[:32].translate(
        str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
    profile = work / "chrome-profile"
    launcher = work / "native-host"
    register(extension_id, launcher, profile, child=child, extension_dir=extension)
    key = launcher.with_suffix(".key")
    process = start_broker(child, vault, config, key, extension_id, master)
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
                for site in sites:
                    metadata = browser_call(context, {"op": "entries", "query": site.key + " Work", "offset": 0})
                    observations.append(json.dumps(metadata).encode())
                    expect(len(metadata["entries"]) == 1, "native metadata query")
                    with context.expect_page(timeout=15000) as opened:
                        result = browser_call(context, {"op": "register" if site.registration else "login",
                                                       "site": site.key, "entry_id": ids[site.key]})
                        if not result.get("ok"):
                            for worker in context.service_workers:
                                print("Synthetic extension diagnostic:", worker.evaluate(
                                    "({probe:globalThis.__syntheticProbe,error:globalThis.__syntheticError})"), flush=True)
                        expect(result == {"ok": True, "status": "signed_in", "url": site.url + "/dashboard"},
                               "native login: " + str(result.get("error", "unexpected result")))
                    expect(site.sign_ins == 1, "one login POST sequence")
                    observations.append(json.dumps(result).encode())
                    page = opened.value
                    page.wait_for_url(site.url + "/dashboard", timeout=15000)
                    output = Path("logs")
                    output.mkdir(exist_ok=True)
                    page.screenshot(path=str(output / f"native-{site.key}-signed-in.png"))
                reloaded = browser_call(context, {"op": "reload-extension", "expect_version": __version__})
                expect(reloaded.get("ok") is True and reloaded.get("version") == __version__,
                       "native extension reload: " + str(reloaded.get("error", "unexpected result")))
                observations.append(json.dumps(reloaded).encode())
                result = browser_call(context, {"op": "login", "site": sites[0].key, "entry_id": ids[sites[0].key]})
                if not result.get("ok"):
                    worker = test_worker(context, extension_id)
                    print("Synthetic reload diagnostic:", worker.evaluate(
                        "({probe:globalThis.__syntheticProbe,error:globalThis.__syntheticError})"), flush=True)
                expect(result.get("status") == "signed_in" and sites[0].sign_ins == 2,
                       "native login after extension reload: "
                       + str(result.get("error", result.get("status")))
                       + f"; synthetic sign-ins={sites[0].sign_ins}")
                expect(vault.read_bytes() == before, "login leaves the vault unchanged")
                changed = database.find_entries(title=sites[1].key, first=True)
                changed.url = sites[0].url + "/login"
                changed.password = secrets.token_urlsafe(32)
                database.save()
                before = vault.read_bytes()
                posts = len(sites[1].posts)
                denied = browser_call(context, {"op": "login", "site": sites[1].key, "entry_id": ids[sites[1].key]})
                expect(denied == {"ok": False, "error": "entry_not_authorized"}, "authorization follows the refreshed credential snapshot")
                expect(len(sites[1].posts) == posts, "changed credentials were never submitted")
                denied = browser_call(context, {"op": "login", "site": sites[1].key, "entry_id": ids[sites[0].key]})
                expect(denied == {"ok": False, "error": "entry_not_authorized"}, "cross-site account denied")
                for operation in ("create", "create-entry", "write_url", "write-url", "totp", "export", "connector_config"):
                    result = browser_call(context, {"op": operation})
                    expect(result.get("ok") is False, "Agent cannot request secrets or writes")
                    observations.append(json.dumps(result).encode())
                next_child = work / "updated-native-broker"
                shutil.copyfile(child, next_child)
                next_child.chmod(0o755)
                register(extension_id, launcher, profile, child=next_child, extension_dir=extension)
                expect(browser_call(context, {"op": "finish"}).get("status") == "closed", "stop the previous native runtime")
                expect(process.wait(timeout=5) == 0, "previous native runtime shutdown")
                observations.extend(process.communicate(timeout=5))
                process = start_broker(next_child, vault, config, key, extension_id, master)
                expect(bool(select.select([process.stdout], [], [], 20)[0]), "updated native runtime startup")
                expect(process.stdout.readline() == b"KDBX task ready.\n", "updated native runtime unlock")
                result = browser_call(context, {"op": "login", "site": sites[0].key, "entry_id": ids[sites[0].key]})
                if not result.get("ok"):
                    print("Synthetic runtime diagnostic:", test_worker(context, extension_id).evaluate(
                        "({probe:globalThis.__syntheticProbe,error:globalThis.__syntheticError})"), flush=True)
                expect(result.get("status") == "signed_in" and sites[0].sign_ins == 3,
                       "Chrome reconnects to the updated native executable: " + str(result.get("error", "unexpected result")))
                observations.append(json.dumps(result).encode())
                observer = work / "observer"
                shutil.copytree(Path(__file__).parent / "fixtures/codex-observer", observer)
                expect(cdp.send("Extensions.loadUnpacked", {"path": str(observer)})["id"] == CODEX_EXTENSION,
                       "isolated observer fixture ID")
                posts = len(sites[0].posts)
                denied = browser_call(context, {"op": "login", "site": sites[0].key, "entry_id": ids[sites[0].key]})
                expect(denied == {"ok": False, "error": "agent_extension_enabled"}, "known observer blocks default login")
                expect(len(sites[0].posts) == posts, "observer refusal precedes submission")
                with context.expect_page(timeout=15000) as handed:
                    result = browser_call(context, {"op": "login", "site": sites[0].key,
                                   "entry_id": ids[sites[0].key], "handoff": "codex"})
                    expect(result.get("status") == "signed_in" and isinstance(result.get("tab_id"), int),
                           "native Codex handoff: " + str(result.get("error", "unexpected result")))
                handed.value.wait_for_url(sites[0].url + "/dashboard", timeout=15000)
                worker = test_worker(context, extension_id)
                expect(worker.evaluate("async id => (await chrome.management.get(id)).enabled", CODEX_EXTENSION),
                       "observer restored after sealed handoff")
                observations.append(json.dumps(result).encode())
                javascript_handoff = context.new_page()
                login_url = configuration[sites[2].key]["steps"][0]["url"]
                javascript_handoff.goto(login_url)
                existing_id = test_worker(context, extension_id).evaluate(
                    "async url => (await chrome.tabs.query({})).find(tab => tab.url === url).id", login_url)
                navigations = []
                javascript_handoff.on("framenavigated", lambda frame: navigations.append(frame.url)
                                      if frame == javascript_handoff.main_frame else None)
                result = browser_call(context, {"op": "register", "site": sites[2].key,
                               "entry_id": ids[sites[2].key], "handoff": "codex"})
                expect(result.get("status") == "signed_in" and result.get("tab_id") == existing_id,
                       "JavaScript form preserves existing document and sealed SPA handoff: "
                       + str(result.get("error", "unexpected result")))
                javascript_handoff.wait_for_url(sites[2].url + "/dashboard", timeout=15000)
                expect(login_url not in navigations, "existing verification document was not reloaded")
                expect(test_worker(context, extension_id).evaluate(
                    "async id => (await chrome.management.get(id)).enabled", CODEX_EXTENSION),
                    "observer restored after JavaScript form handoff")
                observations.append(json.dumps(result).encode())
                sites[2].failure = "captcha"
                captcha = context.new_page()
                captcha.goto(login_url)
                posts = len(sites[2].posts)
                result = browser_call(context, {"op": "register", "site": sites[2].key,
                                               "entry_id": ids[sites[2].key], "handoff": "codex"})
                expect(result.get("status") == "verification_required" and result.get("credentials_entered") is False,
                       "public CAPTCHA handoff before credentials: " + str(result.get("error", result)))
                expect(result["verification"]["captcha_click_allowed"] is True
                       and result["verification"]["max_attempts"] == 3, "CAPTCHA execution policy")
                expect(len(sites[2].posts) == posts and captcha.locator('#password').input_value() == '',
                       "CAPTCHA handoff never fills or submits credentials")
                expect(test_worker(context, extension_id).evaluate(
                    "async id => (await chrome.management.get(id)).enabled", CODEX_EXTENSION),
                    "observer restored on the empty CAPTCHA page")
                captcha.locator('button[type=submit]').evaluate("button => button.disabled = false")
                result = browser_call(context, {"op": "register", "site": sites[2].key,
                                               "entry_id": ids[sites[2].key], "handoff": "codex"})
                expect(result.get("status") == "signed_in", "registration resumes on verified page: "
                       + str(result.get("error", result)))
                captcha.wait_for_url(sites[2].url + '/dashboard', timeout=15000)
                observations.append(json.dumps(result).encode())
                sites[0].failure = "captcha_native"
                result = browser_call(context, {"op": "login", "site": sites[0].key,
                                               "entry_id": ids[sites[0].key], "handoff": "codex"})
                expect(result.get("status") == "verification_required", "native POST CAPTCHA handoff")
                native_tab = result["tab_id"]
                native_captcha = next(page for page in context.pages if page.url == configuration[sites[0].key]["steps"][0]["url"])
                native_captcha.locator('button[type=submit]').evaluate("button => button.disabled = false")
                result = browser_call(context, {"op": "login", "site": sites[0].key,
                                               "entry_id": ids[sites[0].key], "handoff": "codex"})
                expect(result.get("status") == "signed_in" and result.get("tab_id") == native_tab,
                       "native POST consumes verification on the same tab: " + str(result))
                sites[0].failure = None
                sites[2].failure = "form_validation"
                posts = len(sites[2].posts)
                result = browser_call(context, {"op": "register", "site": sites[2].key,
                                               "entry_id": ids[sites[2].key], "handoff": "codex"})
                expect(result == {"ok": False, "error": "login_handoff_signin_field",
                                  "site_reason": "form_validation_failed"}, "safe frontend failure diagnosis: " + str(result))
                expect(len(sites[2].posts) == posts, "client validation failure never makes an auth POST")
                observations.append(json.dumps(result).encode())
                expect(browser_call(context, {"op": "finish"}) == {"ok": True, "status": "closed"}, "native broker finish")
                expect(process.wait(timeout=5) == 0, "native broker shutdown")
            finally:
                Path("logs").mkdir(exist_ok=True)
                context.tracing.stop(path="logs/native-trace.zip")
                context.close()
        output, diagnostics = process.communicate(timeout=5)
        visible = b"".join(observations) + output + diagnostics
        for secret in [master, *(secret for site in sites for secret in (site.username, site.password, site.seed))]:
            expect(secret.encode() not in visible, "credential escaped native broker")
        expect(vault.read_bytes() == before, "synthetic vault unchanged")
        print("Verified native Chrome pairing, metadata, native and JavaScript forms, TOTP, extension reload, runtime replacement, Codex and SPA handoff, refreshed authorization and read-only access.")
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
