import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";
import { CODEX_EXTENSION, openLoginTab, runWithoutHandoff, inspectLoginResult, inspectPublicLogin, inspectSiteFailure, sameConfig } from "../kdbx_ai/chrome-login.mjs";
import { guard } from "../kdbx_ai/chrome-guard.mjs";

test("site comparison ignores object key order and preserves values and step order", () => {
  const left = { steps: [{ fields: { username: "#user", password: "#pass" }, url: "/login" }], protocol: 6 };
  const right = { protocol: 6, steps: [{ url: "/login", fields: { password: "#pass", username: "#user" } }] };
  assert.equal(sameConfig(left, right), true);
  assert.equal(sameConfig(left, { ...right, extra: true }), false);
  assert.equal(sameConfig(left, { ...right, protocol: "6" }), false);
  assert.equal(sameConfig({ steps: [1, 2] }, { steps: [2, 1] }), false);
  assert.equal(sameConfig({ selector: null }, {}), false);
});

function fixture(extensions = []) {
  const events = [];
  const api = {
    management: {
      async getAll() { return extensions; },
      async get() { assert.fail("standalone login must not require a Codex extension"); },
      async setEnabled() { assert.fail("standalone login must not change extension state"); },
    },
    tabs: {
      async create(options) { events.push("open"); assert.equal(options.url, "about:blank"); return { id: 17 }; },
      async remove(id) { assert.equal(id, 17); events.push("close"); },
    },
    storage: { session: { async get() { return {}; } } },
  };
  return { api, events };
}

const verifiedStep = { url: "https://fixture.invalid/sign-in?redirect=%2Fdashboard", javascript: true,
  fields: { username: "#email", password: "#password" } };

test("new private tabs are selected for loading without focusing a window", async () => {
  const f = fixture();
  let options;
  f.api.tabs.create = async value => { options = value; return { id: 17 }; };
  f.api.windows = { getLastFocused() { assert.fail("background login must not focus a window"); } };
  await openLoginTab(f.api, false);
  assert.equal(options.active, true);
});

test("public verification ignores hidden CAPTCHA tokens and never hands over a populated credential field", () => {
  const email = { type: "email", value: "", getClientRects: () => [1], matches: () => false };
  const password = { ...email, type: "password" };
  const token = { tagName: "TEXTAREA", value: "synthetic-captcha-token", getClientRects: () => [], matches: () => false };
  const document = { scripts: [], querySelector: () => ({}), querySelectorAll(selector) {
    if (selector === "#email") return [email];
    if (selector === "#password") return [password];
    if (selector === "input, textarea") return [email, password, token];
    return [{ matches: () => true }];
  } };
  const inspect = () => vm.runInNewContext(`(${inspectPublicLogin})(step)`, {
    location: { href: verifiedStep.url }, document, step: verifiedStep,
  });
  assert.equal(inspect(), "captcha_required");
  password.value = "synthetic-private-password";
  assert.equal(inspect(), "not_empty");
});

test("public verification preserves a user's different public field value", () => {
  const input = { type: "text", value: "User's own name", getClientRects: () => [1], matches: () => true };
  const email = { ...input, type: "email", value: "", matches: () => false };
  const step = { url: verifiedStep.url, fields: {}, fixed_fields: [{ selector: "#name", value: "Synthetic Company" }] };
  const inspect = () => vm.runInNewContext(`(${inspectPublicLogin})(step)`, {
    location: { href: step.url }, step,
    document: { scripts: [], querySelector: () => ({}), querySelectorAll(selector) {
      return selector === "input, textarea" ? [input, email] : [{ matches: () => true }];
    } },
  });
  assert.equal(inspect(), "not_empty");
  input.value = "";
  assert.equal(inspect(), "captcha_required");
  input.value = "Synthetic Company";
  assert.equal(inspect(), "captcha_required");
});

test("site diagnostics classify fixed reasons without returning site text", () => {
  for (const [text, expected] of [
    ["Invalid email or password", "invalid_credentials"],
    ["Password must be at least 8 characters", "form_validation_failed"],
    ["Please complete the security verification", "captcha_required"],
    ["CAPTCHA rejected", "captcha_rejected"],
    ["Email already in use", "account_exists"],
    ["Please verify your email", "email_verification_required"],
    ["untrusted message with synthetic-private-value", "unknown"],
  ]) {
    assert.equal(vm.runInNewContext(`(${inspectSiteFailure})(site)`, {
      URL, site: { success_url: "https://fixture.invalid/dashboard" },
      location: { origin: "https://fixture.invalid" },
      document: { querySelectorAll(selector) { return selector === '[aria-invalid="true"]' ? []
        : [{ textContent: text, getClientRects: () => [1] }]; } },
    }), expected);
  }
});

test("an existing verified login document is reused without creating a new tab", async () => {
  const f = fixture();
  f.api.tabs.query = async query => {
    assert.deepEqual(query, { url: "https://fixture.invalid/*" });
    return [{ id: 42, windowId: 9, url: verifiedStep.url, status: "complete" }];
  };
  f.api.tabs.create = async () => assert.fail("must preserve the verified document");
  f.api.scripting = { async executeScript({ target, func, args }) {
    assert.deepEqual(target, { tabId: 42, frameIds: [0] });
    assert.deepEqual(args, [verifiedStep]);
    class Input { type = "text"; value = ""; getClientRects() { return [1]; } matches() { return false; } }
    return [{ result: vm.runInNewContext(`(${func})(step)`, {
      location: { href: verifiedStep.url }, step: args[0],
      document: { scripts: [], querySelector() { return null; }, querySelectorAll() { return [new Input()]; } },
    }) }];
  } };
  assert.deepEqual(await openLoginTab(f.api, false, verifiedStep),
    { id: 42, windowId: 9, reused: true });
});

test("a native POST form resumes on its existing verified document too", async () => {
  const f = fixture();
  const step = { ...verifiedStep, javascript: false };
  f.api.tabs.query = async () => [{ id: 42, url: step.url, status: "complete" }];
  f.api.scripting = { async executeScript() { return [{ result: "empty" }]; } };
  assert.equal((await openLoginTab(f.api, false, step)).id, 42);
  assert.deepEqual(f.events, []);
});

test("reuse refuses ambiguous tabs and preserves forms containing user input", async () => {
  const tab = { id: 42, windowId: 9, url: verifiedStep.url, status: "complete" };
  for (const tabs of [[tab, { ...tab, id: 43 }], [tab]]) {
    const f = fixture();
    f.api.tabs.query = async () => tabs;
    f.api.scripting = { async executeScript({ func, args }) {
      class Input { type = "text"; value = "user-provided-input"; }
      return [{ result: vm.runInNewContext(`(${func})(step)`, {
        location: { href: verifiedStep.url }, step: args[0], HTMLInputElement: Input,
        document: { querySelectorAll() { return [new Input()]; } },
      }) }];
    } };
    await assert.rejects(openLoginTab(f.api, false, verifiedStep), /login_tab_unavailable/);
    assert.deepEqual(f.events, []);
  }
});

test("reuse requires exact URL and does not touch an incognito or different login page", async () => {
  const f = fixture();
  f.api.tabs.query = async () => [
    { id: 42, url: verifiedStep.url, incognito: true },
    { id: 43, url: verifiedStep.url + "&other=1" },
  ];
  f.api.scripting = { async executeScript() { assert.fail("must not inspect another page"); } };
  assert.equal((await openLoginTab(f.api, false, verifiedStep)).id, 17);
  assert.deepEqual(f.events, ["open"]);
});

test("standalone login forwards document reuse without re-navigation", async () => {
  const f = fixture();
  f.api.tabs.query = async () => [{ id: 17, windowId: 9, url: verifiedStep.url, status: "complete" }];
  f.api.scripting = { async executeScript() { return [{ result: "empty" }]; } };
  const result = await runWithoutHandoff(f.api, async (id, reused) => {
    assert.equal(id, 17); assert.equal(reused, true); f.events.push("reuse");
  }, async () => "signed_in", { firstStep: verifiedStep });
  assert.deepEqual(result, { id: 17, status: "signed_in" });
  assert.deepEqual(f.events, ["reuse"]);
});

test("login runs with Codex absent or already disabled, without handoff machinery", async () => {
  for (const extensions of [[], [{ id: CODEX_EXTENSION, enabled: false }]]) {
    const f = fixture(extensions);
    const result = await runWithoutHandoff(f.api,
      async () => f.events.push("navigate"),
      async (_, assertPrivate) => { await assertPrivate(); f.events.push("submit"); return "signed_in"; });
    assert.deepEqual(result, { id: 17, status: "signed_in" });
    assert.deepEqual(f.events, ["open", "navigate", "submit"]);
    assert.equal(await guard(f.api).prepareReload(), true);
  }
});

test("known enabled observer and failed enumeration cannot be mistaken for no observer", async () => {
  const f = fixture([{ id: CODEX_EXTENSION, enabled: true }]);
  await assert.rejects(runWithoutHandoff(f.api, assert.fail, assert.fail), /agent_extension_enabled/);
  assert.deepEqual(f.events, []);
  f.api.management.getAll = async () => { throw Error("lookup failed"); };
  await assert.rejects(runWithoutHandoff(f.api, assert.fail, assert.fail), /agent_extension_unavailable/);
  assert.deepEqual(f.events, []);
  f.api.management.getAll = async () => [{ id: CODEX_EXTENSION }];
  await assert.rejects(runWithoutHandoff(f.api, assert.fail, assert.fail), /agent_extension_enabled/);
  f.api.management.getAll = async () => null;
  await assert.rejects(runWithoutHandoff(f.api, assert.fail, assert.fail), /agent_extension_unavailable/);
  assert.deepEqual(f.events, []);
});

test("execution failure closes the tab; explicit timeout retention never restores an observer", async () => {
  const f = fixture();
  await assert.rejects(runWithoutHandoff(f.api, async () => {}, async () => { throw Error("submit failed"); }), /submit failed/);
  assert.deepEqual(f.events, ["open", "close"]);
  f.events.length = 0;
  const timeout = Object.assign(Error("login_result_unavailable"), { verificationTimedOut: true });
  await assert.rejects(runWithoutHandoff(f.api, async () => {}, async () => { throw timeout; }, { keepTimeoutPage: true }), timeout);
  assert.equal(timeout.inspectionOpen, true);
  assert.deepEqual(f.events, ["open"]);
});

test("an observer enabled during login stops execution and closes the tab", async () => {
  const extensions = [];
  const f = fixture(extensions);
  await assert.rejects(runWithoutHandoff(f.api, async () => {}, async (_, check) => {
    extensions.push({ id: CODEX_EXTENSION, enabled: true });
    await check();
    assert.fail("must stop before filling");
  }), /agent_extension_enabled/);
  assert.deepEqual(f.events, ["open", "close"]);
});

test("focus failure is cleaned up even without a Codex handoff", async () => {
  const f = fixture();
  f.api.windows = { async getLastFocused() { return { id: 4 }; }, async update() { return { focused: false }; } };
  await assert.rejects(runWithoutHandoff(f.api, assert.fail, assert.fail, { showLogin: true }), /login_window_focus_failed/);
  assert.deepEqual(f.events, ["open", "close"]);
});

test("login result classification accepts same-document success but never equates verification with login", () => {
  const site = { steps: [{ url: "https://fixture.invalid/login", fields: { password: "#password" } }],
    success_url: "https://fixture.invalid/dashboard", success_selector: "#signed-in" };
  const visible = new Set();
  const context = vm.createContext({
    URL, location: new URL(site.success_url),
    document: { readyState: "complete", body: { innerText: "Fixture content" },
      querySelectorAll(selector) { return visible.has(selector) ? [{ getClientRects() { return [1]; } }] : []; } },
    site,
  });
  const inspect = () => vm.runInContext(`(${inspectLoginResult.toString()})(site)`, context);
  visible.add("#signed-in");
  assert.equal(inspect(), "signed_in");
  context.location = new URL("https://fixture.invalid/email-check");
  assert.equal(inspect(), "user_action_required");
  visible.add('input[type="password"]');
  assert.equal(inspect(), null);
  visible.clear();
  context.location = new URL("https://different.invalid/dashboard");
  assert.equal(inspect(), null);
});
