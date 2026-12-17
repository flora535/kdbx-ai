import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";
import { CODEX_EXTENSION, openLoginTab, runWithoutHandoff, inspectPublicLogin, inspectSiteFailure, matchesEntry } from "../kdbx_ai/chrome-login.mjs";

const verifiedStep = { url: "https://fixture.invalid/sign-in?redirect=%2Fdashboard", javascript: true,
  fields: { username: "#email", password: "#password" } };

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
  const step = { url: verifiedStep.url, fields: {} };
  const inspect = () => vm.runInNewContext(`(${inspectPublicLogin})(step)`, {
    location: { href: step.url }, step,
    document: { scripts: [], querySelector: () => ({}), querySelectorAll(selector) {
      return selector === "input, textarea" ? [input, email] : [{ matches: () => true }];
    } },
  });
  assert.equal(inspect(), "not_empty");
  input.value = "";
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
      URL, site: { origin: "https://fixture.invalid" },
      location: { origin: "https://fixture.invalid" },
      document: { querySelectorAll(selector) { return selector === '[aria-invalid="true"]' ? []
        : [{ textContent: text, getClientRects: () => [1] }]; } },
    }), expected);
  }
});

const firstStep = { tab_id: 17, origin: "https://fixture.invalid" };
function fixture() {
  const removed = [];
  const tab = { id: 17, windowId: 42, status: "complete", url: verifiedStep.url };
  const api = {
    tabs: { get: async id => { assert.equal(id, 17); return tab; }, remove: async id => removed.push(id) },
    management: { getAll: async () => [] },
  };
  return { tab, api, removed };
}

test("only the selected, stable, regular tab on the exact vault origin is eligible", async () => {
  const { api, tab } = fixture();
  assert.deepEqual(await openLoginTab(api, false, firstStep), { id: 17, windowId: 42, reused: true });
  for (const change of [{ incognito: true }, { discarded: true }, { pendingUrl: "https://elsewhere.invalid" },
    { status: "loading" }, { id: 18 }]) {
    api.tabs.get = async () => ({ ...tab, ...change });
    await assert.rejects(openLoginTab(api, false, firstStep), /login_tab_unavailable/);
  }
  await assert.rejects(openLoginTab(api, false, {}), /login_tab_unavailable/);
  api.tabs.get = async () => ({ ...tab, url: "https://other.invalid" });
  await assert.rejects(openLoginTab(api, false, firstStep), /entry_not_authorized/);
});

test("origin comparison accounts for ports, scheme, loopback and lookalikes", () => {
  for (const url of ["http://fixture.invalid", "https://fixture.invalid:444", "https://fixture.invalid.other",
    "https://sub.fixture.invalid", "not a URL"])
    assert.equal(matchesEntry(url, firstStep.origin), false);
  assert.equal(matchesEntry("https://other@example.invalid", "https://example.invalid"), false);
  assert.equal(matchesEntry("http://unsafe.invalid", "http://unsafe.invalid"), false);
  assert.equal(matchesEntry("http://127.0.0.1:8888/path", "http://127.0.0.1:8888"), true);
});

test("standalone operation leaves Codex disabled and checks before and after filling", async () => {
  const { api, removed } = fixture();
  const run = fill => runWithoutHandoff(api, async () => {}, fill, { firstStep });
  for (const extensions of [[], [{ id: CODEX_EXTENSION, enabled: false }]]) {
    api.management.getAll = async () => extensions;
    assert.deepEqual(await run(async () => "submitted"), { id: 17, status: "submitted" });
  }
  const enable = () => { api.management.getAll = async () => [{ id: CODEX_EXTENSION, enabled: true }]; };
  await assert.rejects(run(async (_, check, note) => { await note(); enable(); await check(); }), /agent_extension_enabled/);
  assert.deepEqual(removed, [17]);
  await assert.rejects(run(assert.fail), /agent_extension_enabled/);
  api.management.getAll = async () => { throw Error(); };
  await assert.rejects(run(assert.fail), /agent_extension_unavailable/);
});

test("pre-fill errors preserve the tab, private failures close it except explicit inspection", async () => {
  const { api, removed } = fixture();
  const run = (fill, options = {}) => runWithoutHandoff(api, async () => {}, fill, { firstStep, ...options });
  api.windows = { update: async () => null };
  await assert.rejects(run(assert.fail, { showLogin: true }), /login_window_focus_failed/);
  await assert.rejects(run(async () => { throw Error("no form"); }), /no form/);
  const fail = async (_, check, note) => { await note(); throw Object.assign(Error("timeout"), { verificationTimedOut: true }); };
  await assert.rejects(run(fail, { keepTimeoutPage: true }), { inspectionOpen: true });
  assert.deepEqual(removed, []);
  await assert.rejects(run(fail), /timeout/);
  assert.deepEqual(removed, [17]);
});

// Drive the actual service worker through its native messaging port. All
// browser events, documents and field values stay inside this test.
async function workerFlow(t, steps, { handoff = "none", url = verifiedStep.url, captcha = false, mode = "login" } = {}) {
  const event = () => ({
    addListener(fn, filter) { this.fn = fn; this.filter = filter; },
    removeListener(fn) { if (this.fn === fn) delete this.fn; },
  });
  const listeners = { onBeforeRequest: event(), onCompleted: event() };
  let state = {}, enabled = handoff === "codex", index = 0;
  const sent = [];
  const visited = [];
  let resolve;
  const completed = new Promise(done => { resolve = done; });
  const port = {
    onMessage: event(), onDisconnect: event(),
    postMessage(message) {
      sent.push(message);
      if (message.op === "ready") {
        queueMicrotask(() => port.onMessage.fn({ op: "begin", id: "test", ...firstStep, handoff,
          mode, has_otp: true }));
      } else if (message.op === "need_fields") {
        const values = Object.fromEntries(steps[index].map(key => [key, "fixture-" + key]));
        queueMicrotask(() => port.onMessage.fn({ ...message, op: "fields", ok: true, values }));
      } else resolve(message);
    },
  };
  const chrome = {
    runtime: { onInstalled: event(), onStartup: event(), getManifest: () => ({ version: "1" }), connectNative: () => port },
    action: { onClicked: event(), setBadgeText() {} },
    contextMenus: { onClicked: event() },
    alarms: { onAlarm: event(), create() {} },
    webRequest: listeners,
    tabs: { onRemoved: event(), onUpdated: event(), onReplaced: event(),
      get: async id => ({ id, url, status: "complete" }) },
    storage: { local: { get: async () => ({}) }, session: {
      get: async () => structuredClone(state), set: async value => { state = structuredClone(value); },
      remove: async () => { state = {}; },
    } },
    management: { getAll: async () => [], get: async () => ({ enabled }), setEnabled: async (_, value) => { enabled = value; } },
    debugger: { attach: async () => {}, detach: async () => {}, sendCommand: async () => ({ currentIndex: 0, entries: [{ url }] }) },
    scripting: {
      async executeScript({ target, func, args }) {
        const documentId = "page-" + index;
        if (func.name === "inspectPublicLogin") return [{ result: captcha ? "captcha_required" : "empty" }];
        if (func.name !== "interact") return [{ documentId, result: "agent_ready" }];
        if (args[0].discover) {
          const fields = Object.fromEntries(steps[index].map((key, i) => [key, [i]]));
          return [{ documentId, result: { fields, url } }];
        }
        visited.push({ enabled, target, filter: listeners.onCompleted.filter?.tabId });
        index++;
        if (index === steps.length && handoff === "codex") {
          url = firstStep.origin + "/unknown-success-page";
          listeners.onBeforeRequest.fn({ requestId: "doc" });
          listeners.onCompleted.fn({ requestId: "doc", url, method: "GET", statusCode: 200 });
        }
        return [{ documentId, result: true }];
      },
    },
  };
  globalThis.chrome = chrome;
  t.after(() => { delete globalThis.chrome; });
  await import("../kdbx_ai/extension.js?test=" + Math.random());
  const result = await completed;
  assert.equal(listeners.onBeforeRequest.fn, undefined);
  assert.equal(listeners.onCompleted.fn, undefined);
  assert.equal(enabled, handoff === "codex");
  assert.equal(sent[0].protocol, 9);
  assert.equal(JSON.stringify(sent).includes("fixture-password"), false);
  return { result, visited, requests: sent.filter(message => message.op === "need_fields") };
}

test("split login pins each document, disables Codex throughout and seals an unknown GET destination", async t => {
  const { result, visited, requests } = await workerFlow(t, [["username"], ["password"], ["otp"]], { handoff: "codex" });
  assert.equal(result.status, "agent_ready");
  assert.deepEqual(requests.map(m => [m.kind, m.step, m.tab_id]), [["username", 0, 17], ["password", 1, 17], ["otp", 2, 17]]);
  assert.deepEqual(visited, [0, 1, 2].map(i => ({
    enabled: false, filter: 17, target: { tabId: 17, documentIds: ["page-" + i] },
  })));
});

test("one-page credentials and OTP use a single private request without navigation monitoring", async t => {
  const { result, visited, requests } = await workerFlow(t, [["username", "password", "otp"]]);
  assert.equal(result.status, "submitted");
  assert.deepEqual(requests.map(m => m.kind), ["credentials_otp"]);
  assert.equal(visited[0].filter, undefined);
});

test("a wrong origin is rejected before the worker requests any credentials", async t => {
  const { result, requests } = await workerFlow(t, [], { url: "https://unrelated.invalid", handoff: "codex" });
  assert.equal(result.error, "entry_not_authorized");
  assert.deepEqual(requests, []);
});

test("public CAPTCHA returns the selected tab before field requests", async t => {
  const { result, requests } = await workerFlow(t, [["username", "password"]], { captcha: true, handoff: "codex" });
  assert.equal(result.status, "verification_required");
  assert.equal(result.credentials_entered, false);
  assert.deepEqual(requests, []);
});

test("password change dispatches old and new roles together once under the observer guard", async t => {
  const { result, visited, requests } = await workerFlow(t, [["current", "password", "otp"]],
    { handoff: "codex", mode: "change" });
  assert.equal(result.status, "agent_ready");
  assert.deepEqual(requests.map(m => m.kind), ["change_otp"]);
  assert.equal(visited.length, 1);
  assert.equal(visited[0].enabled, false);
});
