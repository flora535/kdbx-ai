import assert from "node:assert/strict";
import { test } from "node:test";
import { guard, rebindChrome } from "../kdbx_ai/chrome-guard.mjs";

function fixture(initialEnabled = true) {
  const events = [];
  let enabled = initialEnabled;
  let state = {};
  const tabs = new Set();
  const tabOptions = [];
  let canClose = true;
  const api = {
    management: {
      async get() { return { enabled }; },
      async setEnabled(_, next) { enabled = next; events.push(next ? "enable" : "disable"); },
    },
    tabs: {
      async create(options) { tabOptions.push(options); tabs.add(17); events.push("open"); return { id: 17 }; },
      async remove(id) {
        if (!canClose || !tabs.delete(id)) throw Error("close failed");
        events.push("close");
      },
      async query() { return [...tabs].map(id => ({ id })); },
    },
    storage: { session: {
      async get() { return structuredClone(state); },
      async set(value) { state = structuredClone(value); },
      async remove() { state = {}; },
    } },
  };
  return { api, events, tabOptions, blocked() { canClose = false; }, unblock() { canClose = true; } };
}

test("Codex resumes on the original tab only after it is sealed", async () => {
  const f = fixture();
  const out = await guard(f.api).run(
    async id => { assert.equal(id, 17); f.events.push("navigate"); },
    async (id, assertDisabled, noteFilledDocument) => {
      await assertDisabled();
      await noteFilledDocument("login-page");
      f.events.push("fill and seal");
      return "agent_ready";
    },
  );
  assert.deepEqual(out, { id: 17, status: "agent_ready" });
  assert.deepEqual(f.events, ["disable", "open", "navigate", "fill and seal", "enable"]);
});

test("an empty CAPTCHA page can return before any credentials are entered", async () => {
  const f = fixture();
  const result = await guard(f.api).run(async () => {}, async () => "verification_required");
  assert.deepEqual(result, { id: 17, status: "verification_required" });
  assert.deepEqual(f.events, ["disable", "open", "enable"]);
});

test("a password document can never be returned as public CAPTCHA verification", async () => {
  const f = fixture();
  const g = guard(f.api, undefined, async () => { f.events.push("sanitize"); return true; });
  await assert.rejects(g.run(async () => {}, async (_, __, noteDocument) => {
    await noteDocument("password-document"); return "verification_required";
  }), /login_handoff_unverified/);
  assert.deepEqual(f.events, ["disable", "open", "sanitize", "close", "enable"]);
});

test("a private tab is sanitized before a failed login can restore Codex", async () => {
  const f = fixture();
  let canClear = false;
  const g = guard(f.api, undefined, async id => {
    assert.equal(id, 17);
    if (canClear) f.events.push("sanitize");
    return canClear;
  });
  await assert.rejects(g.run(async () => {}, async (_, assertDisabled, noteFilledDocument) => {
    await assertDisabled();
    await noteFilledDocument("login-page");
    throw Error("fill failure");
  }), /login_privacy_cleanup_failed/);
  assert.deepEqual(f.events, ["disable", "open"]);
  canClear = true;
  await g.recover();
  assert.deepEqual(f.events, ["disable", "open", "sanitize", "close", "enable"]);
});

test("adopting a verified page happens privately and failure still sanitizes it", async () => {
  const f = fixture();
  await f.api.tabs.create({});
  f.events.length = 0;
  const step = { url: "https://fixture.invalid/login", javascript: true, fields: { password: "#pass" } };
  f.api.tabs.query = async () => [{ id: 17, windowId: 9, url: step.url, status: "complete" }];
  f.api.scripting = { async executeScript() {
    assert.equal((await f.api.management.get()).enabled, false);
    f.events.push("private probe"); return [{ result: "empty" }];
  } };
  const g = guard(f.api, undefined, async () => { f.events.push("sanitize"); return true; });
  await assert.rejects(g.run(async (_, reused) => {
    assert.equal(reused, true); f.events.push("reuse");
  }, async (_, assertDisabled, noteDocument) => {
    await assertDisabled(); await noteDocument("existing-document"); throw Error("submit failed");
  }, { firstStep: step }), /submit failed/);
  assert.deepEqual(f.events, ["disable", "private probe", "reuse", "sanitize", "close", "enable"]);
});

test("a reused verification page survives a failure before credentials are entered", async () => {
  const f = fixture();
  const step = { url: "https://fixture.invalid/login", javascript: true, fields: { password: "#pass" } };
  f.api.tabs.query = async () => [{ id: 42, windowId: 9, url: step.url, status: "complete" }];
  f.api.scripting = { async executeScript() { return [{ result: "empty" }]; } };
  f.api.windows = { async update() { return { focused: false }; } };
  await assert.rejects(guard(f.api).run(assert.fail, assert.fail, { firstStep: step, showLogin: true }),
                       /login_window_focus_failed/);
  assert.deepEqual(f.events, ["disable", "enable"]);
});

test("restore waits until failed login's tab can be closed", async () => {
  const f = fixture();
  await assert.rejects(guard(f.api).run(async () => {}, async () => { f.blocked(); throw Error("fill failure"); }),
                       /login_tab_not_closed/);
  assert.deepEqual(f.events, ["disable", "open"]);
  f.unblock();
  await guard(f.api).recover();
  assert.deepEqual(f.events, ["disable", "open", "close", "enable"]);
});

test("visible login focuses an existing window while Codex is disconnected", async () => {
  const f = fixture();
  f.api.windows = {
    async getLastFocused(query) {
      assert.deepEqual(query, { windowTypes: ["normal"] });
      f.events.push("get current window");
      return { id: 77, incognito: false };
    },
    async update(id, changes) {
      assert.equal(id, 77);
      assert.deepEqual(changes, { focused: true });
      f.events.push("focus");
      return { focused: true };
    },
  };
  await guard(f.api).run(
    async () => { f.events.push("navigate"); },
    async (_, assertDisabled) => { await assertDisabled(); f.events.push("fill"); return "signed_in"; },
    { showLogin: true },
  );
  assert.deepEqual(f.tabOptions, [{ url: "about:blank", active: true, windowId: 77 }]);
  assert.deepEqual(f.events, ["disable", "get current window", "open", "focus", "navigate", "fill", "enable"]);
});

test("a timed-out page stays private until its original tab can be sealed", async () => {
  const f = fixture();
  const g = guard(f.api);
  const error = Object.assign(Error("login_result_unexpected_page"), { verificationTimedOut: true });
  await assert.rejects(g.run(async () => {}, async (_, __, noteFilledDocument) => {
    await noteFilledDocument("private-page");
    throw error;
  }, { inspectSite: "example" }),
                       error);
  assert.equal(error.inspectionOpen, true);
  assert.deepEqual(f.events, ["disable", "open"]);
  assert.equal(await g.prepareReload(), false);
  assert.equal(await g.recover({ changedTabId: 18, resume: () => assert.fail() }), false);
  assert.equal(await g.recover({ closedTabId: 17, resume: () => assert.fail() }), false);
  assert.equal(await g.recover({ resume: () => null }), false);
  assert.equal(await g.recover({
    changedTabId: 17,
    resume: async (id, site, documents, assertDisabled) => {
      assert.equal(id, 17);
      assert.equal(site, "example");
      assert.deepEqual(documents, ["private-page"]);
      await assertDisabled();
      f.events.push("seal original tab");
      return "agent_ready";
    },
  }), true);
  assert.deepEqual(f.events, ["disable", "open", "seal original tab", "enable"]);
  await g.prepareReload();
});

test("maintenance does not enable an extension without an owned recovery record", async () => {
  const f = fixture(false);
  await guard(f.api).prepareReload();
  assert.deepEqual(f.events, []);
});

test("there is no implicit re-enable when the user had the extension off", async () => {
  const f = fixture(false);
  await assert.rejects(guard(f.api).run(), /agent_extension_disconnected/);
  assert.deepEqual(f.events, []);
});

test("same task binds the new connection and exact tab, ignoring an older matching URL", async () => {
  const url = "http://127.0.0.1:1111/dashboard";
  let calls = 0;
  const cua = {
    async getState() {
      const list = [{ id: "existing", family: "chrome", type: "extension", tabs: [{ id: "99", url }] }];
      if (++calls > 1) list.push({ id: "new", family: "chrome", type: "extension", tabs: [{ id: "21", url }] });
      return { browsers: list };
    },
    async getTab(id, options) { return [id, options.browser]; },
  };
  assert.deepEqual(await rebindChrome(cua, 21, url), ["21", "new"]);
  assert.deepEqual(await rebindChrome(cua, 21), ["21", "new"]);
});
