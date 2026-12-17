import { guard } from "./chrome-guard.mjs";
import { interact } from "./keepassxc-form.mjs";
import { inspectPublicLogin, inspectSiteFailure, runWithoutHandoff, matchesEntry } from "./chrome-login.mjs";

const HOST = "com.kdbx_ai.handoff";
const RECOVERY_ALARM = "recover-private-login";
const gate = guard(chrome, undefined, clearTab);
const formErrors = ["username", "password", "credentials", "otp"]
  .flatMap(field => [`${field}_form_not_ready`, `${field}_submit_failed`]);
const errors = new Set([
  "agent_extension_enabled", "agent_extension_disconnected", "agent_restore_unconfirmed",
  "login_tab_not_closed", "login_tab_unavailable", "login_window_focus_failed", "login_inspection_pending", ...formErrors,
  "private_bridge_disconnected", "entry_not_authorized", "ambiguous_login_form",
  "credentials_unavailable",
  "chrome_login_navigation_failed", "chrome_login_failed", "login_privacy_cleanup_failed",
  "login_result_unavailable", "login_result_returned_to_username", "login_result_returned_to_password",
  "login_result_otp_required", "login_result_marker_missing", "login_result_unexpected_page", "login_handoff_unverified",
  "login_handoff_origin_unverified", "login_handoff_same_document", "login_handoff_navigation_unconfirmed",
  "login_handoff_password_retained", "login_handoff_history_unverified",
  "login_handoff_page_incomplete", "login_handoff_document_missing",
  "login_handoff_page_unrecognized", "login_handoff_after_prune_changed",
  "login_handoff_bad_url", "login_handoff_not_complete", "login_handoff_empty_body", "login_handoff_signin_field",
  "agent_extension_unavailable", "agent_extension_disable_rejected", "invalid_handoff_mode",
]);
let port;
let job;
let reload;
const instance = crypto.randomUUID();
let privateTab;
let navigationRequest;
let completedGet;
let privatePassword;
const refreshedDocuments = new Set();

// A new document can still be a replayable POST response. Subscribe only
// during a private handoff and let Chrome filter out every other tab.
function navigationStarted({ requestId }) {
  navigationRequest = requestId;
  completedGet = undefined;
}

function navigationCompleted({ requestId, url, method, statusCode }) {
  if (requestId === navigationRequest && method === "GET" && statusCode >= 200 && statusCode < 400) {
    completedGet = url;
  }
}

function watchNavigation(tabId) {
  privateTab = tabId;
  const filter = { tabId, types: ["main_frame"], urls: ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"] };
  chrome.webRequest.onBeforeRequest.addListener(navigationStarted, filter);
  chrome.webRequest.onCompleted.addListener(navigationCompleted, filter);
}

function endHandoff() {
  chrome.webRequest.onBeforeRequest.removeListener(navigationStarted);
  chrome.webRequest.onCompleted.removeListener(navigationCompleted);
  privateTab = navigationRequest = completedGet = privatePassword = undefined;
  refreshedDocuments.clear();
}

async function waitUntil(check, failure, timeout = 12000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await check()) return;
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  throw Error(failure);
}

async function runInPage(tabId, func, ...args) {
  const [reply] = await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, func, args });
  return reply?.result;
}

async function withDebugger(tabId, run) {
  const target = { tabId };
  await chrome.debugger.attach(target, "1.3");
  try {
    return await run((method, params) => chrome.debugger.sendCommand(target, method, params));
  } finally {
    await chrome.debugger.detach(target);
  }
}

async function pruneHistory(send, url) {
  await send("Page.resetNavigationHistory");
  const { currentIndex, entries } = await send("Page.getNavigationHistory");
  return currentIndex === 0 && entries.length === 1 && entries[0].url === url;
}

async function clearTab(tabId, assertDisabled) {
  await assertDisabled();
  return withDebugger(tabId, async send => {
    const url = "about:blank";
    const navigation = await send("Page.navigate", { url });
    if (!navigation.loaderId || navigation.errorText) return false;
    await waitUntil(async () => {
      const { frameTree: { frame } } = await send("Page.getFrameTree");
      return frame.loaderId === navigation.loaderId && frame.url === url;
    }, "login_privacy_cleanup_failed");
    return pruneHistory(send, url);
  }).catch(() => false);
}

async function inspectHandoff(tabId, site, privateDocuments, password) {
  const tab = await chrome.tabs.get(tabId);
  if (!tab.url || tab.status !== "complete") return { error: "login_handoff_page_incomplete" };
  if (!matchesEntry(tab.url, site.origin)) return { error: "login_handoff_origin_unverified" };
  const [page] = await chrome.scripting.executeScript({
    target: { tabId, frameIds: [0] },
    func: (expectedUrl, secrets) => {
      if (location.href !== expectedUrl) return "bad_url";
      if (document.readyState !== "complete") return "not_complete";
      if (!document.body?.innerText.trim()) return "empty_body";
      const visible = selector => Array.from(document.querySelectorAll(selector))
        .some(input => input.getClientRects().length);
      const defaults = {
        username: 'input[autocomplete~="username"], input[type="email"], input[name="identifier"]',
        password: 'input[type="password"]',
        otp: 'input[autocomplete~="one-time-code"]',
      };
      if (visible(defaults.password) || visible(defaults.otp) || visible(defaults.username)) return "signin_field";
      if (secrets.some(secret => secret && [location.href, encodeURIComponent(location.href), document.title,
        document.documentElement.outerHTML, document.body.textContent, JSON.stringify(history.state),
        JSON.stringify(localStorage), JSON.stringify(sessionStorage),
        ...Array.from(document.querySelectorAll("input, textarea"), input => input.value),
      ].some(value => value?.includes(secret) || value?.includes(encodeURIComponent(secret))))) return "password_retained";
      return "agent_ready";
    },
    args: [tab.url, password || []],
  });
  if (!page?.documentId) return { error: "login_handoff_document_missing" };
  // A click may start submission asynchronously. Never reload the still-visible
  // login form: doing so cancels submission before its navigation can begin.
  if (["bad_url", "not_complete", "empty_body", "signin_field"].includes(page.result)) {
    return { error: `login_handoff_${page.result}` };
  }
  if (privateDocuments.includes(page.documentId)) {
    return { error: "login_handoff_same_document", documentId: page.documentId };
  }
  if (tab.url.split("#")[0] !== completedGet) return { error: "login_handoff_navigation_unconfirmed" };
  if (page.result === "password_retained") return { error: "login_handoff_password_retained" };
  if (!page.result) return { error: "login_handoff_page_unrecognized" };
  return { url: tab.url, documentId: page.documentId, status: page.result };
}

async function sealHandoff(tabId, site, documents, password, assertDisabled) {
  await assertDisabled();
  const unverified = { error: "login_handoff_unverified" };
  let candidate = await inspectHandoff(tabId, site, documents, password).catch(() => unverified);
  if (candidate.error === "login_handoff_same_document" && candidate.documentId
      && !refreshedDocuments.has(candidate.documentId)) {
    // The site swapped to verification inside the document that received the
    // password. Reload the same URL once so the agent gets a clean document.
    refreshedDocuments.add(candidate.documentId);
    await withDebugger(tabId, async send => {
      await send("Page.reload", { ignoreCache: false });
    }).catch(() => {});
    await waitUntil(async () => {
      const [ready] = await chrome.scripting.executeScript({
        target: { tabId, frameIds: [0] }, func: () => document.readyState,
      }).catch(() => []);
      return ready?.result === "complete";
    }, "login_handoff_unverified").catch(() => {});
    candidate = await inspectHandoff(tabId, site, documents, password).catch(() => unverified);
  }
  if (candidate.error) return candidate;
  if (!await withDebugger(tabId, send => pruneHistory(send, candidate.url)).catch(() => false)) {
    return { error: "login_handoff_history_unverified" };
  }
  const current = await inspectHandoff(tabId, site, documents, password).catch(() => unverified);
  if (current.documentId !== candidate.documentId || current.url !== candidate.url) {
    return { error: "login_handoff_after_prune_changed" };
  }
  await assertDisabled();
  return current;
}

async function waitForHandoff(tabId, site, documents, password, assertDisabled) {
  let handoff;
  try {
    await waitUntil(async () => {
      handoff = await sealHandoff(tabId, site, documents, password, assertDisabled);
      return handoff.status;
    }, "login_result_timeout");
    return handoff.status;
  } catch (error) {
    if (error.message !== "login_result_timeout") throw error;
    await assertDisabled();
    const failure = Error(handoff?.error || "login_handoff_unverified");
    failure.siteReason = await runInPage(tabId, inspectSiteFailure, site).catch(() => "unknown");
    failure.verificationTimedOut = true;
    throw failure;
  }
}

async function resumeHandoff(tabId, origin, documents, assertDisabled) {
  if (tabId !== privateTab || !privatePassword) return null;
  return (await sealHandoff(tabId, { origin }, documents, privatePassword, assertDisabled)).status;
}

// Optional KeePassXC-style custom fields. Keep selectors local to the
// extension and never persist field values, query strings or fragments.
async function fieldKey(url) {
  const { origin, pathname } = new URL(url);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(origin + pathname));
  return "fields:" + btoa(String.fromCharCode(...new Uint8Array(digest)));
}

async function customFields(url) {
  const key = await fieldKey(url);
  return (await chrome.storage.local.get(key))[key] || {};
}

const roles = { username: "Username", password: "Password", current: "Current password",
  newPassword: "New password", confirm: "Confirm password", submit: "Submit button", otp: "One-time code", reset: "Reset custom fields" };
chrome.runtime.onInstalled.addListener(() => {
  for (const [id, title] of Object.entries(roles)) {
    chrome.contextMenus.create({ id, title, contexts: id === "submit" || id === "reset" ? ["all"] : ["editable"] });
  }
});

chrome.contextMenus.onClicked.addListener(async ({ menuItemId: role, frameId }, tab) => {
  if (job || reload || privateTab != null || frameId || !tab?.url || !Object.hasOwn(roles, role)
      || (await chrome.storage.session.get("pendingPrivateLogin")).pendingPrivateLogin) return;
  const key = await fieldKey(tab.url);
  if (role === "reset") return chrome.storage.local.remove(key);
  const selector = await runInPage(tab.id, (url, role) => {
    const input = document.activeElement;
    if (location.href !== url || !input?.form) return null;
    if (role === "submit") {
      if (input.type !== "submit") return null;
    } else if (!(input instanceof HTMLInputElement)
        || ["password", "current", "newPassword", "confirm"].includes(role) !== (input.type === "password")) return null;
    const selector = input.id ? "#" + CSS.escape(input.id)
      : input.name ? input.localName + "[name=" + CSS.escape(input.name) + "]" : null;
    if (selector && document.querySelectorAll(selector).length === 1) return selector;
    const path = [];
    for (let el = input; el && el.parentElement; el = el.parentElement) {
      path.unshift(el.localName + ":nth-child(" + (Array.from(el.parentElement.children).indexOf(el) + 1) + ")");
    }
    const exact = path.join(" > ");
    return exact && document.querySelector(exact) === input ? exact : null;
  }, tab.url, role);
  if (selector && !job) {
    const fields = await customFields(tab.url);
    await chrome.storage.local.set({ [key]: { ...fields, [role]: selector } });
  }
});

async function runLogin(connection, begin, requestFields) {
  if (!["none", "codex"].includes(begin.handoff)) throw Error("invalid_handoff_mode");
  const handoff = begin.handoff === "codex";
  if (!handoff && !await gate.recover()) throw Error("login_inspection_pending");
  const run = handoff ? gate.run : (...args) => runWithoutHandoff(chrome, ...args);
  const documents = [];
  const site = { origin: new URL(begin.origin).origin };
  const tab = await run(
    id => {
      job.tabId = id;
      if (handoff) watchNavigation(id);
    },
    async (id, assertPrivate, noteDocument) => {
      const sent = new Set();
      for (let index = 0; index < 3; index++) {
        let step, documentId, topId;
        // A second factor may appear after the password is submitted. Never
        // request it speculatively or refill a form after failed submission.
        const optionalOtp = sent.has("password");
        if (optionalOtp && (sent.has("otp") || !begin.has_otp)) break;
        try {
          await waitUntil(async () => {
            await assertPrivate();
            const current = await chrome.tabs.get(id);
            if (current.pendingUrl || current.status !== "complete") return false;
            if (!matchesEntry(current.url, site.origin)) throw Error("entry_not_authorized");
            const custom = await customFields(current.url);
            // Broadcast only the discovery request. Credentials always use one pinned documentId.
            const probes = await chrome.scripting.executeScript({
              target: { tabId: id, allFrames: true }, func: interact,
              args: [{ url: current.url, origin: site.origin, mode: begin.mode, discover: true, custom }],
            });
            topId = probes[0]?.documentId;
            const matches = probes.filter(item => item.result);
            if (matches.length > 1) throw Error("ambiguous_login_form");
            const [probe] = matches;
            if (!probe?.documentId || !probe.result) return false;
            if (probe.result.ambiguous) throw Error("ambiguous_login_form");
            const fields = Object.keys(probe.result.fields);
            if (fields.some(key => sent.has(key)) || (optionalOtp && !fields.includes("otp"))) return false;
            if (fields.includes("otp") && !begin.has_otp) throw Error("credentials_unavailable");
            step = probe.result;
            documentId = probe.documentId;
            return true;
          }, "credentials_form_not_ready", optionalOtp ? 3000 : 12000);
        } catch (error) {
          if (optionalOtp && error.message === "credentials_form_not_ready") break;
          throw error;
        }
        const target = { tabId: id, documentIds: [documentId] };
        if (index === 0) {
          const [check] = await chrome.scripting.executeScript({ target, func: inspectPublicLogin, args: [step] });
          if (check?.result === "captcha_required" && topId === documentId) return "verification_required";
          if (!check?.result || check.result === "captcha_required") throw Error("credentials_form_not_ready");
        }
        const keys = Object.keys(step.fields);
        let kind = keys.includes("password") ? (keys.includes("username") ? "credentials" : "password")
          : keys.includes("otp") ? "otp" : "username";
        if (begin.mode === "change" && kind !== "otp") {
          if (!keys.includes("current") || kind !== "password") throw Error("ambiguous_login_form");
          kind = "change";
        }
        if (kind !== "otp" && keys.includes("otp")) kind += "_otp";
        await assertPrivate();
        const values = await requestFields(index, kind);
        if (handoff && (values.password || values.otp)) {
          privatePassword = [...(privatePassword || []), values.password, values.current, values.otp].filter(Boolean);
        }
        if (topId && topId !== documentId) {
          await noteDocument(topId);
          documents.push(topId);
        }
        await noteDocument(documentId);
        documents.push(documentId);
        await assertPrivate();
        const [filled] = await chrome.scripting.executeScript({ target, func: interact, args: [step, values] });
        if (filled?.result !== true) throw Error("credentials_submit_failed");
        for (const key of keys) sent.add(key);
      }
      if (!sent.has("password")) throw Error("credentials_form_not_ready");
      if (!handoff) return "submitted";
      return waitForHandoff(id, site, documents, privatePassword, assertPrivate);
    },
    { firstStep: begin, showLogin: begin.show_login === true,
      inspectSite: begin.keep_timeout_page === true ? site.origin : undefined,
      keepTimeoutPage: begin.keep_timeout_page === true }
  );
  endHandoff();
  if (port === connection) connection.postMessage({
    op: "complete", id: begin.id, status: tab.status, tab_id: tab.id,
    ...(tab.status === "verification_required" ? { credentials_entered: false, reason: "captcha" } : {}),
  });
}

async function prepareReload(connection, id) {
  const fail = error => connection.postMessage({ op: "reload_failed", id, error });
  if (job || reload) {
    fail("task_already_active");
    return;
  }
  const reservation = { id, ready: false };
  reload = reservation;
  try {
    if (!await gate.prepareReload(resumeHandoff)) throw Error("login_inspection_pending");
    endHandoff();
    if (reload !== reservation || port !== connection) return;
    reservation.ready = true;
    connection.postMessage({ op: "reload_ready", id, instance });
  } catch (error) {
    if (reload !== reservation || port !== connection) return;
    reload = undefined;
    fail(error.message === "login_inspection_pending" ? error.message : "extension_reload_unconfirmed");
  }
}

function onMessage(connection, message) {
  if (message.op === "extension_version") {
    connection.postMessage({ op: "extension_version", id: message.id, instance, version: chrome.runtime.getManifest().version });
    return;
  }
  if (message.op === "prepare_reload") {
    prepareReload(connection, message.id).catch(() => {});
    return;
  }
  if (message.op === "commit_reload" && port === connection && reload?.ready && reload.id === message.id) {
    chrome.runtime.reload();
    return;
  }
  if (message.op === "fields" && job?.id === message.id && job.pending?.step === message.step) {
    const { resolve, reject } = job.pending;
    job.pending = null;
    if (message.ok === true) resolve(message.values);
    else reject(Error("credentials_unavailable"));
    return;
  }
  if (message.op !== "begin" || job || reload) return;
  const current = { id: message.id, pending: null };
  job = current;
  if (message.handoff === "codex") chrome.alarms.create(RECOVERY_ALARM, { periodInMinutes: 0.5 });
  const requestFields = (step, kind) => new Promise((resolve, reject) => {
    if (port !== connection) return reject(Error("private_bridge_disconnected"));
    current.pending = { step, resolve, reject };
    connection.postMessage({ op: "need_fields", id: message.id, step, kind, tab_id: message.tab_id });
  });
  runLogin(connection, message, requestFields).catch(error => {
    if ((!error.inspectionOpen || message.handoff !== "codex") && current.tabId === privateTab) {
      endHandoff();
    }
    if (port === connection) connection.postMessage({
      op: "failed", id: message.id, error: errors.has(error.message) ? error.message : "chrome_login_failed",
      inspection_open: error.inspectionOpen === true,
      ...(error.siteReason ? { site_reason: error.siteReason } : {}),
    });
  }).finally(() => { job = null; if (!port) setTimeout(connect, 1000); });
}

async function connect() {
  if (port || job) return;
  try {
    if (!await gate.recover()) return;
  } catch {
    chrome.action.setBadgeText({ text: "!" });
    return;
  }
  if (port || job) return;
  const connection = chrome.runtime.connectNative(HOST);
  port = connection;
  connection.onMessage.addListener(message => onMessage(connection, message));
  connection.onDisconnect.addListener(() => {
    const error = chrome.runtime.lastError;
    if (port === connection) {
      port = null;
      reload = undefined;
    }
    if (job?.pending) job.pending.reject(Error("private_bridge_disconnected"));
    if (error) chrome.action.setBadgeText({ text: "!" });
    setTimeout(connect, 1000);
  });
  connection.postMessage({ op: "ready", protocol: 9, instance,
                           version: chrome.runtime.getManifest().version });
  chrome.action.setBadgeText({ text: "" });
}

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
chrome.action.onClicked.addListener(connect);
async function recoverInspection(options = {}) {
  try {
    if (!await gate.recover({ ...options, resume: resumeHandoff })) return;
    endHandoff();
    await chrome.alarms.clear(RECOVERY_ALARM);
    connect();
  } catch {
    chrome.action.setBadgeText({ text: "!" });
  }
}
chrome.tabs.onRemoved.addListener(closedTabId => recoverInspection({ closedTabId }));
chrome.tabs.onUpdated.addListener((changedTabId, change) => {
  if (!job && change.status === "complete") recoverInspection({ changedTabId });
});
chrome.tabs.onReplaced.addListener((newId, oldId) => {
  gate.replaceRetainedTab(oldId, newId).catch(() => chrome.action.setBadgeText({ text: "!" }));
});
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === RECOVERY_ALARM && !job) recoverInspection();
});
connect();
