import { sites } from "./sites.js";
import { guard } from "./chrome-guard.mjs";
import { interact } from "./keepassxc-form.mjs";
import { inspectLoginResult, inspectPublicLogin, inspectSiteFailure, runWithoutHandoff, sameConfig } from "./chrome-login.mjs";

const HOST = "com.kdbx_ai.handoff";
const RECOVERY_ALARM = "recover-private-login";
const gate = guard(chrome, undefined, clearTab);
const formErrors = ["username", "password", "credentials", "otp"]
  .flatMap(field => [`${field}_form_not_ready`, `${field}_submit_failed`]);
const errors = new Set([
  "agent_extension_enabled", "agent_extension_disconnected", "agent_restore_unconfirmed",
  "login_tab_not_closed", "login_tab_unavailable", "login_window_focus_failed", "login_inspection_pending", ...formErrors,
  "private_bridge_disconnected", "site_config_mismatch",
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

const mainFrameRequests = { types: ["main_frame"], urls: ["<all_urls>"] };
// A new document can still be a replayable POST response.
chrome.webRequest.onBeforeRequest.addListener(({ tabId, requestId }) => {
  if (tabId === privateTab) {
    navigationRequest = requestId;
    completedGet = undefined;
  }
}, mainFrameRequests);
chrome.webRequest.onCompleted.addListener(({ tabId, requestId, url, method, statusCode }) => {
  if (tabId === privateTab && requestId === navigationRequest && method === "GET" && statusCode >= 200 && statusCode < 400) {
    completedGet = url;
  }
}, mainFrameRequests);

async function waitUntil(check, failure) {
  const deadline = Date.now() + 12000;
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

async function stepResult(run, code) {
  try {
    return await run();
  } catch (error) {
    if (errors.has(error?.message)) throw error;
    throw Error(code);
  }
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
  if (new URL(tab.url).origin !== new URL(site.success_url).origin) return { error: "login_handoff_origin_unverified" };
  const [page] = await chrome.scripting.executeScript({
    target: { tabId, frameIds: [0] },
    func: (rules, expectedUrl, secret) => {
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
      if (visible(defaults.password) || rules.steps.some(step => step.url === location.href
          && Object.entries(step.fields).some(([field, selector]) => visible(selector || defaults[field])))) return "signin_field";
      if (secret && [location.href, encodeURIComponent(location.href), document.title,
        document.documentElement.outerHTML, document.body.textContent, JSON.stringify(history.state),
        JSON.stringify(localStorage), JSON.stringify(sessionStorage),
        ...Array.from(document.querySelectorAll("input, textarea"), input => input.value),
      ].some(value => value?.includes(secret) || value?.includes(encodeURIComponent(secret)))) return "password_retained";
      const signedIn = location.href === rules.success_url && visible(rules.success_selector) && !visible(defaults.otp);
      return signedIn ? "signed_in" : "agent_ready";
    },
    args: [site, tab.url, password || ""],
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

async function resultFailure(tabId, site) {
  const tab = await chrome.tabs.get(tabId);
  const origin = new URL(site.success_url).origin;
  if (tab.status !== "complete" || !tab.url) return "login_result_unavailable";
  if (new URL(tab.url).origin !== origin) return "login_result_unexpected_page";
  return runInPage(tabId, (expectedOrigin, steps, dashboard) => {
    if (location.origin !== expectedOrigin) return "login_result_unexpected_page";
    const visible = query => Array.from(document.querySelectorAll(query))
      .some(input => input.getClientRects().length);
    if (visible('input[autocomplete~="one-time-code"]')) return "login_result_otp_required";
    const standardFields = {
      otp: 'input[autocomplete~="one-time-code"]',
      password: 'input[type="password"]',
      username: 'input[autocomplete~="username"], input[type="email"], input[name="identifier"]',
    };
    for (const field of ["otp", "password", "username"]) {
      if (!steps.some(step => step.url === location.href && Object.hasOwn(step.fields, field)
          && visible(step.fields[field] || standardFields[field]))) {
        continue;
      }
      if (field === "otp") return "login_result_otp_required";
      return `login_result_returned_to_${field}`;
    }
    return location.href === dashboard ? "login_result_marker_missing" : "login_result_unexpected_page";
  }, origin, site.steps, site.success_url);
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
    const outcome = await resultFailure(tabId, site).catch(() => null);
    const phaseFailure = outcome === "login_result_returned_to_username" || outcome === "login_result_returned_to_password";
    const failure = Error(phaseFailure ? outcome : handoff?.error || "login_handoff_unverified");
    failure.siteReason = await runInPage(tabId, inspectSiteFailure, site).catch(() => "unknown");
    failure.verificationTimedOut = true;
    throw failure;
  }
}

async function waitForLogin(tabId, site, assertPrivate) {
  let status;
  try {
    await waitUntil(async () => {
      await assertPrivate();
      const tab = await chrome.tabs.get(tabId);
      if (!tab.url || tab.status !== "complete" || new URL(tab.url).origin !== new URL(site.success_url).origin) return false;
      status = await runInPage(tabId, inspectLoginResult, site);
      return status;
    }, "login_result_timeout");
    return status;
  } catch (error) {
    if (error.message !== "login_result_timeout") throw error;
    const failure = Error(await resultFailure(tabId, site).catch(() => null) || "login_result_unavailable");
    failure.siteReason = await runInPage(tabId, inspectSiteFailure, site).catch(() => "unknown");
    failure.verificationTimedOut = true;
    throw failure;
  }
}

async function resumeHandoff(tabId, siteId, documents, assertDisabled) {
  const site = Object.hasOwn(sites, siteId) ? sites[siteId] : null;
  if (!site || tabId !== privateTab || !privatePassword) return null;
  return (await sealHandoff(tabId, site, documents, privatePassword, assertDisabled)).status;
}

async function runLogin(connection, begin, requestFields) {
  if (!["none", "codex"].includes(begin.handoff)) throw Error("invalid_handoff_mode");
  const site = Object.hasOwn(sites, begin.site) ? sites[begin.site] : null;
  if (!site || !sameConfig(site, begin.config)) throw Error("site_config_mismatch");
  const handoff = begin.handoff === "codex";
  if (!handoff && !await gate.recover()) throw Error("login_inspection_pending");
  const run = handoff ? gate.run : (...args) => runWithoutHandoff(chrome, ...args);
  const documents = [];
  const tab = await run(
    (id, reused) => {
      job.tabId = id;
      privateTab = handoff ? id : undefined;
      navigationRequest = completedGet = privatePassword = undefined;
      if (reused) return;
      return stepResult(() => chrome.tabs.update(id, { url: site.steps[0].url }), "chrome_login_navigation_failed");
    },
    async (id, assertPrivate, notePasswordDocument) => {
      for (const [index, configuredStep] of site.steps.entries()) {
        const step = { ...configuredStep, mode: site.mode };
        const field = Object.hasOwn(step.fields, "username") && Object.hasOwn(step.fields, "password")
          ? "credentials" : Object.keys(step.fields)[0];
        const formFailure = `${field}_form_not_ready`;
        const submitFailure = `${field}_submit_failed`;
        let documentId;
        await stepResult(() => waitUntil(async () => {
          await assertPrivate();
          const current = await chrome.tabs.get(id);
          if (current.url !== step.url || current.status !== "complete") return false;
          if (index === 0) {
            const [publicPage] = await chrome.scripting.executeScript({
              target: { tabId: id, frameIds: [0] }, func: inspectPublicLogin, args: [step],
            });
            if (publicPage?.result === "captcha_required" && publicPage.documentId) {
              documentId = publicPage.documentId;
              return true;
            }
          }
          const [probe] = await chrome.scripting.executeScript({
            target: { tabId: id, frameIds: [0] }, func: interact, args: [step],
          });
          if (probe?.result !== true || !probe.documentId) return false;
          documentId = probe.documentId;
          return true;
        }, formFailure), formFailure);
        if (index === 0) {
          await assertPrivate();
          const [verification] = await chrome.scripting.executeScript({
            target: { tabId: id, documentIds: [documentId] }, func: inspectPublicLogin, args: [step],
          });
          if (verification?.result === "captcha_required") {
            const current = await chrome.tabs.get(id);
            if (current.url !== step.url || current.status !== "complete") throw Error("login_handoff_unverified");
            return "verification_required";
          }
        }
        const values = await requestFields(index);
        if (values.password && handoff) {
          privatePassword = values.password;
          await notePasswordDocument(documentId);
          documents.push(documentId);
        }
        await assertPrivate();
        const [filled] = await stepResult(() => chrome.scripting.executeScript({
          target: { tabId: id, documentIds: [documentId] }, func: interact, args: [step, values],
        }), submitFailure);
        if (filled?.result !== true) {
          throw Error(submitFailure);
        }
      }
      return stepResult(() => handoff
        ? waitForHandoff(id, site, documents, privatePassword, assertPrivate)
        : waitForLogin(id, site, assertPrivate), "login_result_unavailable");
    },
    handoff
      ? { firstStep: { ...site.steps[0], mode: site.mode }, showLogin: begin.show_login === true, inspectSite: begin.keep_timeout_page === true ? begin.site : undefined }
      : { firstStep: { ...site.steps[0], mode: site.mode }, showLogin: begin.show_login === true, keepTimeoutPage: begin.keep_timeout_page === true }
  );
  privateTab = completedGet = privatePassword = undefined;
  if (port === connection) connection.postMessage({
    op: "complete", id: begin.id, status: tab.status, ...(handoff ? { tab_id: tab.id } : {}),
    ...(tab.status === "verification_required" ? { tab_id: tab.id, credentials_entered: false, reason: "captcha" } : {}),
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
  const requestFields = step => new Promise((resolve, reject) => {
    if (port !== connection) return reject(Error("private_bridge_disconnected"));
    current.pending = { step, resolve, reject };
    connection.postMessage({ op: "need_fields", id: message.id, step });
  });
  runLogin(connection, message, requestFields).catch(error => {
    if ((!error.inspectionOpen || message.handoff !== "codex") && current.tabId === privateTab) {
      privateTab = completedGet = privatePassword = undefined;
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
  connection.postMessage({ op: "ready", protocol: 7, instance,
                           version: chrome.runtime.getManifest().version });
  chrome.action.setBadgeText({ text: "" });
}

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
chrome.action.onClicked.addListener(connect);
async function recoverInspection(options = {}) {
  try {
    if (!await gate.recover({ ...options, resume: resumeHandoff })) return;
    privateTab = completedGet = privatePassword = undefined;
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
