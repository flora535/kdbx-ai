import { CODEX_EXTENSION, openLoginTab, focusLoginTab } from "./chrome-login.mjs";

export { CODEX_EXTENSION } from "./chrome-login.mjs";

// Only an opaque browser tab ID and recovery state survive a worker restart.
const JOURNAL = "pendingPrivateLogin";

export function guard(api, agentId = CODEX_EXTENSION, clearTab) {
  let journalWork = Promise.resolve();

  function withJournal(work) {
    const next = journalWork.then(work);
    journalWork = next.catch(() => {});
    return next;
  }

  async function status() {
    try {
      return await api.management.get(agentId);
    } catch {
      throw Error("agent_extension_unavailable");
    }
  }

  async function assertDisabled() {
    if ((await status()).enabled) throw Error("agent_extension_enabled");
  }

  async function prepareReload(resume) {
    if (!await recover({ resume })) {
      // Sealing failed: the private page still holds a credential or never
      // produced a clean document. Sanitize the tab instead of handing it over.
      const { [JOURNAL]: pending } = await api.storage.session.get(JOURNAL);
      if (!pending) return false;
      if (pending.tabId != null) {
        if (!clearTab) return false;
        await assertDisabled();
        if (!await clearTab(pending.tabId, assertDisabled)) return false;
        await closeLoginTab(pending.tabId);
      }
      await api.storage.session.set({ [JOURNAL]: { tabId: null, restore: pending.restore } });
      if (pending.restore && !(await status()).enabled) {
        await api.management.setEnabled(agentId, true);
        if (!(await status()).enabled) throw Error("agent_restore_unconfirmed");
      }
      await api.storage.session.remove(JOURNAL);
    }
    return true;
  }

  async function closeLoginTab(tabId) {
    if (tabId == null) return;
    try {
      await api.tabs.remove(tabId);
    } catch {
      const existing = await api.tabs.query({});
      if (existing.some(tab => tab.id === tabId)) throw Error("login_tab_not_closed");
    }
  }

  function recover({ closedTabId, changedTabId, resume } = {}) {
    return withJournal(async () => {
      const { [JOURNAL]: pending } = await api.storage.session.get(JOURNAL);
      if (closedTabId !== undefined && (!pending?.inspectSite || closedTabId !== pending.tabId)) return false;
      if (changedTabId !== undefined && (!pending?.inspectSite || changedTabId !== pending.tabId)) return false;
      if (!pending) return true;
      if (pending.inspectSite) {
        if (!resume || pending.tabId === closedTabId) return false;
        await assertDisabled();
        if (!await resume(pending.tabId, pending.inspectSite, pending.documents, assertDisabled)) return false;
      } else if (pending.tabId != null && (!pending.reused || pending.documents?.length)) {
        if (pending.documents?.length) {
          await assertDisabled();
          if (!await clearTab(pending.tabId, assertDisabled)) throw Error("login_privacy_cleanup_failed");
        }
        await closeLoginTab(pending.tabId);
      }
      // Record the completed cleanup before trying to restore the connection.
      await api.storage.session.set({ [JOURNAL]: { tabId: null, restore: pending.restore } });
      if (pending.restore && !(await status()).enabled) {
        await api.management.setEnabled(agentId, true);
        if (!(await status()).enabled) throw Error("agent_restore_unconfirmed");
      }
      await api.storage.session.remove(JOURNAL);
      return true;
    });
  }

  function replaceRetainedTab(oldId, newId) {
    return withJournal(async () => {
      const { [JOURNAL]: pending } = await api.storage.session.get(JOURNAL);
      if (pending?.inspectSite && pending.tabId === oldId) {
        await api.storage.session.set({ [JOURNAL]: { ...pending, tabId: newId } });
      }
    });
  }

  async function run(openLogin, fillAndSubmit, { showLogin = false, inspectSite, firstStep } = {}) {
    if (!await recover()) throw Error("login_inspection_pending");
    const initial = await status();
    // An already disabled assistant belongs to the user. Do not turn it on.
    if (!initial.enabled) throw Error("agent_extension_disconnected");
    const pending = { tabId: null, restore: true, documents: [] };
    await api.storage.session.set({ [JOURNAL]: pending });
    let inspectionError;
    try {
      try {
        await api.management.setEnabled(agentId, false);
      } catch {
        throw Error("agent_extension_disable_rejected");
      }
      await assertDisabled();
      const tab = await openLoginTab(api, showLogin, firstStep);
      pending.tabId = tab.id;
      pending.reused = tab.reused === true;
      await api.storage.session.set({ [JOURNAL]: pending });
      await focusLoginTab(api, tab, showLogin);
      await openLogin(tab.id, tab.reused === true);
      await assertDisabled();
      const notePasswordDocument = async documentId => {
        if (pending.documents.includes(documentId)) return;
        pending.documents.push(documentId);
        await api.storage.session.set({ [JOURNAL]: pending });
      };
      const status = await fillAndSubmit(tab.id, assertDisabled, notePasswordDocument);
      await assertDisabled();
      if (status === "verification_required" && pending.documents.length) throw Error("login_handoff_unverified");
      pending.tabId = null;
      await api.storage.session.set({ [JOURNAL]: pending });
      return { id: tab.id, status };
    } catch (error) {
      if (inspectSite && error?.verificationTimedOut && pending.tabId !== null) {
        await assertDisabled();
        await withJournal(() => api.storage.session.set({ [JOURNAL]: { ...pending, inspectSite } }));
        inspectionError = error;
      }
      throw error;
    } finally {
      if (!await recover() && inspectionError) inspectionError.inspectionOpen = true;
    }
  }

  return { run, recover, replaceRetainedTab, prepareReload };
}

export async function rebindChrome(cua, browserTabId, publicUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const state = await cua.getState({ emit: false });
    const candidates = state.browsers.flatMap(browser =>
      browser.family === "chrome" && browser.type === "extension"
        ? browser.tabs.filter(tab => String(tab.id) === String(browserTabId) && (!publicUrl || tab.url === publicUrl))
          .map(tab => ({ browser: browser.id, tab: tab.id }))
        : []
    );
    if (candidates.length > 1) throw Error("dashboard_tab_ambiguous");
    if (candidates.length === 1) {
      const match = candidates[0];
      return cua.getTab(match.tab, { browser: match.browser });
    }
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  throw Error("agent_reconnect_timeout");
}
