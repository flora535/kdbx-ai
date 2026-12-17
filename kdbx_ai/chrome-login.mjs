export const CODEX_EXTENSION = "hehggadaopoacecdllhhajmbjkdcmajg";

// Injected functions return only fixed states, never page text or field values.
export function inspectPublicLogin(step) {
  if (location.href !== step.url) return "wrong_page";
  const inputs = Array.from(document.querySelectorAll("input, textarea"))
    .filter(input => (input.type === "password" || input.getClientRects().length > 0)
      && (input.tagName === "TEXTAREA" || ["text", "email", "tel", "number", "password"].includes(input.type))
    );
  if (!inputs.length || inputs.some(input => input.value)) return "not_empty";
  const captcha = document.querySelector('[name="cf-turnstile-response"], [name="g-recaptcha-response"], '
    + '[name="h-captcha-response"], .cf-turnstile, .g-recaptcha, .h-captcha')
    || Array.from(document.scripts).some(script => /challenges\.cloudflare\.com\/turnstile|recaptcha|hcaptcha/.test(script.src));
  const buttons = Number.isInteger(step.submitIndex) ? [document.forms[step.formIndex]?.elements[step.submitIndex]] : document.querySelectorAll(step.submit || 'button[type="submit"], input[type="submit"]');
  return captcha && buttons.length === 1 && buttons[0]?.matches(":disabled") ? "captcha_required" : "empty";
}

export function inspectSiteFailure(site) {
  if (location.origin !== site.origin) return "unknown";
  const text = Array.from(document.querySelectorAll('main [role="alert"], main p.text-red-500, '
    + 'main [aria-live="assertive"], form [role="alert"]'))
    .filter(element => element.getClientRects().length > 0).map(element => element.textContent).join(" ");
  if (/invalid (email or password|credentials)|incorrect (email or password|password)|wrong password/i.test(text)) return "invalid_credentials";
  if (/already (exists|registered)|account.*exists|email.*already.*use/i.test(text)) return "account_exists";
  if (/captcha|security verification/i.test(text)) return /complete|required/i.test(text) ? "captcha_required" : "captcha_rejected";
  if (/verify your email|email.*not verified|email verification/i.test(text)) return "email_verification_required";
  if (/valid email|password must|at least \d+ characters|required field/i.test(text)
      || Array.from(document.querySelectorAll('[aria-invalid="true"]')).some(element => element.getClientRects().length > 0)) return "form_validation_failed";
  return "unknown";
}

export function matchesEntry(url, expectedOrigin) {
  try {
    const page = new URL(url);
    const entry = new URL(expectedOrigin);
    return !page.username && !page.password && page.origin === entry.origin
      && (page.protocol === "https:" || (page.protocol === "http:" && ["localhost", "127.0.0.1"].includes(page.hostname)));
  } catch {
    return false;
  }
}

export async function openLoginTab(api, showLogin, target) {
  if (!Number.isInteger(target?.tab_id) || target.tab_id < 1) throw Error("login_tab_unavailable");
  const tab = await api.tabs.get(target.tab_id).catch(() => null);
  if (!tab || tab.id !== target.tab_id || tab.incognito || tab.discarded || tab.pendingUrl || tab.status !== "complete")
    throw Error("login_tab_unavailable");
  if (!matchesEntry(tab.url, target.origin)) throw Error("entry_not_authorized");
  return { id: tab.id, windowId: tab.windowId, reused: true };
}

export async function focusLoginTab(api, tab, showLogin) {
  if (!showLogin) return;
  const focused = await api.windows.update(tab.windowId, { focused: true }).catch(() => null);
  if (focused?.focused !== true) throw Error("login_window_focus_failed");
  const selected = await api.tabs.update(tab.id, { active: true }).catch(() => null);
  if (selected?.id !== tab.id || !selected.active) throw Error("login_window_focus_failed");
}

export async function assertNoCodexObserver(api) {
  let extensions;
  try {
    extensions = await api.management.getAll();
  } catch {
    throw Error("agent_extension_unavailable");
  }
  if (!Array.isArray(extensions)) throw Error("agent_extension_unavailable");
  if (extensions.some(extension => extension.id === CODEX_EXTENSION && extension.enabled !== false)) {
    throw Error("agent_extension_enabled");
  }
}

export async function runWithoutHandoff(api, openLogin, executeLogin,
                                        { showLogin = false, keepTimeoutPage = false, firstStep } = {}) {
  const assertPrivate = () => assertNoCodexObserver(api);
  await assertPrivate();
  const tab = await openLoginTab(api, showLogin, firstStep);
  let touched = false;
  try {
    await focusLoginTab(api, tab, showLogin);
    await openLogin(tab.id, tab.reused === true);
    await assertPrivate();
    const status = await executeLogin(tab.id, assertPrivate, async () => { touched = true; });
    await assertPrivate();
    return { id: tab.id, status };
  } catch (error) {
    if (keepTimeoutPage && error?.verificationTimedOut) {
      error.inspectionOpen = true;
    } else if (touched) {
      await api.tabs.remove(tab.id).catch(() => { throw Error("login_tab_not_closed"); });
    }
    throw error;
  }
}
