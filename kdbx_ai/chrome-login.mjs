export const CODEX_EXTENSION = "hehggadaopoacecdllhhajmbjkdcmajg";

// Injected functions return only fixed states, never page text or field values.
export function inspectPublicLogin(step) {
  if (location.href !== step.url) return "wrong_page";
  for (const selector of Object.values(step.fields).filter(Boolean)) {
    const inputs = document.querySelectorAll(selector);
    if (inputs.length !== 1 || inputs[0].value) return "not_empty";
  }
  const fixed = step.fixed_fields || [];
  const inputs = Array.from(document.querySelectorAll("input, textarea"))
    .filter(input => (input.type === "password" || input.getClientRects().length > 0)
      && (input.tagName === "TEXTAREA" || ["text", "email", "tel", "number", "password"].includes(input.type))
      && !fixed.some(item => input.type !== "password" && input.matches(item.selector) && input.value === item.value));
  if (!inputs.length || inputs.some(input => input.value)) return "not_empty";
  const captcha = document.querySelector('[name="cf-turnstile-response"], [name="g-recaptcha-response"], '
    + '[name="h-captcha-response"], .cf-turnstile, .g-recaptcha, .h-captcha')
    || Array.from(document.scripts).some(script => /challenges\.cloudflare\.com\/turnstile|recaptcha|hcaptcha/.test(script.src));
  const buttons = document.querySelectorAll(step.submit || 'button[type="submit"], input[type="submit"]');
  return captcha && buttons.length === 1 && buttons[0].matches(":disabled") ? "captcha_required" : "empty";
}

export function inspectSiteFailure(site) {
  if (location.origin !== new URL(site.success_url).origin) return "unknown";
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

export async function openLoginTab(api, showLogin, firstStep) {
  if (firstStep) {
    const tabs = await api.tabs.query({ url: new URL(firstStep.url).origin + "/*" });
    const matches = tabs.filter(tab => tab.url === firstStep.url && !tab.incognito);
    if (matches.length > 1) throw Error("login_tab_unavailable");
    const existing = matches[0];
    if (existing) {
      if (!Number.isInteger(existing.id) || existing.status !== "complete") throw Error("login_tab_unavailable");
      const [probe] = await api.scripting.executeScript({
        target: { tabId: existing.id, frameIds: [0] },
        func: inspectPublicLogin,
        args: [firstStep],
      });
      // Preserve per-document verification; never overwrite a user's form input.
      if (!["empty", "captcha_required"].includes(probe?.result)) throw Error("login_tab_unavailable");
      return { id: existing.id, windowId: existing.windowId, reused: true };
    }
  }
  // Chrome can leave inactive background tabs unloaded; selection does not focus the window.
  const options = { url: "about:blank", active: true };
  if (showLogin) {
    const current = await api.windows.getLastFocused({ windowTypes: ["normal"] }).catch(() => null);
    if (!Number.isInteger(current?.id) || current.id < 0 || current.incognito) throw Error("login_tab_unavailable");
    options.windowId = current.id;
  }
  const tab = await api.tabs.create(options).catch(() => { throw Error("login_tab_unavailable"); });
  if (!Number.isInteger(tab.id)) throw Error("login_tab_unavailable");
  // The caller owns cleanup as soon as the tab exists, including focus errors.
  return { id: tab.id, windowId: options.windowId };
}

export async function focusLoginTab(api, tab, showLogin) {
  if (!showLogin) return;
  const focused = await api.windows.update(tab.windowId, { focused: true }).catch(() => null);
  if (focused?.focused !== true) throw Error("login_window_focus_failed");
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
  try {
    await focusLoginTab(api, tab, showLogin);
    await openLogin(tab.id, tab.reused === true);
    await assertPrivate();
    const status = await executeLogin(tab.id, assertPrivate, async () => {});
    await assertPrivate();
    return { id: tab.id, status };
  } catch (error) {
    if (keepTimeoutPage && error?.verificationTimedOut) {
      error.inspectionOpen = true;
    } else {
      await api.tabs.remove(tab.id).catch(() => { throw Error("login_tab_not_closed"); });
    }
    throw error;
  }
}

// Only classify the login result. Document/history sealing belongs to handoff.
export function inspectLoginResult(site) {
  if (document.readyState !== "complete" || !document.body?.innerText.trim()) return null;
  if (location.origin !== new URL(site.success_url).origin) return null;
  const visible = selector => Array.from(document.querySelectorAll(selector))
    .some(input => input.getClientRects().length);
  const defaults = {
    username: 'input[autocomplete~="username"], input[type="email"], input[name="identifier"]',
    password: 'input[type="password"]',
    otp: 'input[autocomplete~="one-time-code"]',
  };
  if (visible(defaults.password) || site.steps.some(step => step.url === location.href
      && Object.entries(step.fields).some(([field, selector]) => visible(selector || defaults[field])))) return null;
  if (location.href === site.success_url && visible(site.success_selector) && !visible(defaults.otp)) return "signed_in";
  return "user_action_required";
}
export function sameConfig(left, right) {
  const stable = value => JSON.stringify(value, (_, node) =>
    node && typeof node === "object" && !Array.isArray(node)
      ? Object.fromEntries(Object.keys(node).sort().map(key => [key, node[key]])) : node);
  return stable(left) === stable(right);
}
