// SPDX-License-Identifier: GPL-3.0-only
// Adapted from KeePassXC-Browser 1.10.4.1, content/fields.js, form.js and fill.js.
// Upstream: https://github.com/keepassxreboot/keepassxc-browser/tree/1.10.4.1/keepassxc-browser/content
// This function is injected into Chrome's isolated world. Keep its helpers local.
export async function interact(step, values) {
  if (location.href !== step.url) return false;

  const visible = element => element.getClientRects().length > 0
    && getComputedStyle(element).visibility === "visible" && Number(getComputedStyle(element).opacity) > 0;
  const implicitSubmit = (button, form) =>
    step.javascript === true && !form.hasAttribute("method") && !form.hasAttribute("action")
    && !button.hasAttribute("formmethod") && !button.hasAttribute("formaction")
    && form.method === "get" && form.action === step.url
    && new URL(step.post_url).origin === location.origin;
  const pinnedSubmit = (button, form, allowImplicit = false, allowDisabled = false) =>
    (button instanceof HTMLButtonElement || button instanceof HTMLInputElement)
    && button.form === form && button.isConnected && button.type === "submit"
    && (allowDisabled || !button.matches(":disabled"))
    && visible(button)
    && ["", "_self"].includes(button.getAttribute("formtarget") ?? form.getAttribute("target")
      ?? document.querySelector("base[target]")?.getAttribute("target") ?? "")
    && (((button.getAttribute("formmethod") ?? form.method).toLowerCase() === "post"
      && (button.hasAttribute("formaction") ? button.formAction : form.action) === step.post_url)
      || (allowImplicit && implicitSubmit(button, form)));
  const textTypes = ["text", "email", "tel", "number"];
  const eligible = input => input instanceof HTMLInputElement && input.name && !input.disabled
    && !input.readOnly && visible(input)
    && !input.closest('[role~="search"]')
    && !Array.from(input.attributes).some(attr => /search/i.test(attr.value) || attr.value === "q")
    && (!input.autocomplete.split(/\s+/).includes("new-password") || step.mode === "register")
    && [...textTypes, "password"].includes(input.type);
  const isOtp = input => input.autocomplete.split(/\s+/).includes("one-time-code");

  // KeePassXC-Browser pairs the text field preceding a password field with that password.
  function combinations(inputs) {
    const found = [];
    let username = null;
    for (const input of inputs) {
      if (input.type === "password") {
        found.push({ username, password: input });
        username = null;
      } else if (!isOtp(input)) {
        username = input;
      }
    }
    return found;
  }

  // KeePassXC-Browser recognizes attached submit controls through form.elements.
  // Only explicitly configured JavaScript forms may omit native POST attributes.
  function recognize(form) {
    const controls = Array.from(form.elements);
    const buttons = controls.filter(button => pinnedSubmit(button, form, true, step.javascript === true)
      && (!step.submit || button.matches(step.submit)));
    if (buttons.length !== 1) return null;
    const inputs = controls.filter(eligible);
    const pairs = combinations(inputs);
    const usernames = inputs.filter(input => textTypes.includes(input.type) && !isOtp(input));
    const preferred = usernames.filter(input =>
      input.autocomplete.split(/\s+/).some(token => token === "username" || token === "email"));
    const passwords = inputs.filter(input => input.type === "password");
    const otpInputs = inputs.filter(isOtp);
    const detected = {
      username: pairs.length === 1 && pairs[0].username
        || (preferred.length === 1 ? preferred[0] : usernames.length === 1 ? usernames[0] : null),
      password: passwords.length === 1 ? passwords[0] : null,
      otp: otpInputs.length === 1 ? otpInputs[0] : null,
    };
    const secrets = Object.entries(step.fields).map(([key, selector]) => {
      const matches = selector ? inputs.filter(input => input.matches(selector)) : [detected[key]];
      const input = matches.length === 1 ? matches[0] : null;
      if (!input || (key === "password" ? input.type !== "password" : !textTypes.includes(input.type))) {
        return [key, null];
      }
      return [key, input];
    });
    const fixed = (step.fixed_fields || []).map(item => {
      const matches = inputs.filter(input => input.matches(item.selector)
        && textTypes.includes(input.type) && !isOtp(input));
      return [null, matches.length === 1 ? matches[0] : null, item.value];
    });
    const fields = [...fixed, ...secrets];
    if (!fields.length || fields.some(([, input]) => !input)
        || new Set(fields.map(([, input]) => input)).size !== fields.length) {
      return null;
    }
    return { form, button: buttons[0], fields };
  }

  const matches = Array.from(document.forms).map(recognize).filter(Boolean);
  if (matches.length !== 1) return false;
  if (values === undefined) return true;
  const { form, button, fields } = matches[0];
  if (!pinnedSubmit(button, form, false, step.javascript === true)) {
    // Retain a pinned POST destination if the page reads these attributes.
    form.setAttribute("method", "post");
    form.setAttribute("action", step.post_url);
    if (!pinnedSubmit(button, form, false, step.javascript === true)) return false;
  }
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  const stillPinned = input =>
    location.href === step.url && pinnedSubmit(button, form, false, step.javascript === true) && eligible(input)
    && input.form === form && input.isConnected;

  // Adapted from KeePassXC-Browser's setValueWithChange for controlled inputs.
  // Keep the value in the field rather than copying it into event metadata.
  for (const [key, input, fixedValue] of fields) {
    const value = fixedValue ?? values[key];
    if (typeof value !== "string" || !stillPinned(input)) return false;
    if (document.visibilityState === "visible") input.focus({ preventScroll: true });
    await Promise.resolve();
    input.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    input.dispatchEvent(new InputEvent("beforeinput", { bubbles: true, inputType: "insertText" }));
    if (!stillPinned(input)) return false;
    setValue.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }
  if (fields.some(([key, input, fixedValue]) => !stillPinned(input) || input.value !== (fixedValue ?? values[key]))
      || (!button.formNoValidate && !form.noValidate && form.matches(":invalid"))) return false;
  if (step.javascript === true) {
    // Controlled forms can enable submit only after their input handlers render.
    const deadline = Date.now() + 1000;
    while (button.matches(":disabled") && Date.now() < deadline) {
      if (fields.some(([, input]) => !stillPinned(input))) return false;
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    if (!pinnedSubmit(button, form) || fields.some(([key, input, fixedValue]) =>
      !stillPinned(input) || input.value !== (fixedValue ?? values[key]))
      || (!button.formNoValidate && !form.noValidate && form.matches(":invalid"))) return false;
    // Dispatching an event runs the handler without invoking native submission.
    const event = new SubmitEvent("submit", { bubbles: true, cancelable: true, submitter: button });
    form.dispatchEvent(event);
    return event.defaultPrevented;
  }
  button.click();
  return true;
}
