"""Generate one self-contained injected function from pinned, audited browser fragments."""
from pathlib import Path
import hashlib
import json
import re
import sys
from textwrap import indent

ROOT = Path(__file__).resolve().parents[1]
BROWSER = ROOT / "browser"
LOCK = json.loads((BROWSER / "upstream.json").read_text())


def source(path):
    raw = (BROWSER / "upstream" / path).read_bytes()
    blob = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
    if LOCK["blobs"][path] != blob:
        raise ValueError(f"Unexpected upstream content in {path}")
    return raw.decode()


def between(text, start, end):
    pos = text.index(start)
    return text[pos:text.index(end, pos)].strip()


def generate():
    upstream = {name: source(name) for name in LOCK["blobs"]}
    sites = upstream["common/sites.js"]
    otp = upstream["content/totp-field.js"]
    helpers = upstream["common/global.js"]
    constants = re.findall(r"^const (?:MIN_TOTP_INPUT_LENGTH|MAX_TOTP_INPUT_LENGTH|MIN_INPUT_FIELD_OFFSET_WIDTH) = .*?;$",
                           upstream["content/ui.js"], re.M)
    parts = [
        *constants,
        "const URL_WILDCARD = '1kpxcwc1';",
        "const $ = selector => document.querySelector(selector);",
        "const kpxcForm = {}, kpxcFields = {}, kpxc = { getForm: input => input.form };",
        "const logError = () => {}, logDebug = () => {};",
        "const attr = (el, name) => (el.getAttribute(name) || (name === 'type' ? el.type : '')).toLowerCase();",
        next(line for line in upstream["content/form.js"].splitlines() if line.startswith("kpxcForm.formButtonQuery =")),
        between(helpers, "const matchesWithNodeName", "const slashNeededForUrl"),
        between(sites, "const PREDEFINED_SITELIST", "/**\n * Handles a few exceptions for certain sites where popup"),
        between(sites, "kpxcSites.overlayExceptionFound =", "/**"),
        between(otp, "const ignoreRegex", "kpxcTOTPIcons.icons ="),
        between(otp, "kpxcTOTPIcons.autoCompleteIsOneTimeCode =", "class TOTPFieldIcon"),
        between(upstream["content/fields.js"], "kpxcFields.isSearchForm =", "// :popover-open"),
    ]
    rules = re.sub(r"(field|form)\.getLowerCaseAttribute\(", r"attr(\1, ", "\n".join(parts))
    template = (BROWSER / "form.mjs.in").read_text()
    return template.replace("  /* UPSTREAM */", indent(rules, "  "))


if __name__ == "__main__":
    target = ROOT / "kdbx_ai/keepassxc-form.mjs"
    generated = generate()
    if "--check" in sys.argv:
        if generated != target.read_text():
            sys.exit("Run python3 scripts/sync_browser.py to refresh browser rules")
    else:
        target.write_text(generated)
