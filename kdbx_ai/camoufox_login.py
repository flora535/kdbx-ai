"""Private browser operation. Only a checked storage state crosses to the caller."""
import json
import ipaddress
import socket
from urllib.parse import urlsplit, quote, quote_plus

from .config import origin, page_url, selector
from .protocol import Failure


def validate_site(data):
    if not isinstance(data, dict):
        raise Failure("invalid_site_config")
    if data.get("mode") not in {"login", "register"}:
        raise Failure("invalid_site_config")
    try:
        start, post, success = (page_url(data[k]) for k in ("url", "post_url", "success_url"))
        if len({origin(start), origin(post), origin(success)}) != 1:
            raise ValueError
        fields = data["fields"]
        if not {"username", "password"} <= set(fields) or set(fields) - {"username", "password", "confirm_password"}:
            raise ValueError
        for value in fields.values():
            selector(value)
        selector(data["submit"])
        selector(data["success_selector"])
        fixed = data.get("fixed_fields", [])
        if not isinstance(fixed, list):
            raise ValueError
        fixed_selectors = set()
        for item in fixed:
            if not isinstance(item, dict) or set(item) != {"selector", "value"}:
                raise ValueError
            selector(item["selector"])
            if (not isinstance(item["value"], str) or len(item["value"]) > 1000 or "\0" in item["value"]
                    or item["selector"] in fields.values() or item["selector"] in fixed_selectors):
                raise ValueError
            fixed_selectors.add(item["selector"])
        for item in data.get("checkboxes", []):
            selector(item)
        if start == success:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise Failure("invalid_site_config") from None
    return data


def validate_public_site(data):
    """The caller chooses the SEO recipient; the broker never accepts a private-network target."""
    validate_site(data)
    scheme, host, port = origin(data["url"])
    if scheme != "https" or port != 443:
        raise Failure("public_https_site_required")
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(item[4][0]).is_global for item in addresses):
            raise Failure("public_https_site_required")
    except OSError:
        raise Failure("site_dns_unavailable") from None
    return data


def check_state(state, password, expected_origin):
    # Session cookies are intentionally handed over; the reusable password is not.
    encoded = json.dumps(state, ensure_ascii=False)
    if any(value in encoded for value in {password, quote(password, safe=""), quote_plus(password)}):
        raise Failure("password_in_session_state")
    for item in state.get("origins", []):
        if origin(item["origin"]) != expected_origin:
            raise Failure("unexpected_session_origin")
    host = expected_origin[1]
    for cookie in state.get("cookies", []):
        domain = cookie["domain"].lstrip(".")
        if domain != host and not host.endswith("." + domain):
            raise Failure("unexpected_cookie_domain")
    return state


def run_login(site, username, password):
    from camoucore.camoufox import Camoufox
    from playwright.sync_api import TimeoutError as PlaywrightTimeout

    validate_site(site)
    expected = origin(site["url"])
    sent = False
    with Camoufox(headless=True, telemetry=False) as browser:
        context = browser.new_context(service_workers="block")
        page = context.new_page()
        page.set_default_timeout(30000)

        def route_request(route):
            nonlocal sent
            request = route.request
            try:
                same_origin = origin(request.url) == expected
            except ValueError:
                same_origin = False
            if not same_origin:
                route.abort()
                return
            if request.method not in {"GET", "HEAD"}:
                if request.method != "POST" or request.url != site["post_url"] or sent:
                    route.abort()
                    return
                sent = True
            route.continue_()

        # Restrict all outbound traffic, including subresources, while filling secrets.
        context.route("**/*", route_request)
        context.route_web_socket("**/*", lambda ws: ws.close())
        try:
            page.goto(site["url"], wait_until="domcontentloaded", timeout=30000)
            if page.url != site["url"]:
                raise Failure("unexpected_login_page")
            if site.get("fixed_fields") and not page.evaluate("""site => {
                const selectors = [...Object.values(site.fields), ...site.fixed_fields.map(item => item.selector)];
                const nodes = selectors.map(css => document.querySelectorAll(css));
                if (nodes.some(matches => matches.length !== 1)) return false;
                const inputs = nodes.map(matches => matches[0]);
                return new Set(inputs).size === inputs.length && inputs.slice(Object.keys(site.fields).length)
                    .every(input => input instanceof HTMLInputElement
                        && ['text', 'email', 'tel', 'url', 'number', 'search'].includes(input.type)
                        && !input.autocomplete.split(/\\s+/).includes('one-time-code'));
            }""", site):
                raise Failure("invalid_site_config")
            for item in site.get("fixed_fields", []):
                page.locator(item["selector"]).fill(item["value"])
            values = {"username": username, "password": password, "confirm_password": password}
            for field, css in site["fields"].items():
                locator = page.locator(css)
                if locator.count() != 1 or not locator.is_visible():
                    raise Failure("ambiguous_login_field")
                locator.fill(values[field])
            for css in site.get("checkboxes", []):
                page.locator(css).check()
            page.locator(site["submit"]).click()
            page.wait_for_url(site["success_url"], timeout=20000)
            page.locator(site["success_selector"]).wait_for(state="visible", timeout=10000)
            if not sent or page.url != site["success_url"]:
                raise Failure("login_not_confirmed")
            state = check_state(context.storage_state(indexed_db=True), password, expected)
            return {"status": "signed_in", "submitted": sent, "url": site["success_url"]}, state
        except PlaywrightTimeout:
            # Keep a pending session for email verification, without exporting page/form contents.
            state = check_state(context.storage_state(indexed_db=True), password, expected) if sent else None
            current = urlsplit(page.url)
            verification_url = current._replace(query="", fragment="").geturl()
            if sent and origin(verification_url) != expected:
                raise Failure("unexpected_verification_origin")
            return {"status": "verification_or_site_action_required", "submitted": sent,
                    "url": verification_url if sent else site["url"]}, state
        finally:
            context.close()
