import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .protocol import Failure


ENTRY_ID = re.compile(r"[a-f0-9]{32}\Z")
SITE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")


def origin(url):
    parts = urlsplit(url)
    host = parts.hostname
    if not host or parts.username is not None or parts.password is not None:
        raise ValueError
    if parts.scheme != "https" and not (parts.scheme == "http" and host in {"localhost", "127.0.0.1"}):
        raise ValueError
    return parts.scheme, host, parts.port or (443 if parts.scheme == "https" else 80)


def page_url(value):
    if not isinstance(value, str) or not value.isascii() or any(c.isspace() for c in value):
        raise ValueError
    parts = urlsplit(value)
    origin(value)
    if parts.fragment or not parts.path.startswith("/") or "\\" in value:
        raise ValueError
    return value


def selector(value):
    if not isinstance(value, str) or not 0 < len(value) <= 512:
        raise ValueError
    return value


@dataclass(frozen=True)
class Step:
    url: str
    post_url: str
    fields: dict[str, str | None]
    submit: str | None
    javascript: bool
    fixed_fields: tuple[dict[str, str], ...] = ()

    @classmethod
    def load(cls, data):
        javascript = data.get("javascript", False)
        if type(javascript) is not bool:
            raise ValueError
        fixed = data.get("fixed_fields", [])
        if not isinstance(fixed, list) or any(
            not isinstance(item, dict) or set(item) != {"selector", "value"}
            or not isinstance(item["value"], str) or len(item["value"]) > 1000 or "\0" in item["value"]
            for item in fixed
        ):
            raise ValueError
        fixed = tuple({"selector": selector(item["selector"]), "value": item["value"]} for item in fixed)
        if (len({item["selector"] for item in fixed}) != len(fixed)
                or any(item["selector"] in data["fields"].values() for item in fixed)):
            raise ValueError
        return cls(
            page_url(data["url"]),
            page_url(data["post_url"]),
            {key: selector(value) if value is not None else None for key, value in data["fields"].items()},
            selector(data["submit"]) if data.get("submit") is not None else None,
            javascript,
            fixed,
        )


@dataclass(frozen=True)
class Site:
    steps: tuple[Step, ...]
    success_url: str
    success_selector: str
    mode: str = "login"

    @classmethod
    def load(cls, data):
        mode = data.get("mode", "login")
        if mode not in ("login", "register"):
            raise ValueError
        steps = tuple(Step.load(step) for step in data["steps"])
        layouts = tuple(frozenset(step.fields) for step in steps)
        credentials = frozenset({"username", "password"})
        two_steps = (frozenset({"username"}), frozenset({"password"}))
        if layouts not in ((credentials,), (credentials | {"otp"},), (credentials, {"otp"}),
                           two_steps, (*two_steps, frozenset({"otp"}))):
            raise ValueError
        success = page_url(data["success_url"])
        if any(origin(url) != origin(success) for step in steps for url in (step.url, step.post_url)):
            raise ValueError
        if success in {step.url for step in steps}:
            raise ValueError
        return cls(steps, success, selector(data["success_selector"]), mode)

    def entry_url(self):
        url = urlsplit(self.steps[0].url)
        return url._replace(path="/", query="", fragment="").geturl()

    def browser_config(self):
        return {
            "protocol": 7,
            "mode": self.mode,
            # Chrome's function-argument marshaller can omit null object values.
            "steps": [{"url": step.url, "post_url": step.post_url,
                       "fields": {name: css or "" for name, css in step.fields.items()},
                       "submit": step.submit or "", "javascript": step.javascript,
                       "fixed_fields": list(step.fixed_fields)} for step in self.steps],
            "success_url": self.success_url,
            "success_selector": self.success_selector,
        }


def load_sites(path: Path):
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or not all(map(SITE_ID.fullmatch, data)):
            raise ValueError
        return {key: Site.load(value) for key, value in data.items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Failure("invalid_site_config") from None
