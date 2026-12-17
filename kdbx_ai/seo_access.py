"""Small read-only connector bridge; upstream credentials stay with the broker."""
import json
import os
from pathlib import Path
import time
import urllib.request
from urllib.parse import urlencode

from .protocol import Failure

INBOX_TOOLS = {"list_emails", "search_emails", "get_email", "get_thread"}


def request_json(url, headers, body=None, *, form=False):
    encoded = (urlencode(body) if form else json.dumps(body)).encode() if body is not None else None
    request = urllib.request.Request(url, headers={"User-Agent": "kdbx-ai-seo-readonly/1.0", **headers}, data=encoded)
    # A redirect must never forward authorization to a different host.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    with urllib.request.build_opener(NoRedirect).open(request, timeout=40) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise Failure("upstream_response_too_large")
        if "text/event-stream" in response.headers.get("Content-Type", ""):
            data = [json.loads(line[5:].strip()) for line in raw.decode().splitlines() if line.startswith("data:")]
            value = next((x for x in data if x.get("id") == body.get("id")), {})
        else:
            value = json.loads(raw)
        return value, response.headers.get("Mcp-Session-Id")


def mcp_call(config, method, params):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **config["headers"]}
    if "oauth" in config:
        oauth = config["oauth"]
        path = Path("/var/lib/kdbx-ai/openseo-oauth.json")
        tokens = json.loads(path.read_text()) if path.exists() else oauth["tokens"]
        if tokens.get("expires_at", 0) < time.time() + 60:
            new, _ = request_json(oauth["token_endpoint"], {"Content-Type":"application/x-www-form-urlencoded"},
                {"grant_type":"refresh_token", "refresh_token":tokens["refresh_token"],
                 "client_id":oauth["client_id"], "resource":oauth["resource"]}, form=True)
            if "access_token" not in new:
                raise Failure("oauth_refresh_failed")
            tokens = {**tokens, **new, "expires_at":time.time()+new.get("expires_in",3600)}
            temporary = path.with_suffix(".tmp")
            with temporary.open("w") as output:
                os.chmod(temporary, 0o600)
                json.dump(tokens, output)
            temporary.replace(path)
        headers["Authorization"] = "Bearer " + tokens["access_token"]
    init, session = request_json(config["url"], headers, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "kdbx-ai-seo-readonly", "version": "1"}}})
    if "error" in init:
        raise Failure("upstream_initialize_failed")
    if session:
        headers["Mcp-Session-Id"] = session
    headers["MCP-Protocol-Version"] = init.get("result", {}).get("protocolVersion", "2025-03-26")
    value, _ = request_json(config["url"], headers, {"jsonrpc": "2.0", "id": 2, "method": method, "params": params})
    if "error" in value:
        raise Failure("upstream_call_failed")
    return value.get("result", {})


def connector_request(request, config):
    name = request.get("connector")
    from .service_credentials import KINDS, check_request
    if not isinstance(name, str):
        raise Failure("invalid_request")
    if name in KINDS:
        return check_request(request, config)
    if name == "bing":
        from .bing import connector_request as bing_request
        return bing_request(request, config.get("bing", {}), request_json)
    if name not in config:
        raise Failure("connector_not_configured")
    item = config[name]
    if name == "crawly":
        import re
        domain = request.get("domain", "")
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}", domain):
            raise Failure("invalid_domain")
        value, _ = request_json("https://www.getcrawly.com/api/v1/backlinks?" + urlencode({"domain": domain}),
                                {"Authorization": "Bearer " + item["key"]})
        return value
    allowed = INBOX_TOOLS if name == "inbox" else set(item.get("allowed_tools", []))
    if request.get("action") == "tools":
        result = mcp_call(item, "tools/list", {})
        return {"tools": [t for t in result.get("tools", []) if t["name"] in allowed]}
    tool = request.get("tool")
    arguments = request.get("arguments", {})
    if tool not in allowed or not isinstance(arguments, dict):
        raise Failure("tool_not_allowed")
    if name == "inbox" and (not item.get("mailbox") or arguments.get("mailboxId") != item["mailbox"]):
        raise Failure("mailbox_not_allowed")
    return mcp_call(item, "tools/call", {"name": tool, "arguments": arguments})
