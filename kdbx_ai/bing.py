"""Bing Webmaster reads, confined to the operator's exact URL allowlist."""
import json
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit

from .protocol import Failure


TOOLS = {
    "get_url_info": ("GetUrlInfo", "url", ("Url", "IsPage", "HttpStatus", "LastCrawledDate",
        "DiscoveryDate", "DocumentSize", "AnchorCount", "TotalChildUrlCount")),
    "get_url_traffic_info": ("GetUrlTrafficInfo", "url", ("Url", "IsPage", "Clicks", "Impressions")),
    "get_page_query_stats": ("GetPageQueryStats", "page", ("Query", "Clicks", "Impressions",
        "AvgClickPosition", "AvgImpressionPosition", "Date")),
}


ERROR_NAMES = ("none", "internal_error", "unknown_error", "invalid_api_key",
    "throttle_user", "throttle_host", "user_blocked", "invalid_url", "invalid_parameter",
    "too_many_sites", "user_not_found", "not_found", "already_exists", "not_allowed",
    "not_authorized", "unexpected_state", "deprecated")


def fault_code(value):
    if not isinstance(value, dict) or "ErrorCode" not in value:
        return None
    code = value["ErrorCode"]
    if type(code) is int and code == 0:
        return None
    return "bing_api_" + ERROR_NAMES[code] if type(code) is int and 0 < code < len(ERROR_NAMES) else "bing_upstream_error"


def request_api(method, params, fetch):
    try:
        value, _ = fetch("https://ssl.bing.com/webmaster/api.svc/json/" + method + "?" + urlencode(params),
                         {"Accept": "application/json", "Content-Type": "application/json"})
    except HTTPError as error:
        code = "bing_auth_rejected" if error.code in (401, 403) else (
            "bing_rate_limited" if error.code == 429 else "bing_upstream_http_" + str(error.code))
        try:
            raw = error.read(65537)
            if len(raw) <= 65536:
                code = fault_code(json.loads(raw)) or code
        except (ValueError, OSError):
            pass
        finally:
            error.close()
        # Only fixed enum names leave this boundary; upstream text may contain the key.
        raise Failure(code) from None
    except (URLError, TimeoutError, socket.timeout):
        raise Failure("bing_network_error") from None
    except ValueError:
        raise Failure("bing_invalid_response") from None
    code = fault_code(value)
    if code:
        raise Failure(code)
    if not isinstance(value, dict) or "d" not in value:
        raise Failure("bing_invalid_response")
    data = value["d"]
    code = fault_code(data)
    if code:
        raise Failure(code)
    return data


def status(config):
    site = config.get("site_url")
    urls = config.get("allowed_urls")
    configured = isinstance(site, str) and isinstance(urls, list) and bool(urls)
    if configured:
        for url in [site, *urls]:
            if not isinstance(url, str):
                configured = False
                break
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.query:
                configured = False
                break
    key = config.get("key")
    ready = configured and isinstance(key, str) and bool(key.strip())
    return {"ready": ready, "reason": None if ready else
            ("bing_auth_required" if configured else "bing_not_configured"),
            "site_url": site if configured else None,
            "allowed_urls": urls if configured else [],
            "auth_mode": "api_key", "upstream_authorization_verified": False}


def connector_request(request, config, fetch):
    state = status(config)
    action = request.get("action")
    if action == "status":
        return state
    if action == "tools":
        return {"tools": [{"name": name, "description": method,
            "inputSchema": {"type": "object", "required": ["url"], "additionalProperties": False,
                "properties": {"url": {"type": "string"}, **({"limit": {
                    "type": "integer", "minimum": 1, "maximum": 50, "default": 10}}
                    if name == "get_page_query_stats" else {})}}}
            for name, (method, _, _) in TOOLS.items()]}
    tool = request.get("tool")
    arguments = request.get("arguments", {})
    if action != "call" or tool not in TOOLS:
        raise Failure("tool_not_allowed")
    permitted = {"url", "limit"} if tool == "get_page_query_stats" else {"url"}
    if not isinstance(arguments, dict) or not set(arguments) <= permitted:
        raise Failure("invalid_arguments")
    if not state["ready"]:
        raise Failure(state["reason"])
    url = arguments.get("url")
    if not isinstance(url, str) or url not in state["allowed_urls"]:
        raise Failure("bing_url_not_allowed")
    limit = arguments.get("limit", 10)
    if type(limit) is not int or not 1 <= limit <= 50:
        raise Failure("invalid_arguments")
    method, parameter, fields = TOOLS[tool]
    # Live API rejects the extra quotes shown in Microsoft's legacy JSON examples.
    params = {"siteUrl": state["site_url"], parameter: url, "apikey": config["key"]}
    data = request_api(method, params, fetch)
    result = {"source": "Bing Webmaster API", "tool": tool, "site_url": state["site_url"],
              "url": url, "date_range": None, "completeness": "not_documented"}
    if tool == "get_page_query_stats":
        if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
            raise Failure("bing_invalid_response")
        result.update(returned_rows=len(data), truncated=len(data) > limit,
                      data=[{key: row[key] for key in fields if key in row} for row in data[:limit]])
    else:
        if not isinstance(data, dict):
            raise Failure("bing_invalid_response")
        result["data"] = {key: data[key] for key in fields if key in data}
    return result
