"""Root-only Bing API-key enrollment; secrets never appear in arguments or output."""
import argparse
import getpass
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

from .bing import request_api, status
from .connector_store import update
from .protocol import Failure
from .seo_access import request_json


CONFIG = Path("/etc/kdbx-ai/config.json")


def prepare(config, site_url, key):
    """Validate the Bing key and verified property against an existing config."""
    item = config.get("bing", {})
    if not isinstance(item, dict):
        raise Failure("bing_not_configured")
    if item.get("key"):
        raise Failure("bing_already_enrolled")
    item = {**item, "site_url": site_url, "key": key.strip() if isinstance(key, str) else ""}
    state = status(item)
    if not state["ready"]:
        raise Failure(state["reason"])
    sites = request_api("GetUserSites", {"apikey": item["key"]}, request_json)
    if not isinstance(sites, list) or any(not isinstance(site, dict) for site in sites):
        raise Failure("bing_invalid_response")
    # Bing may register a root property without its trailing slash.
    parsed = urlsplit(site_url)
    aliases = {site_url}
    if parsed.path in ("", "/"):
        aliases.update((site_url.rstrip("/"), site_url.rstrip("/") + "/"))
    matching = [site for site in sites if isinstance(site.get("Url"), str) and site["Url"] in aliases]
    if not matching:
        raise Failure("bing_site_not_in_account")
    verified = next((site for site in matching if site.get("IsVerified") is True), None)
    if verified is None:
        raise Failure("bing_site_not_verified")
    item["site_url"] = verified["Url"]
    return {**config, "bing": item}


def enroll(config_path, site_url, key, vault_id):
    return update(config_path, vault_id, lambda config: prepare(config, site_url, key))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", required=True, help="Registered vault ID")
    parser.add_argument("--site-url", required=True, help="Exact verified property URL in Bing Webmaster Tools")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run this enrollment command as root; Agents must not read connector credentials.")
    if not sys.stdin.isatty():
        parser.error("Use an interactive SSH terminal so the API key can be entered without echo.")
    try:
        key = getpass.getpass("Bing Webmaster API key: ")
        enroll(CONFIG, args.site_url, key, args.vault)
    except Failure as error:
        raise SystemExit("Bing enrollment failed: " + error.code) from None
    except Exception:
        raise SystemExit("Bing enrollment failed: connector_store_failed") from None
    subprocess.run(["systemctl", "restart", "kdbx-ai.service"], check=True, timeout=20)
    print("Bing API key and verified site confirmed, credentials saved privately, broker restarted.")


if __name__ == "__main__":
    main()
