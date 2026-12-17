"""Fixed operations on administrator-configured service identities."""
import base64
import http.client
import re
import ssl
from urllib.parse import urlsplit

from .protocol import Failure

KINDS = frozenset({"api-key", "token", "postgres", "ssh"})


def _web(kind, item):
    url = urlsplit(item["url"])
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.fragment or url.query):
        raise ValueError
    header = {"X-API-Key": item["key"]} if kind == "api-key" else {"Authorization": "Bearer " + item["token"]}
    connection = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=12,
                                             context=ssl.create_default_context())
    try:
        # Never follow a redirect or forward an upstream body to the agent.
        connection.request("GET", url.path or "/", headers=header)
        with connection.getresponse() as response:
            return 200 <= response.status < 300
    finally:
        connection.close()


def _postgres(item):
    import psycopg

    # libpq also accepts a connection string as dbname. Keep every component literal.
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", item["database"]):
        raise ValueError
    with psycopg.connect(host=item["host"], port=item.get("port", 5432), dbname=item["database"],
                         user=item["user"], password=item["password"], connect_timeout=10,
                         options="-c statement_timeout=5000 -c default_transaction_read_only=on",
                         sslmode="verify-full", sslrootcert="system", gssencmode="disable") as conn:
        return conn.execute("SELECT 1").fetchone() == (1,)


def _ssh(item):
    import paramiko

    host, port = item["host"], item.get("port", 22)
    key = paramiko.Ed25519Key(data=base64.b64decode(item["host_key"], validate=True))
    with paramiko.SSHClient() as client:
        client.get_host_keys().add(host if port == 22 else f"[{host}]:{port}", key.get_name(), key)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        client.connect(host, port=port, username=item["user"], password=item["password"],
                       allow_agent=False, look_for_keys=False, timeout=10, auth_timeout=10, banner_timeout=10)
        return client.get_transport().is_authenticated()


def validate(kind, item):
    if kind not in KINDS or not isinstance(item, dict):
        raise Failure("invalid_service_identity")
    required = {
        "api-key": {"url", "key"}, "token": {"url", "token"},
        "postgres": {"host", "user", "database", "password"},
        "ssh": {"host", "user", "host_key", "password"},
    }[kind]
    if not required <= item.keys() or item.keys() - required - ({"port"} if "host" in required else set()):
        raise Failure("invalid_service_identity")
    if any(not isinstance(item[k], str) or not item[k] or re.search(r"[\x00-\x1f\x7f]", item[k])
           for k in required):
        raise Failure("invalid_service_identity")
    if "host" in required and (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", item["host"])
                               or type(item.get("port", 1)) is not int or not 1 <= item.get("port", 1) <= 65535):
        raise Failure("invalid_service_identity")


def status(kind, item):
    validate(kind, item)
    try:
        if kind == "postgres":
            ready = _postgres(item)
        elif kind == "ssh":
            ready = _ssh(item)
        else:
            ready = _web(kind, item)
    except Exception:
        ready = False
    if not ready:
        raise Failure("service_verification_failed")
    return {"ready": True}


def check_request(request, config):
    if (set(request) - {"op", "connector", "action", "tool", "domain", "arguments"}
            or request.get("action") != "status" or request.get("tool") is not None
            or request.get("domain") is not None or request.get("arguments", {}) != {}):
        raise Failure("operation_not_allowed")
    name = request["connector"]
    if name not in config:
        raise Failure("connector_not_configured")
    return status(name, config[name])


def enroll(config, vault, kind, metadata, secret):
    """Validate a replacement before the store commits it under its writer lock."""
    from .connector_store import update

    if kind not in KINDS or not isinstance(metadata, dict):
        raise Failure("invalid_service_identity")
    key = {"api-key": "key", "token": "token"}.get(kind, "password")
    if key in metadata:
        raise Failure("invalid_service_identity")
    candidate = {**metadata, key: secret}
    status(kind, candidate)

    def replace(current):
        return {**current, kind: candidate}

    return update(config, vault, replace)


def main():
    import argparse
    import getpass
    import json
    import os
    import sys
    import warnings
    from .connector_store import DEFAULT_CONFIG

    parser = argparse.ArgumentParser(description="Enroll or rotate one managed service identity")
    parser.add_argument("--vault", required=True)
    parser.add_argument("kind", choices=sorted(KINDS))
    args = parser.parse_args()
    if os.geteuid() or not sys.stdin.isatty():
        parser.error("Requires an administrator terminal")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            metadata = json.loads(getpass.getpass("Service configuration JSON without secret: "))
            secret = getpass.getpass("Service secret: ")
            enroll(DEFAULT_CONFIG, args.vault, args.kind, metadata, secret)
    except (Exception, KeyboardInterrupt):
        raise SystemExit("Service enrollment failed. Verify the stored configuration before retrying.") from None
    print("Service identity verified and saved.")


if __name__ == "__main__":
    main()
