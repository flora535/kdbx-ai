import fcntl
import os
import re
import secrets
import signal
import socket
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone

from .config import ENTRY_ID, load_sites
from .login import credentials, fresh_otp
from .peer import accept_bridge, pair_key
from .protocol import Failure, receive, send, sockets
from .vault import Vault


@contextmanager
def listener(path):
    path.unlink(missing_ok=True)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(os.fspath(path))
            path.chmod(0o600)
            server.listen(4)
            yield server
    finally:
        path.unlink(missing_ok=True)


@contextmanager
def lock_task(path):
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("task_already_active") from None
        yield
    finally:
        os.close(fd)


class Chrome:
    def __init__(self, listener, key):
        self.listener = listener
        self.key = key
        self.connection = None
        self.stream = None

    def connect(self):
        if self.connection is None:
            self.connection, self.stream = accept_bridge(self.listener, self.key)

    def close(self):
        if self.stream:
            self.stream.close()
        if self.connection:
            self.connection.close()
        self.connection = self.stream = None

    def login(self, site_id, site, vault, entry_id, show_login, keep_timeout_page, handoff="none"):
        if handoff not in ("none", "codex"):
            raise Failure("invalid_handoff_mode")
        fields, has_otp = credentials(entry_id, vault)
        requested_otp = any("otp" in step.fields for step in site.steps)
        if requested_otp and not has_otp:
            raise Failure("otp_configuration_mismatch")
        job = secrets.token_hex(16)
        begin = {"op": "begin", "id": job, "site": site_id, "config": site.browser_config(),
                 "show_login": show_login, "keep_timeout_page": keep_timeout_page, "handoff": handoff}
        step = 0
        private_error = None
        try:
            self.connect()
            send(self.stream, begin)
            while True:
                reply = receive(self.stream)
                if reply.get("id") != job:
                    raise OSError
                if reply.get("op") == "failed":
                    error = reply.get("error")
                    code = private_error or (error if isinstance(error, str) and error in CHROME_ERRORS
                                             else "chrome_login_failed")
                    reason = reply.get("site_reason")
                    diagnosed = (step == len(site.steps) and code.startswith(("login_result_", "login_handoff_"))
                                 and isinstance(reason, str) and reason in SITE_REASONS)
                    if (keep_timeout_page and step == len(site.steps)
                            and code.startswith(("login_result_", "login_handoff_"))
                            and reply.get("inspection_open") is True):
                        return {"ok": False, "error": code, "inspection_open": True,
                                **({"site_reason": reason} if diagnosed else {})}
                    if diagnosed:
                        return {"ok": False, "error": code, "site_reason": reason}
                    raise Failure(code)
                if reply.get("op") == "complete":
                    tab_id = reply.get("tab_id")
                    status = reply.get("status")
                    if status == "verification_required":
                        if (step != 0 or not site.steps or type(tab_id) is not int
                                or not 0 <= tab_id <= 2147483647
                                or reply.get("credentials_entered") is not False or reply.get("reason") != "captcha"):
                            raise OSError
                        return {"ok": True, "status": status, "site": site_id, "url": site.steps[0].url,
                                "tab_id": tab_id, "credentials_entered": False,
                                "verification": {"type": "captcha", "captcha_click_allowed": True,
                                                 "authorization_basis": "plugin_use", "max_attempts": 3,
                                                 "on_exhaustion": "user_takeover"}}
                    statuses = ("signed_in", "agent_ready") if handoff == "codex" else ("signed_in", "user_action_required")
                    if (step != len(site.steps) or status not in statuses
                            or (handoff == "codex" and type(tab_id) is not int)
                            or (handoff == "none" and "tab_id" in reply)):
                        raise OSError
                    result = {"ok": True, "status": status}
                    if handoff == "codex":
                        result["tab_id"] = tab_id
                    if status == "signed_in":
                        result["url"] = site.success_url
                    return result
                if (reply.get("op") != "need_fields" or type(reply.get("step")) is not int
                        or reply["step"] != step or step >= len(site.steps) or private_error):
                    raise OSError
                allowed = site.steps[step].fields
                response = {"op": "fields", "id": job, "step": step}
                try:
                    values = {name: fields[name] for name in allowed if name != "otp"}
                    if "otp" in allowed:
                        values["otp"] = fresh_otp(vault, entry_id)
                    response.update(ok=True, values=values)
                except Failure as error:
                    private_error = error.code
                    response["ok"] = False
                send(self.stream, response)
                step += 1
        except (OSError, ValueError):
            self.close()
            raise Failure("chrome_bridge_unavailable") from None
        except Failure as error:
            if error.code == "connection_closed":
                self.close()
                raise Failure("chrome_bridge_unavailable") from None
            raise


SITE_REASONS = {"invalid_credentials", "captcha_required", "captcha_rejected", "email_verification_required",
                "account_exists", "form_validation_failed", "unknown"}

CHROME_ERRORS = {
    "agent_extension_enabled", "agent_extension_disconnected", "agent_restore_unconfirmed",
    "login_tab_not_closed", "login_tab_unavailable", "login_window_focus_failed", "login_inspection_pending",
    "private_bridge_disconnected", "site_config_mismatch",
    "chrome_login_navigation_failed", "chrome_login_failed", "login_privacy_cleanup_failed",
    "login_result_unavailable", "login_result_returned_to_username", "login_result_returned_to_password",
    "login_result_otp_required", "login_result_marker_missing", "login_result_unexpected_page", "login_handoff_unverified",
    "login_handoff_origin_unverified", "login_handoff_same_document", "login_handoff_navigation_unconfirmed",
    "login_handoff_password_retained", "login_handoff_history_unverified",
    "login_handoff_page_incomplete", "login_handoff_document_missing",
    "login_handoff_page_unrecognized", "login_handoff_after_prune_changed",
    "login_handoff_bad_url", "login_handoff_not_complete", "login_handoff_empty_body", "login_handoff_signin_field",
    "agent_extension_unavailable", "agent_extension_disable_rejected", "invalid_handoff_mode",
    *(f"{field}_{failure}" for field in ("username", "password", "credentials", "otp")
      for failure in ("form_not_ready", "submit_failed")),
}


def request(message, sites, vault, chrome):
    op = message.get("op")
    if not isinstance(op, str) or op not in {"status", "finish", "entries", "login", "register", "reload-extension"}:
        raise Failure("unsupported_operation")
    if op in ("status", "finish") and message.keys() == {"op"}:
        return {"ok": True, "status": "ready" if op == "status" else "closed"}
    if op == "entries" and message.keys() == {"op", "query", "offset"}:
        query, offset = message["query"], message["offset"]
        if (not isinstance(query, str) or len(query) > 256 or "\0" in query
                or type(offset) is not int or not 0 <= offset <= 2147483647):
            raise Failure("invalid_query")
        result = vault.request("entries", query=query, offset=offset)
        return {"ok": True, "status": "listed", "entries": result["entries"],
                "next_offset": result["next_offset"]}

    site_id = message.get("site")
    if op == "reload-extension" and message.keys() == {"op", "expect_version"}:
        return reload_extension(message["expect_version"], chrome=chrome)
    site = sites.get(site_id) if isinstance(site_id, str) else None
    if not site:
        raise Failure("unknown_site")
    selection_keys = {"op", "site", "entry_id"}
    if op in ("login", "register") and message.keys() - {"show_login", "keep_timeout_page", "handoff"} == selection_keys:
        if site.mode != op:
            raise Failure("site_operation_mismatch")
        entry_id = message["entry_id"]
        if not isinstance(entry_id, str) or not ENTRY_ID.fullmatch(entry_id):
            raise Failure("invalid_entry_id")
        show_login = message.get("show_login", False)
        keep_timeout_page = message.get("keep_timeout_page", False)
        handoff = message.get("handoff", "none")
        if handoff not in ("none", "codex"):
            raise Failure("invalid_handoff_mode")
        if type(show_login) is not bool or type(keep_timeout_page) is not bool:
            raise Failure("invalid_request")
        return chrome.login(site_id, site, vault, entry_id, show_login, keep_timeout_page, handoff)
    raise Failure("unsupported_operation")


def log_event(log, operation, outcome, started):
    send(log, {
        "time": datetime.now(timezone.utc).isoformat(),
        "operation": operation,
        "outcome": outcome,
        "duration_ms": round((time.monotonic() - started) * 1000),
    })


def serve(control, sites, vault, chrome, log):
    while True:
        client, _ = control.accept()
        with client, client.makefile("rwb") as stream:
            client.settimeout(3)
            operation = "invalid"
            started = time.monotonic()
            try:
                message = receive(stream)
                if message.get("op") in ("entries", "login", "register", "status", "finish",
                                          "reload-extension"):
                    operation = message["op"]
                reply = request(message, sites, vault, chrome)
            except Failure as error:
                reply = {"ok": False, "error": error.code}
            except (ValueError, OSError):
                reply = {"ok": False, "error": "invalid_message"}
            except Exception:
                reply = {"ok": False, "error": "operation_failed"}
            try:
                log_event(log, operation, reply["status"] if reply["ok"] else reply["error"], started)
                send(stream, reply)
            except OSError:
                pass
            if reply.get("status") == "closed":
                break


def start(database, config, child, log_path, key_path, *, test_unlock=None, unlock_timeout=180):
    if not isinstance(unlock_timeout, int) or not 0 < unlock_timeout <= 3600:
        raise Failure("invalid_arguments")
    sites = load_sites(config)
    directory = sockets()
    key = pair_key(key_path)

    def stop_on_term(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop_on_term)
    with lock_task(directory / "active.lock"), ExitStack() as stack:
        log_path.parent.mkdir(exist_ok=True)
        fd = os.open(log_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        log = stack.enter_context(os.fdopen(fd, "wb"))
        started = time.monotonic()
        try:
            vault = Vault(child.resolve(), database.resolve())
            stack.callback(vault.close)
            unlock_fields = {} if test_unlock is None else {"test_password": test_unlock, "test_native": True}
            vault.request("unlock", timeout=unlock_timeout, **unlock_fields)
        except Failure as error:
            log_event(log, "unlock", error.code, started)
            raise
        log_event(log, "unlock", "unlocked", started)
        chrome = Chrome(stack.enter_context(listener(directory / "chrome.sock")), key)
        stack.callback(chrome.close)
        control = stack.enter_context(listener(directory / "request.sock"))
        print("KDBX task ready.", flush=True)
        serve(control, sites, vault, chrome, log)


def _reload_with(chrome, expected_version):
    request_id = secrets.token_hex(16)
    error_code = "chrome_bridge_unavailable"
    try:
        chrome.connect()
        chrome.connection.settimeout(5)
        error_code = "extension_reload_protocol_unavailable"
        send(chrome.stream, {"op": "prepare_reload", "id": request_id})
        before = receive(chrome.stream)
        if before.get("id") != request_id:
            raise Failure(error_code)
        if before.get("op") == "reload_failed" and before.get("error") in (
            "task_already_active", "login_inspection_pending", "extension_reload_unconfirmed"
        ):
            raise Failure(before["error"])
        instance = before.get("instance")
        if before.get("op") != "reload_ready" or not isinstance(instance, str) or not instance:
            raise Failure(error_code)

        error_code = "extension_reload_disconnect_unconfirmed"
        send(chrome.stream, {"op": "commit_reload", "id": request_id})
        try:
            receive(chrome.stream)
        except Failure as error:
            if error.code != "connection_closed":
                raise
        else:
            raise Failure(error_code)
        chrome.close()

        error_code = "extension_reload_reconnect_unconfirmed"
        chrome.connect()
        chrome.connection.settimeout(5)
        send(chrome.stream, {"op": "extension_version", "id": request_id})
        after = receive(chrome.stream)
        new_instance = after.get("instance")
        if (after.get("op") != "extension_version" or after.get("id") != request_id
                or not isinstance(new_instance, str) or not new_instance or new_instance == instance):
            raise Failure("extension_reload_instance_unconfirmed")
        if after.get("version") != expected_version:
            raise Failure("extension_version_mismatch")
        return {"ok": True, "status": "extension_reloaded", "version": expected_version}
    except (OSError, ValueError):
        raise Failure(error_code) from None
    except Failure as error:
        if error.code == "connection_closed" or (error.code == "chrome_bridge_unavailable" and error_code != error.code):
            raise Failure(error_code) from None
        raise


def reload_extension(expected_version, key_path=None, chrome=None):
    if not re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}", expected_version):
        raise Failure("invalid_extension_version")
    if chrome is not None:
        return _reload_with(chrome, expected_version)
    directory = sockets()
    key = pair_key(key_path)
    with lock_task(directory / "active.lock"), ExitStack() as stack:
        owned = Chrome(stack.enter_context(listener(directory / "chrome.sock")), key)
        stack.callback(owned.close)
        return _reload_with(owned, expected_version)


def call(message, *, timeout=120):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(os.fspath(sockets() / "request.sock"))
            with client.makefile("rwb") as stream:
                send(stream, message)
                return receive(stream)
    except (OSError, ValueError):
        raise Failure("task_unavailable") from None
