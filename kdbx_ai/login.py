import re
import time

from .protocol import Failure


def credentials(entry_id, vault):
    entry = vault.request("login", id=entry_id)
    fields = {key: entry.get(key) for key in ("username", "password")}
    if not all(isinstance(value, str) and value for value in fields.values()):
        raise Failure("entry_credentials_missing")
    return fields, entry.get("has_otp") is True


def fresh_otp(vault, entry_id):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        reply = vault.request("totp", id=entry_id)
        otp, valid_for = reply.get("otp"), reply.get("valid_for")
        if not isinstance(otp, str) or not re.fullmatch(r"[A-Za-z0-9]{4,10}", otp):
            raise Failure("otp_unavailable")
        if type(valid_for) is not int or not 0 <= valid_for <= 3600:
            raise Failure("otp_unavailable")
        if valid_for >= 8:
            return otp
        time.sleep(valid_for + 0.25)
    raise Failure("otp_expiring")
