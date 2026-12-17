import os
import select
import subprocess
import time

from .config import ENTRY_ID
from .protocol import Failure, MAX_MESSAGE, decode, send


MAX_UNLOCK_FD = 1_000_000

VAULT_ERRORS = {
    **{code: code for code in (
        "version_conflict", "request_conflict", "invalid_group", "invalid_request", "invalid_history",
        "invalid_entry_state", "entry_unavailable", "operation_pending", "operation_state_conflict",
        "operation_conflict", "unknown_operation", "recycle_disabled", "already_recycled", "protected_field",
        "duplicate_group", "duplicate_account", "backup_failed", "commit_uncertain", "vault_busy",
        "generation_failed", "vault_verification_failed", "ambiguous_group", "ambiguous_entry",
    )},
    "invalid connector credential": "invalid_connector_credential",
    "secure input unavailable": "unlock_secure_input_unavailable",
    "secure input lost": "unlock_secure_input_lost",
    "empty master password": "unlock_empty",
    "key derivation failed": "unlock_key_derivation_failed",
    "database authentication failed": "vault_authentication_failed",
    "database open failed": "vault_open_failed",
    "invalid database": "vault_invalid",
    "unlock cancelled": "unlock_cancelled",
    "unlock credential unavailable": "unlock_credential_unavailable",
    "unlock credential invalid": "unlock_credential_invalid",
    "database file unreadable": "vault_unreadable",
    "entry not found": "entry_not_found",
    "ambiguous entry id": "ambiguous_entry_id",
    "entry metadata too large": "entry_metadata_too_large",
    "otp unavailable": "otp_unavailable",
    "database file changed on disk": "vault_changed",
    "database changed during unlock": "vault_changed",
    "writer lock unavailable": "vault_busy",
    "url write declined": "url_write_declined",
    "save failed": "save_failed",
    "invalid request": "invalid_request",
    "password generation failed": "generation_failed",
}


class Vault:
    def __init__(self, executable, database, *, unlock_fd=None):
        """Start a vault child.

        ``unlock_fd`` is an optional readable descriptor carrying the master
        password.  It is passed to the child through ``pass_fds`` and named by
        ``KDBX_AI_UNLOCK_FD``.  Ownership transfers to Vault: the parent copy
        is closed immediately after spawn, so the credential is consumed once.
        Release children require this descriptor. Mac unattended operation uses
        the native broker, which reads Keychain without returning secrets here.
        """
        environment = os.environ.copy()
        # Never let a stale value point the child at an unrelated descriptor.
        environment.pop("KDBX_AI_UNLOCK_FD", None)
        pass_fds = ()
        if unlock_fd is not None:
            if (isinstance(unlock_fd, bool) or not isinstance(unlock_fd, int)
                    or not 2 < unlock_fd < MAX_UNLOCK_FD):
                raise Failure("invalid_arguments")
            try:
                os.fstat(unlock_fd)
            except OSError:
                raise Failure("invalid_arguments") from None
            pass_fds = (unlock_fd,)
            environment["KDBX_AI_UNLOCK_FD"] = str(unlock_fd)
            environment["QT_QPA_PLATFORM"] = "offscreen"
        try:
            self.process = subprocess.Popen(
                [os.fspath(executable), os.fspath(database)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=environment,
                pass_fds=pass_fds,
            )
        except OSError:
            raise Failure("vault_child_unavailable") from None
        finally:
            if unlock_fd is not None:
                try:
                    os.close(unlock_fd)
                except OSError:
                    pass
        self.pending = bytearray()

    def request(self, op, *, timeout=30, **fields):
        process = self.process
        try:
            send(process.stdin, {"op": op, **fields})
            deadline = time.monotonic() + timeout
            while b"\n" not in self.pending:
                remain = deadline - time.monotonic()
                if remain <= 0 or not select.select([process.stdout], [], [], remain)[0]:
                    raise TimeoutError
                data = os.read(process.stdout.fileno(), 4096)
                if not data or len(self.pending) + len(data) > MAX_MESSAGE:
                    raise OSError
                self.pending.extend(data)
            line, rest = self.pending.split(b"\n", 1)
            self.pending[:] = rest
            response = decode(line)
        except TimeoutError:
            self.stop()
            raise Failure("unlock_timeout" if op == "unlock" else "vault_child_failed") from None
        except (OSError, ValueError, Failure):
            self.stop()
            raise Failure("vault_child_failed") from None
        if response.get("ok") is not True:
            error = response.get("error")
            raise Failure(VAULT_ERRORS.get(error, "vault_operation_failed")
                          if isinstance(error, str) else "vault_operation_failed")
        return response

    def create(self, title, username, url):
        result = self.request("create", title=title, username=username, url=url)
        entry_id = result.get("id")
        if not isinstance(entry_id, str) or not ENTRY_ID.fullmatch(entry_id):
            raise Failure("vault_child_failed")
        return entry_id

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.process.stdin.close()
        self.process.stdout.close()
        self.pending.clear()

    def close(self):
        if self.process.poll() is None:
            try:
                self.request("close")
                self.process.wait(timeout=2)
            except (Failure, subprocess.TimeoutExpired):
                pass
        self.stop()
