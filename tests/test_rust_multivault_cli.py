import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest


CLI = Path("target/release/kda").resolve()


@unittest.skipUnless(CLI.is_file(), "Build the release CLI first")
class RustMultiVaultCliTests(unittest.TestCase):
    def exchange(self, arguments, reply):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "request.sock")
            received = []
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path); listener.listen(); listener.settimeout(5)
                def server():
                    with listener.accept()[0] as connection, connection.makefile("rwb") as stream:
                        received.append(json.loads(stream.readline()))
                        stream.write(json.dumps(reply).encode() + b"\n"); stream.flush()
                worker = threading.Thread(target=server)
                worker.start()
                if sys.platform == "darwin":
                    site = "--tab=17"
                else:
                    site = str(Path(folder) / "site.json")
                    Path(site).write_text('{"mode":"login"}')
                args = [site if v == "SITE" else v for v in arguments]
                result = subprocess.run([str(CLI), "--socket", path, *args], capture_output=True, timeout=10)
                worker.join(6)
                self.assertFalse(worker.is_alive())
                return result, received[0]

    def test_python_mac_entrypoint_delegates_all_vault_arguments_to_rust(self):
        from unittest import mock
        from kdbx_ai.__main__ import main
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(sys, "argv", ["kdbx-ai", "entries", "--vault", "a" * 32]), mock.patch("os.execv") as execute:
            self.assertEqual(main(), 0)
            self.assertEqual(execute.call_args.args[1][1:], ["entries", "--vault", "a" * 32])

    def test_status_reports_keychain_lock_without_starting_enrollment(self):
        locked = {"ok": False, "error": "keychain_locked"}
        result, request = self.exchange(["status"], locked)
        self.assertEqual(request, {"op": "status"})
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), locked)
        self.assertEqual(result.stderr, b"")

    def test_default_search_and_explicit_scope_use_the_actual_socket_protocol(self):
        _, query = self.exchange(["entries", "--query", "github"], {"ok": True})
        self.assertNotIn("vault_id", query)
        self.assertEqual(query["query"], "github")
        _, query = self.exchange(["entries", "--vault", "a" * 32], {"ok": True})
        self.assertEqual(query["vault_id"], "a" * 32)

    def test_management_binds_vault_and_refuses_unscoped_success(self):
        args = ["manage", "show", "--vault", "a" * 32, "--json", json.dumps({"id": "e" * 32})]
        reply, sent = self.exchange(args, {"ok": True, "vault_id": "a" * 32})
        self.assertEqual(reply.returncode, 0)
        self.assertEqual(sent, {"op": "manage", "vault_id": "a" * 32, "args": {"action": "show", "id": "e"*32}})
        denied, _ = self.exchange(args, {"ok": True, "vault_id": "b" * 32})
        self.assertNotEqual(denied.returncode, 0)

    def test_login_keeps_both_identifiers_and_rejects_mismatched_reply(self):
        arguments = ["login", "SITE", "--vault", "b" * 32, "--entry", "e" * 32]
        if sys.platform != "darwin":
            arguments += ["--state", "/unused-synthetic-state"]
        reply = {"ok": True, "vault_id": "b" * 32, "entry_id": "e" * 32}
        if sys.platform == "darwin":
            reply["tab_id"] = 17
        result, request = self.exchange(arguments, reply)
        if sys.platform == "darwin":
            self.assertEqual(request["tab_id"], 17)
            self.assertNotIn("site", request)
            rejected, _ = self.exchange(arguments, {**reply, "tab_id": 18})
            self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(request["vault_id"], "b" * 32)
        self.assertEqual(request.get("entry_id", request.get("entry")), "e" * 32)
        result, _ = self.exchange(arguments, {**reply, "vault_id": "a" * 32})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["error"], "request_scope_mismatch")

    def test_missing_vault_and_missing_pagination_snapshot_fail_before_connecting(self):
        for arguments, error in ((["login", "--tab=17" if sys.platform == "darwin" else "SITE", "--entry", "e" * 32], "vault_required"),
                                 (["entries", "--offset", "20"], "pagination_snapshot_required")):
            result = subprocess.run([str(CLI), "--socket", "/nonexistent-synthetic.sock", *arguments], capture_output=True)
            self.assertEqual(json.loads(result.stdout)["error"], error)
