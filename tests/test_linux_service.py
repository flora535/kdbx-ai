"""Synthetic tests for the Linux socket service and CLI.

No test reads a real vault, credential, browser profile or network target.
"""

import json
import os
from pathlib import Path
import socket
import stat
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from kdbx_ai import linux_client, linux_service
from kdbx_ai.protocol import Failure


def file_info(mode=stat.S_IFREG | 0o644, uid=0, size=0):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_size=size)


class ConfigTests(unittest.TestCase):
    def test_systemd_fixture_preserves_inserted_paths(self):
        from tests.smoke_systemd_linux import service_text

        prefix = Path("/var/lib/kdbx-ai-runtime-validation")
        token = "kdbx-ai-smoke-validation"
        text = service_text(Path(__file__).resolve().parents[1] / "deploy", prefix,
                            token, "synthetic-user", "synthetic.socket",
                            Path("/etc/synthetic/config.json"), Path("/etc/synthetic/master"))
        self.assertIn(f"ExecStart={prefix}/current/venv/bin/python -m ", text)
        for name, directory in (("HOME", "%S"), ("XDG_STATE_HOME", "%S"),
                                ("XDG_CACHE_HOME", "%C")):
            self.assertIn(f"Environment={name}={directory}/{token}", text.splitlines())

    def test_root_owned_regular_nonwritable_config(self):
        self.assertTrue(linux_service.safe_config(file_info()))
        self.assertFalse(linux_service.safe_config(file_info(uid=501)))
        self.assertFalse(linux_service.safe_config(file_info(mode=stat.S_IFREG | 0o664)))
        self.assertFalse(linux_service.safe_config(file_info(mode=stat.S_IFREG | 0o646)))
        self.assertFalse(linux_service.safe_config(file_info(mode=stat.S_IFDIR | 0o755)))

    def test_load_config_checks_owner_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text('{"database":"/tmp/kdbx"}', encoding="utf-8")
            size = path.stat().st_size
            with mock.patch.object(linux_service.os, "fstat",
                                   return_value=file_info(size=size)):
                self.assertEqual(linux_service.load_config(path),
                                 {"database": "/tmp/kdbx"})
            with mock.patch.object(linux_service.os, "fstat",
                                   return_value=file_info(uid=501, size=size)):
                with self.assertRaisesRegex(Failure, "^unsafe_config$"):
                    linux_service.load_config(path)
            link = Path(directory) / "config.link"
            link.symlink_to(path)
            with self.assertRaisesRegex(Failure, "^unsafe_config$"):
                linux_service.load_config(link)


class ClientUidTests(unittest.TestCase):
    def test_numeric_and_named_client(self):
        self.assertEqual(linux_service.client_uid({"client_uid": 1000}), 1000)
        with mock.patch.object(linux_service.pwd, "getpwnam",
                               return_value=SimpleNamespace(pw_uid=1001)):
            self.assertEqual(linux_service.client_uid({"client_user": "agent"}), 1001)

    def test_root_or_missing_client_is_invalid(self):
        for config in ({"client_uid": 0}, {"client_uid": -1}, {"client_uid": True},
                       {"client_uid": "1000"}, {}):
            with self.subTest(config=config):
                with self.assertRaisesRegex(Failure, "^invalid_config$"):
                    linux_service.client_uid(config)


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "database": "/var/lib/kdbx-ai/seo.kdbx",
            "child": "/opt/kdbx-ai/current/libexec/kdbx-ai-vault",
            "socket": "/run/kdbx-ai/broker.sock",
            "entry": "a" * 32,
        }
        self.broker = linux_service.Broker(self.config, Path("/synthetic-credentials"))

    def test_writes_and_unknown_operations_are_rejected_before_vault(self):
        with mock.patch.object(linux_service, "Vault") as vault:
            for operation in ("create", "write_url", "totp", "connector_config", "unknown"):
                with self.subTest(operation=operation):
                    with self.assertRaisesRegex(Failure, "^operation_not_allowed$"):
                        self.broker.handle({"op": operation, "id": "b" * 32})
            with self.assertRaisesRegex(Failure, "^invalid_request$"):
                self.broker.handle({"op": "status", "password": "not-accepted"})
            vault.assert_not_called()

    def test_registration_intent_is_checked_before_vault_access(self):
        with mock.patch.object(linux_service, "Vault") as vault:
            with self.assertRaisesRegex(Failure, "site_operation_mismatch"):
                self.broker.handle({"op": "register", "site": {"mode": "login"}, "entry": "a" * 32})
            vault.assert_not_called()

    def test_connector_reads_only_the_configured_kdbx_entry(self):
        self.config["connector_entry"] = "b" * 32
        payload = {"bing": {"key": "synthetic-api-key", "site_url": "https://example.com/"}}
        vault = mock.Mock()
        vault.request.side_effect = [{"ok": True}, {"ok": True, "configuration": payload}]
        request = {"op": "connector", "connector": "bing", "action": "status"}
        with mock.patch.object(linux_service, "Vault", return_value=vault), \
                mock.patch.object(linux_service, "open_master", return_value=9), \
                mock.patch("kdbx_ai.seo_access.connector_request", return_value={"ready": True}) as upstream:
            self.assertEqual(self.broker.handle(request), ({"ok": True, "result": {"ready": True}}, None))
        self.assertEqual(vault.request.call_args_list, [mock.call("unlock"), mock.call("connector_config", id="b" * 32)])
        upstream.assert_called_once_with(request, payload)
        vault.close.assert_called_once()

    def test_no_connector_reference_never_opens_a_vault(self):
        with mock.patch.object(linux_service, "Vault") as vault:
            with self.assertRaisesRegex(Failure, "^connector_not_configured$"):
                self.broker.handle({"op": "connector", "connector": "bing"})
            vault.assert_not_called()

    def test_query_and_offset_validation_happens_before_vault(self):
        cases = (
            ({"op": "entries", "query": 1, "offset": 0}, "invalid_query"),
            ({"op": "entries", "query": "x" * 1025, "offset": 0}, "invalid_query"),
            ({"op": "entries", "query": "x", "offset": -1}, "invalid_offset"),
            ({"op": "entries", "query": "x", "offset": "0"}, "invalid_offset"),
            ({"op": "entries", "query": "x", "offset": True}, "invalid_offset"),
            ({"op": "entries", "query": "x", "offset": 1_000_001}, "invalid_offset"),
            ({"op": "entries", "query": "x"}, "invalid_request"),
            ({"op": "entries", "query": "x", "offset": 0, "write": True}, "invalid_request"),
        )
        with mock.patch.object(linux_service, "Vault") as vault:
            for request, code in cases:
                with self.subTest(request=request):
                    with self.assertRaisesRegex(Failure, f"^{code}$"):
                        self.broker.handle(request)
            vault.assert_not_called()

    def test_entries_opens_read_only_child_and_returns_metadata(self):
        row = {"id": "b" * 32, "title": "Example", "groups": ["Root"],
               "domain": "example.com"}
        vault = mock.Mock()
        vault.request.side_effect = [
            {"ok": True},
            {"ok": True, "entries": [row], "next_offset": None},
        ]
        with mock.patch.object(linux_service, "Vault", return_value=vault) as factory, \
                mock.patch.object(linux_service, "open_master", return_value=7):
            result, state = self.broker.handle(
                {"op": "entries", "query": "example", "offset": 0})
        self.assertIsNone(state)
        self.assertEqual(result["entries"], [row])
        self.assertEqual(vault.request.call_args_list, [
            mock.call("unlock"),
            mock.call("entries", query="example", offset=0),
        ])
        vault.close.assert_called_once()
        factory.assert_called_once_with(self.config["child"], self.config["database"],
                                        unlock_fd=7)

    def login_case(self, site_url, child_domain, grants=None, authorized=True):
        site = {"url": site_url}
        config = dict(self.config)
        if grants is not None:
            config["login_hosts"] = grants
        broker = linux_service.Broker(config, Path("/synthetic-credentials"))
        vault = mock.Mock()
        vault.request.side_effect = [
            {"ok": True},
            {"ok": True, "username": "u", "password": "synthetic-password",
             "domain": child_domain},
        ]
        runner = mock.Mock(return_value=({"status": "signed_in"}, None))
        with mock.patch.object(linux_service, "validate_public_site", return_value=site), \
                mock.patch.object(linux_service, "Vault", return_value=vault), \
                mock.patch.object(linux_service, "open_master", return_value=7), \
                mock.patch.object(linux_service, "run_login", runner):
            if authorized:
                result, state = broker.handle({"op": "login", "site": site})
            else:
                with self.assertRaisesRegex(Failure, "^entry_not_authorized$"):
                    broker.handle({"op": "login", "site": site})
        if authorized:
            self.assertEqual(result, {"ok": True, "status": "signed_in"})
            self.assertIsNone(state)
            runner.assert_called_once()
            self.assertNotIn("synthetic-password", json.dumps(result))
        else:
            runner.assert_not_called()
            vault.close.assert_called_once()
        return vault, runner

    def test_login_uses_configured_default_and_keeps_password_out_of_result(self):
        site = {"url": "https://example.invalid/"}
        vault = mock.Mock()
        vault.request.side_effect = [
            {"ok": True},
            {"ok": True, "username": "agent-user", "password": "synthetic-password",
             "domain": "example.invalid"},
        ]
        state = {"cookies": [{"name": "session", "value": "synthetic-cookie"}]}
        with mock.patch.object(linux_service, "validate_public_site", return_value=site), \
                mock.patch.object(linux_service, "Vault", return_value=vault), \
                mock.patch.object(linux_service, "open_master", return_value=7), \
                mock.patch.object(linux_service, "run_login",
                                  return_value=({"status": "signed_in"}, state)):
            result, returned_state = self.broker.handle({"op": "login", "site": site})
        self.assertEqual(result, {"ok": True, "status": "signed_in"})
        self.assertEqual(returned_state, state)
        self.assertNotIn("synthetic-password", json.dumps(result))
        self.assertEqual(vault.request.call_args_list, [
            mock.call("unlock"),
            mock.call("login", id=self.config["entry"]),
        ])

    def test_explicit_entry_overrides_default(self):
        site = {"url": "https://example.invalid/"}
        explicit = "c" * 32
        vault = mock.Mock()
        vault.request.side_effect = [
            {"ok": True},
            {"ok": True, "username": "u", "password": "p", "domain": "example.invalid"},
        ]
        with mock.patch.object(linux_service, "validate_public_site", return_value=site), \
                mock.patch.object(linux_service, "Vault", return_value=vault), \
                mock.patch.object(linux_service, "open_master", return_value=7), \
                mock.patch.object(linux_service, "run_login",
                                  return_value=({"status": "signed_in"}, None)):
            self.broker.handle({"op": "login", "site": site, "entry": explicit})
        self.assertEqual(vault.request.call_args_list[-1], mock.call("login", id=explicit))

    def test_login_accepts_only_matching_stored_host(self):
        self.login_case("https://stored.example/", "stored.example")
        self.login_case("https://evil.example/", "stored.example", authorized=False)
        self.login_case("https://stored.example/", "", authorized=False)
        self.login_case("http://stored.example/", "stored.example", authorized=False)

    def test_root_grant_is_exact_https_only_and_never_wildcarded(self):
        entry = self.config["entry"]
        self.login_case("https://approved.example/", "stored.example",
                        grants={entry: ["approved.example"]})
        self.login_case("https://evil.example/", "stored.example",
                        grants={entry: ["approved.example"]}, authorized=False)
        self.login_case("https://sub.approved.example/", "stored.example",
                        grants={entry: ["*.approved.example"]}, authorized=False)
        self.login_case("http://approved.example/", "stored.example",
                        grants={entry: ["approved.example"]}, authorized=False)

    def test_missing_or_invalid_entry_is_rejected_before_vault(self):
        broker = linux_service.Broker({key: value for key, value in self.config.items()
                                       if key != "entry"}, Path("/synthetic-credentials"))
        with mock.patch.object(linux_service, "validate_public_site") as public_site, \
                mock.patch.object(linux_service, "Vault") as vault:
            with self.assertRaisesRegex(Failure, "^entry_not_configured$"):
                broker.handle({"op": "login", "site": {}})
            with self.assertRaisesRegex(Failure, "^invalid_entry$"):
                broker.handle({"op": "login", "site": {}, "entry": "not-an-id"})
            with self.assertRaisesRegex(Failure, "^invalid_request$"):
                broker.handle({"op": "login", "site": {}, "password": "no"})
            vault.assert_not_called()
            public_site.assert_not_called()


class FakeStream:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeConnection:
    def __init__(self):
        self.timeout = None
        self.made_file = False
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def makefile(self, *args):
        self.made_file = True
        return FakeStream()

    def close(self):
        self.closed = True


class PeerTests(unittest.TestCase):
    def test_client_allows_cold_browser_start_without_extending_metadata_wait(self):
        for operation, timeout in (("login", 360), ("register", 360), ("status", 120)):
            with self.subTest(operation=operation), \
                    mock.patch.object(linux_client.socket, "socket") as connection, \
                    mock.patch.object(linux_client, "send"), \
                    mock.patch.object(linux_client, "receive", return_value={"ok": True}):
                self.assertEqual(linux_client.transact("/synthetic.sock", {"op": operation}),
                                 {"ok": True})
                connection.return_value.__enter__.return_value.settimeout.assert_called_once_with(timeout)

    def test_peer_uid_reads_linux_peercred(self):
        class Connection:
            def getsockopt(self, level, option, length):
                self.arguments = (level, option, length)
                return struct.pack("3i", 4321, 1000, 1000)

        connection = Connection()
        with mock.patch.object(linux_service.socket, "SO_PEERCRED", 17, create=True):
            self.assertEqual(linux_service.peer_uid(connection), 1000)
        self.assertEqual(connection.arguments, (socket.SOL_SOCKET, 17, 12))

    def test_unauthorized_uid_is_closed_without_parsing(self):
        connection = FakeConnection()
        broker = mock.Mock()
        linux_service.handle_connection(connection, broker, 1000,
                                        uid_getter=lambda _: 1001)
        self.assertIsNone(connection.timeout)
        self.assertFalse(connection.made_file)
        broker.handle.assert_not_called()

    def test_authorized_uid_gets_bounded_request_handling(self):
        connection = FakeConnection()
        broker = mock.Mock()
        broker.handle.return_value = ({"ok": True}, None)
        with mock.patch.object(linux_service, "receive", return_value={"op": "status"}), \
                mock.patch.object(linux_service, "send") as send:
            linux_service.handle_connection(connection, broker, 1000,
                                            uid_getter=lambda _: 1000)
        self.assertEqual(connection.timeout, 120)
        self.assertTrue(connection.made_file)
        broker.handle.assert_called_once_with({"op": "status"})
        send.assert_called_once()
        self.assertEqual(send.call_args.args[1], {"ok": True})


class ActivationTests(unittest.TestCase):
    def listener(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "broker.sock"
        source = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        source.bind(str(path))
        source.listen(1)
        self.addCleanup(source.close)
        return path, source

    def test_socket_activation_handoff_does_not_unlink(self):
        path, source = self.listener()
        descriptor = os.dup(source.fileno())
        environment = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
        with mock.patch.object(linux_service, "standalone_listener",
                               side_effect=AssertionError("standalone bind was used")):
            listener = linux_service.service_listener(
                {"socket": str(path)}, environment, fd=descriptor)
        self.addCleanup(listener.close)
        self.assertEqual(listener.family, socket.AF_UNIX)
        self.assertEqual(listener.getsockname(), str(path))
        self.assertTrue(path.exists())

    def test_no_activation_falls_back_to_standalone(self):
        sentinel = object()
        with mock.patch.object(linux_service, "standalone_listener",
                               return_value=sentinel) as standalone:
            self.assertIs(linux_service.service_listener(
                {"socket": "/run/kdbx-ai/broker.sock"}, {}), sentinel)
        standalone.assert_called_once_with("/run/kdbx-ai/broker.sock")

    def test_bad_activation_environment_is_rejected(self):
        path, source = self.listener()
        for environment in (
            {"LISTEN_PID": str(os.getpid() + 1), "LISTEN_FDS": "1"},
            {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "0"},
            {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2"},
            {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "abc"},
            {"LISTEN_PID": "not-a-pid", "LISTEN_FDS": "1"},
        ):
            descriptor = os.dup(source.fileno())
            try:
                with self.subTest(environment=environment):
                    with self.assertRaisesRegex(Failure, "^invalid_socket_activation$"):
                        linux_service.activation_listener(environment, fd=descriptor)
            finally:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        self.assertTrue(path.exists())

    def test_standalone_listener_is_world_connectable_but_directory_safe(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "broker.sock"
        listener = linux_service.standalone_listener(path)
        self.addCleanup(listener.close)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o666)
        self.assertTrue(linux_service.safe_socket_directory(path.parent))

    def test_world_writable_socket_directory_is_rejected(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        parent = Path(directory.name) / "unsafe"
        parent.mkdir()
        parent.chmod(0o777)
        with self.assertRaisesRegex(Failure, "^unsafe_socket_directory$"):
            linux_service.standalone_listener(parent / "broker.sock")


class ClientValidationTests(unittest.TestCase):
    def test_connector_uses_the_shared_client_and_validates_json_arguments(self):
        parser = linux_client.parser()
        arguments = parser.parse_args(["connector", "inbox", "call", "get_email", "--vault", "a" * 32, "--json", '{"mailboxId":"fixture"}'])
        self.assertEqual(linux_client.request_for(arguments), {
            "op": "connector", "vault_id": "a" * 32, "connector": "inbox", "action": "call", "tool": "get_email",
            "domain": "get_email", "arguments": {"mailboxId": "fixture"}})
        for invalid in ("[]", "broken", "null"):
            arguments.json = invalid
            with self.assertRaisesRegex(Failure, "invalid_connector_arguments"):
                linux_client.request_for(arguments)

    def test_cli_accepts_socket_before_or_after_operation_and_optional_entry(self):
        parser = linux_client.parser()
        self.assertEqual(parser.parse_args(["--socket", "/tmp/a", "status"]).socket,
                         "/tmp/a")
        self.assertEqual(parser.parse_args(["status", "--socket", "/tmp/b"]).socket,
                         "/tmp/b")
        arguments = parser.parse_args(
            ["login", "site.json", "--vault", "a" * 32, "--entry", "b" * 32, "--state", "state.json"])
        self.assertEqual(arguments.entry, "b" * 32)

    def test_query_offset_and_entry_validation(self):
        self.assertEqual(linux_client.query(""), "")
        self.assertEqual(linux_client.offset(0), 0)
        self.assertEqual(linux_client.offset(1_000_000), 1_000_000)
        self.assertEqual(linux_client.entry_id("a" * 32), "a" * 32)
        with self.assertRaisesRegex(Failure, "^invalid_query$"):
            linux_client.query("x" * 1025)
        with self.assertRaisesRegex(Failure, "^invalid_query$"):
            linux_client.query(1)
        for value in (-1, "0", True, 1_000_001):
            with self.subTest(value=value):
                with self.assertRaisesRegex(Failure, "^invalid_offset$"):
                    linux_client.offset(value)
        with self.assertRaisesRegex(Failure, "^invalid_entry$"):
            linux_client.entry_id("not-an-id")

    def test_state_write_is_exclusive_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            linux_client.write_state(path, {"cookies": []})
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")),
                             {"cookies": []})
            with self.assertRaisesRegex(Failure, "^state_file_exists$"):
                linux_client.write_state(path, {"cookies": ["changed"]})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")),
                             {"cookies": []})

    def test_login_state_is_written_not_printed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state = {"cookies": [{"name": "session", "value": "synthetic-cookie"}]}
            result = linux_client.finish_login(
                {"ok": True, "storage_state": state}, path)
            self.assertNotIn("storage_state", result)
            self.assertNotIn("synthetic-cookie", json.dumps(result))
            self.assertEqual(result["state_file"], str(path))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), state)


if __name__ == "__main__":
    unittest.main()
