"""No network or external service credentials. Only fake drivers are used."""
import base64
import sys
import unittest
from unittest.mock import MagicMock, patch

from kdbx_ai.protocol import Failure
from kdbx_ai.service_credentials import check_request, enroll, status


class ServiceTests(unittest.TestCase):
    def test_no_target_override_or_unrestricted_operations(self):
        for values in ({"tool": "arbitrary"}, {"domain": "evil.invalid"}, {"arguments": {"sql": "query"}},
                       {"host": "other.invalid"}, {"action": "call"}):
            with self.assertRaisesRegex(Failure, "operation_not_allowed"):
                check_request({"connector": "postgres", "action": "status", **values}, {})

    def test_redirect_and_body_never_reach_caller(self):
        for kind, key in (("token", "token"), ("api-key", "key")):
            with patch("kdbx_ai.service_credentials.http.client.HTTPSConnection") as connect:
                conn = connect.return_value
                response = conn.getresponse.return_value.__enter__.return_value
                item = {"url": "https://example.invalid/ready", key: "synthetic"}
                response.status = 302
                with self.assertRaisesRegex(Failure, "^service_verification_failed$"):
                    status(kind, item)
                conn.request.assert_called_once()
                conn.close.assert_called_once()
                response.status = 200
                self.assertEqual(status(kind, item), {"ready": True})
                response.read.assert_not_called()
                with self.assertRaises(Failure):
                    status(kind, {**item, "url": "http://example.invalid/"})

    def test_postgres_fixed_query_and_transport(self):
        driver = MagicMock()
        with patch.dict(sys.modules, psycopg=driver):
            db = driver.connect.return_value.__enter__.return_value
            db.execute.return_value.fetchone.return_value = (1,)
            item = {"database": "fixture", "user": "fixture", "password": "synthetic", "host": "db.example.invalid"}
            self.assertTrue(status("postgres", item)["ready"])
            self.assertEqual(driver.connect.call_args.kwargs["sslmode"], "verify-full")
            db.execute.assert_called_once_with("SELECT 1")
            with self.assertRaises(Failure):
                status("postgres", {**item, "database": "host=other.invalid"})
            driver.connect.assert_called_once()

    def test_ssh_host_pinning_and_close(self):
        driver = MagicMock()
        with patch.dict(sys.modules, paramiko=driver):
            client = driver.SSHClient.return_value.__enter__.return_value
            item = {"host": "host.example.invalid", "user": "test", "password": "synthetic",
                    "host_key": base64.b64encode(b"fake").decode()}
            self.assertTrue(status("ssh", item)["ready"])
            client.get_host_keys.return_value.add.assert_called_once()
            self.assertFalse(client.connect.call_args.kwargs["look_for_keys"])
            self.assertFalse(client.connect.call_args.kwargs["allow_agent"])
            client.exec_command.assert_not_called()
            driver.SSHClient.return_value.__exit__.assert_called_once()

    def test_failed_rotation_leaves_old_identity_intact(self):
        with patch("kdbx_ai.connector_store.update") as update, patch(
                "kdbx_ai.service_credentials._web", side_effect=ValueError("synthetic-secret")):
            with self.assertRaisesRegex(Failure, "^service_verification_failed$"):
                enroll("config", "a" * 32, "token", {"url": "https://example.invalid"}, "synthetic-secret")
            update.assert_not_called()
