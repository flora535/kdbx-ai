import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from pykeepass import PyKeePass, create_database

from kdbx_ai.bing import connector_request, status
from kdbx_ai.bing_enroll import enroll, main as enrollment_main
from kdbx_ai.connector_store import migrate, readblob
from kdbx_ai.protocol import Failure
from kdbx_ai.seo_access import connector_request as dispatch


URL = "https://site.example/"
CONFIG = {"site_url": URL, "allowed_urls": [URL, URL + "zh/"], "key": "test-secret-key"}
VAULT_ID = "a" * 32
MASTER = "synthetic-bing-master-42"
LEGACY = {"inbox": {"headers": {"Authorization": "unchanged"}},
          "bing": {"site_url": URL, "allowed_urls": [URL]}}


def enrollment_files(directory):
    root = Path(directory)
    database = root / "vault.kdbx"
    create_database(str(database), password=MASTER).save()
    os.chmod(database, 0o600)
    (root / "credentials").mkdir(mode=0o700)
    master = root / "credentials" / ("master-" + VAULT_ID)
    master.write_text(MASTER)
    master.chmod(0o600)
    config = root / "config.json"
    config.write_text(json.dumps({"vaults": [{"id": VAULT_ID, "name": "Synthetic", "database": str(database), "master_credential": "vaults_master-" + VAULT_ID}]}))
    config.chmod(0o644)
    source = root / "connectors.json"
    source.write_text(json.dumps(LEGACY))
    source.chmod(0o600)
    migrate(config, source, VAULT_ID)
    return config, database


def stored_entry(database):
    return PyKeePass(str(database), password=MASTER).find_entries(
        title="Connector credentials", first=True)


class BingTests(unittest.TestCase):
    def call(self, fetch, tool="get_url_info", arguments=None):
        return connector_request({"action": "call", "tool": tool,
            "arguments": arguments if arguments is not None else {"url": URL}}, CONFIG, fetch)

    def test_introspection_without_credentials_does_not_fetch_or_expose_secrets(self):
        fetch = Mock()
        tools = connector_request({"action": "tools"}, {}, fetch)
        self.assertEqual(len(tools["tools"]), 3)
        self.assertFalse(status({})["ready"])
        self.assertEqual(status({**CONFIG, "key": ""})["reason"], "bing_auth_required")
        self.assertNotIn(CONFIG["key"], json.dumps(status(CONFIG)))
        fetch.assert_not_called()
        self.assertEqual(dispatch({"connector": "bing", "action": "status"}, {})["reason"], "bing_not_configured")

    def test_only_reads_for_exact_allowlisted_urls(self):
        fetch = Mock()
        for tool, arguments in [("SubmitUrl", {"url": URL}),
                ("get_url_info", {"url": "https://other.example/"}),
                ("get_url_info", {"url": URL + "zh"}),
                ("get_url_info", {"url": URL, "siteUrl": "https://other.example/"}),
                ("get_page_query_stats", {"url": URL, "limit": True}),
                ("get_page_query_stats", {"url": URL, "limit": 51})]:
            with self.subTest(tool=tool, arguments=arguments), self.assertRaises(Failure):
                self.call(fetch, tool, arguments)
        fetch.assert_not_called()

    def test_url_parameter_has_no_json_quotes_and_window_is_unknown(self):
        fetch = Mock(return_value=({"d": {"Url": URL, "Clicks": 0, "Impressions": 0}}, None))
        result = self.call(fetch, "get_url_traffic_info")
        target, headers = fetch.call_args.args
        parsed = urlsplit(target)
        self.assertEqual(parsed.netloc, "ssl.bing.com")
        self.assertTrue(parsed.path.endswith("/GetUrlTrafficInfo"))
        params = parse_qs(parsed.query)
        self.assertEqual(params["siteUrl"], [URL])
        self.assertEqual(params["url"], [URL])
        self.assertEqual(params["apikey"], [CONFIG["key"]])
        self.assertEqual(result["data"]["Clicks"], 0)
        self.assertIsNone(result["date_range"])
        self.assertEqual(result["completeness"], "not_documented")

    def test_query_page_parameter_has_no_json_quotes(self):
        fetch = Mock(return_value=({"d": []}, None))
        self.call(fetch, "get_page_query_stats")
        params = parse_qs(urlsplit(fetch.call_args.args[0]).query)
        self.assertEqual(params["page"], [URL])

    def test_crawl_evidence_is_not_an_index_verdict(self):
        result = self.call(Mock(return_value=({"d": {"Url": URL, "HttpStatus": 0}}, None)))
        self.assertEqual(result["data"]["HttpStatus"], 0)
        self.assertNotIn("indexed", result["data"])

    def test_query_sample_retains_dates_and_reports_truncation(self):
        rows = [{"Query": str(i), "Clicks": 0, "Date": "/Date(1316156400000-0700)/"} for i in range(3)]
        result = self.call(Mock(return_value=({"d": rows}, None)), "get_page_query_stats", {"url": URL, "limit": 2})
        self.assertEqual(result["returned_rows"], 3)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["data"]), 2)
        self.assertEqual(result["data"][0]["Date"], rows[0]["Date"])

    def test_upstream_errors_never_echo_key_or_request_url(self):
        for http, expected in [(401, "bing_auth_rejected"), (403, "bing_auth_rejected"),
                              (429, "bing_rate_limited"), (400, "bing_upstream_http_400")]:
            error = HTTPError("https://ssl.bing.com/?apikey=" + CONFIG["key"], http, CONFIG["key"], {}, None)
            with self.subTest(http=http), self.assertRaises(Failure) as caught:
                self.call(Mock(side_effect=error))
            self.assertEqual(caught.exception.code, expected)
            self.assertNotIn(CONFIG["key"], str(caught.exception))
        for payload in [{"Message": CONFIG["key"]}, {"d": None}, {"d": {"ErrorCode": 7, "Message": CONFIG["key"]}}]:
            with self.subTest(payload=payload), self.assertRaises(Failure):
                self.call(Mock(return_value=(payload, None)))

    def test_http_400_preserves_only_the_official_error_enum(self):
        for number, expected in [(3, "invalid_api_key"), (7, "invalid_url"),
                                 (8, "invalid_parameter"), (14, "not_authorized")]:
            payload = {"ErrorCode": number, "Message": CONFIG["key"]}
            body = io.BytesIO(json.dumps(payload).encode())
            error = HTTPError("https://ssl.bing.com/?apikey=" + CONFIG["key"], 400,
                              CONFIG["key"], {}, body)
            with self.subTest(number=number), self.assertRaises(Failure) as caught:
                self.call(Mock(side_effect=error))
            self.assertEqual(caught.exception.code, "bing_api_" + expected)
            self.assertNotIn(CONFIG["key"], str(caught.exception))
            self.assertTrue(body.closed)
        for payload in [{"ErrorCode": CONFIG["key"]}, {"ErrorCode": True}, {"ErrorCode": 999}]:
            with self.subTest(payload=payload), self.assertRaises(Failure) as caught:
                self.call(Mock(return_value=({"d": payload}, None)))
            self.assertEqual(caught.exception.code, "bing_upstream_error")
        for raw in [b"<html>not JSON</html>", b"x" * 65537]:
            error = HTTPError("https://ssl.bing.com/", 400, "failure", {}, io.BytesIO(raw))
            with self.subTest(size=len(raw)), self.assertRaises(Failure) as caught:
                self.call(Mock(side_effect=error))
            self.assertEqual(caught.exception.code, "bing_upstream_http_400")

    def test_enrollment_validates_before_atomic_write_and_preserves_other_connectors(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = enrollment_files(directory)
            original_config = config.read_bytes()
            original_database = database.read_bytes()
            backups = set(Path(directory).glob(".vault.kdbx.backup-*"))
            with patch("kdbx_ai.bing_enroll.request_json", side_effect=Failure("bing_auth_rejected")):
                with self.assertRaises(Failure):
                    enroll(config, URL, "invalid-test-key", VAULT_ID)
            self.assertEqual(config.read_bytes(), original_config)
            self.assertEqual(database.read_bytes(), original_database)
            self.assertEqual(set(Path(directory).glob(".vault.kdbx.backup-*")), backups)
            sites = [{"Url": URL.rstrip("/"), "IsVerified": True, "AuthenticationCode": "private-code"}]
            with patch("kdbx_ai.bing_enroll.request_json", return_value=({"d": sites}, None)) as fetch:
                enroll(config, URL, "new-test-key", VAULT_ID)
            target = urlsplit(fetch.call_args.args[0])
            self.assertTrue(target.path.endswith("/GetUserSites"))
            self.assertEqual(parse_qs(target.query), {"apikey": ["new-test-key"]})
            fetch.assert_called_once()
            after = readblob(config, VAULT_ID)
            self.assertEqual(after["inbox"], LEGACY["inbox"])
            self.assertEqual(after["bing"]["key"], "new-test-key")
            self.assertEqual(after["bing"]["site_url"], URL.rstrip("/"))
            self.assertNotIn("private-code", json.dumps(after))
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o644)
            self.assertFalse(stored_entry(database).url)
            self.assertEqual(list(Path(directory).glob(".connector-*")), [])
            saved_config = config.read_bytes()
            saved_database = database.read_bytes()
            with self.assertRaises(Failure) as caught:
                enroll(config, URL, "replacement", VAULT_ID)
            self.assertEqual(caught.exception.code, "bing_already_enrolled")
            self.assertEqual(config.read_bytes(), saved_config)
            self.assertEqual(database.read_bytes(), saved_database)

    def test_enrollment_requires_target_site_verified_and_keeps_failed_keys_unsaved(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = enrollment_files(directory)
            original_config = config.read_bytes()
            original_database = database.read_bytes()
            backups = set(Path(directory).glob(".vault.kdbx.backup-*"))
            for data, expected in [([], "bing_site_not_in_account"),
                    ([{"Url": URL + "other/", "IsVerified": True}], "bing_site_not_in_account"),
                    ([{"Url": URL, "IsVerified": False}], "bing_site_not_verified"),
                    ([{"Url": URL, "IsVerified": "true"}], "bing_site_not_verified"),
                    ({"Url": URL}, "bing_invalid_response")]:
                with self.subTest(data=data), patch("kdbx_ai.bing_enroll.request_json",
                        return_value=({"d": data}, None)), self.assertRaises(Failure) as caught:
                    enroll(config, URL, "failed-test-key", VAULT_ID)
                self.assertEqual(caught.exception.code, expected)
                self.assertEqual(config.read_bytes(), original_config)
                self.assertEqual(database.read_bytes(), original_database)
                self.assertEqual(set(Path(directory).glob(".vault.kdbx.backup-*")), backups)

    def test_enrollment_rejects_symlink_config(self):
        with tempfile.TemporaryDirectory() as directory:
            config, _ = enrollment_files(directory)
            link = Path(directory) / "link"
            link.symlink_to(config)
            with self.assertRaises(Failure) as caught:
                enroll(link, URL, "test-key", VAULT_ID)
            self.assertEqual(caught.exception.code, "unsafe_config")

    def test_enrollment_requires_tty_before_requesting_secret(self):
        with patch('sys.argv', ['bing_enroll', '--vault', VAULT_ID, '--site-url', URL]), \
             patch('kdbx_ai.bing_enroll.os.geteuid', return_value=0), \
             patch('sys.stdin.isatty', return_value=False), \
             patch('kdbx_ai.bing_enroll.getpass.getpass') as read_secret, \
             redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                enrollment_main()
            self.assertEqual(caught.exception.code, 2)
            read_secret.assert_not_called()


if __name__ == "__main__":
    unittest.main()
