import io
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from kdbx_ai.__main__ import parser
from kdbx_ai.broker import Chrome, request
from kdbx_ai.protocol import Failure
from kdbx_ai.config import Site


class LoginTests(unittest.TestCase):
    def test_registration_configuration_keeps_public_fields_separate(self):
        site = Site.load({"mode": "register", "steps": [{
            "url": "https://fixture.invalid/sign-up", "post_url": "https://fixture.invalid/api/sign-up",
            "fields": {"username": "#email", "password": "#password"}, "javascript": True,
            "fixed_fields": [{"selector": "#name", "value": "Synthetic Company"}],
        }], "success_url": "https://fixture.invalid/dashboard", "success_selector": "#signed-in"})
        self.assertEqual(site.mode, "register")
        self.assertEqual(site.browser_config()["mode"], "register")
        self.assertEqual(site.browser_config()["steps"][0]["fixed_fields"],
                         [{"selector": "#name", "value": "Synthetic Company"}])
        for css in ("#email", "#password"):
            with self.subTest(selector=css), self.assertRaises(ValueError):
                Site.load({**site.browser_config(), "steps": [{**site.browser_config()["steps"][0],
                    "fixed_fields": [{"selector": css, "value": "public"}]}]})
        for invalid in ["reset-password", True, None]:
            with self.assertRaises(ValueError):
                Site.load({**site.browser_config(), "mode": invalid})

    def test_register_command_requires_matching_site_operation(self):
        arguments = parser().parse_args(["register", "fixture", "--entry", "1" * 32, "--handoff", "codex"])
        message = {key: value for key, value in vars(arguments).items() if value is not None}
        chrome = Mock()
        site = SimpleNamespace(mode="register")
        request(message, {"fixture": site}, Mock(), chrome)
        chrome.login.assert_called_once()
        with self.assertRaisesRegex(Failure, "site_operation_mismatch"):
            request({**message, "op": "login"}, {"fixture": site}, Mock(), chrome)

    def test_verification_handoff_precedes_any_field_request(self):
        site = SimpleNamespace(steps=[SimpleNamespace(url="https://fixture.invalid/login", fields={})],
                               browser_config=lambda: {})
        chrome = Chrome(None, None)
        chrome.stream = io.BytesIO()
        chrome.connect = lambda: None
        reply = {"op": "complete", "id": "job", "status": "verification_required", "tab_id": 17,
                 "credentials_entered": False, "reason": "captcha"}
        with patch("kdbx_ai.broker.credentials", return_value=({}, False)), \
                patch("kdbx_ai.broker.secrets.token_hex", return_value="job"), \
                patch("kdbx_ai.broker.receive", return_value=reply):
            result = chrome.login("fixture", site, None, "1" * 32, False, False, "codex")
        self.assertEqual(result["status"], "verification_required")
        self.assertFalse(result["credentials_entered"])
        self.assertTrue(result["verification"]["captcha_click_allowed"])
        self.assertEqual(result["verification"]["max_attempts"], 3)
        self.assertEqual(result["verification"]["authorization_basis"], "plugin_use")

    def test_verification_handoff_rejects_private_or_malformed_results(self):
        site = SimpleNamespace(steps=[SimpleNamespace(url="https://fixture.invalid/login",
                               fields={"password": "#pass"})], browser_config=lambda: {})
        reply = {"op": "complete", "id": "job", "status": "verification_required", "tab_id": 17,
                 "credentials_entered": False, "reason": "captcha"}
        cases = [({"credentials_entered": value}, False) for value in (True, None, 0)]
        cases += [({"tab_id": value}, False) for value in (True, -1, 2147483648, "17")]
        cases += [({"reason": "page text"}, False), ({}, True)]
        for changes, after_fields in cases:
            with self.subTest(changes=changes, after_fields=after_fields):
                chrome = Chrome(None, None)
                chrome.stream = io.BytesIO()
                chrome.connect = lambda: None
                messages = ([{"op": "need_fields", "id": "job", "step": 0}] if after_fields else [])
                messages.append({**reply, **changes})
                with patch("kdbx_ai.broker.credentials", return_value=({"password": "synthetic"}, False)), \
                        patch("kdbx_ai.broker.secrets.token_hex", return_value="job"), \
                        patch("kdbx_ai.broker.receive", side_effect=messages), \
                        self.assertRaisesRegex(Failure, "chrome_bridge_unavailable"):
                    chrome.login("fixture", site, None, "1" * 32, False, False, "codex")

    def test_site_failure_returns_only_a_fixed_reason_code(self):
        site = SimpleNamespace(steps=[SimpleNamespace(fields={"username": "#user", "password": "#pass"})],
                               browser_config=lambda: {})
        chrome = Chrome(None, None)
        chrome.stream = io.BytesIO()
        chrome.connect = lambda: None
        messages = [{"op": "need_fields", "id": "job", "step": 0},
                    {"op": "failed", "id": "job", "error": "login_result_returned_to_password",
                     "site_reason": "invalid_credentials"}]
        with patch("kdbx_ai.broker.credentials", return_value=({"username": "synthetic", "password": "synthetic"}, False)), \
                patch("kdbx_ai.broker.secrets.token_hex", return_value="job"), \
                patch("kdbx_ai.broker.receive", side_effect=messages):
            result = chrome.login("fixture", site, None, "1" * 32, False, False, "codex")
        self.assertEqual(result, {"ok": False, "error": "login_result_returned_to_password",
                                  "site_reason": "invalid_credentials"})

    def test_javascript_submission_requires_explicit_boolean_configuration(self):
        step = {"url": "https://fixture.invalid/login", "post_url": "https://fixture.invalid/session",
                "fields": {"username": "#email", "password": "#password"}}
        def configured(value):
            return Site.load({"steps": [value], "success_url": "https://fixture.invalid/dashboard",
                              "success_selector": "#signed-in"}).browser_config()["steps"][0]["javascript"]
        self.assertFalse(configured(step))
        self.assertTrue(configured({**step, "javascript": True}))
        for invalid in ("true", 1, None, []):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                configured({**step, "javascript": invalid})

    def test_agent_writes_are_rejected_before_accessing_the_vault(self):
        vault, chrome = Mock(), Mock()
        for operation in ("write-url", "create-entry", "write_url", "create", "password", "totp", "connector_config"):
            with self.subTest(operation=operation), self.assertRaisesRegex(Failure, "^unsupported_operation$"):
                request({"op": operation, "site": "fixture", "entry_id": "1" * 32}, {}, vault, chrome)
        self.assertFalse(vault.mock_calls)
        self.assertFalse(chrome.mock_calls)
        for command in (["create-entry", "fixture", "--title", "Title", "--username", "name"],
                        ["write-url", "fixture", "--entry", "1" * 32]):
            with self.assertRaisesRegex(Failure, "^invalid_arguments$"):
                parser().parse_args(command)

    def test_default_and_explicit_handoff_route_to_chrome(self):
        chrome = Mock()
        site = SimpleNamespace(mode="login")
        base = {"op": "login", "site": "fixture", "entry_id": "1" * 32}
        for mode in ("none", "codex"):
            args = parser().parse_args(["login", "fixture", "--entry", "1" * 32, "--handoff", mode])
            request({key: value for key, value in vars(args).items() if value is not None}, {"fixture": site}, Mock(), chrome)
            chrome.login.assert_called_with("fixture", site, unittest.mock.ANY, "1" * 32, False, False, mode)
        self.assertEqual(parser().parse_args(["login", "fixture", "--entry", "1" * 32]).handoff, "none")
        for invalid in (True, "auto", [], {}):
            with self.assertRaisesRegex(Failure, "invalid_handoff_mode"):
                request({**base, "handoff": invalid}, {"fixture": site}, Mock(), chrome)

    def test_bridge_accepts_only_mode_specific_results(self):
        site = SimpleNamespace(steps=[], success_url="https://fixture.invalid/dashboard", browser_config=lambda: {})
        for mode, status, tab, accepted in (
            ("none", "signed_in", None, True),
            ("none", "user_action_required", None, True),
            ("codex", "agent_ready", 17, True),
            ("codex", "signed_in", 17, True),
            ("none", "agent_ready", None, False),
            ("none", "signed_in", 17, False),
            ("codex", "user_action_required", 17, False),
            ("codex", "signed_in", None, False),
        ):
            with self.subTest(mode=mode, status=status, tab=tab):
                chrome = Chrome(None, None)
                chrome.stream = io.BytesIO()
                chrome.connect = lambda: None
                reply = {"op": "complete", "id": "job", "status": status}
                if tab is not None:
                    reply["tab_id"] = tab
                with patch("kdbx_ai.broker.credentials", return_value=({}, False)), \
                        patch("kdbx_ai.broker.secrets.token_hex", return_value="job"), \
                        patch("kdbx_ai.broker.receive", return_value=reply):
                    if accepted:
                        result = chrome.login("fixture", site, None, "1" * 32, False, False, mode)
                        self.assertEqual("tab_id" in result, mode == "codex")
                        self.assertEqual(result["status"], status)
                        self.assertEqual("url" in result, status == "signed_in")
                    else:
                        with self.assertRaisesRegex(Failure, "chrome_bridge_unavailable"):
                            chrome.login("fixture", site, None, "1" * 32, False, False, mode)
