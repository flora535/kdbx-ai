import unittest
from unittest.mock import patch
from kdbx_ai.camoufox_login import check_state, validate_site, validate_public_site
from kdbx_ai.protocol import Failure


class BrowserPolicyTests(unittest.TestCase):
    def test_private_network_recipient_rejected(self):
        with patch('socket.getaddrinfo', return_value=[(2,1,6,'',('127.0.0.1',443))]):
            with self.assertRaises(Failure):
                validate_public_site(self.site())

    def test_public_https_recipient_allowed(self):
        with patch('socket.getaddrinfo', return_value=[(2,1,6,'',('93.184.215.14',443))]):
            self.assertEqual(validate_public_site(self.site()),self.site())

    def site(self):
        return dict(mode="register", url="https://example.com/signup", post_url="https://example.com/signup",
                    success_url="https://example.com/account", success_selector="#account", submit="#submit",
                    fields={"username": "#email", "password": "#password", "confirm_password": "#confirm"})

    def test_cross_origin_submission_rejected(self):
        site = self.site()
        site["post_url"] = "https://other.example/steal"
        with self.assertRaises(Failure):
            validate_site(site)

    def test_registration_reuses_password_field(self):
        self.assertEqual(validate_site(self.site())["fields"]["confirm_password"], "#confirm")

    def test_public_fields_cannot_replace_credential_selectors(self):
        for selector in self.site()["fields"].values():
            with self.subTest(selector=selector), self.assertRaisesRegex(Failure, "invalid_site_config"):
                validate_site({**self.site(), "fixed_fields": [{"selector": selector, "value": "public"}]})

    def test_password_cannot_cross_handoff(self):
        with self.assertRaises(Failure):
            check_state({"origins": [{"origin": "https://example.com", "localStorage": [{"value": "test-secret"}]}]},
                        "test-secret", ("https", "example.com", 443))

    def test_unrelated_origin_rejected(self):
        with self.assertRaises(Failure):
            check_state({"origins": [{"origin": "https://other.example"}]}, "test-secret", ("https", "example.com", 443))

    def test_session_cookie_allowed(self):
        state = {"cookies": [{"domain": "example.com", "value": "session-token"}], "origins": []}
        self.assertEqual(check_state(state, "test-secret", ("https", "example.com", 443)), state)


if __name__ == "__main__":
    unittest.main()
