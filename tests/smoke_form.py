"""Exercise the private form filler in isolated Chrome with synthetic credentials."""
import json
from pathlib import Path
import unittest
from urllib.parse import parse_qs

from playwright.sync_api import sync_playwright


LOGIN = "http://fixture.test/login"
POST = "http://fixture.test/api/auth/sign-in/email"
VALUES = {"username": "synthetic@example.test", "password": "synthetic-password"}
STEP = {"url": LOGIN, "post_url": POST,
        "fields": {"username": "#email", "password": "#password"}, "submit": "button[type=submit]"}
JS_STEP = {**STEP, "javascript": True}
SOURCE = (Path(__file__).resolve().parents[1] / "kdbx_ai/keepassxc-form.mjs").read_text().replace(
    "export async function", "async function", 1)


class FormSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(channel="chrome", headless=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()

    def setUp(self):
        self.context = self.browser.new_context()
        self.page = self.context.new_page()
        self.context.route("**/*", self.respond)

    def tearDown(self):
        self.context.close()

    def respond(self, route):
        if route.request.url == LOGIN:
            route.fulfill(content_type="text/html", body=self.html)
        elif route.request.url == POST:
            route.fulfill(content_type="application/json", body='{"ok":true}')
        else:
            route.abort()

    def open_form(self, attributes="", script="", button="", extra_inputs=""):
        self.html = (f'<form {attributes}>{extra_inputs}<input id="email" name="email" type="email">'
                     '<input id="password" name="password" type="password">'
                     f'<button type="submit" {button}>Sign in</button></form><script>{script}</script>')
        self.page.goto(LOGIN)

    def interact(self, values=None, step=JS_STEP):
        args = [step] if values is None else [step, values]
        return self.page.evaluate(f"args => ({SOURCE})(...args)", args)

    def test_javascript_form_without_method_or_action(self):
        self.open_form(script=f"""
            document.querySelector('form').addEventListener('submit', async event => {{
                event.preventDefault();
                await fetch({json.dumps(POST)}, {{method:'POST', body:JSON.stringify({{
                    email:document.querySelector('#email').value,
                    password:document.querySelector('#password').value
                }})}});
                document.body.dataset.submitted = 'yes';
            }});
        """)
        self.assertTrue(self.interact())
        self.assertFalse(self.page.locator('form').evaluate("form => form.hasAttribute('method')"))
        with self.page.expect_request(POST) as submitted:
            self.assertTrue(self.interact(VALUES))
        self.assertEqual(submitted.value.method, "POST")
        self.assertEqual(submitted.value.post_data_json,
                         {"email": VALUES["username"], "password": VALUES["password"]})
        self.page.wait_for_function("document.body.dataset.submitted === 'yes'")

    def test_registration_fills_public_name_and_private_credentials(self):
        self.open_form(extra_inputs='<input id="name" name="name" required>', script=f"""
            document.querySelector('form').addEventListener('submit', event => {{
                event.preventDefault();
                fetch({json.dumps(POST)}, {{method:'POST', body:JSON.stringify({{
                    name:document.querySelector('#name').value,
                    email:document.querySelector('#email').value,
                    password:document.querySelector('#password').value
                }})}});
            }});
        """)
        self.page.locator('#password').evaluate("input => input.autocomplete = 'new-password'")
        self.assertFalse(self.interact())
        step = {**JS_STEP, "mode": "register", "fixed_fields": [{"selector": "#name", "value": "Synthetic Company"}]}
        self.assertTrue(self.interact(step=step))
        with self.page.expect_request(POST) as submitted:
            self.assertTrue(self.interact(VALUES, step))
        self.assertEqual(submitted.value.post_data_json,
                         {"name": "Synthetic Company", "email": VALUES['username'], "password": VALUES['password']})

    def test_public_fields_cannot_replace_a_password_or_duplicate_a_secret_field(self):
        for selector in ['#password', '#email']:
            with self.subTest(selector=selector):
                self.open_form()
                step = {**JS_STEP, "mode": "register", "fixed_fields": [{"selector": selector, "value": "public"}]}
                self.assertFalse(self.interact(step=step))
                self.assertFalse(self.interact(VALUES, step))
                self.assertEqual(self.page.locator('#password').input_value(), '')

    def test_missing_javascript_handler_cannot_trigger_native_submission(self):
        self.open_form()
        requests = []
        self.page.on("request", lambda request: requests.append(request.url))
        self.assertFalse(self.interact(VALUES))
        self.assertEqual(self.page.url, LOGIN)
        self.assertEqual(requests, [])

    def test_javascript_submit_enables_after_fields_are_filled(self):
        self.open_form(button="disabled", script=f"""
            const form = document.querySelector('form');
            form.addEventListener('input', () => setTimeout(() => {{
                form.querySelector('button').disabled = !form.email.value || !form.password.value;
            }}, 0));
            form.addEventListener('submit', async event => {{
                event.preventDefault();
                await fetch({json.dumps(POST)}, {{method:'POST', body:JSON.stringify({{
                    email:form.email.value, password:form.password.value
                }})}});
            }});
        """)
        self.assertTrue(self.interact())
        self.assertFalse(self.page.locator('button').is_enabled())
        with self.page.expect_request(POST) as submitted:
            self.assertTrue(self.interact(VALUES))
        self.assertEqual(submitted.value.post_data_json,
                         {"email": VALUES["username"], "password": VALUES["password"]})

    def test_javascript_submit_that_stays_disabled_is_not_dispatched(self):
        self.open_form(button="disabled", script="""
            document.querySelector('form').addEventListener('submit', event => {
                event.preventDefault(); document.body.dataset.submitted = 'yes';
            });
        """)
        self.assertTrue(self.interact())
        self.assertFalse(self.interact(VALUES))
        self.assertIsNone(self.page.locator('body').get_attribute('data-submitted'))

    def test_destination_changed_while_submit_enables_is_rejected(self):
        self.open_form(button="disabled", script="""
            const form = document.querySelector('form');
            form.addEventListener('input', () => setTimeout(() => {
                form.action = 'https://unapproved.invalid/login';
                form.querySelector('button').disabled = false;
            }, 0));
        """)
        requests = []
        self.page.on('request', lambda request: requests.append(request.url))
        self.assertTrue(self.interact())
        self.assertFalse(self.interact(VALUES))
        self.assertEqual(requests, [])

    def test_disabled_native_submit_is_rejected_before_fill(self):
        self.open_form(f'method="post" action="{POST}"', button="disabled")
        self.assertFalse(self.interact(step=STEP))
        self.assertFalse(self.interact(VALUES, STEP))
        self.assertEqual(self.page.locator('#password').input_value(), "")

    def test_implicit_form_is_rejected_without_opt_in(self):
        self.open_form()
        self.assertFalse(self.interact(step=STEP))
        self.assertFalse(self.interact(VALUES, STEP))
        self.assertEqual(self.page.locator('#password').input_value(), "")

    def test_submit_handler_changing_method_cannot_trigger_default_get(self):
        self.open_form(script="document.querySelector('form').addEventListener('submit', e => e.target.method = 'get')")
        requests = []
        self.page.on("request", lambda request: requests.append(request.url))
        self.assertFalse(self.interact(VALUES))
        self.assertEqual(self.page.url, LOGIN)
        self.assertEqual(requests, [])

    def test_existing_native_post(self):
        self.open_form(f'method="post" action="{POST}"')
        with self.page.expect_request(POST) as submitted:
            self.assertTrue(self.interact(VALUES, STEP))
        self.assertEqual(submitted.value.method, "POST")
        self.assertEqual(parse_qs(submitted.value.post_data),
                         {"email": [VALUES["username"]], "password": [VALUES["password"]]})

    def test_unsafe_forms_are_rejected_before_fill(self):
        for attributes, button, step in (
            ('method="get"', "", JS_STEP),
            (f'method="post" action="{LOGIN}"', "", JS_STEP),
            ("", 'formmethod="get"', JS_STEP),
            ("", f'formaction="{POST}"', JS_STEP),
            ('target="_blank"', "", JS_STEP),
            ("", "", {**JS_STEP, "post_url": "https://unapproved.invalid/login"}),
        ):
            with self.subTest(attributes=attributes, button=button):
                self.open_form(attributes, button=button)
                self.assertFalse(self.interact(step=step))
                self.assertFalse(self.interact(VALUES, step))
                self.assertEqual(self.page.locator('#password').input_value(), "")

    def test_changed_destination_stops_before_password_fill(self):
        self.open_form(script="""
            document.querySelector('#email').addEventListener('input', () => {
                document.querySelector('form').action = 'https://unapproved.invalid/login';
            });
        """)
        self.assertTrue(self.interact())
        self.assertFalse(self.interact(VALUES))
        self.assertEqual(self.page.locator('#password').input_value(), "")

    def test_base_target_cannot_open_an_untracked_window(self):
        for attributes, step in (("", JS_STEP), (f'method="post" action="{POST}"', STEP)):
            with self.subTest(attributes=attributes):
                self.open_form(attributes)
                self.page.locator('head').evaluate("head => head.innerHTML = '<base target=\"_blank\">'")
                self.assertFalse(self.interact(step=step))
                self.assertFalse(self.interact(VALUES, step))
                self.assertEqual(self.page.locator('#password').input_value(), "")
                self.page.locator('form').evaluate("form => form.target = '_self'")
                self.assertTrue(self.interact(step=step))


if __name__ == "__main__":
    unittest.main()
