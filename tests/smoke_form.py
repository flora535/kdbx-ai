"""Exercise the private form filler in isolated Chrome with synthetic credentials."""
import os
import json
from pathlib import Path
import unittest
from urllib.parse import parse_qs

from playwright.sync_api import sync_playwright


LOGIN = "http://fixture.test/login"
POST = "http://fixture.test/api/auth/sign-in/email"
VALUES = {"username": "synthetic@example.test", "password": "synthetic-password"}
PROBE = {"url": LOGIN, "mode": "login", "discover": True, "custom": {}}
SOURCE = (Path(__file__).resolve().parents[1] / "kdbx_ai/keepassxc-form.mjs").read_text().replace(
    "export async function", "async function", 1)


class FormSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(
            executable_path=os.environ.get("KDA_TEST_CHROMIUM"),
            channel="chrome" if os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" else None,
            headless=True, args=["--use-mock-keychain", "--password-store=basic", "--disable-background-networking"])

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
        elif route.request.url == "http://fixture.test/inner":
            route.fulfill(content_type="text/html", body="<body></body>")
        elif route.request.url == POST:
            route.fulfill(content_type="application/json", body='{"ok":true}')
        else:
            route.abort()

    def open_form(self, attributes="", script="", button="", extra_inputs=""):
        self.html = (f'<form {attributes}>{extra_inputs}<input id="email" name="email" type="email">'
                     '<input id="password" name="password" type="password">'
                     f'<button type="submit" {button}>Sign in</button></form><script>{script}</script>')
        self.page.goto(LOGIN)

    def discover(self, **options):
        return self.page.evaluate(f"args => ({SOURCE})(args)", {**PROBE, **options})

    def interact(self, values=None, step=None):
        step = step or self.discover()
        if not step or step.get("ambiguous"):
            return False
        if values is None:
            return True
        return self.page.evaluate(f"args => ({SOURCE})(...args)", [step, values])

    def test_change_roles_shadow_dom_and_replacement(self):
        self.html = """<div id="host"></div><script>
          document.querySelector('#host').attachShadow({mode:'open'}).innerHTML =
          '<form onsubmit="return false"><input type="password" autocomplete="current-password">'
          + '<input type="password" autocomplete="new-password"><input type="password" autocomplete="new-password">'
          + '<button>Save</button></form>';
        </script>"""
        self.page.goto(LOGIN)
        step = self.discover(mode="change")
        self.assertEqual(step["fields"], {"current": [0], "password": [1, 2]})
        self.assertTrue(self.interact({"current": "old", "password": "new"}, step))
        self.assertEqual(self.page.locator("input").evaluate_all("inputs => inputs.map(i => i.value)"),
                         ["old", "new", "new"])
        self.page.locator("input").first.evaluate("el => el.type = 'text'")
        self.assertFalse(self.interact({"current": "old", "password": "new"}, step))

    def test_chrome_round_trip_preserves_roles_even_if_keys_are_sorted(self):
        self.open_form(extra_inputs='<input name="otp" autocomplete="one-time-code">',
                       script="document.querySelector('form').onsubmit = event => event.preventDefault()")
        step = self.discover(origin="http://fixture.test")
        self.assertEqual(step["fields"], {"username": [1], "password": [2], "otp": [0]})
        values = {**VALUES, "otp": "123456"}
        for changed in ({"username": [1], "password": [2]},
                        {**step["fields"], "current": [2]},
                        {**step["fields"], "username": [0], "otp": [1]}):
            self.assertFalse(self.interact(values, {**step, "fields": changed}))
            self.assertEqual(self.page.locator("input").evaluate_all("els => els.map(el => el.value)"),
                             ["", "", ""])
        self.assertTrue(self.interact(values, json.loads(json.dumps(step, sort_keys=True))))

    def test_password_limit_stops_before_username_fill(self):
        self.open_form()
        self.page.locator("#password").evaluate("input => input.maxLength = 8")
        self.assertFalse(self.interact(VALUES))
        self.assertEqual(self.page.locator("input").evaluate_all("els => els.map(el => el.value)"), ["", ""])

    def test_frame_must_stay_visible_and_same_origin(self):
        self.html = '<iframe src="/inner"></iframe>'
        self.page.goto(LOGIN)
        frame = self.page.frames[1]
        frame.set_content('<form onsubmit="return false"><input name="email"><input type="password"><button>Login</button></form>')
        probe = {**PROBE, "origin": "http://fixture.test"}
        step = frame.evaluate(f"args => ({SOURCE})(args)", probe)
        self.assertEqual(step["topUrl"], LOGIN)
        self.assertFalse(frame.evaluate(f"args => ({SOURCE})(args)", {**probe, "origin": "https://other.invalid"}))
        self.page.locator("iframe").evaluate("el => el.style.display = 'none'")
        self.assertFalse(frame.evaluate(f"args => ({SOURCE})(...args)", [step, VALUES]))
        self.assertEqual(frame.locator("input").first.input_value(), "")

    def test_explicit_formless_dialog_never_triggers_a_native_get(self):
        self.html = """<div role="dialog"><input autocomplete="username"><input type="password">
            <button type="button" onclick="document.body.dataset.done='yes'">Sign in</button></div>"""
        self.page.goto(LOGIN)
        self.assertTrue(self.interact(VALUES))
        self.assertEqual(self.page.locator("body").get_attribute("data-done"), "yes")
        self.assertEqual(self.page.url, LOGIN)

    def test_automatic_roles_and_segmented_otp(self):
        self.open_form(extra_inputs='<input type="search" name="q"><input name="otp">')
        self.assertEqual(self.discover()["fields"], {"username": [2], "password": [3], "otp": [1]})
        for role, fields in [("username", '<input autocomplete="username">'),
                             ("password", '<input type="password">'),
                             ("otp", '<input maxlength="1">' * 6)]:
            self.html = '<form onsubmit="return false">' + fields + '<button>Next</button></form>'
            self.page.goto(LOGIN)
            step = self.discover()
            self.assertEqual(list(step["fields"]), [role])
            self.assertTrue(self.interact({role: "123456"}, step))
            self.assertEqual(self.page.locator('input').evaluate_all("els => els.map(e => e.value).join('')"), "123456")

    def test_duplicate_forms_and_changed_fields(self):
        self.open_form()
        step = self.discover()
        self.page.locator("form").evaluate("f => f.prepend(document.createElement('input'))")
        self.assertFalse(self.interact(VALUES, step))
        self.assertEqual(self.page.locator('#password').input_value(), '')
        self.page.locator("form").evaluate("f => f.after(f.cloneNode(true))")
        self.assertEqual(self.discover(), {"ambiguous": True})

    def test_ignores_search_forms_hidden_fields_and_overlays(self):
        for attributes in ('id="search-form"', 'role="search"', 'style="opacity:0"', 'inert'):
            self.open_form(attributes)
            self.assertFalse(self.discover())
        self.open_form()
        self.page.evaluate("""document.body.insertAdjacentHTML('beforeend',
            '<div style="position:fixed;inset:0;background:white"></div>')""")
        self.assertFalse(self.discover())

    def test_custom_username_and_registration_confirmation(self):
        self.open_form(extra_inputs='<input id="account">', script="document.querySelector('form').onsubmit = () => false")
        self.assertEqual(self.discover(custom={"username": "#account"})["fields"]["username"], [0])
        self.page.locator('#password').evaluate("el => el.after(el.cloneNode())")
        self.assertEqual(self.discover(), {"ambiguous": True})
        self.assertTrue(self.interact(VALUES, self.discover(mode="register")))
        self.assertEqual(self.page.locator('[type=password]').evaluate_all("els => els.map(e => e.value)"),
                         [VALUES["password"]] * 2)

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
        self.page.locator('#name').fill("Synthetic Company")
        step = self.discover(mode="register")
        self.assertTrue(self.interact(step=step))
        with self.page.expect_request(POST) as submitted:
            self.assertTrue(self.interact(VALUES, step))
        self.assertEqual(submitted.value.post_data_json,
                         {"name": "Synthetic Company", "email": VALUES['username'], "password": VALUES['password']})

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
        self.assertTrue(self.discover())  # An empty CAPTCHA page can still be handed back.
        self.assertFalse(self.interact(VALUES))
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
            self.assertTrue(self.interact(VALUES))
        self.assertEqual(submitted.value.method, "POST")
        self.assertEqual(parse_qs(submitted.value.post_data),
                         {"email": [VALUES["username"]], "password": [VALUES["password"]]})

    def test_unsafe_forms_are_rejected_before_fill(self):
        for attributes, button in (
            ('method="get"', ""),
            ('method="post" action="https://unapproved.invalid"', ""),
            ("", 'formmethod="get"'),
            ("", f'formaction="{POST}"'),
            ('target="_blank"', ""),
        ):
            with self.subTest(attributes=attributes, button=button):
                self.open_form(attributes, button=button)
                self.assertFalse(self.interact())
                self.assertFalse(self.interact(VALUES))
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
        for attributes in ("", f'method="post" action="{POST}"'):
            with self.subTest(attributes=attributes):
                self.open_form(attributes)
                self.page.locator('head').evaluate("head => head.innerHTML = '<base target=\"_blank\">'")
                self.assertFalse(self.interact())
                self.assertFalse(self.interact(VALUES))
                self.assertEqual(self.page.locator('#password').input_value(), "")
                self.page.locator('form').evaluate("form => form.target = '_self'")
                self.assertTrue(self.interact())


if __name__ == "__main__":
    unittest.main()
