"""Synthetic registration + pending email verification; never uses the real vault."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs
import json
import os
from camoucore.camoufox import Camoufox
from kdbx_ai.camoufox_login import run_login
from kdbx_ai.protocol import Failure

# The SDK retains the CI download token; browser subprocesses must not inherit it.
os.environ.pop("GITHUB_TOKEN", None)


class Handler(BaseHTTPRequestHandler):
    registrations = 0
    def log_message(self, *args):
        pass
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        if self.path == '/verify':
            self.wfile.write(b'<form method="post" action="/verify"><input id="code" name="code"><button id="confirm">Verify</button></form>')
        elif self.path == '/account' and 'verified=yes' in self.headers.get('Cookie', ''):
            self.wfile.write(b'<h1 id="account">Signed in</h1>')
        else:
            self.wfile.write(b'<form method="post" action="/register"><input name="name" id="name"><input name="email" id="email"><input name="password" type="password" id="password"><input name="confirm" type="password" id="repeat"><button id="register">Register</button></form>')
    def do_POST(self):
        values = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        if self.path == '/register':
            assert values['password'] == values['confirm'] == ['synthetic-only-password']
            assert values['name'] == ['Synthetic Company']
            Handler.registrations += 1
            cookie, location = 'pending=yes; Path=/; HttpOnly', '/verify'
        else:
            assert self.path == '/verify' and 'pending=yes' in self.headers.get('Cookie', '')
            assert values['code'] == ['123456']
            cookie, location = 'verified=yes; Path=/; HttpOnly', '/account'
        self.send_response(303)
        self.send_header('Set-Cookie', cookie)
        self.send_header('Location', location)
        self.end_headers()


def main():
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{server.server_port}'
    site = dict(mode='register', url=base+'/register', post_url=base+'/register',
                success_url=base+'/account', success_selector='#account', submit='#register',
                fields={'username':'#email', 'password':'#password', 'confirm_password':'#repeat'},
                fixed_fields=[{'selector':'#name', 'value':'Synthetic Company'}])
    try:
        try:
            run_login({**site, 'fixed_fields':[{'selector':'input[name="password"]', 'value':'public'}]},
                      'synthetic@example.invalid', 'synthetic-only-password')
        except Failure as error:
            assert error.code == 'invalid_site_config'
        else:
            raise AssertionError('public field alias replaced a private credential')
        assert Handler.registrations == 0
        result, state = run_login(site, 'synthetic@example.invalid', 'synthetic-only-password')
        assert result['status'] == 'verification_or_site_action_required' and result['submitted']
        assert state and result['url'] == base+'/verify'
        with Camoufox(headless=True, telemetry=False) as browser:
            context = browser.new_context(storage_state=state)
            page = context.new_page()
            page.goto(result['url'])
            page.locator('#code').fill('123456')
            page.locator('#confirm').click()
            page.locator('#account').wait_for()
            assert page.url == base+'/account'
            context.close()
        assert Handler.registrations == 1
        print(json.dumps({'registration':True, 'shared_password_confirmation':True,
                          'pending_session_handoff':True, 'email_code_continuation':True,
                          'registration_posts':Handler.registrations}))
    finally:
        server.shutdown()


if __name__ == '__main__':
    main()
