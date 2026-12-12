import contextlib
import copy
import hashlib
import http.server
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import admin_service as a
import proxy_policy as p


class FakeStore:
    def __init__(self, token):
        self.objects = {
            'private.json.age': {'sources': [{'id': 'primary', 'subscription': 'https://airport.invalid/old'}]},
            'devices.json.age': {'devices': [{'id': 'phone-ios', 'platform': 'ios', 'channel': 'stable',
                               'token_sha256': hashlib.sha256(token.encode()).hexdigest()}]},
            'client-links.json.age': {'url_paths': {'phone-ios': '/s/' + token + '/stable/ios.yaml'}},
        }
        self.fail = False

    def snapshot(self):
        return '1' * 40, copy.deepcopy(self.objects), b'synthetic-recipient'

    def commit(self, parent, objects, recipients, message):
        if self.fail:
            raise RuntimeError('Synthetic Git push failure')
        self.objects = copy.deepcopy(objects)
        return '2' * 40


class AdminTests(unittest.TestCase):
    def test_rotation_and_new_device_are_distinct(self):
        token = secrets.token_urlsafe(32)
        store = FakeStore(token)
        devices = store.objects['devices.json.age']['devices']
        links = store.objects['client-links.json.age']
        new, newlinks, ident = a.mutate_devices(devices, links, 'add', platform='android', label='Test phone')
        self.assertEqual(new[0], devices[0])
        self.assertEqual(newlinks['url_paths']['phone-ios'], links['url_paths']['phone-ios'])
        rotated, rotatedlinks, _ = a.mutate_devices(new, newlinks, 'rotate', device_id='phone-ios')
        self.assertNotEqual(rotated[0]['token_sha256'], devices[0]['token_sha256'])
        self.assertEqual(rotated[1], new[1])
        self.assertNotIn(token, rotatedlinks['url_paths']['phone-ios'])

    def test_revocation_overlay_invalidates_old_token_without_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            token = secrets.token_urlsafe(32)
            store = FakeStore(token)
            data = b'proxies: []\n'
            release = '20261212T000000Z-1234abcd'
            folder = root / 'runtime/releases' / release
            folder.mkdir(parents=True)
            (folder/'ios.yaml').write_bytes(data)
            (root/'runtime/stable.json').write_text(json.dumps(dict(release=release, policy='test',
                files={'ios.yaml': hashlib.sha256(data).hexdigest()},
                devices=store.objects['devices.json.age']['devices'])))
            panel = a.Panel(dict(state=temp, base_url='https://example.invalid'), store)
            server = http.server.ThreadingHTTPServer(('127.0.0.1',0), p.handler(root/'runtime'))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f'http://127.0.0.1:{server.server_port}'
            old = base + store.objects['client-links.json.age']['url_paths']['phone-ios']
            try:
                with urllib.request.urlopen(old) as response:
                    self.assertEqual(response.status, 200)
                # fcntl is used on Linux deployments; Windows synthetic tests isolate it.
                with patch.object(panel, 'transaction', contextlib.nullcontext):
                    result = panel.change_device('rotate', {'id': 'phone-ios'})
                self.assertTrue(result['old_url_revoked'])
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(old)
                self.assertEqual(error.exception.code, 404)
                error.exception.close()
                newpath = urllib.request.Request(base + result['url'].split('example.invalid')[1])
                with urllib.request.urlopen(newpath) as response:
                    self.assertEqual(response.read(), data)
            finally:
                server.shutdown(); server.server_close(); thread.join()

    def test_failed_git_write_does_not_revoke_current_device(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); (root/'runtime').mkdir()
            store = FakeStore(secrets.token_urlsafe(32)); store.fail = True
            original = copy.deepcopy(store.objects)
            panel = a.Panel(dict(state=temp, base_url='https://example.invalid'), store)
            with patch.object(panel, 'transaction', contextlib.nullcontext):
                with self.assertRaises(RuntimeError):
                    panel.change_device('rotate', {'id': 'phone-ios'})
            self.assertFalse((root/'runtime/authorized-devices.json').exists())
            self.assertEqual(store.objects, original)

    def test_login_csrf_origin_and_no_subscription_login(self):
        with tempfile.TemporaryDirectory() as temp:
            password = 'synthetic-admin-password-1234567890'
            path = Path(temp)/'credentials.json'
            path.write_text(json.dumps(a.new_credentials(password)))
            panel = a.Panel(dict(credentials=str(path), base_url='https://example.invalid'), FakeStore(secrets.token_urlsafe(32)))
            server = http.server.ThreadingHTTPServer(('127.0.0.1',0), a.handler(panel))
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            base = f'http://127.0.0.1:{server.server_port}'
            def post(route, data, headers=None):
                return urllib.request.urlopen(urllib.request.Request(base+'/admin/api/'+route,
                    data=json.dumps(data).encode(), headers={'Content-Type':'application/json',
                    'Origin':'https://example.invalid', **(headers or {})}))
            try:
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(base+'/admin/api/state')
                self.assertEqual(error.exception.code,401); error.exception.close()
                with self.assertRaises(urllib.error.HTTPError) as error:
                    post('login',{'username':'admin','password':password},{'Origin':'https://attacker.invalid'})
                self.assertEqual(error.exception.code,403); error.exception.close()
                with post('login',{'username':'admin','password':password}) as response:
                    cookie = response.headers['Set-Cookie']; csrf=json.load(response)['csrf']
                    for flag in ['Secure','HttpOnly','SameSite=Strict','Path=/']:
                        self.assertIn(flag,cookie)
                    cookie = cookie.split(';')[0]
                with self.assertRaises(urllib.error.HTTPError) as error:
                    post('logout',{}, {'Cookie':cookie})
                self.assertEqual(error.exception.code,403); error.exception.close()
                with post('logout',{}, {'Cookie':cookie,'X-CSRF-Token':csrf}) as response:
                    self.assertTrue(json.load(response)['ok'])
                self.assertIsNone(panel.session(cookie))
            finally:
                server.shutdown(); server.server_close(); thread.join()

    def test_login_rate_limit(self):
        panel = a.Panel({}, FakeStore(secrets.token_urlsafe(32)))
        panel.failures['test-client'] = [__import__('time').monotonic()] * 5
        result, status = panel.login('admin','anything','test-client')
        self.assertIsNone(result); self.assertEqual(status,429)


if __name__ == '__main__':
    unittest.main()
