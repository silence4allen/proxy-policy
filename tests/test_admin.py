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


def demo_pass():
    """Generate an independent, valid password for each local test account."""
    return secrets.token_urlsafe(24)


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
    def test_fixed_identity_add_rotate_and_reuse(self):
        import uuid
        uid = str(uuid.uuid4())
        store = FakeStore(secrets.token_urlsafe(32))
        store.objects['private.json.age']['fixed_ai'] = True
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'runtime').mkdir()
            panel = a.Panel(dict(state=tmp, base_url='https://example.invalid'), store)
            if sys.platform == 'win32':
                panel.transaction = contextlib.nullcontext
            data = dict(label='Test',platform='windows',client_uuid=uid)
            with self.assertRaises(ValueError):
                panel.change_device('add',data)
            panel.device_usage = lambda: {hashlib.sha256(uid.encode()).hexdigest():dict(enabled=True)}
            result = panel.change_device('add',data)
            panel.change_device('rotate',dict(id=result['id']))
            self.assertEqual(store.objects['devices.json.age']['devices'][-1]['client_uuid'],uid)
            with self.assertRaises(ValueError):
                panel.change_device('add',data)

    def test_totp_vector_binding_replay_and_recovery(self):
        import base64
        test_secret = base64.b32encode(bytes(range(49, 58)) + b'0' + bytes(range(49, 58)) + b'0').decode()
        self.assertEqual(a.totp(test_secret, 1), '287082')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'credentials.json'
            pw = demo_pass()
            path.write_text(json.dumps(a.new_credentials(pw)))
            panel = a.Panel(dict(credentials=str(path)), FakeStore(secrets.token_urlsafe(32)))
            with patch.object(a.time, 'time', return_value=3000):
                session, _ = panel.login('admin', pw, 'local')
                cookie = a.COOKIE + '=' + session[0]
                current = panel.session(cookie)
                result = panel.factor_change(current, dict(action='start', password=pw))
                self.assertNotIn('totp', json.loads(path.read_bytes()))
                secret = panel.sessions[current['digest']]['pending']['secret']
                self.assertNotIn('pending', panel.session(cookie))
                code = a.totp(secret, 100)
                panel.factor_change(current, dict(action='confirm', code=code))
                self.assertIsNone(panel.session(cookie))
                self.assertEqual(panel.login('admin', demo_pass(), 'local'), (None, 401))
                self.assertEqual(panel.login('admin', pw, 'local'), (None, 202))
                self.assertFalse(panel.sessions)
                self.assertEqual(len(panel.failures['local']), 1)
                self.assertEqual(panel.login('admin', pw, 'local', code)[1], 401)
                self.assertEqual(panel.login('admin', pw, 'local', a.totp(secret, 101))[1], 200)
                self.assertEqual(panel.login('admin', pw, 'local', result['recovery'])[1], 200)
                self.assertNotIn('totp', json.loads(path.read_bytes()))

    def test_manual_import_strips_url_and_validates_before_commit(self):
        from unittest.mock import patch
        import admin_service as admin
        store = FakeStore(secrets.token_urlsafe(32))
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'sync.json'
            cfg.write_text(json.dumps(dict(state=tmp, core='mock', core_data=tmp)))
            panel = admin.Panel(dict(state=tmp, sync_config=str(cfg)), store)
            panel.transaction = contextlib.nullcontext
            result = dict(sources=[dict(id='primary', proxies=[dict(name='SG')])],
                          _subscription_metadata=dict(observed_at='first'))
            with patch.object(admin, 'check_source'), patch.object(admin, 'refresh_sources', return_value=result), \
                    patch.object(admin, 'publish') as publish, patch.object(admin, 'synchronize'):
                data = dict(url='https://example.invalid/demo', mode='manual')
                before = copy.deepcopy(store.objects)
                publish.side_effect = ValueError()
                with self.assertRaises(ValueError):
                    panel.update_airport(data)
                self.assertEqual(before, store.objects)
                publish.side_effect = None
                self.assertFalse(panel.update_airport(data)['requires_sync'])
                private = store.objects['private.json.age']
                self.assertNotIn('subscription', private['sources'][0])
                self.assertEqual(private['_subscription_metadata']['observed_at'], 'first')
                panel.update_airport(dict(data, mode='auto'))
                self.assertEqual(store.objects['private.json.age']['sources'][0]['subscription'], data['url'])

    def test_daily_preserves_verified_snapshot_on_failure(self):
        store = FakeStore(secrets.token_urlsafe(32))
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'sync.json'
            cfg.write_text(json.dumps(dict(state=tmp, core='mock', core_data=tmp)))
            panel = a.Panel(dict(state=tmp, daily_source='extra', sync_config=str(cfg)), store)
            panel.transaction = contextlib.nullcontext
            store.objects['private.json.age']['sources'].append(dict(id='extra', mode='manual'))
            result = dict(sources=[dict(id='extra', proxies=[dict(name='test')])])
            with (patch.object(a, 'check_source'), patch.object(a, 'refresh_sources', return_value=result) as fetch,
                  patch.object(a, 'publish') as publish, patch.object(a, 'synchronize'),
                  patch.object(a, 'verify_connectivity') as probe):
                panel.refresh_daily()
                fetch.assert_not_called()
                panel.update_airport(dict(source='extra', mode='auto', url='https://example.invalid/feed'))
                before = copy.deepcopy(store.objects)
                source = before['private.json.age']['sources'][1]
                self.assertNotIn('subscription', source)
                self.assertEqual(source['daily_url'], 'https://example.invalid/feed')
                result['sources'][0]['proxies'] = [dict(name='replacement')]
                for step in (fetch, publish, probe):
                    step.side_effect = ValueError()
                    with self.assertRaises(ValueError):
                        panel.refresh_daily()
                    self.assertEqual(before, store.objects)
                    step.side_effect = None
                panel.refresh_daily()
                updated = store.objects['private.json.age']['sources'][1]
                self.assertEqual(updated['proxies'][0]['name'], 'replacement')
                panel.update_airport(dict(source='extra', mode='manual', url='https://example.invalid/new'))
                self.assertNotIn('daily_url', store.objects['private.json.age']['sources'][1])

    def test_source_names_keep_stable_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / 'runtime'
            runtime.mkdir()
            (runtime / 'stable.json').write_text(json.dumps(dict(release='demo')))
            store = FakeStore(secrets.token_urlsafe(32))
            store.objects['private.json.age']['sources'].append(dict(id='extra', standby=True))
            cfg = dict(state=tmp, base_url='https://example.invalid', source_names={'primary': '示例机场'})
            panel = a.Panel(cfg, store)
            panel.transaction = contextlib.nullcontext
            rows = panel.state()['sources']
            self.assertEqual([(r['id'], r['name']) for r in rows],
                             [('primary', '示例机场'), ('extra', 'extra')])
            self.assertNotIn('subscription', rows[0])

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
            password = demo_pass()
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
                replacement = demo_pass()
                payload = dict(current_password=password, new_password=replacement, confirm_password=replacement)
                with self.assertRaises(urllib.error.HTTPError) as error:
                    post('password',payload, {'Cookie':cookie})
                self.assertEqual(error.exception.code,403); error.exception.close()
                with post('password',payload, {'Cookie':cookie,'X-CSRF-Token':csrf}) as response:
                    self.assertTrue(json.load(response)['reauthenticate'])
                    self.assertIn('Max-Age=0', response.headers['Set-Cookie'])
                self.assertEqual(panel.login('admin', replacement, 'new-login')[1],200)
                self.assertIsNone(panel.session(cookie))
            finally:
                server.shutdown(); server.server_close(); thread.join()

    def test_password_change_verification_and_session_revocation(self):
        with tempfile.TemporaryDirectory() as temp:
            old, new = demo_pass(), demo_pass()
            path = Path(temp)/'credentials.json'
            path.write_text(json.dumps(a.new_credentials(old)))
            panel = a.Panel(dict(credentials=str(path)), FakeStore(secrets.token_urlsafe(32)))
            first, _ = panel.login('admin', old, 'first')
            second, _ = panel.login('admin', old, 'second')
            cookie = a.COOKIE + '=' + first[0]
            session = panel.session(cookie)
            data = dict(current_password=old, new_password=new, confirm_password=new)
            for changes in [dict(current_password='wrong'), dict(new_password='short', confirm_password='short'),
                            dict(confirm_password='mismatch'), dict(new_password=old, confirm_password=old)]:
                with self.assertRaises(ValueError):
                    panel.change_password(session, dict(data, **changes))
                self.assertIsNotNone(panel.session(cookie))
            original = json.loads(path.read_text())
            self.assertTrue(panel.change_password(session, data)['reauthenticate'])
            self.assertNotIn(new, path.read_text())
            self.assertNotEqual(original['salt'], json.loads(path.read_text())['salt'])
            for token in (first[0], second[0]):
                self.assertIsNone(panel.session(a.COOKIE + '=' + token))
            self.assertEqual(panel.login('admin', old, 'test')[1], 401)
            self.assertEqual(panel.login('admin', new, 'test')[1], 200)
            with self.assertRaises(ValueError):
                panel.change_password(session, data)

    def test_password_attempt_limit_and_failed_write_preserve_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            password = demo_pass()
            path = Path(temp)/'credentials.json'
            path.write_text(json.dumps(a.new_credentials(password)))
            panel = a.Panel(dict(credentials=str(path)), FakeStore(secrets.token_urlsafe(32)))
            first, _ = panel.login('admin', password, 'first')
            cookie = a.COOKIE + '=' + first[0]
            session = panel.session(cookie)
            replacement = demo_pass()
            data = dict(current_password=password, new_password=replacement, confirm_password=replacement)
            original = path.read_bytes()
            with patch.object(a, 'atomic_write', side_effect=OSError('synthetic write failure')):
                with self.assertRaises(OSError):
                    panel.change_password(session, data)
            self.assertEqual(original, path.read_bytes())
            self.assertIsNotNone(panel.session(cookie))
            data['current_password'] = 'wrong'
            for _ in range(5):
                with self.assertRaisesRegex(ValueError, '当前密码不正确'):
                    panel.change_password(session, data)
            data['current_password'] = password
            with self.assertRaisesRegex(ValueError, '15 分钟'):
                panel.change_password(session, data)

    def test_qr_uses_authorized_session_snapshot_without_git(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'runtime').mkdir()
            token = secrets.token_urlsafe(32)
            store = FakeStore(token)
            credentials = root/'credentials.json'
            password = demo_pass()
            credentials.write_text(json.dumps(a.new_credentials(password)))
            panel = a.Panel(dict(state=temp, credentials=str(credentials), base_url='https://example.invalid'), store)
            authorization = root/'runtime/authorized-devices.json'
            authorization.write_text(json.dumps(store.objects['devices.json.age']['devices']))
            device = dict(id='phone-ios', platform='ios', label='iPhone', url='https://example.invalid'+store.objects['client-links.json.age']['url_paths']['phone-ios'])
            server = http.server.ThreadingHTTPServer(('127.0.0.1',0), a.handler(panel))
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            base = f'http://127.0.0.1:{server.server_port}'
            try:
                req = urllib.request.Request(base+'/admin/api/login', data=json.dumps(dict(username='admin',password=password)).encode(), headers={'Origin':'https://example.invalid','Content-Type':'application/json'})
                with urllib.request.urlopen(req) as response:
                    cookie = response.headers['Set-Cookie'].split(';')[0]
                def get(path):
                    return urllib.request.urlopen(urllib.request.Request(base+path,headers={'Cookie':cookie}))
                with patch.object(panel, 'state', return_value=dict(devices=[device])):
                    with get('/admin/api/state') as response:
                        self.assertEqual(len(json.load(response)['devices']),1)
                with patch.object(panel, 'state', side_effect=AssertionError('QR must not refetch Git')) as state_fetch:
                    with get('/admin/api/qr?id=phone-ios') as response:
                        self.assertEqual(response.headers['Content-Type'],'image/svg+xml')
                        self.assertIn(b'<svg',response.read())
                    state_fetch.assert_not_called()
                    # A different session has no device cache and cannot reuse it.
                    second, _ = panel.login('admin',password,'second')
                    with self.assertRaises(ValueError):
                        panel.qr_device(panel.session(a.COOKIE+'='+second[0]),'phone-ios')
                    # Revocation must take effect even if the old page stays open.
                    changed = copy.deepcopy(store.objects['devices.json.age']['devices'])
                    changed[0]['token_sha256'] = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
                    authorization.write_text(json.dumps(changed))
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        get('/admin/api/qr?id=phone-ios')
                    self.assertEqual(error.exception.code,409); error.exception.close()
            finally:
                server.shutdown(); server.server_close(); thread.join()

    def test_login_rate_limit(self):
        panel = a.Panel({}, FakeStore(secrets.token_urlsafe(32)))
        panel.failures['test-client'] = [__import__('time').monotonic()] * 5
        result, status = panel.login('admin','anything','test-client')
        self.assertIsNone(result); self.assertEqual(status,429)


if __name__ == '__main__':
    unittest.main()
