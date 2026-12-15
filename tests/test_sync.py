import contextlib
import hashlib
import http.server
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import proxy_policy as p
import sync_service as s


class Response(io.BytesIO):
    def __init__(self, body, userinfo):
        super().__init__(body)
        self.headers = {'Subscription-Userinfo': userinfo}


class SyncTests(unittest.TestCase):
    def test_metadata_validation(self):
        info = p.parse_userinfo('download=20; upload=10; total=100; expire=2000000000')
        self.assertEqual(info, dict(download=20, upload=10, total=100, expire=2000000000))
        self.assertEqual(p.parse_userinfo(p.userinfo_header(info)), info)
        self.assertEqual(p.parse_userinfo('upload=0;download=0;total=0;expire=0')['total'], 0)
        for value in ['upload=0;download=-1;total=10', 'upload=1;upload=2;download=0;total=5',
                      'upload=0;download=0;total=10\r\nInjected=1', 'upload=0;total=10',
                      'upload=9999999999999999999;download=0;total=10']:
            with self.assertRaises(ValueError):
                p.parse_userinfo(value)

    def test_refresh_primary_quota_only(self):
        opener = unittest.mock.Mock()
        body = b'proxies: [{name: US demo, type: trojan, server: example.invalid, port: 443, password: synthetic}]'
        opener.open.side_effect = [Response(body, 'upload=10;download=20;total=100;expire=2000000000'),
                                  Response(body, 'upload=999;download=999;total=999')]
        private = {'sources': [{'id':'primary', 'subscription':'https://primary.invalid'},
                               {'id':'standby', 'subscription':'https://standby.invalid', 'standby': True}]}
        result = p.refresh_sources(private, require_userinfo=True, opener=opener)
        self.assertEqual(result['_subscription_metadata']['userinfo']['total'], 100)
        self.assertNotIn('proxies', private['sources'][0])
        opener.open.side_effect = [Response(body, None), Response(body, None)]
        with self.assertRaises(ValueError):
            p.refresh_sources(private, require_userinfo=True, opener=opener)

    def test_authenticated_get_head_status_and_device_rotation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release = '20261212T000000Z-1234abcd'
            dest = root / 'releases' / release
            dest.mkdir(parents=True)
            (dest / 'ios.yaml').write_bytes(b'proxies: []\n')
            table = [dict(platform='ios', token_sha256=hashlib.sha256(b'synthetic-token').hexdigest())]
            manifest = dict(release=release, policy='test-v1', devices=table,
                files={'ios.yaml': hashlib.sha256(b'proxies: []\n').hexdigest()},
                subscription=dict(userinfo=dict(upload=10, download=20, total=100, expire=2000000000), observed_at='test'))
            path = root / 'stable.json'
            path.write_text(json.dumps(manifest))
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), p.handler(root))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f'http://127.0.0.1:{server.server_port}/s/synthetic-token/stable/'
            try:
                for method in ['GET', 'HEAD']:
                    with urllib.request.urlopen(urllib.request.Request(base+'ios.yaml', method=method)) as response:
                        self.assertEqual(p.parse_userinfo(response.headers['Subscription-Userinfo'])['total'], 100)
                        self.assertEqual(response.headers['Profile-Update-Interval'], '1')
                        self.assertEqual(response.read(), b'' if method == 'HEAD' else b'proxies: []\n')
                with urllib.request.urlopen(base+'status.json') as response:
                    status = json.load(response)
                    self.assertEqual(status['remaining_bytes'], 70)
                    self.assertEqual(status['expiry_unix'], 2000000000)
                    self.assertNotIn('devices', status)
                manifest['devices'] = []
                path.write_text(json.dumps(manifest))
                with self.assertRaises(urllib.error.HTTPError) as result:
                    urllib.request.urlopen(base+'ios.yaml')
                self.assertEqual(result.exception.code, 404)
                result.exception.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_manual_keeps_import_time_and_never_fetches(self):
        opener = unittest.mock.Mock()
        meta = dict(userinfo=dict(upload=1, download=2, total=10), observed_at='original')
        v = {'sources': [dict(id='primary', mode='manual', subscription='https://old.invalid')],
             '_subscription_metadata': meta}
        self.assertEqual(p.refresh_sources(v, True, opener), v)
        opener.open.assert_not_called()

    def test_last_release_cache_is_scoped_to_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v = {'sources': [dict(id='primary', proxies=[])]}
            key = s.restore_previous(v, root)
            data = b'proxies: [{name: "primary::SG1"}]'
            folder = root / 'releases' / 'demo'
            folder.mkdir(parents=True)
            (folder / 'android.yaml').write_bytes(data)
            manifest = dict(release='demo', subscription=dict(observed_at='then'),
                            provenance=dict(inputs=key), files={'android.yaml': hashlib.sha256(data).hexdigest()})
            (root / 'stable.json').write_text(json.dumps(manifest))
            changed = dict(v, revision=2)
            s.restore_previous(changed, root)
            self.assertFalse(changed['sources'][0]['proxies'])
            s.restore_previous(v, root)
            self.assertEqual(v['sources'][0]['proxies'][0]['name'], 'SG1')
            self.assertEqual(v['_subscription_metadata']['observed_at'], 'then')

    def test_signed_revocation_cannot_be_undone_by_old_snapshot(self):
        import hmac
        import secrets
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = secrets.token_bytes(32)
            (root / 'revocation.key').write_bytes(key)
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), p.handler(root))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            body = hashlib.sha256(b'demo').hexdigest().encode()
            try:
                req = urllib.request.Request(f'http://127.0.0.1:{server.server_port}/revoke', data=body)
                with self.assertRaises(urllib.error.HTTPError):
                    urllib.request.urlopen(req)
                self.assertFalse((root / 'denied').exists())
                req.add_header('X-Signature', hmac.new(key, body, 'sha256').hexdigest())
                with urllib.request.urlopen(req) as r:
                    self.assertEqual(r.status, 204)
                self.assertTrue((root / 'denied' / body.decode()).exists())
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_worker_failure_keeps_previous_and_reports_staleness(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime = Path(temp) / 'runtime'
            runtime.mkdir()
            (runtime/'stable.json').write_text('previous snapshot')
            (runtime/'sync-status.json').write_text(json.dumps(dict(ok=True, last_success_at='old-success')))
            config = dict(state=temp, policy_url='unused', policy_ssh_key='unused', known_hosts='unused')
            with patch.object(s, 'git_snapshot', side_effect=RuntimeError('synthetic secret that must not be logged')):
                with self.assertRaises(RuntimeError) as result:
                    s.synchronize(config)
            self.assertNotIn('synthetic secret', str(result.exception))
            self.assertEqual((runtime/'stable.json').read_text(), 'previous snapshot')
            status = json.loads((runtime/'sync-status.json').read_text())
            self.assertFalse(status['ok'])
            self.assertEqual(status['last_success_at'], 'old-success')


if __name__ == '__main__':
    unittest.main()
