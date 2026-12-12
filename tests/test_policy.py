import copy
import datetime as dt
import hashlib
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import proxy_policy as p


def node(name='US 01', server='example.invalid', password='synthetic-only'):
    return dict(name=name, type='trojan', server=server, port=443, password=password)


def private(nodes=None):
    return {'sources': [{'id': 'primary', 'proxies': nodes if nodes is not None else [node()]}]}


def group(config, name):
    return next(g for g in config['proxy-groups'] if g['name'] == name)


class PolicyTests(unittest.TestCase):
    def test_aliases_and_ambiguity(self):
        for name, expected in [('Hong Kong 1', 'HK'), ('香港 02', 'HK'), ('🇯🇵 Tokyo', 'JP'),
                               ('SG-03', 'SG'), ('USA 1', 'US'), ('Australia', None),
                               ('RUS 1', None), ('US via HK', None), ('韩国', 'KR')]:
            self.assertEqual(p.region(name), expected)
        self.assertEqual(p.region('custom-A', 'TW'), 'TW')

    def test_empty_groups_reject(self):
        config = p.build(private([]), 'windows')
        for g in config['proxy-groups']:
            self.assertTrue(g['proxies'])
        self.assertEqual(group(config, '🇭🇰 香港自动')['proxies'], ['REJECT'])
        self.assertEqual(group(config, 'AI-美国优先')['proxies'], ['REJECT'])
        self.assertEqual(group(config, 'AI-自动优选')['proxies'], ['REJECT'])

    def test_ai_verification_identity_expiry_and_standby(self):
        n = node()
        v = private([n, node('HK 1', 'hk.invalid')])
        record = dict(fingerprint=p.fingerprint(n), region='US', checked_at=dt.date.today().isoformat(), evidence='synthetic test')
        v['sources'][0]['ai_verified'] = [record]
        self.assertEqual(group(p.build(v, 'windows'), 'AI-美国优先')['proxies'], ['primary::US 01'])
        changed = copy.deepcopy(v)
        changed['sources'][0]['proxies'][0]['password'] = 'rotated'
        self.assertEqual(group(p.build(changed, 'windows'), 'AI-美国优先')['proxies'], ['REJECT'])
        record['checked_at'] = (dt.date.today() - dt.timedelta(days=31)).isoformat()
        self.assertEqual(group(p.build(v, 'windows'), 'AI-美国优先')['proxies'], ['REJECT'])
        record['checked_at'] = dt.date.today().isoformat()
        v['sources'][0]['standby'] = True
        self.assertEqual(group(p.build(v, 'windows'), 'AI-美国优先')['proxies'], ['REJECT'])

    def test_dedup_and_namespaces(self):
        v = private([node(), node('renamed')])
        v['sources'].append(dict(id='second', proxies=[node('US 01', 'second.invalid')]))
        config = p.build(v, 'macos')
        self.assertEqual(len(config['proxies']), 2)
        self.assertEqual(len({n['name'] for n in config['proxies']}), 2)
        v['sources'][0]['proxies'].append(node('US 01', 'third.invalid'))
        with self.assertRaises(ValueError):
            p.build(v, 'macos')

    def test_platform_boundaries_and_dynamic_infrastructure(self):
        for platform in p.PLATFORMS:
            config = p.build(private([node(server='2001:db8::1')]), platform)
            for field in ['tun', 'dns', 'interface-name', 'external-controller', 'redir-port', 'tproxy-port']:
                self.assertNotIn(field, config)
            self.assertEqual('mixed-port' in config, platform in {'windows', 'macos'})
            self.assertEqual(config['rules'][0], 'IP-CIDR6,2001:db8::1/128,DIRECT,no-resolve')
            self.assertEqual(group(config, '🇭🇰 香港自动')['tolerance'], 30)

    def test_rule_order_and_defaults(self):
        config = p.build(private(), 'windows')
        rules = config['rules']
        def index(fragment):
            return next(i for i, r in enumerate(rules) if fragment in r)
        self.assertLess(index('copilot'), index('DOMAIN-SUFFIX,microsoft.com,'))
        self.assertLess(index('copilot'), index('DOMAIN-SUFFIX,github.com,'))
        self.assertLess(index('AppleTV+'), index('🍏 苹果服务'))
        self.assertEqual(group(config, '💳 金融支付')['proxies'][0], '🔒 完全直连')
        ai = group(config, '🤖 人工智能')
        self.assertEqual(ai['proxies'][0], 'AI-自动优选')
        self.assertEqual(ai['type'], 'select')
        self.assertFalse(any(r.startswith(('DOMAIN-SUFFIX,steamcommunity.com,DIRECT', 'DOMAIN-SUFFIX,steampowered.com,DIRECT')) for r in rules))

    def test_ai_auto_pool_checks_all_verified_regions_without_nested_priority(self):
        nodes = [node('US 1', 'us.invalid'), node('JP 1', 'jp.invalid'),
                 node('SG 1', 'sg.invalid'), node('SG unverified', 'unknown.invalid')]
        value = private(nodes)
        value['sources'][0]['ai_verified'] = [
            dict(fingerprint=p.fingerprint(n), region=code,
                 checked_at=dt.date.today().isoformat(), evidence='synthetic test')
            for n, code in zip(nodes, ['US', 'JP', 'SG'])]
        for platform in p.PLATFORMS:
            config = p.build(value, platform)
            auto = group(config, 'AI-自动优选')
            self.assertEqual(auto['proxies'], ['primary::US 1', 'primary::JP 1', 'primary::SG 1'])
            self.assertEqual(auto['type'], 'url-test')
            self.assertEqual(auto['url'], 'https://chatgpt.com/api/auth/session')
            self.assertEqual(auto['expected-status'], '200')
            self.assertGreaterEqual(auto['tolerance'], 100)
            self.assertFalse(auto['lazy'])
            self.assertEqual(group(config, 'AI-日本备用')['type'], 'url-test')
        value['sources'][0]['standby'] = True
        self.assertEqual(group(p.build(value, 'android'), 'AI-自动优选')['proxies'], ['REJECT'])
        value['sources'][0]['standby'] = False
        for record in value['sources'][0]['ai_verified']:
            record['checked_at'] = (dt.date.today() - dt.timedelta(days=31)).isoformat()
        self.assertEqual(group(p.build(value, 'android'), 'AI-自动优选')['proxies'], ['REJECT'])

    def test_failed_build_keeps_previous(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'stable.json').write_text('previous')
            with self.assertRaises((OSError, ValueError)):
                p.publish(private(), root, root / 'nonexistent-core', 'stable')
            self.assertEqual((root / 'stable.json').read_text(), 'previous')
            self.assertEqual(list((root / 'releases').iterdir()), [])

    def test_serving_auth_and_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = '20261212T000000Z-1234abcd'
            dest = root / 'releases' / release
            dest.mkdir(parents=True)
            files = {}
            for platform in p.PLATFORMS:
                filename = platform + '.yaml'
                (dest / filename).write_bytes(b'synthetic')
                files[filename] = hashlib.sha256(b'synthetic').hexdigest()
            (dest / 'manifest.json').write_text(json.dumps(dict(release=release, files=files)))
            p.activate(root, release, 'stable')
            devices = [dict(token_sha256=hashlib.sha256(b'test-token').hexdigest(), platform='windows')]
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), p.handler(root, devices))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = 'http://127.0.0.1:' + str(server.server_port)
            try:
                with urllib.request.urlopen(base + '/s/test-token/stable/windows.yaml') as response:
                    self.assertEqual(response.read(), b'synthetic')
                for path in ['/s/wrong/stable/windows.yaml', '/s/test-token/stable/macos.yaml', '/s/test-token/test/windows.yaml', '/s/test-token/stable/../manifest.json']:
                    with self.assertRaises(urllib.error.HTTPError) as result:
                        urllib.request.urlopen(base + path)
                    self.assertEqual(result.exception.code, 404)
                    result.exception.close()
                (dest / 'windows.yaml').write_bytes(b'tampered')
                with self.assertRaises(urllib.error.HTTPError) as result:
                    urllib.request.urlopen(base + '/s/test-token/stable/windows.yaml')
                self.assertEqual(result.exception.code, 503)
                result.exception.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == '__main__':
    unittest.main()
