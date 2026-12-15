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


def node(name='US 01', server='example.invalid', password='demo-node'):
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
        self.assertEqual(group(config, '🤖 人工智能')['proxies'], ['AI-新加坡主备'])
        self.assertEqual(group(config, 'AI-新加坡主备')['proxies'], ['REJECT'])

    def test_ai_verification_identity_expiry_and_standby(self):
        n = node()
        v = private([n, node('HK 1', 'hk.invalid')])
        record = dict(fingerprint=p.fingerprint(n), region='US', checked_at=dt.date.today().isoformat(), evidence='synthetic test')
        v['sources'][0]['ai_verified'] = [record]
        self.assertEqual(group(p.build(v, 'windows'), '🤖 人工智能')['proxies'], ['AI-新加坡主备', 'primary::US 01'])
        changed = copy.deepcopy(v)
        changed['sources'][0]['proxies'][0]['password'] = 'rotated'
        self.assertEqual(group(p.build(changed, 'windows'), '🤖 人工智能')['proxies'], ['AI-新加坡主备'])
        record['checked_at'] = (dt.date.today() - dt.timedelta(days=31)).isoformat()
        self.assertEqual(group(p.build(v, 'windows'), '🤖 人工智能')['proxies'], ['AI-新加坡主备'])
        record['checked_at'] = dt.date.today().isoformat()
        v['sources'][0]['standby'] = True
        self.assertEqual(group(p.build(v, 'windows'), '🤖 人工智能')['proxies'], ['AI-新加坡主备'])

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

    def test_compact_groups_and_independent_defaults(self):
        defaults = {'🌐 节点选择': '🇭🇰 香港自动', '🤖 人工智能': 'AI-新加坡主备',
                    '🎬 国际流媒体': '🌐 节点选择', '🇺🇸 美区服务': '🇺🇸 美国自动',
                    '🎮 游戏平台': '🌐 节点选择', '📥 游戏下载': 'DIRECT', '💳 海外支付': '🇭🇰 香港自动'}
        for platform in p.PLATFORMS:
            config = p.build(private(), platform)
            groups = config['proxy-groups']
            self.assertEqual(len(groups), 16)
            self.assertEqual([g['name'] for g in groups[:7]], list(defaults))
            for g in groups[:7]:
                self.assertEqual(g['type'], 'select')
                self.assertEqual(g['proxies'][0], defaults[g['name']])
                self.assertFalse(g.get('hidden'))
            self.assertIn('🛟 备用机场', groups[0]['proxies'])
            self.assertFalse(group(config, '🛟 备用机场').get('hidden'))
            self.assertNotIn('append-verified-regions', group(config, '🤖 人工智能'))
            actions = {g['name'] for g in groups} | p.BUILTINS
            for rule in config['rules']:
                fields = rule.split(',')
                self.assertIn(fields[1 if fields[0] == 'MATCH' else 2], actions, rule)

    def test_all_and_standby_filter_notices_without_losing_other_regions(self):
        v = private([node('France', 'fr.invalid'), node('剩余流量 88 GB', 'other.invalid')])
        v['sources'].append(dict(id='extra', standby=True, proxies=[
            node('TW backup', 'tw.invalid'), node('防失联 https://example.invalid')]))
        cfg = p.build(v, 'ios')
        self.assertEqual(group(cfg, '📋 全部节点')['proxies'], ['primary::France'])
        self.assertEqual(group(cfg, '🛟 备用机场')['proxies'], ['extra::TW backup'])
        self.assertEqual(len(cfg['proxies']), 2)

    def test_self_hosted_is_optional_and_manual_only(self):
        v = private([node('France', 'fr.invalid')])
        base = p.build(v, 'android')
        v['sources'].append(dict(id='own', self_hosted=True, proxies=[node('SG', 'sg.invalid')]))
        cfg = p.build(v, 'android')
        self.assertEqual(group(cfg, '🖥️ 自建线路')['proxies'], ['own::SG'])
        group(base, '🌐 节点选择')['proxies'].append('🖥️ 自建线路')
        self.assertEqual(cfg['proxy-groups'][:-1], base['proxy-groups'])

    def test_route_consolidation(self):
        rules = p.build(private([]), 'android')['rules']
        self.assertEqual(rules[-1], 'MATCH,🌐 节点选择')
        self.assertIn('GEOSITE,category-ads-all,REJECT', rules)
        self.assertIn('GEOSITE,CN,DIRECT', rules)
        for target, domains in {
            '🌐 节点选择': ['google.com', 'github.com', 'x.com'],
            '🎬 国际流媒体': ['youtube.com', 'netflix.com', 'disneyplus.com', 'tv.apple.com', 'spotify.com'],
            '🇺🇸 美区服务': ['tiktok.com', 'hbo.com', 'pandora.com'],
            'DIRECT': ['apple.com', 'microsoft.com', 'onedrive.com', 'paypal.cn', 'qbittorrent.org'],
            '🇯🇵 日本自动': ['jp.pvp.net'], '🇰🇷 韩国自动': ['kr.pvp.net'],
            '🇹🇼 台湾自动': ['tw.pvp.net'], '🇺🇸 美国自动': ['na.pvp.net'],
        }.items():
            for domain in domains:
                self.assertIn(f'DOMAIN-SUFFIX,{domain},{target}', rules)

    def test_rule_order_and_defaults(self):
        config = p.build(private(), 'windows')
        rules = config['rules']
        def index(fragment):
            return next(i for i, r in enumerate(rules) if fragment in r)
        self.assertLess(index('copilot'), index('DOMAIN-SUFFIX,microsoft.com,'))
        self.assertLess(index('copilot'), index('DOMAIN-SUFFIX,github.com,'))
        self.assertLess(index('tv.apple.com,🎬 国际流媒体'), index('DOMAIN-SUFFIX,apple.com,DIRECT'))
        ai = group(config, '🤖 人工智能')
        self.assertEqual(ai['proxies'][0], 'AI-新加坡主备')
        self.assertEqual(ai['type'], 'select')
        self.assertFalse(any(r.startswith(('DOMAIN-SUFFIX,steamcommunity.com,DIRECT', 'DOMAIN-SUFFIX,steampowered.com,DIRECT')) for r in rules))

    def test_ai_default_only_uses_verified_sg_in_stable_order(self):
        nodes = [node('US 1', 'us.invalid'), node('JP 1', 'jp.invalid'),
                 node('SG 02', 'second.invalid'), node('SG 01', 'first.invalid'),
                 node('SG unverified', 'unknown.invalid')]
        value = private(nodes)
        today = dt.date.today()
        records = [dict(fingerprint=p.fingerprint(n), region=code,
                        checked_at=(today - dt.timedelta(days=i)).isoformat(), evidence='synthetic test')
                   for i, (n, code) in enumerate(zip(nodes, ['US', 'JP', 'SG', 'SG']))]
        value['sources'][0]['ai_verified'] = records
        for platform in p.PLATFORMS:
            status = {}
            config = p.build(value, platform, ai_status=status)
            auto = group(config, 'AI-新加坡主备')
            self.assertEqual(auto['proxies'], ['primary::SG 01', 'primary::SG 02'])
            self.assertEqual(auto['type'], 'fallback')
            self.assertEqual(auto['url'], 'https://chatgpt.com/api/auth/session')
            self.assertEqual(auto['expected-status'], '200')
            self.assertFalse(auto['lazy'])
            self.assertNotIn('tolerance', auto)
            self.assertEqual(status['ai_review_by'], (today + dt.timedelta(days=27)).isoformat())
            self.assertEqual(group(config, '🤖 人工智能')['proxies'],
                             ['AI-新加坡主备', 'primary::SG 01', 'primary::SG 02', 'primary::JP 1', 'primary::US 1'])
        records[3]['checked_at'] = (today - dt.timedelta(days=31)).isoformat()
        self.assertEqual(group(p.build(value, 'android', ai_status={}), 'AI-新加坡主备')['proxies'],
                         ['primary::SG 02'])
        records[2]['checked_at'] = records[3]['checked_at']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'stable.json').write_text('previous')
            with self.assertRaises(p.MissingAIDefault):
                p.publish(value, root, root / 'unused', 'stable', require_ai=True)
            self.assertEqual((root / 'stable.json').read_text(), 'previous')
        custom = json.loads((p.ROOT / 'policy/policy.json').read_bytes())
        group(custom, 'AI-新加坡主备')['selector'] = 'AI-US'
        p.build(value, 'android', custom, ai_status={})
        value['sources'][0]['standby'] = True
        with self.assertRaises(p.MissingAIDefault):
            p.build(value, 'android', custom, ai_status={})

    def test_shared_services_payments_and_downloads(self):
        rules = p.build(private([]), 'android')['rules']
        seen = set()
        suffixes = set()
        for rule in rules:
            if not rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,')):
                continue
            kind, domain, target = rule.split(',')
            self.assertNotIn((kind, domain), seen)
            self.assertFalse(any(domain == s or domain.endswith('.' + s) for s in suffixes), rule)
            seen.add((kind, domain))
            if kind == 'DOMAIN-SUFFIX':
                suffixes.add(domain)
        for rule in ['DOMAIN-SUFFIX,chatgpt.com,🤖 人工智能', 'DOMAIN-SUFFIX,deepseek.com,DIRECT',
                     'DOMAIN-SUFFIX,notion.so,🌐 节点选择', 'DOMAIN,challenges.cloudflare.com,🌐 节点选择',
                     'DOMAIN-SUFFIX,stripe.com,💳 海外支付', 'DOMAIN-SUFFIX,paypal.com,💳 海外支付',
                     'DOMAIN-SUFFIX,paypal.cn,DIRECT', 'DOMAIN-SUFFIX,galaxy.gog.com,🎮 游戏平台',
                     'DOMAIN-SUFFIX,dl.playstation.net,📥 游戏下载']:
            self.assertIn(rule, rules)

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
