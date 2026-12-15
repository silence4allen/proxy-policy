import unittest
import uuid
import yaml
import proxy_policy as p


class Identity(unittest.TestCase):
    def setUp(self):
        self.src = dict(fixed_ai=True, sources=[dict(id='private', self_hosted=True, proxies=[
            dict(name='demo', type='vless', uuid=str(uuid.uuid4()), server='test.invalid', port=443)])])
        self.device = dict(platform='windows', token_sha256='0'*64, client_uuid=str(uuid.uuid4()))

    def test_manual_fixed_on_every_platform(self):
        for platform in p.PLATFORMS:
            config = p.build(self.src, platform, ai_status={})
            groups = {g['name']:g for g in config['proxy-groups']}
            self.assertNotIn('AI-新加坡主备', groups)
            self.assertEqual(groups['🤖 人工智能']['type'], 'select')
            self.assertEqual(groups['🤖 人工智能']['proxies'], ['🖥️ 自建线路','🛟 备用机场'])
            self.assertEqual(groups['🌐 节点选择']['proxies'][0], '🇭🇰 香港自动')

    def test_isolation(self):
        data = yaml.safe_dump(p.build(self.src,'windows')).encode()
        self.assertEqual(p.personalize(data,{}), data)
        other = dict(self.device, client_uuid=str(uuid.uuid4()), token_sha256='1'*64)
        for device in p.validate_devices([self.device,other]):
            nodes = yaml.safe_load(p.personalize(data,device))['proxies']
            self.assertEqual(nodes[0]['uuid'],device['client_uuid'])
        with self.assertRaises(ValueError):
            p.validate_devices([self.device,dict(other,client_uuid=self.device['client_uuid'])])

    def test_missing_template(self):
        self.src['sources'].clear()
        with self.assertRaises(p.MissingAIDefault):
            p.build(self.src, 'windows')
        with self.assertRaises(ValueError):
            p.personalize(b'proxy-groups: []\nproxies: []',self.device)
