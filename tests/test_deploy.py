"""Public deployment configuration tests use only synthetic inputs."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result
c=module('deploy_configure',ROOT/'deploy/configure.py')
v=module('initialize_vault',ROOT/'scripts/init_vault.py')

class DeploymentTests(unittest.TestCase):
    def config(self,endpoint):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'install.json'
            path.write_text(json.dumps(dict(endpoint=endpoint,assets_dir='/secure/assets',enable_admin=True,admin_password_file='/secure/password.txt',policy_repository='example/policy',vault_repository='example/vault')),encoding='utf-8')
            return c.load_config(path)
    def test_domain_and_ip_render_different_tls_profiles(self):
        for endpoint,kind in [('proxy.example.com','domain'),('192.0.2.1','ip')]:
            config=self.config(endpoint);files=c.render(config)
            self.assertEqual(config['endpoint_kind'],kind)
            text=files['etc/proxy-policy-https/Caddyfile'].decode()
            self.assertIn('https://'+endpoint,text)
            self.assertEqual('profile shortlived' in text,kind=='ip')
            self.assertIn('reverse_proxy 127.0.0.1:8789',text)
            self.assertNotIn('PUBLIC_IP',text)
            self.assertEqual(json.loads(files['etc/proxy-policy-admin/panel.json'])['base_url'],'https://'+endpoint)
    def test_existing_https_proxy_uses_origin_port_without_caddy(self):
        config=self.config('proxy.example.com');config.update(manage_https=False,https_port=8443)
        files=c.render(config)
        self.assertNotIn('etc/proxy-policy-https/Caddyfile',files)
        self.assertEqual(json.loads(files['etc/proxy-policy-admin/panel.json'])['base_url'],'https://proxy.example.com:8443')

    def test_invalid_endpoints_rejected(self):
        for endpoint in ['https://proxy.example.com','proxy.example.com/path','example.com;id','192.0.2.999','foo\nbar','localhost','-bad.example.com']:
            with self.subTest(endpoint=endpoint),self.assertRaises(ValueError):self.config(endpoint)
    def test_admin_disabled_has_no_public_admin_route(self):
        config=self.config('proxy.example.com');config['enable_admin']=False
        files=c.render(config)
        self.assertNotIn('etc/proxy-policy-admin/panel.json',files)
        self.assertNotIn('8789',files['etc/proxy-policy-https/Caddyfile'].decode())
    def test_bootstrap_devices_are_independent_and_ai_unverified(self):
        source=dict(proxies=[dict(name='US demo',type='trojan',server='example.invalid',port=443,password='synthetic-only')])
        result=v.objects(dict(base_url='https://proxy.example.com'),source)
        devices=result['devices.json.age']['devices'];paths=result['client-links.json.age']['url_paths']
        self.assertEqual(len(devices),5)
        self.assertEqual(len({d['token_sha256'] for d in devices}),5)
        self.assertEqual(result['private.json.age']['sources'][0]['ai_verified'],[])
        self.assertTrue(all(paths[d['id']].endswith('/'+d['platform']+'.yaml') for d in devices))
        with self.assertRaises(ValueError):v.objects(dict(base_url='http://example.invalid'),source)

if __name__=='__main__':unittest.main()
