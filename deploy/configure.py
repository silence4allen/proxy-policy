"""Validate deployment settings and render host-specific files, without shell eval."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_config(path):
    config = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(config, dict):
        raise ValueError('Configuration must be an object')
    endpoint = config.get('endpoint', '')
    if not isinstance(endpoint, str) or not endpoint or len(endpoint) > 253:
        raise ValueError('endpoint must be a public IPv4 or DNS hostname without scheme/path/port')
    try:
        ipaddress.IPv4Address(endpoint)
        kind = 'ip'
    except ipaddress.AddressValueError:
        if re.fullmatch(r'[0-9.]+', endpoint) or not re.fullmatch(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', endpoint):
            raise ValueError('Invalid IPv4 or DNS hostname')
        kind = 'domain'
    endpoint = endpoint.lower()
    config['endpoint'], config['endpoint_kind'] = endpoint, kind
    for key in ('policy_repository', 'vault_repository'):
        if not isinstance(config.get(key), str) or not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', config[key]):
            raise ValueError(key + ' must be OWNER/REPOSITORY')
    assets = config.get('assets_dir')
    if not isinstance(assets, str) or not assets.startswith('/') or any(c in assets for c in '\n\r\x00'):
        raise ValueError('assets_dir must be an absolute Linux path')
    managed = config.get('manage_https', True)
    port = config.get('https_port', 443)
    if not isinstance(managed, bool) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('manage_https must be boolean and https_port a valid integer port')
    if managed and port != 443:
        raise ValueError('Nonstandard public HTTPS ports require an existing external reverse proxy')
    config['manage_https'], config['https_port'] = managed, port
    if not isinstance(config.get('enable_admin', True), bool):
        raise ValueError('enable_admin must be boolean')
    if config.get('enable_admin', True):
        password = config.get('admin_password_file')
        if not isinstance(password, str) or not password.startswith('/') or any(c in password for c in '\n\r\x00'):
            raise ValueError('admin_password_file must be an absolute protected file path')
    return config


def render(config):
    sync = json.loads((ROOT/'deploy/sync.example.json').read_text(encoding='utf-8'))
    sync['policy_url'] = 'ssh://git@ssh.github.com:443/' + config['policy_repository'] + '.git'
    sync['vault_url'] = 'ssh://git@ssh.github.com:443/' + config['vault_repository'] + '.git'
    endpoint = config['endpoint']
    caddy = (ROOT/'deploy/Caddyfile.admin.example').read_text(encoding='utf-8').replace('PUBLIC_IP', endpoint)
    if config['endpoint_kind'] == 'domain':
        caddy = re.sub(r'\n\ttls \{.*?\n\t\}\n', '\n', caddy, count=1, flags=re.S)
    if not config.get('enable_admin', True):
        caddy = re.sub(r'\n\t@management path /admin /admin/\*\n\thandle @management \{.*?\n\t\}\n', '\n', caddy, count=1, flags=re.S)
    origin = 'https://'+endpoint + (':'+str(config.get('https_port',443)) if config.get('https_port',443) != 443 else '')
    panel = dict(base_url=origin,state='/var/lib/proxy-policy',panel_state='/var/lib/proxy-policy-admin',
                 vault_url=sync['vault_url'],write_ssh_key='/etc/proxy-policy-admin/vault_write_ed25519',
                 known_hosts=sync['known_hosts'],identity=sync['identity'],age=sync['age'],
                 credentials='/var/lib/proxy-policy-admin/credentials.json',sync_config='/etc/proxy-policy/sync.json')
    files = {'etc/proxy-policy/sync.json': json.dumps(sync,indent=2).encode()}
    if config.get('manage_https',True):
        files['etc/proxy-policy-https/Caddyfile'] = caddy.encode()
    if config.get('enable_admin', True):
        files['etc/proxy-policy-admin/panel.json'] = json.dumps(panel,indent=2).encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['values','check','render'])
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--destination', type=Path, default=Path('/'))
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.command == 'values':
            print(config['endpoint']);print(config['assets_dir']);print('yes' if config.get('enable_admin',True) else 'no');print('yes' if config['manage_https'] else 'no')
        elif args.command == 'check':
            print('Configuration valid; HTTPS mode: '+config['endpoint_kind'])
        else:
            from proxy_policy import atomic_write
            files = render(config)
            if config.get('enable_admin',True):
                from admin_service import new_credentials
                password = Path(config['admin_password_file']).read_text(encoding='utf-8').rstrip('\r\n')
                files['var/lib/proxy-policy-admin/credentials.json'] = json.dumps(new_credentials(password)).encode()
            if any((args.destination/p).exists() for p in files):
                raise ValueError('Refusing to overwrite an existing deployment')
            for path, data in files.items():atomic_write(args.destination/path,data)
            print('Deployment files rendered; no credentials printed')
    except Exception as error:
        parser.exit(1,'Deployment configuration failed ('+type(error).__name__+'). Check the documented fields and protected input files.\n')


if __name__ == '__main__':main()
