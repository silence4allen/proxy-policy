"""Portable policy builder. No changes to operating-system/client settings."""
import argparse
import copy
import datetime as dt
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
import yaml

ROOT = Path(__file__).resolve().parent
PLATFORMS = ('windows', 'macos', 'openclash')
ALIASES = {
    'HK': r'香港|Hong[ -]?Kong|🇭🇰|\bHK\b',
    'TW': r'台湾|台灣|Taiwan|Taipei|🇹🇼|\bTW\b',
    'JP': r'日本|Japan|Tokyo|Osaka|东京|大阪|🇯🇵|\bJP\b',
    'SG': r'新加坡|Singapore|狮城|獅城|🇸🇬|\bSG\b',
    'KR': r'韩国|韓國|Korea|Seoul|首尔|🇰🇷|\bKR\b',
    'US': r'美国|美國|United[ -]?States|Los Angeles|San Jose|🇺🇸|\bUSA?\b',
}
BUILTINS = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'}


def fingerprint(node):
    """Identity includes credentials, transport and endpoint; excludes display name."""
    return hashlib.sha256(json.dumps({k: v for k, v in node.items() if k != 'name'},
                                    sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def region(name, override=None):
    if override:
        if override not in ALIASES:
            raise ValueError('Unknown region override')
        return override
    matches = [code for code, pattern in ALIASES.items() if re.search(pattern, name, re.I)]
    return matches[0] if len(matches) == 1 else None


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise ValueError('Subscription redirect must use HTTPS')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def refresh_sources(private):
    private = copy.deepcopy(private)
    opener = urllib.request.build_opener(HTTPSOnly())
    for source in private['sources']:
        url = source.get('subscription')
        if not url:
            continue
        if urllib.parse.urlparse(url).scheme != 'https':
            raise ValueError('Subscription must use HTTPS')
        try:
            with opener.open(urllib.request.Request(url, headers={'User-Agent': 'Clash.Meta/proxy-policy'}), timeout=30) as response:
                data = response.read(8 * 1024 * 1024 + 1)
            if len(data) > 8 * 1024 * 1024:
                raise ValueError()
            nodes = yaml.safe_load(data)['proxies']
            if not isinstance(nodes, list) or not nodes:
                raise ValueError()
            source['proxies'] = nodes
        except Exception:
            raise ValueError('Subscription refresh failed; previous release retained') from None
    return private


def build(private, platform, policy=None):
    if platform not in PLATFORMS:
        raise ValueError('Unknown platform')
    policy = copy.deepcopy(policy or json.loads((ROOT / 'policy/policy.json').read_text(encoding='utf-8')))
    groups = policy['proxy-groups']
    reserved = BUILTINS | {g['name'] for g in groups}
    nodes, indexed, seen, ids = [], [], set(), set()
    today = dt.date.today()
    for source in private['sources']:
        sid = source['id']
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', sid) or sid in ids:
            raise ValueError('Source id must be unique and portable')
        ids.add(sid)
        for original in source.get('proxies', []):
            node = copy.deepcopy(original)
            if not isinstance(node, dict) or not isinstance(node.get('name'), str) or not isinstance(node.get('server'), str):
                raise ValueError('Node must include a name and server')
            if not isinstance(node.get('port'), int) or not 1 <= node['port'] <= 65535:
                raise ValueError('Invalid node port')
            if node.get('type') not in {'ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'socks5', 'http', 'wireguard', 'snell', 'mieru', 'anytls'}:
                raise ValueError('Unsupported node type')
            fp = fingerprint(node)
            if fp in seen:
                continue
            seen.add(fp)
            name = sid + '::' + node['name']
            if name in reserved:
                raise ValueError('Duplicate node name in a source')
            reserved.add(name)
            code = region(node['name'], source.get('regions', {}).get(node['name']))
            verified = False
            for record in source.get('ai_verified', []):
                if record.get('fingerprint') != fp:
                    continue
                checked = dt.date.fromisoformat(record['checked_at'])
                age = (today - checked).days
                if record.get('region') == code and code in {'US', 'JP', 'SG'} and 0 <= age <= 30 and record.get('evidence'):
                    verified = True
            node['name'] = name
            nodes.append(node)
            indexed.append((name, code, bool(source.get('standby')), verified))
    for group in groups:
        selector = group.pop('selector', None)
        if selector:
            if selector == 'standby':
                candidates = [n for n, _, standby, _ in indexed if standby]
            elif selector.startswith('AI-'):
                candidates = [n for n, c, standby, verified in indexed if c == selector[3:] and verified and not standby]
            else:
                candidates = [n for n, c, standby, _ in indexed if c == selector and not standby]
            group['proxies'] = candidates or ['REJECT']
        if not group.get('proxies'):
            group['proxies'] = ['REJECT']
        if group['type'] in {'fallback', 'url-test'}:
            group['empty-fallback'] = 'REJECT'
        if group['name'].startswith('AI-'):
            # Ordered fallback within each region, including JP and SG.
            group.update(type='fallback', url='https://api.openai.com/v1/models',
                         **{'expected-status': '401'}, interval=600, timeout=8000, lazy=True)
    references = {n['name'] for n in nodes} | {g['name'] for g in groups} | BUILTINS
    for group in groups:
        if any(n not in references for n in group['proxies']):
            raise ValueError('Unknown group reference')
    infrastructure = []
    for node in nodes:
        server = node['server']
        try:
            addr = ipaddress.ip_address(server)
            rule = f"{'IP-CIDR6' if addr.version == 6 else 'IP-CIDR'},{addr}/{128 if addr.version == 6 else 32},DIRECT,no-resolve"
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9._-]+', server):
                raise ValueError('Invalid endpoint hostname')
            rule = 'DOMAIN,' + server + ',DIRECT'
        if rule not in infrastructure:
            infrastructure.append(rule)
    result = {'mode': 'rule', 'proxies': nodes, 'proxy-groups': groups,
              'rules': infrastructure + policy['rules'],
              'profile': {'store-selected': True}}
    if platform != 'openclash':
        result.update({'mixed-port': 7890, 'allow-lan': False, 'bind-address': '127.0.0.1'})
    return result


def decrypt(path, identity, age='age'):
    proc = subprocess.run([age, '--decrypt', '-i', str(identity), str(path)], capture_output=True)
    if proc.returncode:
        raise ValueError('age decryption failed')
    return json.loads(proc.stdout)


def atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.pending-')
    try:
        os.chmod(temp, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def publish(private, runtime, core, channel='test', core_data=None):
    runtime = Path(runtime).resolve()
    if runtime == ROOT or ROOT in runtime.parents:
        raise ValueError('Runtime must be outside the policy repository')
    runtime.mkdir(parents=True, exist_ok=True)
    release = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + secrets.token_hex(4)
    stage = runtime / 'releases' / release
    stage.mkdir(parents=True, mode=0o700)
    manifest = {'release': release, 'policy': json.loads((ROOT / 'policy/policy.json').read_text(encoding='utf-8'))['version'], 'files': {}}
    try:
        for platform in PLATFORMS:
            data = yaml.safe_dump(build(private, platform), allow_unicode=True, sort_keys=False).encode()
            path = stage / (platform + '.yaml')
            atomic_write(path, data)
            checkdir = stage / ('check-' + platform)
            checkdir.mkdir()
            if core_data:
                for f in Path(core_data).iterdir():
                    if f.name in {'geoip.dat', 'geosite.dat', 'Country.mmdb', 'GeoLite2-ASN.mmdb'} and f.is_file():
                        shutil.copy2(f, checkdir / f.name)
            check = subprocess.run([str(core), '-t', '-d', str(checkdir), '-f', str(path)], capture_output=True)
            if check.returncode:
                raise ValueError('Mihomo validation failed; release was not activated')
            shutil.rmtree(checkdir)
            manifest['files'][path.name] = hashlib.sha256(data).hexdigest()
        atomic_write(stage / 'manifest.json', json.dumps(manifest, indent=2).encode())
        activate(runtime, release, channel)
    except Exception:
        # Failed staging output is never served. Preserve previous pointer.
        shutil.rmtree(stage)
        raise
    return manifest


def activate(runtime, release, channel):
    if channel not in {'stable', 'test'} or not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', release):
        raise ValueError('Invalid channel/release')
    runtime = Path(runtime)
    directory = runtime / 'releases' / release
    manifest = json.loads((directory / 'manifest.json').read_text())
    for platform in PLATFORMS:
        name = platform + '.yaml'
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != manifest['files'][name]:
            raise ValueError('Release integrity check failed')
    atomic_write(runtime / (channel + '.json'), json.dumps(manifest).encode())


def handler(runtime, devices):
    runtime = Path(runtime)
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # Subscription tokens and paths must never be logged.

        def do_GET(self):
            parts = urllib.parse.urlsplit(self.path).path.strip('/').split('/')
            if len(parts) != 4 or parts[0] != 's':
                self.send_error(404)
                return
            _, token, channel, filename = parts
            digest = hashlib.sha256(token.encode()).hexdigest()
            device = next((d for d in devices if hmac.compare_digest(d['token_sha256'], digest)), None)
            if (not device or channel != device.get('channel', 'stable') or
                    filename != device['platform'] + '.yaml' or channel not in {'stable', 'test'}):
                self.send_error(404)
                return
            try:
                manifest = json.loads((runtime / (channel + '.json')).read_text())
                release = manifest['release']
                if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', release):
                    raise ValueError()
                data = (runtime / 'releases' / release / filename).read_bytes()
                if hashlib.sha256(data).hexdigest() != manifest['files'][filename]:
                    raise ValueError()
            except (OSError, ValueError, KeyError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/yaml; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    b = sub.add_parser('build')
    inp = b.add_mutually_exclusive_group(required=True)
    inp.add_argument('--input-age', type=Path)
    inp.add_argument('--input-json', type=Path, help='Synthetic examples or protected local input only')
    b.add_argument('--identity', type=Path)
    b.add_argument('--age', default='age')
    b.add_argument('--refresh', action='store_true', help='Explicitly fetch HTTPS subscriptions')
    b.add_argument('--runtime', required=True, type=Path)
    b.add_argument('--core', required=True, type=Path)
    b.add_argument('--core-data', type=Path)
    b.add_argument('--channel', choices=['test', 'stable'], default='test')
    a = sub.add_parser('activate')
    a.add_argument('--runtime', type=Path, required=True)
    a.add_argument('--release', required=True)
    a.add_argument('--channel', choices=['test', 'stable'], required=True)
    s = sub.add_parser('serve')
    s.add_argument('--runtime', required=True, type=Path)
    s.add_argument('--devices-age', required=True, type=Path)
    s.add_argument('--identity', required=True, type=Path)
    s.add_argument('--age', default='age')
    s.add_argument('--port', type=int, default=8788)
    args = parser.parse_args()
    try:
        if args.command == 'build':
            if args.input_age and not args.identity:
                raise ValueError('Identity required')
            private = decrypt(args.input_age, args.identity, args.age) if args.input_age else json.loads(args.input_json.read_text(encoding='utf-8'))
            if args.refresh:
                private = refresh_sources(private)
            manifest = publish(private, args.runtime, args.core.resolve(), args.channel, args.core_data)
            print(json.dumps(manifest, indent=2))
        elif args.command == 'activate':
            activate(args.runtime, args.release, args.channel)
            print('Release activated')
        else:
            devices = decrypt(args.devices_age, args.identity, args.age)['devices']
            http.server.ThreadingHTTPServer(('127.0.0.1', args.port), handler(args.runtime, devices)).serve_forever()
    except Exception:
        # Never include URLs, core diagnostics, YAML or credentials in console errors.
        parser.exit(1, 'Operation failed; check protected input, dependencies and validation. Previous release retained.\n')


if __name__ == '__main__':
    main()
