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
import time
import uuid
import urllib.parse
import urllib.request
import yaml

ROOT = Path(__file__).resolve().parent
PLATFORMS = ('windows', 'macos', 'openclash', 'android', 'ios')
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


NOTICE = re.compile(r'https?://|剩余流量|流量剩余|套餐到期|到期时间|重置日期|距离下次|电报群|防失联|超过\d+多个节点|官网地址|订阅地址|更新订阅|traffic left|expire date', re.I)


def usable_nodes(nodes):
    return [n for n in nodes if not NOTICE.search(n['name'])]


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise ValueError('Subscription redirect must use HTTPS')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def parse_userinfo(value):
    """Accept only numeric quota fields; never forward arbitrary upstream headers."""
    if not value:
        return None
    if len(value) > 512:
        raise ValueError('Invalid subscription usage metadata')
    fields = {}
    for item in value.split(';'):
        key, sep, raw = item.strip().partition('=')
        if key not in {'upload', 'download', 'total', 'expire'}:
            continue
        if key in fields or not sep or not re.fullmatch(r'[0-9]{1,19}', raw.strip()):
            raise ValueError('Invalid subscription usage metadata')
        number = int(raw.strip())
        if number > 2**63 - 1:
            raise ValueError('Invalid subscription usage metadata')
        fields[key] = number
    if not {'upload', 'download', 'total'} <= fields.keys():
        raise ValueError('Missing subscription usage metadata')
    return fields


def userinfo_header(fields):
    if not fields:
        return None
    text = '; '.join(f'{k}={fields[k]}' for k in ('upload', 'download', 'total', 'expire') if k in fields)
    # Revalidate data loaded from a persisted manifest before using HTTP headers.
    return '; '.join(f'{k}={v}' for k, v in parse_userinfo(text).items())


def refresh_sources(private, require_userinfo=False, opener=None):
    private = copy.deepcopy(private)
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), HTTPSOnly())
    usage_source = private.get('usage_source', 'primary')
    # Manual imports retain the original quota observation time.
    for source in private['sources']:
        url = source.get('subscription')
        if not url or source.get('mode') == 'manual':
            continue
        if urllib.parse.urlparse(url).scheme != 'https':
            raise ValueError('Subscription must use HTTPS')
        try:
            with opener.open(urllib.request.Request(url, headers={'User-Agent': 'Clash.Meta/proxy-policy'}), timeout=30) as response:
                data = response.read(8 * 1024 * 1024 + 1)
                usage = parse_userinfo(response.headers.get('Subscription-Userinfo')) if source['id'] == usage_source else None
            if len(data) > 8 * 1024 * 1024:
                raise ValueError()
            nodes = yaml.safe_load(data)['proxies']
            if not isinstance(nodes, list) or not nodes:
                raise ValueError()
            nodes = usable_nodes(nodes)
            if not nodes:
                raise ValueError()
            source['proxies'] = nodes
            source['imported_at'] = dt.datetime.now(dt.timezone.utc).isoformat()
            if source['id'] == usage_source:
                private['_subscription_metadata'] = {
                    'source': usage_source, 'userinfo': usage,
                    'observed_at': dt.datetime.now(dt.timezone.utc).isoformat(),
                }
        except Exception:
            raise ValueError('Subscription refresh failed; previous release retained') from None
    if require_userinfo and not private.get('_subscription_metadata', {}).get('userinfo'):
        raise ValueError('Primary source did not return quota metadata')
    return private


class MissingAIDefault(ValueError):
    """The selected default has no eligible verified nodes."""


def node_order(name):
    """Keep numbered nodes in natural order across subscription refreshes."""
    return [int(s) if s.isdecimal() else s.casefold() for s in re.split(r'(\d+)', name)]


def build(private, platform, policy=None, *, ai_status=None):
    if platform not in PLATFORMS:
        raise ValueError('Unknown platform')
    policy = copy.deepcopy(policy or json.loads((ROOT / 'policy/policy.json').read_text(encoding='utf-8')))
    groups = policy['proxy-groups']
    reserved = BUILTINS | {g['name'] for g in groups}
    nodes, indexed, seen, ids = [], [], set(), set()
    hosted = []
    valid_until = {}
    today = dt.date.today()
    for source in private['sources']:
        sid = source['id']
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', sid) or sid in ids:
            raise ValueError('Source id must be unique and portable')
        ids.add(sid)
        for original in usable_nodes(source.get('proxies', [])):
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
                    expiry = checked + dt.timedelta(days=30)
                    valid_until[name] = max(expiry, valid_until.get(name, expiry))
            node['name'] = name
            nodes.append(node)
            if source.get('self_hosted'):
                hosted.append(name)
                continue
            indexed.append((name, code, bool(source.get('standby')), verified))
    if hosted:
        main = next(g for g in groups if g['name'] == '🌐 节点选择')
        label = '🖥️ 自建线路'
        if label in reserved:
            raise ValueError('Reserved self-hosted group name')
        main['proxies'].append(label)
        groups.append(dict(name=label, type='select', proxies=hosted))
    verified_by_region = {}
    for name, code, standby, verified in indexed:
        if verified and not standby:
            verified_by_region.setdefault(code, []).append(name)
    for names in verified_by_region.values():
        names.sort(key=node_order)
    for group in groups:
        selector = group.pop('selector', None)
        if selector:
            if selector == 'all-primary':
                candidates = [n for n, _, standby, _ in indexed if not standby]
            elif selector == 'standby':
                candidates = [n for n, _, standby, _ in indexed if standby]
            elif selector == 'AI':
                candidates = [n for n, _, standby, verified in indexed if verified and not standby]
            elif selector.startswith('AI-'):
                candidates = verified_by_region.get(selector[3:], [])
            else:
                candidates = [n for n, c, standby, _ in indexed if c == selector and not standby]
            group['proxies'] = candidates or ['REJECT']
        # Leave the default failover group first. Manual choices use the same
        # verification and standby filters as the automatic pool.
        for code in group.pop('append-verified-regions', []):
            group['proxies'].extend(verified_by_region.get(code, []))
        if not group.get('proxies'):
            group['proxies'] = ['REJECT']
        if group['type'] in {'fallback', 'url-test'}:
            group['empty-fallback'] = 'REJECT'
    if private.get('fixed_ai'):
        if len(hosted) != 1:
            raise MissingAIDefault('Fixed AI requires one self-hosted client')
        ai = next(g for g in groups if g['name'] == '🤖 人工智能')
        # Eliminate the old selection key as well as any automatic fallback.
        manual = [n for n in ai['proxies'] if n in valid_until]
        ai.update(type='select', proxies=['🖥️ 自建线路', *manual, '🛟 备用机场'])
        groups[:] = [g for g in groups if g['name'] != 'AI-新加坡主备']
    references = {n['name'] for n in nodes} | {g['name'] for g in groups} | BUILTINS
    for group in groups:
        if any(n not in references for n in group['proxies']):
            raise ValueError('Unknown group reference')
    if ai_status is not None and not private.get('fixed_ai'):
        by_name = {g['name']: g['proxies'] for g in groups}
        default = by_name.get('🤖 人工智能', [None])[0]
        eligible = {n for n, _, standby, verified in indexed if verified and not standby}
        selected = by_name.get(default, [])
        if not selected or not set(selected).issubset(eligible):
            raise MissingAIDefault('No verified AI default; previous release retained')
        ai_status['ai_review_by'] = min(valid_until[n] for n in selected).isoformat()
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
    if platform in {'windows', 'macos'}:
        result.update({'mixed-port': 7890, 'allow-lan': False, 'bind-address': '127.0.0.1'})
    return result


def decrypt_bytes(data, identity, age='age'):
    proc = subprocess.run([age, '--decrypt', '-i', str(identity)], input=data, capture_output=True)
    if proc.returncode:
        raise ValueError('age decryption failed')
    return json.loads(proc.stdout)


def decrypt(path, identity, age='age'):
    return decrypt_bytes(Path(path).read_bytes(), identity, age)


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


def validate_devices(devices):
    if not isinstance(devices, list) or not devices:
        raise ValueError('A device table is required')
    hashes, identities = set(), set()
    for device in devices:
        identity = device.get('client_uuid')
        if identity is not None:
            if not isinstance(identity, str) or str(uuid.UUID(identity)) != identity or identity in identities:
                raise ValueError('Invalid or reused client identity')
            identities.add(identity)
        digest = device.get('token_sha256', '')
        if not re.fullmatch('[a-f0-9]{64}', digest) or digest in hashes:
            raise ValueError('Invalid or duplicated device token hash')
        if device.get('platform') not in PLATFORMS or device.get('channel', 'stable') not in {'stable', 'test'}:
            raise ValueError('Invalid device platform/channel')
        hashes.add(digest)
    return devices


def publish(private, runtime, core, channel='test', core_data=None, policy=None,
            devices=None, provenance=None, require_ai=False):
    runtime = Path(runtime).resolve()
    if runtime == ROOT or ROOT in runtime.parents:
        raise ValueError('Runtime must be outside the policy repository')
    runtime.mkdir(parents=True, exist_ok=True)
    release = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + secrets.token_hex(4)
    stage = runtime / 'releases' / release
    stage.mkdir(parents=True, mode=0o700)
    policy = policy or json.loads((ROOT / 'policy/policy.json').read_text(encoding='utf-8'))
    manifest = {'release': release, 'policy': policy['version'], 'files': {},
                'generated_at': dt.datetime.now(dt.timezone.utc).isoformat(),
                'subscription': private.get('_subscription_metadata'), 'provenance': provenance or {}}
    if devices is not None:
        manifest['devices'] = validate_devices(devices)
    try:
        for platform in PLATFORMS:
            config = build(private, platform, policy, ai_status=manifest if require_ai else None)
            data = yaml.safe_dump(config, allow_unicode=True, sort_keys=False).encode()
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
    names = manifest['files']
    if not {'windows.yaml', 'macos.yaml', 'openclash.yaml'} <= names.keys() or any(n not in {p + '.yaml' for p in PLATFORMS} for n in names):
        raise ValueError('Invalid release file table')
    for name in names:
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != manifest['files'][name]:
            raise ValueError('Release integrity check failed')
    atomic_write(runtime / (channel + '.json'), json.dumps(manifest).encode())


def personalize(data, device):
    identity = device.get('client_uuid')
    if not identity:
        return data
    config = yaml.safe_load(data)
    group = next((g for g in config['proxy-groups'] if g['name'] == '🖥️ 自建线路'), None)
    nodes = [n for n in config['proxies'] if group and n['name'] in group['proxies']]
    if len(nodes) != 1 or nodes[0]['type'] != 'vless' or 'uuid' not in nodes[0]:
        raise ValueError('Missing dedicated client template')
    nodes[0]['uuid'] = identity
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False).encode()


def handler(runtime, devices=None):
    runtime = Path(runtime)
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # Subscription tokens and paths must never be logged.

        def do_POST(self):
            # A secondary can only deny a digest. It cannot add or modify grants.
            try:
                if self.path != '/revoke' or int(self.headers.get('Content-Length', 0)) != 64:
                    raise ValueError()
                key = (runtime / 'revocation.key').read_bytes()
                body = self.rfile.read(64)
                if (len(key) < 32 or not re.fullmatch(b'[a-f0-9]{64}', body) or
                        not hmac.compare_digest(hmac.new(key, body, 'sha256').hexdigest(),
                                                self.headers.get('X-Signature', ''))):
                    raise ValueError()
                atomic_write(runtime / 'denied' / body.decode(), b'1')
            except (ValueError, OSError, TypeError):
                self.send_error(404)
                return
            self.send_response(204)
            self.end_headers()

        def do_GET(self):
            if self.path == '/replica-health' and (runtime / 'revocation.key').exists():
                try:
                    m = json.loads((runtime / 'stable.json').read_bytes())
                    sync = json.loads((runtime / 'sync-status.json').read_bytes())
                    stamp = self.headers.get('X-Usage-Time', '')
                    if stamp:
                        key = (runtime / 'revocation.key').read_bytes()
                        tag = hmac.new(key, ('usage:' + stamp).encode(), 'sha256').hexdigest()
                        if abs(time.time() - int(stamp)) > 60 or not hmac.compare_digest(
                                tag, self.headers.get('X-Usage-Signature', '')):
                            raise ValueError()
                        data = (runtime / 'usage.json').read_bytes()
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/json')
                        self.send_header('Cache-Control', 'no-store')
                        self.send_header('Content-Length', str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    data = json.dumps(dict(policy=m['policy'], generated_at=m['generated_at'],
                                           ok=sync['ok'], using_cache=sync.get('using_cache', False),
                                           release=m['release'])).encode()
                except (OSError, ValueError, KeyError):
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.respond(False)

        def do_HEAD(self):
            self.respond(True)

        def respond(self, head):
            parts = urllib.parse.urlsplit(self.path).path.strip('/').split('/')
            if len(parts) != 4 or parts[0] != 's':
                self.send_error(404)
                return
            _, token, channel, filename = parts
            if channel not in {'stable', 'test'}:
                self.send_error(404)
                return
            try:
                try:
                    manifest = json.loads((runtime / (channel + '.json')).read_text())
                except FileNotFoundError:
                    self.send_error(404)
                    return
                table = manifest.get('devices', devices or [])
                authorization = runtime / 'authorized-devices.json'
                if authorization.exists():
                    table = validate_devices(json.loads(authorization.read_text()))
                digest = hashlib.sha256(token.encode()).hexdigest()
                device = next((d for d in table if hmac.compare_digest(d['token_sha256'], digest)), None)
                if (not device or (runtime / 'denied' / digest).exists() or channel != device.get('channel', 'stable') or
                        filename not in {device['platform'] + '.yaml', 'status.json'}):
                    self.send_error(404)
                    return
                release = manifest['release']
                if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', release):
                    raise ValueError()
                usage = manifest.get('subscription') or {}
                header = userinfo_header(usage.get('userinfo'))
                if filename == 'status.json':
                    fields = usage.get('userinfo') or {}
                    total = fields.get('total', 0)
                    used = fields.get('upload', 0) + fields.get('download', 0)
                    status = {'release': release, 'policy': manifest['policy'],
                              'generated_at': manifest.get('generated_at'),
                              'usage_observed_at': usage.get('observed_at'),
                              'usage': fields, 'remaining_bytes': max(0, total - used) if total else None,
                              'expiry_unix': fields.get('expire') or None}
                    try:
                        sync = json.loads((runtime / 'sync-status.json').read_text())
                        status['last_sync'] = {k: sync.get(k) for k in ('ok', 'attempted_at', 'last_success_at')}
                    except (OSError, ValueError):
                        pass
                    data = json.dumps(status).encode()
                else:
                    data = (runtime / 'releases' / release / filename).read_bytes()
                    if hashlib.sha256(data).hexdigest() != manifest['files'][filename]:
                        raise ValueError()
                    data = personalize(data, device)
            except (OSError, ValueError, KeyError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/json' if filename == 'status.json' else 'application/yaml; charset=utf-8')
            self.send_header('Profile-Update-Interval', '1')
            self.send_header('X-Policy-Release', release)
            if header:
                self.send_header('Subscription-Userinfo', header)
            if filename != 'status.json':
                self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            if not head:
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
    s.add_argument('--devices-age', type=Path, help='Optional fallback for older local manifests')
    s.add_argument('--identity', type=Path)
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
            devices = validate_devices(decrypt(args.devices_age, args.identity, args.age)['devices']) if args.devices_age and args.identity else None
            http.server.ThreadingHTTPServer(('127.0.0.1', args.port), handler(args.runtime, devices)).serve_forever()
    except Exception:
        # Never include URLs, core diagnostics, YAML or credentials in console errors.
        parser.exit(1, 'Operation failed; check protected input, dependencies and validation. Previous release retained.\n')


if __name__ == '__main__':
    main()
