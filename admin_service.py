"""Authenticated owner panel. No request bodies, tokens or URLs are logged."""
import argparse
import base64
import contextlib
import hashlib
import hmac
from http.cookies import SimpleCookie
import http.server
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import socket
import ipaddress
from proxy_policy import atomic_write, decrypt_bytes, validate_devices, publish, refresh_sources, usable_nodes, HTTPSOnly
from sync_service import git_snapshot, synchronize

COOKIE = '__Host-policy-admin'
FILES = ('private.json.age', 'devices.json.age', 'client-links.json.age')
PLATFORMS = {'windows', 'macos', 'openclash', 'android', 'ios'}


def totp(secret, step):
    digest = hmac.new(base64.b32decode(secret), step.to_bytes(8, 'big'), 'sha1').digest()
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff
    return f'{value % 1000000:06d}'


def verify_factor(factor, code):
    step = int(time.time()) // 30
    if not re.fullmatch('[0-9]{6}', code):
        return False
    for candidate in (step, step - 1, step + 1):
        if candidate > factor.get('last', -1) and hmac.compare_digest(totp(factor['secret'], candidate), code):
            factor['last'] = candidate
            return True
    return False


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=32768, r=8, p=3,
                          dklen=32, maxmem=128 * 1024 * 1024).hex()


def new_credentials(password):
    if not isinstance(password, str) or not 16 <= len(password) <= 128 or not password.strip():
        raise ValueError('密码需为 16–128 个字符，可使用长句子')
    salt = secrets.token_hex(16)
    return {'username': 'admin', 'salt': salt, 'hash': password_hash(password, salt)}


def mutate_devices(devices, links, operation, device_id=None, platform=None, label=None):
    devices, links = json.loads(json.dumps(devices)), json.loads(json.dumps(links))
    if operation == 'rotate':
        device = next((d for d in devices if d['id'] == device_id), None)
        if not device:
            raise ValueError('Unknown device')
    elif operation == 'add':
        if platform not in PLATFORMS or not isinstance(label, str) or not 1 <= len(label.strip()) <= 40:
            raise ValueError('Invalid device')
        device_id = platform + '-' + secrets.token_hex(6)
        device = {'id': device_id, 'platform': platform, 'channel': 'stable', 'label': label.strip()}
        devices.append(device)
    else:
        raise ValueError('Unsupported operation')
    token = secrets.token_urlsafe(32)
    device['token_sha256'] = hashlib.sha256(token.encode()).hexdigest()
    links['url_paths'][device_id] = f"/s/{token}/{device.get('channel', 'stable')}/{device['platform']}.yaml"
    validate_devices(devices)
    return devices, links, device_id


class VaultStore:
    def __init__(self, config):
        self.config = config
        self.cache = Path(config['panel_state']) / 'vault.git'

    def snapshot(self):
        rev, read = git_snapshot(self.cache, self.config['vault_url'], 'main',
                                self.config['write_ssh_key'], self.config['known_hosts'])
        objects = {name: decrypt_bytes(read(name), self.config['identity'], self.config['age']) for name in FILES}
        recipients = read('recipient.txt')
        return rev, objects, recipients

    def commit(self, parent, objects, recipients, message):
        state = Path(self.config['panel_state'])
        with tempfile.TemporaryDirectory(prefix='transaction-', dir=state) as temporary:
            directory = Path(temporary)
            os.chmod(directory, 0o700)
            recipient_file = directory / 'recipients.txt'
            atomic_write(recipient_file, recipients)
            env = dict(os.environ, GIT_INDEX_FILE=str(directory / 'index'),
                       GIT_AUTHOR_NAME='Proxy Policy Admin', GIT_AUTHOR_EMAIL='proxy-policy@localhost',
                       GIT_COMMITTER_NAME='Proxy Policy Admin', GIT_COMMITTER_EMAIL='proxy-policy@localhost')
            base = ['git', '-c', 'core.hooksPath=/dev/null', '-C', str(self.cache)]
            def run(arguments, data=None):
                return subprocess.run(base + arguments, input=data, env=env, check=True,
                                      capture_output=True, timeout=60).stdout.decode().strip()
            run(['read-tree', parent])
            if self.config.get('replica_recipient'):
                private = dict(objects['private.json.age'])
                private['sources'] = [{k: v for k, v in source.items() if k != 'daily_url'}
                                      for source in private['sources']]
                replica = {'private': private, 'devices': [
                    {k: d[k] for k in ('id', 'platform', 'channel', 'token_sha256', 'client_uuid') if k in d}
                    for d in objects['devices.json.age']['devices']]}
                encrypted = subprocess.run([self.config['age'], '-a', '-r', self.config['replica_recipient']],
                    input=json.dumps(replica).encode(), capture_output=True, check=True).stdout
                blob = run(['hash-object', '-w', '--stdin'], encrypted)
                run(['update-index', '--add', '--cacheinfo', '100644,' + blob + ',replica.json.age'])
            for name in FILES:
                encrypted = subprocess.run([self.config['age'], '-a', '-R', str(recipient_file)],
                    input=json.dumps(objects[name], ensure_ascii=False).encode(), capture_output=True, check=True).stdout
                # Only ciphertext enters Git's object store or temporary index.
                blob = run(['hash-object', '-w', '--stdin'], encrypted)
                run(['update-index', '--add', '--cacheinfo', '100644,' + blob + ',' + name])
            tree = run(['write-tree'])
            commit = run(['commit-tree', tree, '-p', parent], (message + '\n').encode())
            import shlex
            env['GIT_SSH_COMMAND'] = ('ssh -p 443 -o HostKeyAlias=github.com -o BatchMode=yes '
                '-o IdentitiesOnly=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=yes '
                '-o UserKnownHostsFile=' + shlex.quote(self.config['known_hosts']) +
                ' -i ' + shlex.quote(self.config['write_ssh_key']))
            # Ordinary non-fast-forward rejection protects concurrent external edits.
            run(['push', self.config['vault_url'], commit + ':refs/heads/main'])
            return commit


def check_source(url):
    u = urllib.parse.urlsplit(url)
    if (u.scheme != 'https' or not u.hostname or u.username or u.password or
            any(not ipaddress.ip_address(a[4][0]).is_global
                for a in socket.getaddrinfo(u.hostname, u.port or 443))):
        raise ValueError('Invalid public source')


class PublicRedirect(HTTPSOnly):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_source(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def verify_connectivity(nodes, core, directory):
    # Isolate the test core from the running services and use only loopback.
    import concurrent.futures
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    key = secrets.token_urlsafe(24)
    sample = nodes[::max(1, len(nodes) // 12)][:12]
    config = {'external-controller': f'127.0.0.1:{port}', 'secret': key,
              'proxies': [dict(n, name=f'test{i}') for i, n in enumerate(sample)],
              'rules': ['MATCH,REJECT']}
    path = Path(directory) / 'check.json'
    atomic_write(path, json.dumps(config).encode())
    def probe(i):
        url = (f'http://127.0.0.1:{port}/proxies/test{i}/delay'
               '?timeout=7500&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204')
        try:
            req = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + key})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as r:
                return isinstance(json.load(r).get('delay'), int)
        except Exception:
            return False
    with subprocess.Popen([core, '-d', directory, '-f', str(path)], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            for _ in range(50):
                if proc.poll() is not None:
                    raise ValueError('Test core unavailable')
                try:
                    socket.create_connection(('127.0.0.1', port), timeout=.2).close()
                    break
                except OSError:
                    time.sleep(.1)
            with concurrent.futures.ThreadPoolExecutor(6) as pool:
                for start in range(0, len(sample), 6):
                    if any(pool.map(probe, range(start, min(start + 6, len(sample))))):
                        return
            raise ValueError('No reachable nodes in sample')
        finally:
            proc.kill()


class Panel:
    def __init__(self, config, store=None):
        self.config = config
        self.store = store or VaultStore(config)
        self.sessions = {}
        self.failures = {}
        self.session_lock = threading.Lock()
        self.auth_lock = threading.RLock()
        self.operation_lock = threading.Lock()
        self.hash_slots = threading.BoundedSemaphore(2)

    def login(self, username, password, client, code=''):
        with self.auth_lock:
            return self._login(username, password, client, code)

    def _login(self, username, password, client, code=''):
        now = time.monotonic()
        with self.session_lock:
            self.failures = {k: [t for t in v if now - t < 900] for k, v in self.failures.items() if v and now - v[-1] < 900}
            if len(self.failures.get(client, [])) >= 5 or len(self.failures) >= 1024:
                return None, 429
        if not self.hash_slots.acquire(blocking=False):
            return None, 429
        try:
            credentials = json.loads(Path(self.config['credentials']).read_text())
            valid = hmac.compare_digest(password_hash(password, credentials['salt']), credentials['hash'])
            valid = valid and hmac.compare_digest(username.encode(), credentials['username'].encode())
        finally:
            self.hash_slots.release()
        if valid and credentials.get('totp'):
            if not code:
                # Password checked. Do not create a session until the next request verifies both factors.
                return None, 202
            factor = credentials['totp']
            valid = verify_factor(factor, code)
            if not valid and hmac.compare_digest(hashlib.sha256(code.encode()).hexdigest(), factor['recovery']):
                credentials.pop('totp')
                with self.session_lock:
                    self.sessions.clear()
                valid = True
            if valid:
                atomic_write(Path(self.config['credentials']), json.dumps(credentials).encode())
        if not valid:
            with self.session_lock:
                self.failures.setdefault(client, []).append(now)
            return None, 401
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.session_lock:
            self.failures.pop(client, None)
            self.sessions = {k: v for k, v in self.sessions.items() if v['expires'] > now}
            if len(self.sessions) >= 16:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[hashlib.sha256(token.encode()).hexdigest()] = {'csrf': csrf, 'expires': now + 3600}
        return (token, csrf), 200

    def change_password(self, session, data):
        current, password = data.get('current_password'), data.get('new_password')
        if not isinstance(current, str) or len(current) > 1024:
            raise ValueError('请填写当前密码')
        if not isinstance(password, str) or password != data.get('confirm_password'):
            raise ValueError('两次输入的新密码不一致')
        if not 16 <= len(password) <= 128 or not password.strip():
            raise ValueError('新密码需为 16–128 个字符，可使用长句子')
        with self.auth_lock:
            now = time.monotonic()
            with self.session_lock:
                live = self.sessions.get(session['digest'])
                if not live or live['expires'] <= now:
                    raise ValueError('登录已过期，请重新登录')
                attempts = [t for t in live.get('password_failures', []) if now - t < 900]
                if len(attempts) >= 5:
                    raise ValueError('当前密码尝试过多，请 15 分钟后重试')
            path = Path(self.config['credentials'])
            credentials = json.loads(path.read_text())
            if not hmac.compare_digest(password_hash(current, credentials['salt']), credentials['hash']):
                with self.session_lock:
                    live['password_failures'] = attempts + [now]
                raise ValueError('当前密码不正确')
            if hmac.compare_digest(current.encode(), password.encode()):
                raise ValueError('新密码需要与当前密码不同')
            replacement = new_credentials(password)
            replacement['username'] = credentials['username']
            if 'totp' in credentials:
                replacement['totp'] = credentials['totp']
            atomic_write(path, json.dumps(replacement).encode())
            with self.session_lock:
                self.sessions.clear()
                self.failures.clear()
        return {'ok': True, 'reauthenticate': True}

    def factor_change(self, session, data):
        action = data.get('action')
        path = Path(self.config['credentials'])
        with self.auth_lock, self.session_lock:
            live = self.sessions.get(session['digest'])
            now = time.monotonic()
            if not live or live['expires'] <= now:
                raise ValueError()
            attempts = [t for t in live.get('factor_attempts', []) if now - t < 900]
            if len(attempts) >= 5:
                raise ValueError()
            live['factor_attempts'] = attempts + [now]
            cred = json.loads(path.read_bytes())
            password = str(data.get('password', ''))
            code = str(data.get('code', '')).strip()
            if action in ('start', 'disable'):
                if not hmac.compare_digest(password_hash(password, cred['salt']), cred['hash']):
                    raise ValueError()
            if action == 'start' and not cred.get('totp'):
                secret = base64.b32encode(secrets.token_bytes(20)).decode()
                recovery = secrets.token_hex(16)
                live['pending'] = dict(secret=secret, until=now + 300,
                                       recovery=hashlib.sha256(recovery.encode()).hexdigest())
                return {'recovery': recovery}
            if action == 'confirm' and not cred.get('totp'):
                pending = live.get('pending')
                if not pending or pending['until'] <= now or not verify_factor(pending, code):
                    raise ValueError()
                cred['totp'] = {k: pending[k] for k in ('secret', 'recovery', 'last')}
            elif action == 'disable' and cred.get('totp') and verify_factor(cred['totp'], code):
                cred.pop('totp')
            else:
                raise ValueError()
            atomic_write(path, json.dumps(cred).encode())
            self.sessions.clear()
            return {'ok': True}

    def session(self, cookie):
        try:
            cookies = SimpleCookie()
            cookies.load(cookie or '')
            token = cookies[COOKIE].value
            digest = hashlib.sha256(token.encode()).hexdigest()
        except Exception:
            return None
        with self.session_lock:
            value = self.sessions.get(digest)
            if not value or value['expires'] <= time.monotonic():
                self.sessions.pop(digest, None)
                return None
            return {'digest': digest, 'csrf': value['csrf'], 'expires': value['expires']}

    def qr_device(self, session, device_id):
        # State was already fetched for this logged-in page. QR rendering must
        # never fetch Git or contact the airport again.
        with self.session_lock:
            live = self.sessions.get(session['digest'])
            if not live or live['expires'] <= time.monotonic():
                raise ValueError('Expired session')
            device = live.get('devices', {}).get(device_id)
        if not device:
            raise ValueError('Refresh device list first')
        runtime = Path(self.config['state']) / 'runtime'
        authorization = runtime / 'authorized-devices.json'
        if authorization.exists():
            authorized = validate_devices(json.loads(authorization.read_text()))
        else:
            authorized = validate_devices(json.loads((runtime / 'stable.json').read_text())['devices'])
        path = urllib.parse.urlsplit(device['url']).path
        match = re.fullmatch(r'/s/([A-Za-z0-9_-]{40,})/(stable|test)/(windows|macos|openclash|android|ios)\.yaml', path)
        if not match:
            raise ValueError('Invalid subscription path')
        token, channel, platform = match.groups()
        digest = hashlib.sha256(token.encode()).hexdigest()
        if not any(d['id'] == device_id and d['platform'] == platform and d.get('channel', 'stable') == channel
                   and hmac.compare_digest(d['token_sha256'], digest) for d in authorized):
            raise ValueError('Subscription changed; refresh device list')
        return device

    @contextlib.contextmanager
    def transaction(self):
        import fcntl
        if not self.operation_lock.acquire(blocking=False):
            raise BlockingIOError('Another operation is running')
        try:
            with (Path(self.config['state']) / 'sync.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield
        finally:
            self.operation_lock.release()

    def device_usage(self):
        if not self.config.get('replica_url'):
            return {}
        try:
            stamp = str(int(time.time()))
            key = Path(self.config['revocation_key']).read_bytes()
            sig = hmac.new(key, ('usage:' + stamp).encode(), 'sha256').hexdigest()
            req = urllib.request.Request(self.config['replica_url'] + '/replica-health',
                headers={'X-Usage-Time': stamp, 'X-Usage-Signature': sig})
            with urllib.request.urlopen(req, timeout=3) as resp:
                snapshot = json.loads(resp.read(65536))
            if abs(time.time() - snapshot['time']) <= 300:
                return snapshot['rows']
        except (OSError, KeyError, TypeError, ValueError):
            pass
        return {}

    def state(self):
        usage_rows = self.device_usage()
        with self.transaction():
            revision, objects, _ = self.store.snapshot()
            devices = validate_devices(objects['devices.json.age']['devices'])
            links = objects['client-links.json.age']
            base = self.config.get('subscription_url') or self.config['base_url']
            backup = self.config.get('replica_url')
            rows = []
            for device in devices:
                path = links['url_paths'].get(device['id'], '')
                if not re.fullmatch(r'/s/[A-Za-z0-9_-]{40,}/(?:stable|test)/(?:windows|macos|openclash|android|ios)\.yaml', path):
                    raise ValueError('Invalid subscription path')
                rows.append({'id': device['id'], 'label': device.get('label', device['id']),
                             'platform': device['platform'], 'url': base + path,
                             'dedicated': bool(device.get('client_uuid')),
                             'traffic': usage_rows.get(hashlib.sha256(device.get('client_uuid','').encode()).hexdigest()),
                             'backup_url': backup + path if backup else None})
            runtime = Path(self.config['state']) / 'runtime'
            manifest = json.loads((runtime / 'stable.json').read_text())
            usage = manifest.get('subscription') or {}
            info = usage.get('userinfo') or {}
            total = info.get('total', 0)
            try:
                sync = json.loads((runtime / 'sync-status.json').read_text())
            except (OSError, ValueError):
                sync = {}
            sources = objects['private.json.age']['sources']
            names = self.config.get('source_names', {})
            return {'sources': [{'id': s['id'], 'name': names.get(s['id']) or s['id'],
                                 'standby': bool(s.get('standby') or s.get('self_hosted')),
                                 'self_hosted': bool(s.get('self_hosted')),
                                 'mode': s.get('mode', 'auto' if s.get('subscription') else 'manual'),
                                 'daily': s['id'] == self.config.get('daily_source'),
                                 'count': len(usable_nodes(s.get('proxies', []))),
                                 'imported_at': s.get('imported_at')} for s in sources],
                    'policy': manifest.get('policy'), 'generated_at': manifest.get('generated_at'),
                    'replica': bool(backup), 'devices': rows, 'revision': revision, 'release': manifest['release'],
                    'remaining_bytes': max(0, total - info.get('upload', 0) - info.get('download', 0)) if total else None,
                    'total_bytes': total or None, 'expiry_unix': info.get('expire') or None,
                    'usage_observed_at': usage.get('observed_at'),
                    'last_sync': {k: sync.get(k) for k in ('ok', 'attempted_at', 'last_success_at',
                                                          'ai_review_by', 'ai_missing', 'using_cache')},
                    'rotation_mode': 'immediate', 'csrf': None}

    def change_device(self, operation, data):
        with self.transaction():
            parent, objects, recipients = self.store.snapshot()
            previous = {d['id']: d['token_sha256'] for d in objects['devices.json.age']['devices']}
            devices, links, device_id = mutate_devices(objects['devices.json.age']['devices'],
                objects['client-links.json.age'], operation, data.get('id'), data.get('platform'), data.get('label'))
            if operation == 'add' and objects['private.json.age'].get('fixed_ai'):
                identity = str(data.get('client_uuid') or '').strip().lower()
                legacy = {n.get('uuid') for src in objects['private.json.age']['sources']
                          if src.get('self_hosted') for n in src['proxies']}
                usage = self.device_usage()
                key = hashlib.sha256(identity.encode()).hexdigest()
                if not usage.get(key, {}).get('enabled') or identity in legacy:
                    raise ValueError('Client identity unavailable')
                devices[-1]['client_uuid'] = identity
                validate_devices(devices)
            objects['devices.json.age']['devices'] = devices
            objects['client-links.json.age'] = links
            commit = self.store.commit(parent, objects, recipients, 'Owner panel: ' + operation + ' device authorization')
            atomic_write(Path(self.config['state']) / 'runtime/authorized-devices.json', json.dumps(devices).encode())
            revoked = True
            if operation == 'rotate' and self.config.get('replica_url'):
                try:
                    key = Path(self.config['revocation_key']).read_bytes()
                    body = previous[device_id].encode()
                    sig = hmac.new(key, body, 'sha256').hexdigest()
                    req = urllib.request.Request(self.config['replica_url'] + '/revoke',
                                                 data=body, headers={'X-Signature': sig})
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        revoked = resp.status == 204
                except Exception:
                    revoked = False
            return {'ok': True, 'replica_revoked': revoked, 'id': device_id, 'url': (self.config.get('subscription_url') or self.config['base_url']) + links['url_paths'][device_id],
                    'revision': commit, 'old_url_revoked': operation == 'rotate'}

    def refresh_daily(self):
        sid = self.config['daily_source']
        with self.transaction():
            snapshot = self.store.snapshot()
            source = next(s for s in snapshot[1]['private.json.age']['sources'] if s['id'] == sid)
            if source.get('mode') != 'auto' or not source.get('daily_url'):
                return
            return self._update_airport(dict(source=sid, mode='auto', url=source['daily_url']), snapshot)

    def update_airport(self, data):
        with self.transaction():
            return self._update_airport(data, self.store.snapshot())

    def _update_airport(self, data, snapshot):
        url = data.get('url', '')
        parsed = urllib.parse.urlsplit(url)
        if (not isinstance(url, str) or len(url) > 4096 or parsed.scheme != 'https' or
                not parsed.hostname or parsed.username or parsed.password or any(c.isspace() for c in url)):
            raise ValueError('A valid HTTPS subscription URL is required')
        mode = data.get('mode', 'manual')
        if mode not in ('manual', 'auto'):
            raise ValueError('Invalid mode')
        check_source(url)
        parent, objects, recipients = snapshot
        private = objects['private.json.age']
        sid = data.get('source', 'primary')
        source = next(s for s in private['sources'] if s['id'] == sid)
        primary = sid == private.get('usage_source', 'primary')
        source.update(mode='auto', subscription=url)
        result = refresh_sources({'sources': [source], 'usage_source': private.get('usage_source', 'primary')},
            require_userinfo=primary, opener=urllib.request.build_opener(urllib.request.ProxyHandler({}), PublicRedirect()))
        source.update(result['sources'][0])
        source['mode'] = mode
        source.pop('daily_url', None)
        if mode == 'manual':
            source.pop('subscription')
        elif sid == self.config.get('daily_source'):
            source['daily_url'] = source.pop('subscription')
        if primary:
            private['_subscription_metadata'] = result['_subscription_metadata']
        config = json.loads(Path(self.config['sync_config']).read_text())
        with tempfile.TemporaryDirectory(dir=config['state']) as tmp:
            publish(private, tmp, Path(config['core']), core_data=config['core_data'], require_ai=True)
            if source.get('daily_url'):
                verify_connectivity(source['proxies'], config['core'], tmp)
        revision = self.store.commit(parent, objects, recipients, 'Import verified source snapshot')
        try:
            synchronize(config, imported=True)
        except RuntimeError:
            return {'ok': True, 'revision': revision, 'requires_sync': True}
        return {'ok': True, 'revision': revision, 'requires_sync': False}

    def replica_health(self):
        if not self.config.get('replica_url'):
            return {'configured': False}
        try:
            with urllib.request.urlopen(self.config['replica_url'] + '/replica-health', timeout=5) as r:
                value = json.loads(r.read(2048))
                return {k: value.get(k) for k in ('policy', 'generated_at', 'ok', 'using_cache')}
        except Exception:
            return {'unreachable': True}

    def sync(self):
        with self.transaction():
            config = json.loads(Path(self.config['sync_config']).read_text())
            manifest = synchronize(config)
            return {'ok': True, 'release': manifest['release']}


def handler(panel):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send(self, status, data, content_type='application/json; charset=utf-8', cookie=None):
            if not isinstance(data, bytes):
                data = json.dumps(data, ensure_ascii=False).encode()
            self.send_response(status)
            for key, value in [('Content-Type', content_type), ('Content-Length', str(len(data))),
                               ('Cache-Control', 'no-store'), ('Referrer-Policy', 'no-referrer'),
                               ('X-Content-Type-Options', 'nosniff'), ('X-Frame-Options', 'DENY')]:
                self.send_header(key, value)
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            if cookie:
                self.send_header('Set-Cookie', cookie)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            assets = {'/admin': ('admin.html', 'text/html; charset=utf-8'),
                      '/admin/': ('admin.html', 'text/html; charset=utf-8'),
                      '/admin/app.js': ('admin.js', 'application/javascript; charset=utf-8'),
                      '/admin/style.css': ('admin.css', 'text/css; charset=utf-8'),
                      '/admin/icon.svg': ('icon.svg', 'image/svg+xml')}
            try:
                if path in assets:
                    name, mime = assets[path]
                    self.send(200, (Path(__file__).parent / 'web' / name).read_bytes(), mime)
                    return
                session = panel.session(self.headers.get('Cookie'))
                if not session:
                    self.send(401, {'error': '请先登录'})
                    return
                if path == '/admin/api/state':
                    value = panel.state()
                    value['csrf'] = session['csrf']
                    value['totp_enabled'] = bool(json.loads(Path(panel.config['credentials']).read_bytes()).get('totp'))
                    with panel.session_lock:
                        live = panel.sessions.get(session['digest'])
                        if live is not None:
                            live['devices'] = {d['id']: dict(d) for d in value['devices']}
                    self.send(200, value)
                elif path == '/admin/api/factor-qr':
                    with panel.session_lock:
                        pending = panel.sessions.get(session['digest'], {}).get('pending')
                        if not pending or pending['until'] <= time.monotonic():
                            raise ValueError()
                        uri = 'otpauth://totp/ProxyPolicy:admin?issuer=ProxyPolicy&secret=' + pending['secret']
                    import qrcode
                    import qrcode.image.svg
                    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathFillImage)
                    self.send(200, image.to_string(), 'image/svg+xml')
                elif path == '/admin/api/qr':
                    device_id = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('id', [''])[0]
                    device = panel.qr_device(session, device_id)
                    import qrcode
                    import qrcode.image.svg
                    image = qrcode.make(device['url'], image_factory=qrcode.image.svg.SvgPathFillImage)
                    self.send(200, image.to_string(), 'image/svg+xml')
                else:
                    self.send(404, {'error': '未找到'})
            except ValueError:
                self.send(409, {'error': '设备地址或登录状态已更新，请刷新页面后再生成二维码'})
            except BlockingIOError:
                self.send(409, {'error': '有同步或管理操作正在进行，请稍后刷新'})
            except Exception:
                self.send(503, {'error': '暂时无法读取，请检查服务状态后重试'})

        def do_POST(self):
            try:
                if self.headers.get('Origin') != panel.config['base_url']:
                    self.send(403, {'error': '请求来源不匹配'})
                    return
                if not self.headers.get('Content-Type', '').startswith('application/json'):
                    self.send(415, {'error': '需要 JSON 请求'})
                    return
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 8192:
                    self.send(413, {'error': '请求过大或为空'})
                    return
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError()
                path = urllib.parse.urlsplit(self.path).path
                if path == '/admin/api/login':
                    username, password = data.get('username', ''), data.get('password', '')
                    if not isinstance(username, str) or not isinstance(password, str) or len(password) > 1024:
                        raise ValueError()
                    # Caddy supplies this header; the app is bound to loopback only.
                    client = self.headers.get('X-Forwarded-For', self.client_address[0]).split(',')[-1].strip()
                    result, status = panel.login(username, password, client, str(data.get('code', '')).strip())
                    if status == 202:
                        self.send(202, {'requires_code': True})
                    elif result:
                        token, csrf = result
                        self.send(200, {'ok': True, 'csrf': csrf}, cookie=f'{COOKIE}={token}; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict')
                    else:
                        self.send(status, {'error': '登录尝试过多，请稍后再试' if status == 429 else ('验证失败，请检查动态口令或恢复码' if data.get('code') else '账号或密码错误')})
                    return
                session = panel.session(self.headers.get('Cookie'))
                if not session:
                    self.send(401, {'error': '请先登录'})
                    return
                if not hmac.compare_digest(self.headers.get('X-CSRF-Token', ''), session['csrf']):
                    self.send(403, {'error': '页面凭据已过期，请刷新后再试'})
                    return
                if path == '/admin/api/logout':
                    with panel.session_lock:
                        panel.sessions.pop(session['digest'], None)
                    self.send(200, {'ok': True}, cookie=f'{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict')
                elif path == '/admin/api/factor':
                    try:
                        self.send(200, panel.factor_change(session, data))
                    except ValueError:
                        self.send(400, {'error': '请检查密码、动态口令和二维码有效期。连续失败 5 次后请等待 15 分钟。'})
                elif path == '/admin/api/rotate':
                    if data.get('confirm') != 'REVOKE_OLD_URL':
                        raise ValueError()
                    self.send(200, panel.change_device('rotate', data))
                elif path == '/admin/api/password':
                    try:
                        result = panel.change_password(session, data)
                    except ValueError as error:
                        self.send(400, {'error': str(error)})
                        return
                    self.send(200, result, cookie=f'{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict')
                elif path == '/admin/api/add':
                    try:
                        self.send(200, panel.change_device('add', data))
                    except ValueError:
                        self.send(400, {'error': '请检查设备名称、平台和独立客户端 UUID。新建客户端后请等待一分钟同步，不能重复绑定。'})
                elif path == '/admin/api/replica':
                    self.send(200, panel.replica_health())
                elif path == '/admin/api/airport':
                    self.send(200, panel.update_airport(data))
                elif path == '/admin/api/sync':
                    self.send(200, panel.sync())
                else:
                    self.send(404, {'error': '未找到'})
            except BlockingIOError:
                self.send(409, {'error': '有同步或管理操作正在进行，请稍后重试'})
            except ValueError:
                self.send(400, {'error': '输入或确认信息不正确'})
            except Exception:
                self.send(503, {'error': '操作未完成，请刷新列表确认状态；不要重复提交'})
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--port', type=int, default=8789)
    parser.add_argument('--refresh-daily', action='store_true')
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    if args.refresh_daily:
        try:
            panel = Panel(config)
            for attempt in range(13):
                try:
                    panel.refresh_daily()
                    break
                except BlockingIOError:
                    if attempt == 12:
                        raise
                    time.sleep(5)
        except Exception:
            parser.exit(1, 'Daily refresh failed. Previous release retained.\n')
        return
    http.server.ThreadingHTTPServer(('127.0.0.1', args.port), handler(Panel(config))).serve_forever()


if __name__ == '__main__':
    main()
