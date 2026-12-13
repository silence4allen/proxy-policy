"""Fixed, installed sync worker. Fetches data; never executes code from Git."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from proxy_policy import MissingAIDefault, atomic_write, decrypt_bytes, publish, refresh_sources, validate_devices


def git_snapshot(cache, url, branch, ssh_key, known_hosts):
    cache = Path(cache)
    if not re.fullmatch(r'ssh://git@ssh\.github\.com:443/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+\.git', url):
        raise ValueError('Only configured GitHub SSH repositories are supported')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', branch):
        raise ValueError('Invalid branch')
    cache.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1')
    # Fixed absolute Linux paths are shell-quoted; secret material is never in argv.
    import shlex
    env['GIT_SSH_COMMAND'] = ('ssh -p 443 -o HostKeyAlias=github.com -o BatchMode=yes -o IdentitiesOnly=yes '
                              '-o ConnectTimeout=15 -o StrictHostKeyChecking=yes '
                              '-o UserKnownHostsFile=' + shlex.quote(str(known_hosts)) +
                              ' -i ' + shlex.quote(str(ssh_key)))
    base = ['git', '-c', 'core.hooksPath=/dev/null', '-C', str(cache)]
    if not (cache / 'HEAD').exists():
        subprocess.run(base + ['init', '--bare'], env=env, check=True, capture_output=True, timeout=30)
    subprocess.run(base + ['fetch', '--depth=1', '--no-tags', url, 'refs/heads/' + branch],
                   env=env, check=True, capture_output=True, timeout=120)
    rev = subprocess.check_output(base + ['rev-parse', 'FETCH_HEAD'], env=env, timeout=15).decode().strip()
    if not re.fullmatch('[a-f0-9]{40,64}', rev):
        raise ValueError('Invalid revision')
    def read(path):
        return subprocess.check_output(base + ['show', rev + ':' + path], env=env, stderr=subprocess.PIPE, timeout=30)
    return rev, read


def prune(runtime, keep=24):
    runtime = Path(runtime).resolve()
    base = runtime / 'releases'
    protected = set()
    for channel in ('test', 'stable'):
        try:
            protected.add(json.loads((runtime / (channel + '.json')).read_text())['release'])
        except (OSError, ValueError, KeyError):
            pass
    folders = sorted((p for p in base.iterdir() if re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', p.name)), reverse=True)
    for path in folders[keep:]:
        if path.name not in protected and path.is_dir() and not path.is_symlink() and path.resolve().parent == base.resolve():
            shutil.rmtree(path)


def synchronize(config):
    state = Path(config['state']).resolve()
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    runtime = state / 'runtime'
    attempted = dt.datetime.now(dt.timezone.utc).isoformat()
    status_path = runtime / 'sync-status.json'
    try:
        previous = json.loads(status_path.read_text())
    except (OSError, ValueError):
        previous = {}
    try:
        policy_rev, policy_read = git_snapshot(state / 'repos/policy.git', config['policy_url'],
            config.get('policy_branch', 'stable'), config['policy_ssh_key'], config['known_hosts'])
        vault_rev, vault_read = git_snapshot(state / 'repos/vault.git', config['vault_url'],
            'main', config['vault_ssh_key'], config['known_hosts'])
        policy = json.loads(policy_read('policy/policy.json'))
        private = decrypt_bytes(vault_read('private.json.age'), config['identity'], config['age'])
        devices = validate_devices(decrypt_bytes(vault_read('devices.json.age'), config['identity'], config['age'])['devices'])
        # Revocations must not wait for the airport or configuration build to succeed.
        atomic_write(runtime / 'authorized-devices.json', json.dumps(devices).encode())
        refreshed = refresh_sources(private, require_userinfo=True)
        manifest = publish(refreshed, runtime, Path(config['core']), 'stable',
            config['core_data'], policy=policy, devices=devices,
            provenance={'policy_commit': policy_rev, 'vault_commit': vault_rev}, require_ai=True)
        atomic_write(status_path, json.dumps({'ok': True, 'attempted_at': attempted,
            'ai_review_by': manifest.get('ai_review_by'),
            'last_success_at': dt.datetime.now(dt.timezone.utc).isoformat(), 'release': manifest['release']}).encode())
        try:
            prune(runtime, config.get('keep_releases', 24))
        except OSError:
            pass  # Retention failure must not misreport a successful publication.
        return manifest
    except Exception as exc:
        atomic_write(status_path, json.dumps({'ok': False, 'attempted_at': attempted,
            'ai_review_by': previous.get('ai_review_by'), 'ai_missing': isinstance(exc, MissingAIDefault),
            'last_success_at': previous.get('last_success_at'),
            'error': 'Refresh or validation failed; last good release retained'}).encode())
        raise RuntimeError('Refresh or validation failed; last good release retained') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    try:
        # systemd serializes timer runs; flock also protects manual refreshes.
        import fcntl
        config = json.loads(args.config.read_text())
        lockpath = Path(config['state']) / 'sync.lock'
        with lockpath.open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            manifest = synchronize(config)
        print('Published release ' + manifest['release'])
    except Exception:
        parser.exit(1, 'Synchronization failed; previous release retained. See authenticated status endpoint.\n')


if __name__ == '__main__':
    main()
