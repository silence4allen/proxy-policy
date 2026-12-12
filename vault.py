"""Update encrypted source input without writing decrypted vault data to disk."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import yaml
from proxy_policy import atomic_write, decrypt, fingerprint, region


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault', type=Path, required=True)
    parser.add_argument('--identity', type=Path, required=True)
    parser.add_argument('--recipient-file', type=Path, required=True)
    parser.add_argument('--age', default='age')
    sub = parser.add_subparsers(dest='command', required=True)
    imp = sub.add_parser('import-source', help='Replace one source from protected Clash YAML')
    imp.add_argument('--source', required=True)
    imp.add_argument('--nodes', type=Path, required=True)
    imp.add_argument('--subscription-env', help='Environment variable holding the HTTPS URL')
    imp.add_argument('--standby', action='store_true')
    verify = sub.add_parser('verify-ai', help='Record a completed manual exit/AI verification')
    verify.add_argument('--source', required=True)
    verify.add_argument('--node', required=True)
    verify.add_argument('--region', choices=['US', 'JP', 'SG'], required=True)
    verify.add_argument('--evidence', required=True, help='Non-secret verification notes')
    args = parser.parse_args()
    try:
        obj = decrypt(args.vault, args.identity, args.age)
        sources = obj['sources']
        existing = next((s for s in sources if s['id'] == args.source), None)
        if args.command == 'import-source':
            nodes = yaml.safe_load(args.nodes.read_text(encoding='utf-8'))['proxies']
            if not isinstance(nodes, list) or not nodes:
                raise ValueError()
            source = dict(id=args.source, proxies=nodes, standby=args.standby, ai_verified=[])
            if args.subscription_env:
                url = os.environ[args.subscription_env]
                if not url.startswith('https://'):
                    raise ValueError()
                source['subscription'] = url
            if existing:
                sources[sources.index(existing)] = source
            else:
                sources.append(source)
        else:
            if not existing or existing.get('standby'):
                raise ValueError()
            node = next(n for n in existing['proxies'] if n['name'] == args.node)
            if region(node['name'], existing.get('regions', {}).get(node['name'])) != args.region:
                raise ValueError()
            fp = fingerprint(node)
            records = existing.setdefault('ai_verified', [])
            records[:] = [r for r in records if r['fingerprint'] != fp]
            records.append(dict(fingerprint=fp, region=args.region, checked_at=dt.date.today().isoformat(), evidence=args.evidence))
        # Validate input shape and references before replacing the ciphertext.
        from proxy_policy import build
        build(obj, 'windows')
        recipient = args.recipient_file.read_text().strip()
        result = subprocess.run([args.age, '--encrypt', '--armor', '-r', recipient],
                                input=json.dumps(obj, ensure_ascii=False).encode(), capture_output=True, check=True)
        atomic_write(args.vault, result.stdout)
        print('Encrypted vault updated; generate a test release before promotion.')
    except Exception:
        parser.exit(1, 'Vault update failed. Check protected input and age identity.\n')


if __name__ == '__main__':
    main()
