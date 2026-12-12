"""Initialize a new encrypted vault from protected input; never print secrets."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from proxy_policy import atomic_write, build, refresh_sources, validate_devices
import yaml


def objects(config, source):
    parsed = urllib.parse.urlsplit(config['base_url'])
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise ValueError('base_url must be an HTTPS origin')
    base = config['base_url'].rstrip('/')
    private = {'sources':[dict(source,id='primary',ai_verified=[])], 'usage_source':'primary'}
    build(private,'windows')
    devices=[];paths={}
    for platform in ('windows','macos','openclash','android','ios'):
        token=secrets.token_urlsafe(32)
        ident=platform+'-01'
        devices.append(dict(id=ident,platform=platform,channel='stable',label=platform,token_sha256=hashlib.sha256(token.encode()).hexdigest()))
        paths[ident]='/s/'+token+'/stable/'+platform+'.yaml'
    validate_devices(devices)
    return {'private.json.age':private,'devices.json.age':{'devices':devices},
            'client-links.json.age':dict(base_url=base,management_url=base+'/admin',rotation_mode='immediate',url_paths=paths)}


def initialize(config, age='age'):
    vault=Path(config['vault_dir']).resolve()
    if vault==ROOT or ROOT in vault.parents:
        raise ValueError('Vault must be outside the public policy checkout')
    names=('private.json.age','devices.json.age','client-links.json.age')
    if any((vault/p).exists() for p in names):raise ValueError('Refusing to overwrite an existing vault')
    source={}
    if config.get('subscription_file'):
        url=Path(config['subscription_file']).read_text(encoding='utf-8').strip()
        source['subscription']=url
    if config.get('nodes_file'):
        source['proxies']=yaml.safe_load(Path(config['nodes_file']).read_text(encoding='utf-8'))['proxies']
    elif source.get('subscription'):
        source=refresh_sources({'sources':[dict(source,id='primary')]})['sources'][0]
    else:raise ValueError('Provide subscription_file or nodes_file')
    data=objects(config,source)
    recipients=Path(config['recipients_file']).read_bytes()
    vault.mkdir(parents=True,exist_ok=True,mode=0o700)
    with tempfile.TemporaryDirectory(prefix='.init-',dir=vault) as temp:
        recipient_file=Path(temp)/'recipients.txt';atomic_write(recipient_file,recipients)
        encrypted={}
        for name,obj in data.items():
            encrypted[name]=subprocess.run([age,'-a','-R',str(recipient_file)],input=json.dumps(obj,ensure_ascii=False).encode(),check=True,capture_output=True,timeout=30).stdout
        for name,ciphertext in encrypted.items():atomic_write(vault/name,ciphertext)
    atomic_write(vault/'recipient.txt',recipients)
    atomic_write(vault/'.gitignore',b'*\n!.gitignore\n!recipient.txt\n!private.json.age\n!devices.json.age\n!client-links.json.age\n')
    return len(data['devices.json.age']['devices'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--age',default='age')
    args=parser.parse_args()
    try:
        count=initialize(json.loads(args.config.read_text(encoding='utf-8')),args.age)
        print('Encrypted vault initialized for '+str(count)+' devices. AI verification is still required before automatic publication.')
    except Exception:
        parser.exit(1,'Vault initialization failed. Check protected inputs, recipients and output directory; no secrets were printed.\n')


if __name__=='__main__':main()
