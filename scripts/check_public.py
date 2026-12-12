"""Reject accidentally tracked private files or recognizable credential material."""
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
PATTERNS=[rb'AGE-' + rb'SECRET-KEY-(?:PQ-)?[A-Z0-9]{30,}',rb'-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----',rb'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})',rb'/s/[A-Za-z0-9_-]{40,}/(?:stable|test)/']
FORBIDDEN={'credentials.json','install.json','bootstrap.json','panel.json','sync.json','airport-subscription-url.txt'}
def main():
    paths=subprocess.check_output(['git','-C',str(ROOT),'ls-files','-z']).decode().split('\0')
    bad=[]
    for name in filter(None,paths):
        path=ROOT/name
        if not path.is_file():continue
        if path.name in FORBIDDEN or path.suffix in {'.agekey','.pem','.key'} or any(re.search(p,path.read_bytes()) for p in PATTERNS):bad.append(name)
    if bad:
        print('Private-looking material found in tracked paths: '+', '.join(bad),file=sys.stderr);return 1
    print('Public source credential check passed');return 0
if __name__=='__main__':sys.exit(main())
