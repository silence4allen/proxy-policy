#!/bin/bash
set -eu
# Run from the clean project checkout, with preverified Linux binaries and geodata.
# This installs infrastructure only; it does not publish stale cached nodes.
endpoint="${1:?public IP or hostname required}"
owner="${2:?GitHub owner required}"
assets="${3:?verified assets directory required}"
case "$endpoint" in *[!a-zA-Z0-9.-]*|'') echo 'Invalid endpoint'; exit 1;; esac
case "$owner" in *[!a-zA-Z0-9_-]*|'') echo 'Invalid owner'; exit 1;; esac
test "$(id -u)" = 0
test -f proxy_policy.py
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3-venv git ca-certificates
id proxy-policy >/dev/null 2>&1 || useradd --system --home-dir /var/lib/proxy-policy --shell /usr/sbin/nologin proxy-policy
id proxy-https >/dev/null 2>&1 || useradd --system --home-dir /var/lib/proxy-policy-https --shell /usr/sbin/nologin proxy-https
install -d -m 755 /opt/proxy-policy /opt/proxy-policy/bin /opt/proxy-policy/geodata /opt/proxy-policy/policy
install -d -m 700 -o proxy-policy -g proxy-policy /etc/proxy-policy /var/lib/proxy-policy /var/lib/proxy-policy/runtime /var/lib/proxy-policy/repos
install -d -m 755 /etc/proxy-policy-https
install -d -m 700 -o proxy-https -g proxy-https /var/lib/proxy-policy-https
install -m 644 proxy_policy.py sync_service.py requirements.txt /opt/proxy-policy/
install -m 644 policy/policy.json /opt/proxy-policy/policy/
for tool in age age-keygen mihomo caddy; do install -m 755 "$assets/$tool" /opt/proxy-policy/bin/; done
for data in geosite.dat geoip.dat Country.mmdb; do install -m 644 "$assets/$data" /opt/proxy-policy/geodata/; done
python3 -m venv /opt/proxy-policy/venv
/opt/proxy-policy/venv/bin/pip install -q -r /opt/proxy-policy/requirements.txt
for name in policy vault; do
    if [ ! -f "/etc/proxy-policy/${name}_ed25519" ]; then
        ssh-keygen -q -t ed25519 -N '' -C "proxy-policy-${name}-readonly" -f "/etc/proxy-policy/${name}_ed25519"
    fi
done
if [ ! -f /etc/proxy-policy/service.agekey ]; then
    /opt/proxy-policy/bin/age-keygen -o /etc/proxy-policy/service.agekey 2>/dev/null
fi
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' >/etc/proxy-policy/known_hosts
python3 - "$owner" <<'PY'
import json,sys
from pathlib import Path
config=json.loads(Path('deploy/sync.example.json').read_text())
for key in ['policy_url','vault_url']: config[key]=config[key].replace('/OWNER/','/'+sys.argv[1]+'/')
Path('/etc/proxy-policy/sync.json').write_text(json.dumps(config,indent=2))
PY
chown -R proxy-policy:proxy-policy /etc/proxy-policy
chmod 600 /etc/proxy-policy/*
sed "s/PUBLIC_IP/$endpoint/g" deploy/Caddyfile.ip.example >/etc/proxy-policy-https/Caddyfile
chmod 644 /etc/proxy-policy-https/Caddyfile
/opt/proxy-policy/bin/caddy validate --config /etc/proxy-policy-https/Caddyfile --adapter caddyfile
install -m 644 deploy/proxy-policy.service deploy/proxy-policy-sync.service deploy/proxy-policy-sync.timer deploy/proxy-policy-https.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/proxy-policy*.service /etc/systemd/system/proxy-policy-sync.timer
systemctl daemon-reload
systemctl enable --now proxy-policy.service proxy-policy-https.service
# Enable sync timer only after adding read-only GitHub deploy keys, encrypting to
# service.agekey's PUBLIC recipient and successfully running the initial sync.
printf 'INFRASTRUCTURE_INSTALLED; register deploy public keys and service age recipient next\n'
