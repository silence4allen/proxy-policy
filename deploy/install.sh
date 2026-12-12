#!/bin/bash
set -euo pipefail
# Fresh Debian/Ubuntu deployment only. Review this script before running as root.
cd "$(dirname "$0")/.."
test "$(id -u)" = 0 || { echo 'Run as root'; exit 1; }
test "${1:-}" = --config && test "$#" = 2 || { echo 'Usage: sudo bash deploy/install.sh --config /secure/install.json'; exit 1; }
config="$(realpath "$2")"
settings_text="$(python3 deploy/configure.py values --config "$config")"
mapfile -t settings <<<"$settings_text"
endpoint="${settings[0]}"; assets="${settings[1]}"; admin="${settings[2]}"; managed="${settings[3]}"
test ! -e /etc/proxy-policy/sync.json || { echo 'Existing deployment found; follow upgrade documentation instead.'; exit 1; }
tools=(age age-keygen mihomo)
ports=(8788)
if [ "$admin" = yes ]; then ports+=(8789); fi
if [ "$managed" = yes ]; then tools+=(caddy); ports+=(80 443 2020); fi
for tool in "${tools[@]}"; do test -x "$assets/$tool"; done
for data in geosite.dat geoip.dat Country.mmdb; do test -f "$assets/$data"; done
for port in "${ports[@]}"; do
    if ss -H -lnt "sport = :$port" | grep -q .; then echo "Port $port already in use; refusing to change an existing service"; exit 1; fi
done
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3-venv git ca-certificates openssh-client
id proxy-policy >/dev/null 2>&1 || useradd --system --home-dir /var/lib/proxy-policy --shell /usr/sbin/nologin proxy-policy
if [ "$managed" = yes ]; then
    id proxy-https >/dev/null 2>&1 || useradd --system --home-dir /var/lib/proxy-policy-https --shell /usr/sbin/nologin proxy-https
fi
install -d -m 755 /opt/proxy-policy /opt/proxy-policy/bin /opt/proxy-policy/geodata /opt/proxy-policy/policy /opt/proxy-policy/web
install -d -m 700 -o proxy-policy -g proxy-policy /etc/proxy-policy /var/lib/proxy-policy /var/lib/proxy-policy/runtime /var/lib/proxy-policy/repos /etc/proxy-policy-admin /var/lib/proxy-policy-admin
if [ "$managed" = yes ]; then
    install -d -m 755 /etc/proxy-policy-https
    install -d -m 700 -o proxy-https -g proxy-https /var/lib/proxy-policy-https
fi
install -m 644 proxy_policy.py sync_service.py admin_service.py requirements.txt /opt/proxy-policy/
install -m 644 policy/policy.json /opt/proxy-policy/policy/
install -m 644 web/admin.html web/admin.js web/admin.css web/icon.svg /opt/proxy-policy/web/
for tool in "${tools[@]}"; do install -m 755 "$assets/$tool" /opt/proxy-policy/bin/; done
for data in geosite.dat geoip.dat Country.mmdb; do install -m 644 "$assets/$data" /opt/proxy-policy/geodata/; done
python3 -m venv /opt/proxy-policy/venv
/opt/proxy-policy/venv/bin/pip install -q -r /opt/proxy-policy/requirements.txt
/opt/proxy-policy/venv/bin/python deploy/configure.py render --config "$config"
for name in policy vault; do
    ssh-keygen -q -t ed25519 -N '' -C "proxy-policy-${name}-readonly" -f "/etc/proxy-policy/${name}_ed25519"
done
if [ "$admin" = yes ]; then
    ssh-keygen -q -t ed25519 -N '' -C proxy-policy-vault-admin-write -f /etc/proxy-policy-admin/vault_write_ed25519
fi
/opt/proxy-policy/bin/age-keygen -o /etc/proxy-policy/service.agekey 2>/dev/null
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' >/etc/proxy-policy/known_hosts
chown -R proxy-policy:proxy-policy /etc/proxy-policy /etc/proxy-policy-admin /var/lib/proxy-policy-admin
find /etc/proxy-policy /etc/proxy-policy-admin -type f -exec chmod 600 {} +
if [ "$managed" = yes ]; then
    chmod 644 /etc/proxy-policy-https/Caddyfile
    /opt/proxy-policy/bin/caddy validate --config /etc/proxy-policy-https/Caddyfile --adapter caddyfile
    install -m 644 deploy/proxy-policy-https.service /etc/systemd/system/
fi
install -m 644 deploy/proxy-policy.service deploy/proxy-policy-sync.service deploy/proxy-policy-sync.timer /etc/systemd/system/
if [ "$admin" = yes ]; then install -m 644 deploy/proxy-policy-admin.service /etc/systemd/system/; fi
systemd-analyze verify /etc/systemd/system/proxy-policy*.service /etc/systemd/system/proxy-policy-sync.timer
systemctl daemon-reload
# No public listener or hourly job starts until credentials and first sync work.
echo 'INFRASTRUCTURE_INSTALLED. Register deploy public keys and age recipient, initialize the encrypted vault, then run the first sync. See README.'
