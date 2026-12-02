#!/bin/sh
# Create the service user and short tool names when they do not collide.
set -e
systemd-sysusers /usr/lib/sysusers.d/easydns.conf 2>/dev/null || true
mkdir -p /etc/easydns/zones.d /etc/easydns/keys.d /etc/easydns/data/zones/primary /etc/easydns/data/zones/secondary
chown -R easydns:easydns /etc/easydns/data 2>/dev/null || true
install -d -o easydns -g easydns -m 0750 /var/log/easydns
for log in query.log audit.log; do
  if [ ! -e "/var/log/easydns/$log" ]; then install -o easydns -g easydns -m 0640 /dev/null "/var/log/easydns/$log"; fi
done
chgrp easydns /etc/easydns /etc/easydns/zones.d /etc/easydns/keys.d /etc/easydns/config.yaml 2>/dev/null || true
chmod 0750 /etc/easydns /etc/easydns/zones.d /etc/easydns/keys.d /etc/easydns/data 2>/dev/null || true
for pair in edns:easydns ed:easydig eh:easyhost ens:easynslookup etrace:easytrace ednssec:easydnssec eptr:easyptr ezone:easyzone econf:easyconf ebench:easybench ewhois:easywhois edoh:easydoh edot:easydot ediff:easydiff; do
  s="${pair%%:*}"; l="${pair##*:}"
  if ! command -v "$s" >/dev/null 2>&1; then ln -s "/usr/bin/$l" "/usr/bin/$s"; fi
done
systemctl daemon-reload 2>/dev/null || true
