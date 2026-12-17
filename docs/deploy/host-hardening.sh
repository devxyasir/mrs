#!/bin/sh
# Host hardening checklist commands (SPEC 13). Review before running.
set -eu
ufw default deny incoming
ufw default allow outgoing
# SSH: key-only, no root. Prefer Cloudflare Access SSH and no public SSH.
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
apt-get install -y fail2ban chrony clamav-daemon qpdf age
systemctl enable --now chrony fail2ban clamav-daemon
# Runtime user: no shell, no sudo.
id mrs || useradd --system --home /srv/mrs --shell /usr/sbin/nologin mrs
id mrs-qpdf || useradd --system --shell /usr/sbin/nologin mrs-qpdf
install -d -o root -g mrs -m 0750 /etc/mrs/secrets
install -d -o mrs -g mrs -m 0700 /srv/mrs/storage /srv/mrs/tmp /srv/mrs/quarantine /srv/mrs/backups /srv/mrs/logs
chown -R root:root /srv/mrs/app /srv/mrs/public
chmod -R a-w /srv/mrs/app /srv/mrs/public
echo "Now: create keys (app/tools/keygen.php), DB, tunnel + Access, timers."
