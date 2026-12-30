set -eu
rm -f /etc/ssh/sshd_config.d/90-farseed-host-certificate.conf
/usr/sbin/sshd -t
systemctl try-reload-or-restart ssh.service
