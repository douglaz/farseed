set -eu
umask 077

authority=/run/farseed-host-authority
scrub() {
    rm -f "$authority" \
        /var/lib/cloud/instance/user-data.txt \
        /var/lib/cloud/instance/user-data.txt.i \
        /var/lib/cloud/instance/cloud-config.txt \
        /run/cloud-init/combined-cloud-config.json
}
trap scrub 0
trap 'exit 1' HUP INT TERM

principal=$1
deadline=$2
[ "$(date -u +%s)" -lt "$deadline" ]
valid_before=$(date -u -d "@$deadline" +%Y%m%d%H%M%SZ)

# cloud-init's once-per-instance ssh module has deleted image keys and generated this key.
key=/etc/ssh/ssh_host_ed25519_key
test -s "$key"
ssh-keygen -q -s "$authority" -I "$principal" -h -n "$principal" \
    -V "19700101000001Z:$valid_before" "$key.pub"

# Keep the instance cache so a missing datasource cannot trigger host-key generation again.
# The cache may retain user-data. Acceptance or the deadline bounds the authority.
mkdir -p /etc/cloud/cloud.cfg.d /run/sshd /etc/ssh/sshd_config.d
printf 'manual_cache_clean: true\n' > /etc/cloud/cloud.cfg.d/99-farseed-instance.cfg
config=/etc/ssh/sshd_config.d/90-farseed-host-certificate.conf
printf 'HostCertificate %s-cert.pub\n' "$key" > "$config"
/usr/sbin/sshd -t
systemctl try-reload-or-restart ssh.service
