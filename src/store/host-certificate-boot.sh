set -eu
umask 077

authority=/run/farseed-host-authority
scrub() {
    rm -f "$authority" \
        /var/lib/cloud/instance/user-data.txt \
        /var/lib/cloud/instance/user-data.txt.i \
        /var/lib/cloud/instance/cloud-config.txt \
        /var/lib/cloud/instance/obj.pkl \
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

mkdir -p /run/sshd /etc/ssh/sshd_config.d
config=/etc/ssh/sshd_config.d/90-farseed-host-certificate.conf
printf 'HostCertificate %s-cert.pub\n' "$key" > "$config"
/usr/sbin/sshd -t
systemctl try-reload-or-restart ssh.service
