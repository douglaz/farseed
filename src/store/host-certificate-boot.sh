set -eu
umask 077

authority=/run/farseed-host-authority
scrub() {
    rm -f "$authority" \
        /var/lib/cloud/instance/user-data.txt \
        /var/lib/cloud/instance/user-data.txt.i \
        /var/lib/cloud/instance/cloud-config.txt \
        /var/lib/cloud/instance/obj.pkl.new \
        /run/cloud-init/combined-cloud-config.json
    # An installed server reads its user-data from this file. It stays, empty, so the source is still found.
    seed=/var/lib/cloud/seed/nocloud/user-data
    [ ! -f "$seed" ] || [ -L "$seed" ] || truncate -s 0 "$seed" || :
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
mkdir -p /etc/cloud/cloud.cfg.d /run/sshd /etc/ssh/sshd_config.d
printf 'manual_cache_clean: true\n' > /etc/cloud/cloud.cfg.d/99-farseed-instance.cfg
chmod 644 /etc/cloud/cloud.cfg.d/99-farseed-instance.cfg
config=/etc/ssh/sshd_config.d/90-farseed-host-certificate.conf
printf 'HostCertificate %s-cert.pub\n' "$key" > "$config"
/usr/sbin/sshd -t
systemctl try-reload-or-restart ssh.service

# The certificate is offered by now. Empty the user-data in the instance cache, from which cloud-init
# writes the other copies again at every boot. If that fails, the cache stays as it is: the bound is
# acceptance or the deadline, and a lost instance would make new host keys.
python3 -I - <<'PY' || :
import os
from cloudinit import sources
path = '/var/lib/cloud/instance/obj.pkl'
cached = sources.pkl_load(path)
cached.userdata_raw, cached.userdata = '', None
if not sources.pkl_store(cached, path + '.new'):
    raise SystemExit(1)
if sources.pkl_load(path + '.new').get_instance_id() != cached.get_instance_id():
    raise SystemExit(1)
os.replace(path + '.new', path)
PY
