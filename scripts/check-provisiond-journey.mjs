// The journey of rental-journey.mjs in the lab. The provider, its ledger and its Lightning node on regtest
// are the real programs (provisiond-lab.mjs); the hosting company is a stand-in, and the server is a
// container that boots from the start data the company was given.
// By hand, at the end of a stage: node scripts/check-provisiond-journey.mjs <provisiond checkout> <first port>
import {execFileSync, spawn} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {join, resolve} from 'node:path';
import {customer, data, localApi, operator, payRegtest, standIn, startLab, waitFor} from './provisiond-lab.mjs';
import {journey} from './rental-journey.mjs';

let container;
const quiet = {encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe']};
const docker = (args, input) => execFileSync('docker', args, {...quiet, input});
const companyServers = async () => (await localApi(standIn, '/inspect')).value.servers;

// The first boot: the container reads the start data that the hosting company was given, and nothing else.
async function boot(userData) {
  const image = execFileSync('scripts/dev-lab.sh', ['prepare', '--distro', 'ubuntu'], {encoding: 'utf8'}).trim(), name = `farseed-dev-lab-journey-${process.pid}`;
  const hold = 'exec 3<&0; (cat <&3 >/dev/null; kill 1) & exec sleep infinity';
  container = spawn('docker', ['run', '-i', '--rm', '--init', '--pull', 'never', '--sig-proxy=false', '--label', 'org.farseed.dev-lab=1', '--name', name, '--hostname', 'rented', '--dns', '127.0.0.1',
    '--memory', '512m', '--security-opt', 'writable-cgroups=true', '--publish', '127.0.0.1::22', '--mount', `type=bind,source=${resolve('tests/fixtures/host-certificate-sshd.py')},target=/boot.py,readonly`, '--entrypoint', 'sh', image, '-c', hold],
  {stdio: ['pipe', 'ignore', 'inherit']});
  const port = await waitFor(() => { try { return Number(/:(\d+)$/m.exec(docker(['port', name, '22/tcp']))[1]); } catch { return false; } }, 'the container did not start');
  // The tools' stand-ins know one login, farseed. On a rented server it is root. Their systemctl knows no ssh.
  docker(['exec', name, 'sh', '-ec', 'usermod -o -u 0 -g 0 -d /root farseed; rm -rf /home/farseed; ln -s /root /home/farseed; mkdir -p /run/sshd /run/dev-lab; mv /usr/local/bin/systemctl /usr/local/bin/lab-systemctl; for unit in hermes openclaw t3code; do mv /etc/sv/$unit/run /etc/sv/$unit/lab-run; done']);
  docker(['exec', '-i', name, 'python3', '/boot.py', 'cloud'], userData);
  docker(['exec', '-i', name, 'sh', '-ec', 'cat > /usr/local/bin/systemctl; chmod 755 /usr/local/bin/systemctl'],
    '#!/bin/sh\ncase "$*" in *ssh.service) exec kill -HUP "$(cat /run/sshd.pid)";; *) exec /usr/local/bin/lab-systemctl "$@";; esac\n');
  // The setup asks the kernel which service a listening program belongs to, so each has its own group here too.
  docker(['exec', '-i', name, 'sh', '-ec', 'cat > /run/unit; for unit in hermes openclaw t3code; do install -m 755 /run/unit /etc/sv/$unit/run; done'],
    '#!/bin/sh\nset -e\ngroup=/sys/fs/cgroup/system.slice/$(basename "$(pwd)").service\nmkdir -p "$group"\necho $$ > "$group/cgroup.procs"\nexec ./lab-run\n');
  docker(['exec', '-d', name, 'sh', '-c', 'for unit in hermes openclaw t3code; do runsv /etc/sv/$unit & done; wait']);
  return port;
}

await journey({
  api: customer, account: 'hetzner', offer: 'small', patience: {payment: 60, company: 60, setup: 420},
  start: startLab, pay: payRegtest,
  invitation: async () => (await localApi(operator, '/v1/invitations', {}, (await readFile(join(data, 'service/operator-token'), 'utf8')).trim())).value.invitation_code,
  async server(walk) {
    const ordered = await waitFor(async () => (await companyServers()).at(-1), 'the order did not reach the hosting company');
    const port = await walk('the first boot from the start data', () => boot(ordered.user_data));
    return {target: `${ordered.public_net.ipv4.ip}:22`, address: `127.0.0.1:${port}`};
  },
  deleted: () => waitFor(async () => (await companyServers()).length === 0, 'the hosting company still has the server'),
  stop: () => container?.stdin.end(),
  words: `
Done beside the page: the invitation was made at the provider's operator interface, the relay's operator added the shown entry, and a wallet on regtest paid.

Not proved:
- the hosting company and its first boot: both are stand-ins, and the server is a container
- the installers of the tools: the container has offline stand-ins for them
- a relay pass: the relay here is the person's own
- the way of the payments and of the relay through the internet`,
});
