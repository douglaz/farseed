// The journey of rental-journey.mjs in the lab. The provider, its ledger and its Lightning node on regtest
// are the real programs (provisiond-lab.mjs); the hosting company is a stand-in, and the server is a
// container that boots from the start data the company was given.
// LAB_PROVIDER=robot rents a dedicated server instead of a cloud one.
// LAB_AWAY=450,60 closes the page for so many seconds after each order, and has the server replaced after the
// first. LAB_AWAY=60 replaces nothing. Build the page with a shorter placeholder_introduction_seconds for it (src/bundle/timing.toml).
// By hand, at the end of a stage: node scripts/check-provisiond-journey.mjs <provisiond checkout> <first port> [<paid-tcp-relay checkout>]
// Without the last argument the relay is the person's own. With it, the person buys a pass from the relay
// program that sells them.
import {execFileSync, spawn} from 'node:child_process';
import {mkdir, readFile, readdir, writeFile} from 'node:fs/promises';
import {createServer, request} from 'node:https';
import {join, resolve} from 'node:path';
import {asReal, customer, data, dedicated, expect, firstPort, host, labEnv, listen, localApi, operator, passRelaySource, payRegtest, run, standIn, startLab, waitFor} from './provisiond-lab.mjs';
import {journey} from './rental-journey.mjs';

let container, passRelay;
const quiet = {encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe']};
const docker = (args, input) => execFileSync('docker', args, {...quiet, input});
// What the company has: each server's address and start data. A dedicated server gets that on its disk, and is
// there while its installed system runs. Its company answers few requests an hour, so the files are read.
async function companyServers() {
  if (!dedicated) return (await localApi(standIn, '/inspect')).value.servers.map(server => ({ip: server.public_net.ipv4.ip, userData: server.user_data}));
  const servers = [], folder = join(data, 'provider/servers');
  for (const number of await readdir(folder)) {
    const files = await readdir(join(folder, number)), boot = files.map(file => /^guest-(\d+)\.log$/.exec(file)?.[1]).find(Boolean);
    if (!boot || !files.includes('sshd.pid')) continue;
    servers.push({ip: /^ListenAddress (.+)$/m.exec(await readFile(join(folder, number, `sshd-${boot}.conf`), 'utf8'))[1],
      userData: await readFile(join(folder, number, 'disk/var/lib/cloud/seed/nocloud/user-data'), 'utf8')});
  }
  return servers;
}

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

// The relay program with two changes: it lets the lab's address through, which is one for examples, and it
// reaches it where the file `reach` says. It sells with the lab's Lightning node.
const relayPin = '2d7b9c31189558a46f55752cf53a6573e9a80820', reach = join(run, 'reach');
async function sellPasses(front) {
  const at = name => join(run, 'pass-relay', name), listens = `${host}:${firstPort + 40}`;
  for (const folder of ['', 'source', 'state', 'copies']) await mkdir(at(folder));
  execFileSync('sh', ['-c', 'git -C "$1" archive "$2" | tar -x -C "$3"', 'sh', passRelaySource, relayPin, at('source')]);
  for (const [file, from, to] of [
    ['policy.rs', '"198.51.100.0/24",\n    "203.0.113.0/24"', '"203.0.113.0/24",\n    "203.0.113.0/24"'],
    ['machine.rs', 'Box::pin(TcpStream::connect(address))', `Box::pin(async move {
      let lab = std::fs::read_to_string(std::env::var("LAB_REACH").unwrap())?;
      TcpStream::connect(lab.strip_prefix(&format!("{address} ")).ok_or(io::ErrorKind::HostUnreachable)?).await
    })`]]) {
    const path = at(`source/crates/relay/src/${file}`), text = await readFile(path, 'utf8');
    expect(text.split(from).length === 2, `the relay's ${file} is not the one this script knows`);
    await writeFile(path, text.replace(from, to));
  }
  const env = {...labEnv, CARGO_TARGET_DIR: join(process.env.RUNDIR, 'pass-relay-target'), SSL_CERT_FILE: front.certFile, LAB_REACH: reach};
  execFileSync('cargo', ['build', '--locked', '-p', 'paid-tcp-relay'], {cwd: at('source'), env, stdio: 'inherit'});
  const way = incoming => ({host, port: firstPort + 40, method: incoming.method, path: incoming.url, headers: incoming.headers, rejectUnauthorized: false});
  const shop = createServer({cert: await readFile(front.certFile), key: await readFile(front.keyFile)}, (incoming, outgoing) => {
    incoming.pipe(request(way(incoming), async reply => {
      let text = '';
      for await (const part of reply.setEncoding('utf8')) text += part;
      text = asReal(text);
      outgoing.writeHead(reply.statusCode, {...reply.headers, 'content-length': Buffer.byteLength(text)}).end(text);
    }).on('error', () => outgoing.destroy()));
  }).on('upgrade', (incoming, socket) => {
    request(way(incoming)).on('upgrade', (reply, tunnel, rest) => {
      socket.write(`HTTP/1.1 101 Switching Protocols\r\n${Object.entries(reply.headers).map(([name, value]) => `${name}: ${value}`).join('\r\n')}\r\n\r\n`);
      socket.write(rest);
      tunnel.on('error', () => socket.destroy()).pipe(socket).on('error', () => tunnel.destroy()).pipe(tunnel);
    }).on('response', () => socket.destroy()).on('error', () => socket.destroy()).end();
  });
  const url = `wss://${host}:${await listen(shop)}/`, node = JSON.parse(await readFile(join(data, 'network/service/rail-lightning.json'), 'utf8'));
  await writeFile(at('macaroon'), Buffer.from(await readFile(join(data, 'network/service/credentials/rail-lnd'), 'utf8'), 'hex'));
  await writeFile(at('inventory'), JSON.stringify({valid_until: Math.floor(Date.now() / 1000) + 30 * 86400, own: ['192.0.2.1'], environment: ['192.0.2.0/24']}));
  await writeFile(at('paid.toml'), `url = "${url}"
listen = "${listens}"
tls_cert = "${front.certFile}"
tls_key = "${front.keyFile}"
[paid]
operator = "Lab Relay"
price_sat = 5000
sales_enabled = true
allowed_ports = [22]
state_dir = "${at('state')}"
backup_dir = "${at('copies')}"
inventory_file = "${at('inventory')}"
readiness_listen = "${host}:${firstPort + 41}"
lnd_host = "${host}"
lnd_service_range = "127.0.0.0/8"
lnd_port = ${node.address.split(':')[1]}
lnd_tls_server_name = "${node.tls_server_name}"
expected_node_pubkey = "${node.node_key}"
certificate_file = "${node.certificate_file}"
macaroon_file = "${at('macaroon')}"
`);
  const program = join(env.CARGO_TARGET_DIR, 'debug/paid-tcp-relay');
  passRelay = spawn(program, ['serve', '--config', at('paid.toml')], {env, stdio: ['ignore', 'inherit', 'inherit']});
  await waitFor(() => { try { return execFileSync(program, ['health', '--config', at('paid.toml'), '--probe', 'ready'], {...quiet, env}); } catch { return false; } }, 'the relay that sells passes is not ready');
  return url;
}

await journey({
  away: process.env.LAB_AWAY?.split(',').map(Number),
  api: customer, account: dedicated ? 'robot' : 'hetzner', offer: dedicated ? '1' : 'small', patience: {payment: 60, company: dedicated ? 300 : 60, setup: 420},
  start: startLab, pay: payRegtest, asReal, sellPasses: passRelaySource && sellPasses,
  invitation: async () => (await localApi(operator, '/v1/invitations', {}, (await readFile(join(data, 'service/operator-token'), 'utf8')).trim())).value.invitation_code,
  async server(walk) {
    const ordered = await walk('the order at the hosting company, with the start data', () => waitFor(async () => (await companyServers()).at(-1), 'the order did not reach the hosting company', dedicated ? 300 : 45));
    expect((await companyServers()).length === 1, 'the hosting company has more than one server');
    const port = await walk('the first boot from the start data', () => boot(ordered.userData));
    await writeFile(reach, `${ordered.ip}:22 127.0.0.1:${port}`);
    return {target: `${ordered.ip}:22`, address: `127.0.0.1:${port}`};
  },
  deleted: () => waitFor(async () => (await companyServers()).length === 0, 'the hosting company still has the server'),
  stop: () => { container?.stdin.end(); passRelay?.kill(); },
  words: `
Done beside the page: the invitation was made at the provider's operator interface, ${passRelaySource ? '' : 'the relay\'s operator added the shown entry, '}and a wallet on regtest paid.

Not proved:
- the hosting company and its first boot: both are stand-ins, and the server is a container
- the installers of the tools: the container has offline stand-ins for them
${passRelaySource ? '- that the relay reaches public addresses only: here it was told to reach the container'
    : '- a relay pass: the relay here is the person\'s own'}
- the way of the payments and of the relay through the internet`,
});
