// The v1.0 release gate (M14): the artifacts a self-hoster installs and how they install, all on
// loopback and in disposable containers, publishing nothing.
//   node scripts/check-m14-release.mjs           every section (the full gate)
//   node scripts/check-m14-release.mjs --quick   fast matrix using a served bundle and a
//                                                fixture build recorded by the serve wrapper
//   node scripts/check-m14-release.mjs --kept-files  installs from the files in dist/release alone,
//                                                a full Arch package build included (network)
//   node scripts/check-m14-release.mjs --clean   remove the images this check builds
// Sections run in the order of `sections` below; each prints PASS lines. Run it in the web shell.
// M14_SECTIONS="name,name" runs only those sections (for working on one of them).
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {chmod, copyFile, mkdir, mkdtemp, readFile, rm, utimes, writeFile} from 'node:fs/promises';
import {get} from 'node:https';
import {createServer} from 'node:net';
import {dirname, join} from 'node:path';
import {pass, relayBinary, root, run, withBundleLab} from './bundle-lab.mjs';
import {checkBundle, inspectOrigin, policy} from './release-origin.mjs';

const mode = process.argv[2] ?? 'full';
assert.ok(process.argv.length <= 3 && ['full', '--quick', '--kept-files', '--clean'].includes(mode),
  'Usage: node scripts/check-m14-release.mjs [--quick|--kept-files|--clean]');
const quick = mode === '--quick';
const docker = ['--host', 'unix:///var/run/docker.sock'];
const nix = ['--extra-experimental-features', 'nix-command flakes'];
// Base images, pinned by digest: the clean distributions the installer is tried on.
const distros = {
  debian: 'debian:13-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747',
  ubuntu: 'ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18',
  arch: 'archlinux:base@sha256:41533ff3bb032b592d715e3b9cb77853bb2135778af096eb618cec6e80eac08c',
};
const images = {relay: 'farseed-m14-relay:check', app: 'farseed-m14-app:check'};
const release = join(root, 'dist/release');
const version = (await readFile(join(root, 'Cargo.toml'), 'utf8')).match(/^version = "([^"]+)"/m)[1];
const relayFile = join(release, 'farseed-relay-x86_64-linux');
// Mount a checked binary and extracted installer from a published version.
const previousRelease = process.env.FARSEED_PREVIOUS_RELAY_KIT;
const previousVersion = process.env.FARSEED_PREVIOUS_RELAY_VERSION ?? '1.0.0';
if (previousRelease) {
  assert.ok(['1.0.0-rc.1', '1.0.0-rc.2', '1.0.0'].includes(previousVersion),
    'the previous relay kit must be from v1.0.0-rc.1, v1.0.0-rc.2 or v1.0.0');
}
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

if (mode === '--clean') {
  spawnSync('docker', [...docker, 'image', 'rm', '--force', ...Object.values(images)], {stdio: 'inherit'});
  process.exit(0);
}

// A free loopback port, for a published container port.
async function freePort() {
  const server = createServer();
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  const {port} = server.address();
  await new Promise(done => server.close(done));
  return port;
}

// GET over TLS that trusts exactly `ca` (a self-signed certificate): {status, headers, body}.
const fetchTls = (url, ca) => new Promise((done, fail) => {
  get(url, {ca, timeout: 10000}, response => {
    const chunks = [];
    response.on('data', chunk => chunks.push(chunk));
    response.on('end', () => done({status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString()}));
  }).on('error', fail).on('timeout', function () { this.destroy(Error(`${url} timed out`)); });
});

// The statically linked relay from the flake, copied where the installer and the image take it.
function staticRelay() {
  const out = run('nix', [...nix, 'build', '.#farseed-relay-static', '--no-link', '--print-out-paths'], {timeout: 1800000});
  return join(out.trim(), 'bin/farseed-relay');
}

// ---- Sections ----------------------------------------------------------------------------------

// The served bundle lists every file in SHA256SUMS; the full gate rebuilds it from a clean target
// and requires the same bytes.
async function artifacts() {
  const served = join(root, 'dist/served');
  if (!quick) {
    run('scripts/build-web.sh', ['served'], {timeout: 1800000});
  }
  const sums = await readFile(join(served, 'SHA256SUMS'), 'utf8').catch(() => assert.fail('dist/served has no SHA256SUMS: run scripts/build-web.sh served'));
  const listed = sums.trim().split('\n').map(line => line.split('  '));
  for (const [digest, name] of listed) assert.equal(sha256(await readFile(join(served, name))), digest, `${name} differs from SHA256SUMS`);
  const {files, problems} = await checkBundle(served);
  assert.deepEqual(problems, []);
  assert.ok(files.every(file => listed.some(([digest, name]) => name === file.name && digest === file.sha256)), 'SHA256SUMS lists every bundle file');
  pass(`dist/served: SHA256SUMS lists all ${listed.length} files and each matches`);
  if (!quick) {
    const target = await mkdtemp(join(process.env.TMPDIR ?? '/tmp', 'm14-rebuild-'));
    try {
      const rebuilt = spawnSync('scripts/build-web.sh', ['served'], {cwd: root, encoding: 'utf8', timeout: 2400000,
        env: {...process.env, CARGO_TARGET_DIR: target}});
      assert.equal(rebuilt.status, 0, rebuilt.stdout + rebuilt.stderr);
    } finally {
      await rm(target, {recursive: true, force: true});
    }
    assert.equal(await readFile(join(served, 'SHA256SUMS'), 'utf8'), sums, 'a rebuild from a clean target is byte-identical');
    pass('a second served build from an empty target directory is byte-identical (same SHA256SUMS)');
  }
}

// The relay binary the installer and the image ship: static, the crate's version, reproducible.
async function staticRelaySection() {
  const binary = staticRelay();
  const kind = run('file', ['--brief', binary]);
  assert.match(kind, /static(-pie)? linked/, kind);
  const version = JSON.parse((await readFile(join(root, 'Cargo.lock'), 'utf8')).match(/name = "farseed-relay"\nversion = ("[^"]+")/)[1]);
  assert.equal(run(binary, ['--version']), `farseed-relay ${version}`);
  await mkdir(release, {recursive: true});
  await copyFile(binary, relayFile);
  await chmod(relayFile, 0o755);
  // A fixed time, so the relay image's layer, and so the image, is the same on every run.
  await utimes(relayFile, 1, 1);
  if (!quick) {
    run('nix', [...nix, 'build', '.#farseed-relay-static', '--rebuild', '--no-link'], {timeout: 1800000});
    pass('the static relay rebuilds to the same bytes (nix build --rebuild)');
  }
  pass(`the release relay is one statically linked file that prints "farseed-relay ${version}"`);
}

// Every shipped host template sends ARC-33's policy as a response header and forbids framing.
async function templates() {
  for (const file of ['packaging/web/Caddyfile.example', 'packaging/web/nginx.conf.example', 'packaging/docker/Caddyfile',
    'packaging/docker/cluster-web.Caddyfile']) {
    const text = await readFile(join(root, file), 'utf8');
    const sent = [...text.matchAll(/(?:header|add_header) Content-Security-Policy "([^"]+)"/g)].map(match => match[1]);
    assert.deepEqual(sent, [policy], `${file} sends the page's policy once`);
    const framing = [...text.matchAll(/^\s*(?:header|add_header) X-Frame-Options "([^"]*)"/gm)].map(match => match[1]);
    assert.deepEqual(framing, ['DENY'], `${file} forbids framing`);
  }
  pass('the static host templates and the app image send the content policy as a header and forbid framing');
}

// Hold a lab machine as a server: its public host key where sshd keeps it and systemd's marker.
function asServer(machine) {
  machine.inside(['sh', '-c', 'mkdir -p /run/systemd/system && ln -sf /run/dev-lab/host_key.pub /etc/ssh/ssh_host_ed25519_key.pub']);
  return machine;
}

// The M13 pairing smoke through `relayUrl`: a fresh phone profile, the gate's "I already have a
// server" link, the pairing command as printed (the download replaced by the local pinned script),
// one paste and Connect, ending on the server's live health card. `letIn(key)` adds this phone's
// relay key to the relay's configuration.
// The fixture's page is built once per run (the quick gate reuses a recorded build).
let pagePrepared = quick;
async function pairingSmoke(lab, machine, relayUrl, letIn, label) {
  const serve = ['--public-relay-url', relayUrl, ...(pagePrepared ? ['--no-build'] : [])];
  pagePrepared = true;
  const {page, keys} = await lab.openPage(machine, '1', {gate: true, serve}).catch(error => {
    if (!quick) throw error;
    throw Error('--quick requires dist/served and a current recorded fixture build. Run ' +
      'scripts/build-web.sh served and node scripts/check-serve-options.mjs in the web shell, ' +
      'or run check-m14-release.mjs without --quick.', {cause: error});
  });
  await page.evaluate('navigator.clipboard.writeText = async text => { window.copiedText = text; }');
  assert.equal(await page.evaluate("document.querySelector('#tau-poc-relay').value"), relayUrl);
  await letIn(keys.relay_pubkey);
  await page.tap('#m2-copy-pair-command');
  await lab.wait("document.querySelector('#m2-pair-copy-status').textContent === 'Copied.'", 'The pairing command was not copied');
  const command = await page.evaluate('window.copiedText');
  const download = /curl -q -fsSL https:\/\/raw\.githubusercontent\.com\/douglaz\/farseed\/[0-9a-f]{40}\/scripts\/pair-machine\.sh -o farseed-pair\.sh && /;
  assert.match(command, download);
  machine.inside(['sh', '-c', 'cat > /tmp/farseed-pair.sh && chmod 644 /tmp/farseed-pair.sh'], await readFile(join(root, 'scripts/pair-machine.sh'), 'utf8'));
  const printed = spawnSync('docker', [...docker, 'exec', '-i', '--user', 'farseed', '--env', 'HOME=/home/farseed', '--workdir', '/home/farseed',
    machine.container, 'sh', '-c', command.replace(download, 'cp /tmp/farseed-pair.sh farseed-pair.sh && ')], {encoding: 'utf8', timeout: 60000});
  assert.equal(printed.status, 0, printed.stdout + printed.stderr);
  const code = /^farseed-pair-v2:\S+$/m.exec(printed.stdout)?.[0];
  assert.ok(code, printed.stdout);
  await page.invoke(value => {
    const field = document.querySelector('#tau-poc-pairing-code');
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, code);
  await lab.guard('pair-confirm');
  await page.tap('#tau-poc-approve-existing');
  await page.tap('#tau-poc-approve-access');
  await page.tap('#m13-connect');
  await page.wait("document.body.dataset.screen === 'machine-detail' && document.querySelector('#m11-health-meters .health')?.dataset.health === 'ok'", 90000)
    .catch(() => { throw Error(`${label}: the paired server did not show its live health card`); });
  const report = await page.report();
  assert.equal(report.procurement ?? null, null, 'no invoice was made');
  pass(`${label}: a browser paired a lab server through the relay and shows its live health card`);
}

// The installer on a clean distribution: the checksum first, the hardened units, a 0700 folder, a
// template that is never replaced and nothing started until check-config passes. Then the installed
// relay, as its own user with the installed configuration, answers /healthz and carries the pairing
// smoke. The container shares the host's loopback, so the lab reaches the relay as it would any other.
async function installOn(distro) {
  const binary = relayFile;
  const sum = sha256(await readFile(binary));
  const previous = distro === 'debian' && previousRelease;
  const beforeSum = previous && sha256(await readFile(join(previous, 'farseed-relay-x86_64-linux')));
  await withBundleLab(`m14-install-${distro}`, async lab => {
    const start = () => run('docker', [...docker, 'run', '--detach', '--rm', '--init', '--network', 'host', ...lab.labels,
      '--volume', `${lab.scratch}:${lab.scratch}`, '--volume', `${join(root, 'packaging')}:/pkg:ro`, '--volume', `${release}:/rel:ro`,
      ...(previous ? ['--volume', `${previous}:/previous:ro`] : []),
      distros[distro], 'sleep', 'infinity']);
    const exec = (container, args) => spawnSync('docker', [...docker, 'exec', container, ...args], {encoding: 'utf8', timeout: 120000});
    const container = start();
    const install = extra => exec(container, ['sh', '/pkg/install.sh', '--binary', '/rel/farseed-relay-x86_64-linux', ...extra]);

    const wrong = install(['--sha256', sum.replace(/^./, sum[0] === '0' ? '1' : '0')]);
    assert.equal(wrong.status, 1, wrong.stdout + wrong.stderr);
    assert.match(wrong.stderr, /nothing was installed/);
    for (const path of ['/usr/local/bin/farseed-relay', '/etc/farseed-relay', '/etc/systemd/system/farseed-relay.service']) {
      assert.notEqual(exec(container, ['test', '-e', path]).status, 0, `${distro}: ${path} exists after a wrong checksum`);
    }
    const download = '-relay download\\test\nbinary';
    assert.equal(exec(container, ['cp', '/rel/farseed-relay-x86_64-linux', `/tmp/${download}`]).status, 0);
    const installOld = extra => exec(container, ['sh', '/previous/install.sh', '--binary',
      '/previous/farseed-relay-x86_64-linux', '--sha256', beforeSum, ...extra]);
    const first = previous ? installOld([]) : exec(container,
      ['sh', '-ec', 'cd /tmp && exec sh /pkg/install.sh --binary "$1" --sha256 "$2"', 'sh', download, sum]);
    assert.equal(first.status, 0, first.stdout + first.stderr);
    assert.match(first.stdout, /not started/);
    assert.equal(exec(container, ['stat', '-c', '%a %U:%G', '/usr/local/bin/farseed-relay',
      '/etc/systemd/system/farseed-relay.service', '/etc/systemd/system/farseed-relay-agent.service',
      '/etc/farseed-relay', '/etc/farseed-relay/relay.toml']).stdout,
      '755 root:root\n644 root:root\n644 root:root\n700 farseed-relay:farseed-relay\n600 farseed-relay:farseed-relay\n');
    assert.match(exec(container, ['cat', '/etc/systemd/system/farseed-relay.service']).stdout, /ExecStartPre=\/usr\/local\/bin\/farseed-relay check-config/);
    const started = previous ? installOld(['--start']) : install(['--sha256', sum, '--start']);
    assert.equal(started.status, 3, `${distro}: --start with the template still in place must refuse`);
    if (previous) {
      assert.equal(exec(container, ['/usr/local/bin/farseed-relay', '--version']).stdout.trim(), `farseed-relay ${previousVersion}`);
    }

    // The relay, as the lab configures it, but installed: its configuration and TLS files copied into
    // /etc/farseed-relay for the relay's user, and run as that user.
    await lab.certificate();
    const cert = join(lab.scratch, 'relay-cert.pem');
    const wrapper = join(lab.scratch, `relay-${distro}.sh`);
    await writeFile(wrapper, `#!/bin/sh
c=${container}
cmd=$1
[ "$2" = --config ] || exec docker ${docker.join(' ')} exec -i "$c" /usr/local/bin/farseed-relay "$@"
prepare='set -e; d=/etc/farseed-relay
cp "$1" "$d/relay.toml.new"; cp ${cert} "$d/fullchain.pem"; cp ${join(lab.scratch, 'relay-key.pem')} "$d/privkey.pem"
sed -i -e "s|^tls_cert = .*|tls_cert = \\"$d/fullchain.pem\\"|" -e "s|^tls_key = .*|tls_key = \\"$d/privkey.pem\\"|" "$d/relay.toml.new"
chown farseed-relay:farseed-relay "$d"/*; chmod 600 "$d"/*; mv "$d/relay.toml.new" "$d/relay.toml"'
if [ "$cmd" = check-config ]; then
  exec docker ${docker.join(' ')} exec "$c" sh -c "$prepare; exec runuser -u farseed-relay -- /usr/local/bin/farseed-relay check-config --config /etc/farseed-relay/relay.toml" sh "$3"
fi
docker ${docker.join(' ')} exec "$c" sh -c "$prepare; echo \\$\\$ > /run/relay.pid; exec runuser -u farseed-relay -- /usr/local/bin/farseed-relay serve --config /etc/farseed-relay/relay.toml" sh "$3" &
child=$!
trap 'docker ${docker.join(' ')} exec "$c" sh -c "kill \\$(cat /run/relay.pid)"; wait $child; exit 143' TERM INT
wait $child
`);
    await chmod(wrapper, 0o755);
    const machine = asServer(await lab.machine('debian', {hostname: 'alpha-lab'}));
    const stranger = await lab.connectorKey(relayBinary(), 'stranger');
    const relay = await lab.startRelay(wrapper, stranger.pubkey, [{target: 'alpha-lab:22', sshPort: machine.sshPort, direct: true}]);
    const healthUrl = new URL('healthz', relay.url.replace('wss:', 'https:'));
    const stored = 'cd /etc/farseed-relay && sha256sum relay.toml fullchain.pem privkey.pem connector.key';
    let beforeFiles;
    if (previous) {
      assert.equal((await fetchTls(healthUrl, await readFile(cert))).status, 200, 'the previous relay serves this configuration');
      const made = exec(container, ['sh', '-ec',
        'umask 077; runuser -u farseed-relay -- /usr/local/bin/farseed-relay keygen --out /etc/farseed-relay/connector.key >/dev/null']);
      assert.equal(made.status, 0, 'the old relay creates a connector identity');
      beforeFiles = exec(container, ['sh', '-ec', stored]);
      assert.equal(beforeFiles.status, 0, 'capture the old configuration and identity file checksums');
    }
    const again = install(['--sha256', sum]);
    assert.equal(again.status, 0, again.stdout + again.stderr);
    assert.match(again.stdout, /kept the existing \/etc\/farseed-relay\/relay\.toml[\s\S]*the configuration passes/);
    if (previous) {
      const afterFiles = exec(container, ['sh', '-ec', stored]);
      assert.equal(afterFiles.status, 0, 'the release leaves the configuration and identity files readable');
      assert.ok(afterFiles.stdout === beforeFiles.stdout, 'upgrade preserves relay configuration, TLS files and connector key bytes');
      assert.equal(exec(container, ['/usr/local/bin/farseed-relay', '--version']).stdout.trim(), `farseed-relay ${version}`);
      await relay.stopRelay();
      await relay.restartRelay();
      pass('relay upgrade keeps configuration, certificate and connector identity in place');
    }
    const health = await fetchTls(healthUrl, await readFile(cert));
    assert.equal(health.status, 200);
    assert.equal(health.body, 'ok\n');
    assert.ok(health.headers.date, 'the health answer carries the relay clock');
    pass(`${distro}: install.sh refuses a wrong checksum, installs units and a 0700 folder, keeps relay.toml, starts nothing until check-config passes; /healthz answers`);
    await pairingSmoke(lab, machine, relay.url, async key => {
      await relay.stopRelay();
      relay.setClient(key);
      await relay.restartRelay();
    }, `${distro} installed relay`);
  });
}

// The shipped compose file: the app with the policy header serving the exact bundle, and the relay
// behind it at /relay/, started only after check-config. The lab server joins the compose network.
async function compose() {
  await withBundleLab('m14-compose', async lab => {
    await lab.certificate();
    const cert = join(lab.scratch, 'relay-cert.pem'), key = join(lab.scratch, 'relay-key.pem');
    const port = await freePort(), httpPort = await freePort();
    const relayUrl = `wss://127.0.0.1:${port}/relay/`;
    const project = `farseed-m14-${process.pid}`;
    const config = join(lab.scratch, 'compose-relay.toml');
    const machine = asServer(await lab.machine('debian', {hostname: 'alpha-lab'}));
    const writeConfig = async client => {
      await writeFile(config, `url = "${relayUrl}"\nlisten = "127.0.0.1:8443"\n[[client]]\npubkey = "${client}"\ndestinations = ["alpha-lab:22"]\n` +
        '[[direct]]\ntarget = "alpha-lab:22"\n');
      await chmod(config, 0o644);
    };
    const stranger = await lab.connectorKey(relayBinary(), 'stranger');
    await writeConfig(stranger.pubkey);
    // The test's own additions: its certificate (the page's pin) for the app, its relay.toml, and
    // the lab's labels so a failed run still removes everything.
    const override = join(lab.scratch, 'compose.test.yaml');
    const labels = Object.fromEntries(lab.labels.filter((_, index) => index % 2).map(value => value.split('=')));
    await writeFile(override, JSON.stringify({services: {
      'relay-check': {volumes: [`${config}:/etc/farseed-relay/relay.toml:ro`], labels},
      relay: {volumes: [`${config}:/etc/farseed-relay/relay.toml:ro`], labels},
      app: {volumes: [`${cert}:/certs/cert.pem:ro`, `${key}:/certs/key.pem:ro`], labels},
    }}));
    const env = {...process.env, FARSEED_DOMAIN: '127.0.0.1', FARSEED_TLS: '/certs/cert.pem /certs/key.pem', FARSEED_BIND: '127.0.0.1',
      FARSEED_HTTPS_PORT: String(port), FARSEED_HTTP_PORT: String(httpPort), FARSEED_RELAY_IMAGE: images.relay, FARSEED_APP_IMAGE: images.app};
    const composeRun = (args, timeout = 600000) => {
      const result = spawnSync('docker', [...docker, 'compose', '--project-name', project, '--file', join(root, 'packaging/docker/compose.yaml'),
        '--file', override, ...args], {cwd: root, env, encoding: 'utf8', timeout});
      assert.equal(result.status, 0, `docker compose ${args.join(' ')}: ${result.stdout}${result.stderr}`);
      return result.stdout;
    };
    try {
      const services = JSON.parse(composeRun(['config', '--format', 'json'])).services;
      assert.equal(services['relay-check'].image, services.relay.image);
      assert.ok(services['relay-check'].build && !services.relay.build, 'the relay image is built once');
      assert.equal(services.relay.depends_on['relay-check'].condition, 'service_completed_successfully');
      assert.equal(services.relay.network_mode, 'service:app');
      assert.ok(!services.relay.ports, 'only the app publishes ports');
      // Built here under the fixed tags, not by compose: a compose build labels the image with its
      // project name, so every run would leave the previous images behind untagged.
      for (const [image, dockerfile] of [[images.relay, 'relay.Dockerfile'], [images.app, 'app.Dockerfile']]) {
        run('docker', [...docker, 'build', '--quiet', '--tag', image, '--file', join('packaging/docker', dockerfile), '.'], {timeout: 900000});
      }
      composeRun(['up', '--detach', '--no-build', '--wait'], 900000);
      run('docker', [...docker, 'network', 'connect', '--alias', 'alpha-lab', `${project}_default`, machine.container]);
      const ca = await readFile(cert);
      for (let tries = 0; (await fetchTls(`https://127.0.0.1:${port}/relay/healthz`, ca).catch(() => ({}))).status !== 200; tries++) {
        assert.ok(tries < 300, 'the app and its relay did not answer');
        await new Promise(done => setTimeout(done, 100));
      }
      const origin = await inspectOrigin(`https://127.0.0.1:${port}/`, {ca, bundle: join(root, 'dist/served')});
      assert.deepEqual(origin.problems, []);
      const page = await fetchTls(`https://127.0.0.1:${port}/`, ca);
      assert.equal(page.headers['content-security-policy'], policy);
      const health = await fetchTls(`https://127.0.0.1:${port}/relay/healthz`, ca);
      assert.equal(health.status, 200);
      pass('docker compose up: the app serves the exact bundle with the policy header, and the relay answers behind /relay/');
      // A relay.toml that check-config refuses keeps the relay stopped.
      await writeFile(config, await readFile(join(root, 'packaging/docker/relay.toml.example'), 'utf8'));
      const refused = spawnSync('docker', [...docker, 'compose', '--project-name', project, '--file', join(root, 'packaging/docker/compose.yaml'),
        '--file', override, 'run', '--rm', 'relay-check'], {cwd: root, env, encoding: 'utf8', timeout: 120000});
      assert.notEqual(refused.status, 0, 'check-config refuses the compose template');
      pass('the compose relay template is refused by check-config until its keys are real');
      await writeConfig(stranger.pubkey);
      await pairingSmoke(lab, machine, relayUrl, async client => {
        await writeConfig(client);
        composeRun(['restart', 'relay']);
        for (let tries = 0; (await fetchTls(`https://127.0.0.1:${port}/relay/healthz`, ca).catch(() => ({}))).status !== 200; tries++) {
          assert.ok(tries < 100, 'the restarted relay did not answer');
          await new Promise(done => setTimeout(done, 100));
        }
      }, 'compose relay');
    } finally {
      spawnSync('docker', [...docker, 'network', 'disconnect', '--force', `${project}_default`, machine.container], {timeout: 60000});
      composeRun(['down', '--volumes', '--remove-orphans', '--timeout', '2']);
    }
  });
}

// A source archive written twice, under different umasks, is the same file, holds no working record and only the listed
// specification files, and builds with no git on PATH; a changed or added specification file in it
// fails the build.
async function sourceArchive() {
  const scratch = await mkdtemp(join(process.env.TMPDIR ?? '/tmp', 'm14-archive-'));
  try {
    const clean = run('git', ['status', '--porcelain']);
    if (clean) { console.log('SKIP source archive: the checkout has uncommitted changes'); return; }
    for (const [name, mask] of [['a.tar.gz', '022'], ['b.tar.gz', '077']])
      run('sh', ['-c', `umask ${mask}; exec scripts/source-archive.sh "$1"`, 'sh', join(scratch, name)], {timeout: 300000});
    assert.ok((await readFile(join(scratch, 'a.tar.gz'))).equals(await readFile(join(scratch, 'b.tar.gz'))), 'the archive is deterministic');
    run('tar', ['-xzf', join(scratch, 'a.tar.gz'), '-C', scratch]);
    const tree = join(scratch, `farseed-${version}`);
    const names = run('tar', ['-tzf', join(scratch, 'a.tar.gz')]).split('\n').map(name => name.slice(`farseed-${version}/`.length));
    assert.deepEqual(names.filter(name => /(^|\/)(\.beads|\.github|\.git[a-z]*|AGENTS\.md|TASKS\.md)(\/|$)/.test(name)), [], 'no working record is in the archive');
    assert.deepEqual(names.filter(name => /^spec\/.*[^/]$/.test(name)).sort(),
      [...(await readFile(join(tree, 'spec-tree.sha256'), 'utf8')).matchAll(/^[0-9a-f]{64} {2}(.+)$/gm)].map(([, name]) => `spec/${name}`).sort(),
      'spec/ holds exactly the listed files');
    const path = process.env.PATH.split(':').filter(dir => spawnSync('test', ['-x', join(dir, 'git')]).status !== 0).join(':');
    const env = {...process.env, PATH: path, CARGO_TARGET_DIR: join(scratch, 'target')};
    assert.notEqual(spawnSync('sh', ['-c', 'command -v git'], {env}).status, 0, 'git is off PATH');
    for (const args of [['build', '--offline', '--locked', '-p', 'tau-web', '--lib'], ['build', '--offline', '--locked', '-p', 'farseed-relay', '--bins']]) {
      const built = spawnSync('cargo', args, {cwd: tree, env, encoding: 'utf8', timeout: 1800000});
      assert.equal(built.status, 0, built.stderr.slice(-4000));
    }
    assert.equal(run(join(scratch, 'target/debug/farseed-relay'), ['--version']), `farseed-relay ${version}`);
    const refuses = async (name, text, refusal) => {
      const file = join(tree, name), before = await readFile(file).catch(() => null);
      await mkdir(dirname(file), {recursive: true});
      await writeFile(file, text, {flag: 'a'});
      const tampered = spawnSync('cargo', ['build', '--offline', '--locked', '-p', 'tau-web', '--lib'], {cwd: tree, env, encoding: 'utf8', timeout: 1800000});
      assert.notEqual(tampered.status, 0, `${name} must fail the archive build`);
      assert.match(tampered.stderr, refusal);
      await (before ? writeFile(file, before) : rm(dirname(file), {recursive: true}));
    };
    await refuses('spec/bundle/inference.toml', '\n', /spec\/bundle\/inference\.toml differs from the pinned tree/);
    await refuses('spec/04-security-model.md', '\n', /spec\/04-security-model\.md differs from the pinned tree/);
    await refuses('spec/.beads/issues.jsonl', '\n', /spec\/\.beads\/issues\.jsonl is not one of the files/);
    pass('the source archive is deterministic, holds no working record, builds the app crate and the relay with no git, and refuses a changed or added spec file');
  } finally {
    await rm(scratch, {recursive: true, force: true});
  }
}

// The Arch package recipe reads, and its source sum check accepts the archive it names.
async function pkgbuild() {
  const scratch = await mkdtemp(join(process.env.TMPDIR ?? '/tmp', 'm14-pkgbuild-'));
  try {
    const archive = `farseed-${version}.tar.gz`;
    if (run('git', ['status', '--porcelain'])) { console.log('SKIP PKGBUILD: the checkout has uncommitted changes'); return; }
    run('scripts/source-archive.sh', [join(scratch, archive)], {timeout: 300000});
    const sum = sha256(await readFile(join(scratch, archive)));
    const recipe = (await readFile(join(root, 'packaging/arch/PKGBUILD'), 'utf8')).replace("sha256sums=('SKIP')", `sha256sums=('${sum}')`);
    assert.notEqual(recipe, await readFile(join(root, 'packaging/arch/PKGBUILD'), 'utf8'), 'the recipe has a sum to fill in');
    await writeFile(join(scratch, 'PKGBUILD'), recipe);
    await chmod(scratch, 0o755);
    const result = spawnSync('docker', [...docker, 'run', '--rm', '--label', 'org.farseed.m14=1', '--volume', `${scratch}:/build`, distros.arch,
      'sh', '-c', 'cp -r /build /tmp/b && chown -R nobody /tmp/b && cd /tmp/b && runuser -u nobody -- makepkg --printsrcinfo | grep -q "pkgver = " && runuser -u nobody -- makepkg --verifysource --nodeps && echo verified'],
      {encoding: 'utf8', timeout: 300000});
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /verified/);
    pass('the Arch PKGBUILD reads and accepts the release source archive by its SHA-256');
  } finally {
    await rm(scratch, {recursive: true, force: true});
  }
}

// The commands docs/install.md gives under a heading, with each download from the release page turned
// into a copy of the same file from `from`, where dist/release is, without an execute bit.
async function installCommands(heading, from) {
  const section = (await readFile(join(root, 'docs/install.md'), 'utf8')).split(`\n## ${heading}\n`)[1];
  const copied = `curl -fLO "$base/SHA256SUMS"\n${section.match(/```sh\n(.*?)```/s)[1]}`
    .replace(/^curl -fLO "\$base\/\{?([^"}]+)\}?"$/gm, (_, names) => names.split(',').map(name => `install -m 0644 '${from}/${name}' .`).join('\n'));
  assert.ok(!copied.includes('curl'), `${heading}: every download is a release file`);
  return copied;
}

// A fresh container of each distribution sees dist/release and nothing else of this checkout.
function inFreshContainer(distro, script, {timeout, limits = []} = {}) {
  const result = spawnSync('docker', [...docker, 'run', '--rm', '--init', '--label', 'org.farseed.m14=1', ...limits,
    '--volume', `${release}:/release:ro`, distros[distro], 'sh', '-euc', script], {encoding: 'utf8', timeout, maxBuffer: 64 * 1024 * 1024});
  assert.equal(result.status, 0, `${distro}: ${(result.stdout + result.stderr).slice(-6000)}`);
  return result.stdout;
}

// docs/install.md's commands for the static binary.
async function keptInstall(distro) {
  const out = inFreshContainer(distro, `
    mkdir /tmp/farseed && cd /tmp/farseed
    ${await installCommands('Debian and Ubuntu', '/release')}
    farseed-relay --version
    farseed-relay licenses | grep -c 'Permission is hereby granted'
    test -f farseed-relay-install-${version}/LICENSE-MIT && test -f farseed-relay-install-${version}/LICENSE-APACHE
    stat -c '%a %U %n' /etc/farseed-relay /etc/farseed-relay/relay.toml
    test -f /etc/systemd/system/farseed-relay.service && test -f /etc/systemd/system/farseed-relay-agent.service`, {timeout: 120000});
  assert.match(out, new RegExp(`^farseed-relay ${version.replaceAll('.', '\\.')}$`, 'm'));
  assert.match(out, /^700 farseed-relay \/etc\/farseed-relay\n600 farseed-relay \/etc\/farseed-relay\/relay\.toml$/m);
  pass(`${distro}: the kept files pass SHA256SUMS and install the relay with its units and licence texts`);
}

// makepkg on the kept PKGBUILD and source archive, as an ordinary user: prepare, build, the relay's
// own tests and package, then pacman installs the result.
async function keptArchPackage() {
  const commands = await installCommands('Arch', '/release');
  assert.match(commands, /^makepkg -si$/m);
  // pacman -U below is makepkg's -i, which would need sudo inside the container.
  const build = commands.replace('makepkg -si', 'makepkg --noconfirm --nocolor');
  const out = inFreshContainer('arch', `
    pacman -Syu --noconfirm --needed base-devel rust >/tmp/pacman.log 2>&1 || { tail -20 /tmp/pacman.log; exit 1; }
    useradd --create-home builder
    install -d -o builder /home/builder/farseed && cd /home/builder/farseed
    cat >/tmp/build.sh <<'BUILD'
${build}
BUILD
    runuser -u builder -- env HOME=/home/builder CARGO_BUILD_JOBS=6 sh -eu /tmp/build.sh >/tmp/makepkg.log 2>&1 || { tail -60 /tmp/makepkg.log; exit 1; }
    grep -E '^test result|WARNING' /tmp/makepkg.log
    package=$(ls farseed-relay-[0-9]*.pkg.tar.zst)
    pacman -U --noconfirm "$package" 2>&1
    pacman -Q farseed-relay
    pacman -Qkk farseed-relay
    pacman -Qlq farseed-relay
    farseed-relay --version
    farseed-relay licenses | cmp - /usr/share/licenses/farseed-relay/THIRD-PARTY-NOTICES.txt
    id farseed-relay
    stat -c '%a %U %n' /etc/farseed-relay /etc/farseed-relay/relay.toml
    if runuser -u farseed-relay -- farseed-relay check-config --config /etc/farseed-relay/relay.toml 2>/tmp/refused; then exit 1; fi
    cat /tmp/refused
    echo '# kept' >>/etc/farseed-relay/relay.toml
    pacman -U --noconfirm "$package" 2>&1
    tail -n 1 /etc/farseed-relay/relay.toml
    grep ExecStartPre /usr/lib/systemd/system/farseed-relay.service`, {timeout: 1800000, limits: ['--memory', '12g', '--cpus', '6']});
  assert.match(out, /test result: ok/);
  assert.ok(out.split('\n').includes(`farseed-relay ${version}-1`), 'installed Arch package has the release version');
  assert.match(out, new RegExp(`^farseed-relay ${version.replaceAll('.', '\\.')}$`, 'm'));
  assert.match(out, /^700 farseed-relay \/etc\/farseed-relay\n600 farseed-relay \/etc\/farseed-relay\/relay\.toml$/m);
  assert.match(out, /public key/, 'the relay user reads the template, which is refused for its example keys');
  assert.match(out, /^# kept$/m, 'installing again keeps relay.toml');
  assert.match(out, /^ExecStartPre=\/usr\/bin\/farseed-relay check-config/m);
  for (const name of ['LICENSE-MIT', 'LICENSE-APACHE', 'THIRD-PARTY-NOTICES.txt']) {
    assert.ok(out.includes(`/usr/share/licenses/farseed-relay/${name}\n`), `the package holds ${name}`);
  }
  pass('arch: makepkg builds the kept PKGBUILD and source archive, passes the relay tests, and pacman installs the package');
}

// docs/install.md's Docker Compose commands on the kept files, on loopback with Caddy's own test
// authority: the app answers, the relay template is refused, and compose.voice.yaml adds /voice/.
async function keptCompose() {
  const scratch = await mkdtemp(join(process.env.TMPDIR ?? '/tmp', 'm14-kept-'));
  const port = await freePort(), tree = join(scratch, `farseed-${version}`);
  const env = {...process.env, DOCKER_HOST: docker[1], COMPOSE_PROJECT_NAME: 'farseed-m14-kept', FARSEED_DOMAIN: 'localhost', FARSEED_TLS: 'internal',
    FARSEED_BIND: '127.0.0.1', FARSEED_HTTPS_PORT: String(port), FARSEED_HTTP_PORT: String(await freePort()),
    FARSEED_RELAY_IMAGE: 'farseed-m14-kept-relay:check', FARSEED_APP_IMAGE: 'farseed-m14-kept-app:check'};
  const shell = (script, cwd = join(tree, 'packaging/docker'), more = {}) =>
    spawnSync('sh', ['-euc', script], {cwd, env: {...env, ...more}, encoding: 'utf8', timeout: 900000});
  const ok = result => { assert.equal(result.status, 0, (result.stdout + result.stderr).slice(-4000)); return result.stdout; };
  const fetched = async path => {
    for (let tries = 0; ; tries++) {
      try {
        const ca = ok(shell('docker compose exec -T app cat /data/caddy/pki/authorities/local/root.crt'));
        return await fetchTls(`https://localhost:${port}${path}`, ca);
      } catch (error) {
        if (tries === 30) throw error;
        await new Promise(done => setTimeout(done, 1000));
      }
    }
  };
  try {
    const [before, after] = (await installCommands('Docker Compose', release)).split('docker compose run --rm relay-check\n');
    assert.equal(after, 'docker compose up -d\n');
    ok(shell(`umask 077\n${before}`, scratch));
    const page = await fetched('/');
    assert.equal(page.status, 200);
    assert.equal(page.headers['content-security-policy'], policy);
    assert.equal((await fetched('/THIRD-PARTY-NOTICES.txt')).status, 200);
    assert.equal((await fetched('/voice/probe.mjs')).status, 404, 'the app image holds no voice files');
    const refused = shell('docker compose run --rm relay-check');
    assert.notEqual(refused.status, 0, 'the relay template is refused until its keys are real');
    assert.match(refused.stdout + refused.stderr, /public key/, 'the unprivileged relay can read the template');
    await mkdir(join(tree, 'dist/voice'), {recursive: true});
    await writeFile(join(tree, 'dist/voice/probe.mjs'), 'export {};\n');
    ok(shell('docker compose up -d app', undefined, {COMPOSE_FILE: 'compose.yaml:compose.voice.yaml'}));
    const voice = await fetched('/voice/probe.mjs');
    assert.equal(voice.status, 200);
    assert.match(voice.headers['content-type'], /^text\/javascript/);
    pass('docker compose: the kept files build and serve the app as docs/install.md says, and compose.voice.yaml adds the voice files');
  } finally {
    shell('docker compose down --volumes --rmi all --timeout 2');
    await rm(scratch, {recursive: true, force: true});
  }
}

// Every P0 and P1 item still open carries a ruling in the release notes, none undecided, and each
// ruled item exists in the tracker; the release documents a self-hoster reads are in place.
async function releaseDocs() {
  const notes = await readFile(join(root, 'docs/release-notes-1.0.md'), 'utf8');
  const table = notes.slice(notes.indexOf('## Security rulings'), notes.indexOf('## Known limits'));
  const rows = new Map([...table.matchAll(/^\| (twr-[0-9a-z]+) \| (P[01]) \| ([^|]+) \| ([^|]+) \|$/gm)]
    .map(([, id, rating, ruling, reason]) => [id, {rating, ruling: ruling.trim(), reason: reason.trim()}]));
  assert.ok(rows.size > 0, 'the release notes have a ruling table');
  const beads = new Map((await readFile(join(root, '.beads/issues.jsonl'), 'utf8')).trim().split('\n')
    .map(line => JSON.parse(line)).map(bead => [bead.id, bead]));
  for (const [id, row] of rows) {
    assert.ok(beads.has(id), `${id} in the release notes is not in the tracker`);
    assert.match(row.ruling, /^(Fixed|Accepted|Closed)\b/, `${id} has no decided ruling`);
    assert.ok(row.reason.length > 0 && !/undecided|\bTBD\b/i.test(row.reason), `${id} has no reason`);
    assert.equal(`P${beads.get(id).priority}`, row.rating, `${id} is rated differently in the tracker`);
    const closed = beads.get(id).status === 'closed';
    assert.equal(closed, !row.ruling.startsWith('Accepted'), `${id}: ${row.ruling} does not match its tracker status`);
  }
  const unruled = [...beads.values()].filter(bead => bead.status !== 'closed' && bead.priority <= 1 && !rows.has(bead.id));
  assert.deepEqual(unruled.map(bead => bead.id), [], 'every open P0 and P1 item has a ruling in the release notes');
  pass(`release notes: ${rows.size} rulings, every open P0 and P1 item ruled`);

  const readme = await readFile(join(root, 'README.md'), 'utf8');
  assert.ok(readme.split('\n').length <= 300, 'README.md stays under 300 lines');
  for (const link of ['QUICKSTART.md', 'docs/install.md', 'docs/upgrade.md', 'SECURITY.md', 'docs/release-notes-1.1.md']) {
    assert.ok(readme.includes(link), `README.md links ${link}`);
  }
  assert.match(await readFile(join(root, 'CHANGELOG.md'), 'utf8'), new RegExp(`^## ${version.replaceAll('.', '\\.')}(?: |$)`, 'm'),
    `CHANGELOG.md has a section for ${version}`);
  assert.match(await readFile(join(root, 'SECURITY.md'), 'utf8'), /private/i, 'SECURITY.md says how to report privately');
  const journal = (await readFile(join(root, 'src/store/journal.rs'), 'utf8')).match(/JOURNAL_VERSION: u64 = (\d+);/)[1];
  assert.ok((await readFile(join(root, 'docs/upgrade.md'), 'utf8')).includes(`journal format ${journal} written`),
    `docs/upgrade.md names journal format ${journal}`);
  pass(`README.md, QUICKSTART.md, CHANGELOG.md ${version}, SECURITY.md and docs/upgrade.md (journal format ${journal})`);

  const index = await readFile(join(root, 'dist/served/index.html'), 'utf8');
  assert.ok(index.includes('id="m14-rent-preview">Preview<'), 'renting a server is labelled Preview in the served page');
  assert.ok(index.includes('id="m14-withheld"'), 'the served page carries the whole-page check notice');
  pass('served page: renting labelled Preview, whole-page check notice present');
}

// Cargo.lock against the pinned RustSec snapshot, offline. M14_ADVISORY_DB names an unpacked
// snapshot; without it the pinned commit is fetched read-only into a temporary folder.
async function advisories() {
  const [commit] = (await readFile(join(root, 'scripts/advisory-db.pin'), 'utf8')).trim().split(/\s+/);
  let db = process.env.M14_ADVISORY_DB;
  let fetched;
  if (!db) {
    await mkdir(join(root, 'dist'), {recursive: true});
    fetched = db = await mkdtemp(join(root, 'dist/advisory-db-'));
    run('git', ['init', '--quiet', db]);
    run('git', ['-C', db, 'fetch', '--quiet', '--depth', '1', 'https://github.com/rustsec/advisory-db', commit], {timeout: 300000});
    run('git', ['-C', db, 'checkout', '--quiet', '--detach', commit]);
  }
  try {
    run('python3', ['-B', 'scripts/check-advisories.py', '--db', db]);
  } finally {
    if (fetched) await rm(fetched, {recursive: true, force: true});
  }
  pass(`Cargo.lock: no unaccepted advisory in the RustSec snapshot ${commit.slice(0, 12)}`);
}

// The sections, in order. Each is [name, function, runs in --quick].
const keptSections = [
  ['kept files on Debian', () => keptInstall('debian')],
  ['kept files on Ubuntu', () => keptInstall('ubuntu')],
  ['kept files on Arch', () => keptInstall('arch')],
  ['Docker Compose from the kept files', keptCompose],
  ['Arch package from the kept files', keptArchPackage],
].map(([name, section]) => [name, section, false]);
const sections = mode === '--kept-files' ? keptSections : [
  ['artifacts', artifacts, true],
  ['static relay', staticRelaySection, true],
  ['host templates', templates, true],
  ['install on Debian', () => installOn('debian'), true],
  ['install on Ubuntu', () => installOn('ubuntu'), true],
  ['install on Arch', () => installOn('arch'), true],
  ['docker compose', compose, true],
  ['source archive', sourceArchive, false],
  ['Arch PKGBUILD', pkgbuild, false],
  ['release documents', releaseDocs, true],
  ['advisories', advisories, false],
];

const started = performance.now();
const only = process.env.M14_SECTIONS?.split(',');
for (const [name, section, inQuick] of sections) {
  if ((quick && !inQuick) || (only && !only.includes(name))) continue;
  console.log(`== ${name}`);
  await section();
}
console.log(`check-m14-release ${mode === 'full' ? '' : mode + ' '}passed in ${Math.round((performance.now() - started) / 1000)} s`);
