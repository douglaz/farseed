import {once} from 'node:events';

export const synthetic = 'SYNTHETIC: provider, invoice, payment, model and identities';
const localLinkPath = '/fixture-local-link.js';

export function banner(html, extra = '') {
  return html.replace(/<body[^>]*>/, body => `${body}<script src="${localLinkPath}"></script><p role="note"><strong>${synthetic}</strong></p>${extra}`);
}

export function serveLocalLink(req, res) {
  if (req.method !== 'GET' || req.url !== localLinkPath) return false;
  // Chromium calls a loopback-only network offline even when the fixture can
  // reach its local services. Report the link to the fixture page only.
  res.writeHead(200, {'Content-Type': 'text/javascript'}).end(
    "if (!navigator.onLine) Object.defineProperty(navigator, 'onLine', {get: () => true});",
  );
  return true;
}

export function localBrowserFlags(pagePort) {
  return [
    '--remote-debugging-address=127.0.0.1',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    // Loopback is exempt from proxying. The fixture page cannot forward proxy requests.
    `--proxy-server=http://127.0.0.1:${pagePort}`,
    '--disable-quic', '--disable-features=MediaRouter',
  ];
}

export function localBrowserDirectory(directory) {
  return {
    cwd: directory,
    // Chromium uses TMPDIR in its Unix socket name, which has a short limit.
    // Use an absolute alias to keep the sockets in the same private directory.
    env: {...process.env, TMPDIR: '/proc/self/cwd'},
  };
}

export function fixtureAddresses(info, page, provider) {
  return {
    page,
    ...(provider ? {provider} : {}),
    relay: info.relay,
    inferenceService: info.inference,
    ...(info.machine ? {machineSsh: `tcp://${info.machine}`} : {ssh: `tcp://127.0.0.1:${info.port}`}),
  };
}

export async function closeBrowser(browser, request) {
  if (browser.exitCode != null || browser.signalCode != null) {
    throw Error('fixture browser exited before requested shutdown');
  }
  const exited = once(browser, 'exit');
  await Promise.race([request(), exited]);
  await exited;
}

export async function stopFixture(fixture) {
  if (fixture.exitCode === null && fixture.signalCode === null) {
    const exited = once(fixture, 'exit');
    // If the process has already closed stdin, its exit still decides the outcome.
    fixture.stdin.once('error', () => {});
    fixture.stdin.end('{"stop":true}\n');
    await exited;
  }
}

export function requireFixtureExit(fixture) {
  if (fixture.exitCode !== 0) {
    throw Error(`fixture shutdown failed (${fixture.signalCode ?? fixture.exitCode})`);
  }
}
