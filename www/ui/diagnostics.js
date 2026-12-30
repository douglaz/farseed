// What went wrong, in plain words: for every way a connection, a server check or a stopped step
// can fail, what happened, the likely cause and one next step that is a button or a command to
// copy. docs/troubleshooting.md is generated from this table (scripts/troubleshooting.mjs).
// Technical terms stay in `details`, which the page shows only inside a closed fold.

// `next`: a button (`action` is the page's own word for what it does) or a command to copy
// (`command` takes the server's details: {user, server, relayKey}).
const login = user => typeof user === 'string' && /^(?:[a-z0-9][a-z0-9_-]{0,63}|_[a-z0-9_-]{0,31})$/i.test(user) ? user : 'LOGIN';
const endpoint = value => typeof value === 'string' && /^[a-z0-9][a-z0-9.-]*(?::[1-9][0-9]{0,4})?$/i.test(value);
const relayConfig = ({relayKey, server}) => {
  const key = typeof relayKey === 'string' && /^[0-9a-f]{64}$/.test(relayKey) ? relayKey : '<this phone’s relay key>';
  return `[[client]]\npubkey = "${key}"\ndestinations = ["${endpoint(server) ? server : 'host:22'}"]`;
};
const certificateCheck = ({relayHost}) => {
  const [host, port = '443'] = (endpoint(relayHost) ? relayHost : 'relay.example.org').split(':');
  return `echo | openssl s_client -connect ${host}:${port} -servername ${host} 2>/dev/null | openssl x509 -noout -dates -subject`;
};

// Lists free space and the largest folders, read-only.
export const diskCheck = 'df -h /; sudo du -xh --max-depth=2 / 2>/dev/null | sort -h | tail -n 15';

export const table = [
  {
    id: 'relay-unreachable',
    title: 'Farseed could not reach your relay.',
    cause: 'The relay is not running, its address is wrong, its certificate is invalid or expired, or this phone is offline.',
    next: {label: 'Open the relay check', action: 'relay-check',
      doc: 'Open the relay check, the relay’s /healthz page, in this browser. A short answer such as "ok" means the relay works; a certificate warning means its certificate needs renewing.'},
    details: 'The relay WebSocket did not open or closed before its verdict. Browsers do not say why, so the relay check shows it.',
    sources: {refusals: ['failed: relay websocket, relay events, relay verdict, challenge or AUTH'], trial: ['relay_unreachable'], diag: ['tls unreachable']},
    faults: ['relay unreachable'],
  },
  {
    id: 'relay-certificate',
    title: 'Your relay’s certificate is not valid.',
    cause: 'The relay’s TLS certificate expired, does not name the relay’s address, or was not issued by a trusted authority.',
    next: {label: 'Copy the certificate check', command: certificateCheck},
    details: 'Outbound TLS from the server to the relay failed certificate verification (curl exit 35, 51, 58, 59, 60, 77, 83, 90 or 91).',
    sources: {diag: ['tls cert']},
    faults: ['certificate invalid or expired'],
  },
  {
    id: 'clock',
    title: 'A clock is wrong.',
    cause: 'The relay refuses a sign-in whose time is more than two minutes off its own. The server’s or this phone’s clock is off, or the relay address differs from the one the relay announces.',
    next: {label: 'Copy the time-sync command', command: () => 'sudo timedatectl set-ntp true',
      doc: 'Run it on the server. On the phone, set date and time to automatic.'},
    details: 'Relay refusal "auth": the AUTH event failed its time window (auth_skew_secs, 120 by default) or named another relay URL.',
    sources: {relay: ['auth'], diag: ['clock offset over 60 s']},
    faults: ['clock skew'],
  },
  {
    id: 'relay-key',
    title: 'Your relay does not know this phone yet.',
    cause: 'The relay’s configuration has no entry for this phone’s relay key.',
    next: {label: 'Copy the relay entry', command: relayConfig,
      doc: 'Add the entry to the relay’s configuration and restart the relay.'},
    details: 'Relay refusal "pass": the AUTH key is not a [[client]] pubkey in the relay configuration.',
    sources: {relay: ['pass']},
    faults: ['device key not enrolled at the relay'],
  },
  {
    id: 'relay-destination',
    title: 'Your relay cannot pass this phone through to this server.',
    cause: 'A server at home has no farseed-relay agent connected to the relay, or the relay’s configuration does not list this server for this phone.',
    next: {label: 'Copy the relay entry', command: relayConfig,
      doc: 'For a server at home, start its farseed-relay agent with the same --target first: the server check says whether it runs. Otherwise add the server to this phone’s entry and restart the relay.'},
    details: 'Relay refusal "destination": the AUTH destination is not in the client entry, or a reverse route has no registered connector.',
    sources: {relay: ['destination']},
    faults: ['destination not allowed'],
  },
  {
    id: 'relay-address',
    title: 'This relay does not connect to this server’s address.',
    cause: 'The address, its port or IPv6 is outside what this relay covers, or the relay could not check the address. This does not say whether the server answers.',
    next: {label: 'Try again', action: 'retry', doc: 'Check the server’s public address and SSH port. A relay can cover less than every port: the project relay reaches only port 22 over IPv4. For another port, for IPv6 or for the relay’s own host, use a relay that covers it.'},
    details: 'Relay refusal "address": the relay refused before dialing. A port or IPv6 it does not cover, a private address, the relay’s own address, a failed name lookup or an outdated address list can cause it.',
    sources: {relay: ['address']},
    faults: [],
  },
  {
    id: 'server-offline',
    title: 'Your server is not answering through the relay.',
    cause: 'The server is off, its SSH service is stopped, or, for a server at home, its farseed-relay agent is not running.',
    next: {label: 'Copy the start command', command: () => 'sudo systemctl start ssh && sudo systemctl restart farseed-relay-agent',
      doc: 'Run it on the server, then try again. A server without the agent needs only the first part.'},
    details: 'Relay refusal "dial" (close 1011): the relay could not open TCP to the server or its connector. The check command reports "SSH service" or "farseed-relay agent" as failed.',
    sources: {relay: ['dial'], close: [1011], diag: ['sshd stopped', 'connector stopped']},
    faults: ['connector offline or SSH service down'],
  },
  {
    id: 'paced',
    title: 'Your relay is limiting new connections for a moment.',
    cause: 'Several connections started in a short time, so the relay asked this phone to wait. A relay that has just restarted can need 15 minutes.',
    next: {label: 'Try again', action: 'retry', doc: 'Wait ten seconds, then try again.'},
    details: 'Relay refusal "pace": too many AUTH attempts for this destination in the relay’s pacing window. Farseed already retried three times.',
    sources: {relay: ['pace']},
    faults: ['paced'],
  },
  {
    id: 'relay-protocol',
    title: 'Your relay closed the connection unexpectedly.',
    cause: 'The relay and this page disagree about the connection protocol, often because the relay is older or newer than the page.',
    next: {label: 'Copy the version check', command: () => 'farseed-relay --version', doc: 'Run it on the relay host and update farseed-relay to the version of this page.'},
    details: 'WebSocket close 1002 (protocol error) or 1008 (policy) without a known refusal reason.',
    sources: {relay: ['other'], close: [1002, 1008]},
    faults: [],
  },
  {
    id: 'host-key',
    title: 'This is not the server you paired.',
    cause: 'The server answered with a different identity. If you reinstalled it, it has new keys; otherwise its address now leads to another machine.',
    next: {label: 'Pair again', action: 'repair', doc: 'Run the pairing command on the server’s own console and compare the fingerprints. Nothing trusts a new identity without that.'},
    details: 'Host key mismatch: the host key presented in the SSH key exchange is not one pinned for this server. Nothing was sent.',
    sources: {refusals: ['host-key'], trial: ['host_key'], health: ['host_key']},
    faults: ['host key changed'],
  },
  {
    id: 'new-server-identity',
    title: 'The new server did not prove its identity.',
    cause: 'A rented server must show the identity prepared for it soon after it starts. This one did not, so Farseed did not sign in and sent it nothing. Delete this server and order another.',
    next: {label: 'Copy details', action: 'copy-details', doc: 'Delete the server where it was ordered, then order another. Keep the details for help.'},
    details: 'Refusal "host-introduction-expired" (the time for the first connection passed) or "host-certificate-refused" (the certificate presented is not the one authorized for this server).',
    sources: {refusals: ['host-introduction-expired', 'host-certificate-refused']},
    faults: [],
  },
  {
    id: 'server-restarted',
    title: 'Your server restarted into its new system.',
    cause: 'It answered with the identity its reinstall was expected to give it, so this connection to the old system ended.',
    next: {label: 'Resume', action: 'resume', doc: 'Resume connects to the new system.'},
    details: 'Refusal "reset-landed": the host key presented is the one the reset was expected to produce. That is recorded.',
    sources: {refusals: ['reset-landed']},
    faults: [],
  },
  {
    id: 'key-refused',
    title: 'Your server did not accept this phone’s key.',
    cause: 'The pairing command was not run for this login, or the login’s .ssh folder can be changed by others, so SSH ignores it.',
    next: {label: 'Copy the command again', action: 'copy-pair-command', doc: 'Run the pairing command again as the same login.'},
    details: 'SSH public-key authentication refused. The check command reports "authorized_keys" as failed.',
    sources: {refusals: ['failed: authentication refused'], trial: ['key_refused'], diag: ['keys missing', 'keys mode']},
    faults: ['key not authorized'],
  },
  {
    id: 'keys-missing',
    title: 'This phone has no key for this server yet.',
    cause: 'The key for this server was not made on this phone, or the vault was opened somewhere else.',
    next: {label: 'Copy the command again', action: 'copy-pair-command'},
    details: 'No pin or no SSH client key or relay key: refused before any sign-in to the server.',
    sources: {refusals: ['no-pin', 'no-credentials'], trial: ['keys']},
    faults: [],
  },
  {
    id: 'sudo-password',
    title: 'Administrator access on your server needs a password.',
    cause: 'Farseed installs as administrator without typing passwords, so it needs passwordless sudo for this login.',
    next: {label: 'Copy the sudo command', command: ({user}) => `echo '${login(user)} ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/farseed`,
      doc: 'Run it on the server, then try again. Without it, Farseed can only read the server.'},
    details: '"sudo -n true" failed: sudo asks for a password, or the login is not in sudoers.',
    sources: {trial: ['sudo'], diag: ['sudo false']},
    faults: ['sudo asks for a password'],
  },
  {
    id: 'stalled',
    title: 'The connection stopped answering.',
    cause: 'The network dropped or the server froze. Nothing is run twice: an unfinished step is checked first.',
    next: {label: 'Try again', action: 'retry'},
    details: 'Nothing arrived for 45 seconds, so the page closed the link (the browser-timer keepalive).',
    sources: {refusals: ['failed: connection stalled'], trial: ['stalled']},
    faults: ['connection stalled'],
  },
  {
    id: 'service-failed',
    title: 'A service stopped after it was installed.',
    cause: 'It crashed or failed to start. Its log usually says why.',
    next: {label: 'View log', action: 'view-log', doc: 'Read the log, then use Diagnose & fix problem on the server’s page.'},
    details: 'A bundle unit that this phone saw running is not active in the latest health reading.',
    sources: {health: ['a service is not running']},
    faults: ['service failed after install'],
  },
  {
    id: 'unsupported-system',
    title: 'Your server runs a system the Standard AI Bundle does not install on.',
    cause: 'The bundle installs on Debian, Ubuntu and Arch Linux with systemd. Other systems can be connected and checked, not set up.',
    next: {label: 'Copy the system check', command: () => 'cat /etc/os-release; ls -d /run/systemd/system',
      doc: 'Use a Debian, Ubuntu or Arch Linux server with systemd for the bundle.'},
    details: 'os-release ID or ID_LIKE is not debian, ubuntu or arch, or /run/systemd/system is missing.',
    sources: {diag: ['os unsupported', 'init other']},
    faults: ['unsupported distribution'],
  },
  {
    id: 'disk-full',
    title: 'Your server’s disk is almost full.',
    cause: 'Installs, logs and restore points need free space; at 90% full Farseed stops changing the server.',
    next: {label: 'Copy the disk check', command: () => diskCheck,
      doc: 'Find the largest folders and free some space.'},
    details: 'Disk use is 90% or more in the health reading or the check command.',
    sources: {health: ['disk 90% full'], diag: ['disk_used 90 or more']},
    faults: ['disk full'],
  },
  {
    id: 'disk-out',
    title: 'Your server’s disk is full.',
    cause: 'Farseed writes a record of each command on the server before the command runs. There was no space left for it, so the step could not start.',
    next: {label: 'Copy the disk check', command: () => diskCheck,
      doc: 'Free some space on the server by hand, then tap Resume: it checks the step again without running anything twice.'},
    details: 'The server answered No space left on device when the page started a step.',
    sources: {reason: ['No space left on device'], refusals: ['unresolved: No space left on device']},
    faults: [],
  },
  {
    id: 'host-key-missing',
    title: 'Your server has no Ed25519 identity.',
    cause: 'Its SSH service has no Ed25519 host key, which Farseed uses to recognise it.',
    next: {label: 'Copy the key command', command: () => 'sudo ssh-keygen -A && sudo systemctl restart ssh'},
    details: '/etc/ssh/ssh_host_ed25519_key.pub is missing or unreadable.',
    sources: {diag: ['host_key false']},
    faults: [],
  },
  {
    id: 'connection',
    title: 'The connection to your server dropped.',
    cause: 'The network, the relay or the server ended the connection before the step finished. Nothing is run twice.',
    next: {label: 'Try again', action: 'retry'},
    details: 'The SSH transport or channel ended early.',
    sources: {refusals: ['failed', 'failed: connection_lost'], trial: ['connection'], health: ['connection']},
    faults: [],
  },
  {
    id: 'details-invalid',
    title: 'Some of the server details are not valid.',
    cause: 'The host must be a DNS name or IPv4 address, the login a plain user name and the relay address must start with wss:// and end in /.',
    next: {label: 'Change the details', action: 'edit-details', doc: 'Go back to Connect your server, paste the pairing code again or correct the details by hand.'},
    details: 'The worker refused the server details before connecting: invalid relay URL, target host, port or user.',
    sources: {trial: ['invalid server details']},
    faults: [],
  },
  {
    id: 'reading',
    title: 'Your server answered, but its health could not be read.',
    cause: 'A tool the reading uses is missing on the server, or its answer was not in the expected form.',
    next: {label: 'Check now', action: 'retry'},
    details: 'The fixed health read returned a failing status or output the page does not understand.',
    sources: {trial: ['reading'], health: ['reading']},
    faults: [],
  },
  {
    id: 'session-ended',
    title: 'This work session no longer covers this server.',
    cause: 'The session ended, or the server was saved after it started.',
    next: {label: 'Open the server', action: 'open-server', doc: 'Start the work again from the server’s page.'},
    details: 'Refusal "unbound", "no-entry" or "provenance": the machine is not bound to the session or has no approved entry.',
    sources: {refusals: ['unbound', 'no-entry', 'provenance']},
    faults: [],
  },
  {
    id: 'needs-approval',
    title: 'This step needs your approval first.',
    cause: 'It can change or erase something, or it waits on an earlier step, so Farseed asks before it is sent.',
    next: {label: 'Review the step', action: 'resume'},
    details: 'Refusal "signature-lowering", "disposition", "barrier" or a held answer: the step was stopped before sending.',
    sources: {refusals: ['signature-lowering', 'disposition', 'barrier', 'held']},
    faults: [],
  },
  {
    id: 'too-long',
    title: 'The command was too long to send.',
    cause: 'The AI proposed a command longer than a server accepts in one go.',
    next: {label: 'Resume', action: 'resume', doc: 'Resume asks the AI for a shorter command.'},
    details: 'Refusal "launch-too-long".',
    sources: {refusals: ['launch-too-long']},
    faults: [],
  },
  {
    id: 'outcome-unknown',
    title: 'The result of an earlier command is not known yet.',
    cause: 'The connection ended while it ran. Farseed checks the server for its record before anything else; it never runs it twice.',
    next: {label: 'Resume', action: 'resume'},
    details: 'Refusal "unresolved" or a historical record: the pending call is collected before any new command.',
    sources: {refusals: ['unresolved', 'historical']},
    faults: [],
  },
  {
    id: 'vault-busy',
    title: 'This phone could not record the step safely.',
    cause: 'The browser’s storage refused a write, or the vault was locked meanwhile. Nothing was sent.',
    next: {label: 'Reload page', action: 'reload'},
    details: 'Refusal "journal": the append was refused, so no exec was sent.',
    sources: {refusals: ['journal']},
    faults: [],
  },
  {
    id: 'unknown',
    title: 'Farseed stopped this step.',
    cause: 'Something happened that has no plain explanation yet.',
    next: {label: 'Copy details', action: 'copy-details', doc: 'Keep the details for help.'},
    details: 'Any reason not listed above. Its text is kept for Copy details and never shown as the message.',
    sources: {},
    faults: [],
  },
];

// Every `harness::Refusal` variant (src/harness/run.rs) and the entry it shows. The drift check
// compares these names with the enum, so a new variant cannot reach the screen unexplained.
export const refusalVariants = {
  SignatureLowering: 'needs-approval', NoPin: 'keys-missing', NoEntry: 'session-ended', Unbound: 'session-ended',
  Provenance: 'session-ended', NoCredentials: 'keys-missing', Relay: 'by relay reason', HostKey: 'host-key',
  HostIntroduction: 'new-server-identity', CertificateRemovalPending: 'by failure', ResetLanded: 'server-restarted',
  Journal: 'vault-busy', Disposition: 'needs-approval', Barrier: 'needs-approval', Held: 'needs-approval',
  LaunchTooLong: 'too-long', Unresolved: 'outcome-unknown', Historical: 'outcome-unknown',
  Failed: 'by failure', Transport: 'by failure',
};
// Every relay refusal word (relay/src/auth.rs) and close code the relay sends.
export const relayReasons = {auth: 'clock', pass: 'relay-key', destination: 'relay-destination', address: 'relay-address', pace: 'paced', dial: 'server-offline'};
export const closeCodes = {1002: 'relay-protocol', 1008: 'by relay reason, else relay-protocol', 1011: 'server-offline'};

const entryById = Object.fromEntries(table.map(entry => [entry.id, entry]));
const relayEntry = relayReasons;
const trialEntry = {
  host_key: 'host-key', keys: 'keys-missing', key_refused: 'key-refused', stalled: 'stalled',
  relay_unreachable: 'relay-unreachable', connection: 'connection', sudo: 'sudo-password', reading: 'reading',
  details: 'details-invalid',
};
const refusalEntry = {
  'host-key': 'host-key', 'host-introduction-expired': 'new-server-identity', 'host-certificate-refused': 'new-server-identity', 'reset-landed': 'server-restarted', 'no-pin': 'keys-missing', 'no-credentials': 'keys-missing', unbound: 'session-ended',
  'no-entry': 'session-ended', provenance: 'session-ended', 'signature-lowering': 'needs-approval',
  disposition: 'needs-approval', barrier: 'needs-approval', 'launch-too-long': 'too-long', journal: 'vault-busy',
};
const stalled = 'the connection stalled';
// The server's own words for a write that found its disk full, as a failed launch reports them.
const diskOut = why => typeof why === 'string' && why.includes('No space left on device');

function relayRefusal(reason, close) {
  if (Object.hasOwn(relayEntry, reason)) return relayEntry[reason];
  return close === 1011 ? 'server-offline' : 'relay-protocol';
}

// The entry for a failure `why` of the transport or the SSH sign-in, as the harness words it.
function failure(why) {
  if (typeof why !== 'string') return 'connection';
  if (why.includes(stalled)) return 'stalled';
  if (/^(?:transport or authentication failed; check connection configuration: )?(?:relay (?:websocket|events|verdict)|challenge|AUTH): /.test(why)) return 'relay-unreachable';
  if (/authentication refused/.test(why)) return 'key-refused';
  const refused = /relay refused the connection: ([a-z]+)/.exec(why);
  if (refused) return relayRefusal(refused[1]);
  if (why.includes('host-key mismatch')) return 'host-key';
  return 'connection';
}

// The first failing fact of a `farseed-diag-v1:` code, most basic first.
function diagEntry(diag) {
  if (diag.init !== 'systemd' || !['debian', 'ubuntu', 'arch'].some(id => [diag.os, ...String(diag.os_like ?? '').split(' ')].includes(id))) return 'unsupported-system';
  if (diag.sshd === 'stopped' || diag.connector === 'stopped') return 'server-offline';
  if (diag.host_key === false) return 'host-key-missing';
  if (diag.tls === 'cert') return 'relay-certificate';
  if (diag.tls === 'unreachable') return 'relay-unreachable';
  if (Number.isFinite(diag.clock) && Math.abs(diag.clock) > 60) return 'clock';
  if (diag.keys === 'missing' || diag.keys === 'mode') return 'key-refused';
  if (diag.disk_used >= 90) return 'disk-full';
  if (diag.sudo === false) return 'sudo-password';
  return undefined;
}

// What a failure means. `input` is one of {refused} (a harness refusal as the worker reports it),
// {trial} (a connection test's cause), {diag} (a decoded check code), {reason} (a saved pause
// reason) or {health} (a server card's state). `context` fills commands: {user, server, relayKey,
// relayHost}. Returns undefined when nothing failed.
export function diagnose(input, context = {}) {
  let id;
  if (input.trial) {
    id = input.trial.cause === 'relay' ? relayRefusal(input.trial.reason, input.trial.close_code) : trialEntry[input.trial.cause] ?? 'connection';
  } else if (input.refused) {
    const refused = input.refused;
    if (refused.refused === 'relay') id = relayRefusal(refused.reason, refused.close_code);
    else if (refused.refused === 'failed') id = failure(refused.why);
    else if (diskOut(refused.why)) id = 'disk-out';
    else if (refused.unresolved || refused.historical || refused.refused === 'unresolved') id = 'outcome-unknown';
    else id = refusalEntry[refused.refused] ?? (refused.held ? 'needs-approval' : 'unknown');
  } else if (input.diag) {
    id = diagEntry(input.diag);
  } else if (input.health) {
    const view = input.health;
    if (view.kind === 'unreachable') id = {host_key: 'host-key', reading: 'reading'}[view.reason] ?? 'connection';
    else if (view.kind === 'attention') id = view.rows?.some(row => !row.active) ? 'service-failed' : 'disk-full';
  } else if (diskOut(input.reason)) {
    id = 'disk-out';
  } else if (typeof input.reason === 'string') {
    id = failure(input.reason);
    if (id === 'connection' && !/^(?:transport or authentication failed|ssh: |authentication: |Can't reach the machine)/.test(input.reason)) id = 'unknown';
  }
  if (!id) return undefined;
  const entry = entryById[id];
  const command = entry.next.command?.(context);
  return {id, title: entry.title, cause: entry.cause, next: {...entry.next, ...(command !== undefined && {command})}, details: entry.details};
}

// A `farseed-diag-v1:` code as the check command prints it, or undefined when it is not one.
export function parseDiagCode(text) {
  const match = /^farseed-diag-v1:([A-Za-z0-9_-]{8,1400})$/.exec(String(text).trim());
  if (!match) return undefined;
  try {
    const encoded = match[1].replaceAll('-', '+').replaceAll('_', '/');
    const bytes = atob(encoded);
    if (btoa(bytes).replace(/=+$/, '') !== encoded) return undefined;
    const json = new TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(bytes, byte => byte.charCodeAt(0)));
    const diag = JSON.parse(json);
    if (!diag || diag.v !== 1 || Object.keys(diag).length !== 14 ||
        !['running', 'stopped'].includes(diag.sshd) ||
        !Number.isInteger(diag.port) || diag.port < 1 || diag.port > 65535 ||
        typeof diag.host_key !== 'boolean' || typeof diag.sudo !== 'boolean' ||
        !['ok', 'missing', 'mode'].includes(diag.keys) ||
        ![null, 'ok', 'cert', 'unreachable'].includes(diag.tls) ||
        !(diag.clock === null || Number.isSafeInteger(diag.clock)) ||
        ![null, 'running', 'stopped'].includes(diag.connector) ||
        !Number.isInteger(diag.disk_used) || diag.disk_used < 0 || diag.disk_used > 100 ||
        !Number.isSafeInteger(diag.disk_free_mib) || diag.disk_free_mib < 0 ||
        !['systemd', 'other'].includes(diag.init) ||
        typeof diag.os !== 'string' || !/^[a-z0-9._-]{1,32}$/.test(diag.os) ||
        typeof diag.os_like !== 'string' || !/^[a-z0-9 ._-]{0,64}$/.test(diag.os_like)) return undefined;
    return diag;
  } catch { return undefined; }
}

// The text of Copy details: the plain lines, then the technical ones. `extra` is kept as given,
// for help, and is never shown on screen.
export function detailsText(found, extra) {
  return [found.title, found.cause, `Next step: ${found.next.label}${found.next.command ? `\n${found.next.command}` : ''}`,
    `Details: ${found.details}`, ...(extra ? [`Saved reason: ${extra}`] : [])].join('\n');
}

// docs/troubleshooting.md, from the table.
export function troubleshootingMarkdown() {
  const lines = ['# Troubleshooting', '',
    'Generated from `www/ui/diagnostics.js` by `node scripts/troubleshooting.mjs`; do not edit by hand.',
    'Each row is what Farseed shows when something fails: what happened, the likely cause and one next step.',
    'The same causes come from the page and from the server check. Copy its command under **Check the server**.', ''];
  for (const entry of table) {
    lines.push(`## ${entry.title}`, '', entry.cause, '');
    const command = entry.next.command?.({});
    lines.push(`**Next step:** ${entry.next.label}.${entry.next.doc ? ` ${entry.next.doc}` : ''}`, '');
    if (command) lines.push(command.startsWith('[[') ? '```toml' : '```sh', command, '```', '');
    lines.push(`Details: ${entry.details}`, '');
    const sources = Object.entries(entry.sources).flatMap(([kind, values]) => values.map(value => `${kind} \`${value}\``));
    if (sources.length) lines.push(`Shown for: ${sources.join(', ')}.`, '');
    if (entry.faults.length) lines.push(`Lab fault: ${entry.faults.join(', ')}.`, '');
  }
  return lines.join('\n');
}
