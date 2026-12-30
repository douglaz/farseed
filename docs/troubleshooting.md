# Troubleshooting

Generated from `www/ui/diagnostics.js` by `node scripts/troubleshooting.mjs`; do not edit by hand.
Each row is what Farseed shows when something fails: what happened, the likely cause and one next step.
The same causes come from the page and from the server check. Copy its command under **Check the server**.

## Farseed could not reach your relay.

The relay is not running, its address is wrong, its certificate is invalid or expired, or this phone is offline.

**Next step:** Open the relay check. Open the relay check, the relay’s /healthz page, in this browser. A short answer such as "ok" means the relay works; a certificate warning means its certificate needs renewing.

Details: The relay WebSocket did not open or closed before its verdict. Browsers do not say why, so the relay check shows it.

Shown for: refusals `failed: relay websocket, relay events, relay verdict, challenge or AUTH`, trial `relay_unreachable`, diag `tls unreachable`.

Lab fault: relay unreachable.

## Your relay’s certificate is not valid.

The relay’s TLS certificate expired, does not name the relay’s address, or was not issued by a trusted authority.

**Next step:** Copy the certificate check.

```sh
echo | openssl s_client -connect relay.example.org:443 -servername relay.example.org 2>/dev/null | openssl x509 -noout -dates -subject
```

Details: Outbound TLS from the server to the relay failed certificate verification (curl exit 35, 51, 58, 59, 60, 77, 83, 90 or 91).

Shown for: diag `tls cert`.

Lab fault: certificate invalid or expired.

## A clock is wrong.

The relay refuses a sign-in whose time is more than two minutes off its own. The server’s or this phone’s clock is off, or the relay address differs from the one the relay announces.

**Next step:** Copy the time-sync command. Run it on the server. On the phone, set date and time to automatic.

```sh
sudo timedatectl set-ntp true
```

Details: Relay refusal "auth": the AUTH event failed its time window (auth_skew_secs, 120 by default) or named another relay URL.

Shown for: relay `auth`, diag `clock offset over 60 s`.

Lab fault: clock skew.

## Your relay does not know this phone yet.

The relay’s configuration has no entry for this phone’s relay key.

**Next step:** Copy the relay entry. Add the entry to the relay’s configuration and restart the relay.

```toml
[[client]]
pubkey = "<this phone’s relay key>"
destinations = ["host:22"]
```

Details: Relay refusal "pass": the AUTH key is not a [[client]] pubkey in the relay configuration.

Shown for: relay `pass`.

Lab fault: device key not enrolled at the relay.

## Your relay cannot pass this phone through to this server.

A server at home has no farseed-relay agent connected to the relay, or the relay’s configuration does not list this server for this phone.

**Next step:** Copy the relay entry. For a server at home, start its farseed-relay agent with the same --target first: the server check says whether it runs. Otherwise add the server to this phone’s entry and restart the relay.

```toml
[[client]]
pubkey = "<this phone’s relay key>"
destinations = ["host:22"]
```

Details: Relay refusal "destination": the AUTH destination is not in the client entry, or a reverse route has no registered connector.

Shown for: relay `destination`.

Lab fault: destination not allowed.

## This relay does not connect to this server’s address.

The address, its port or IPv6 is outside what this relay covers, or the relay could not check the address. This does not say whether the server answers.

**Next step:** Try again. Check the server’s public address and SSH port. A relay can cover less than every port: the project relay reaches only port 22 over IPv4. For another port, for IPv6 or for the relay’s own host, use a relay that covers it.

Details: Relay refusal "address": the relay refused before dialing. A port or IPv6 it does not cover, a private address, the relay’s own address, a failed name lookup or an outdated address list can cause it.

Shown for: relay `address`.

## Your server is not answering through the relay.

The server is off, its SSH service is stopped, or, for a server at home, its farseed-relay agent is not running.

**Next step:** Copy the start command. Run it on the server, then try again. A server without the agent needs only the first part.

```sh
sudo systemctl start ssh && sudo systemctl restart farseed-relay-agent
```

Details: Relay refusal "dial" (close 1011): the relay could not open TCP to the server or its connector. The check command reports "SSH service" or "farseed-relay agent" as failed.

Shown for: relay `dial`, close `1011`, diag `sshd stopped`, diag `connector stopped`.

Lab fault: connector offline or SSH service down.

## Your relay is limiting new connections for a moment.

Several connections started in a short time, so the relay asked this phone to wait. A relay that has just restarted can need 15 minutes.

**Next step:** Try again. Wait ten seconds, then try again.

Details: Relay refusal "pace": too many AUTH attempts for this destination in the relay’s pacing window. Farseed already retried three times.

Shown for: relay `pace`.

Lab fault: paced.

## Your relay closed the connection unexpectedly.

The relay and this page disagree about the connection protocol, often because the relay is older or newer than the page.

**Next step:** Copy the version check. Run it on the relay host and update farseed-relay to the version of this page.

```sh
farseed-relay --version
```

Details: WebSocket close 1002 (protocol error) or 1008 (policy) without a known refusal reason.

Shown for: relay `other`, close `1002`, close `1008`.

## This is not the server you paired.

The server answered with a different identity. If you reinstalled it, it has new keys; otherwise its address now leads to another machine.

**Next step:** Pair again. Run the pairing command on the server’s own console and compare the fingerprints. Nothing trusts a new identity without that.

Details: Host key mismatch: the host key presented in the SSH key exchange is not one pinned for this server. Nothing was sent.

Shown for: refusals `host-key`, trial `host_key`, health `host_key`.

Lab fault: host key changed.

## The new server did not prove its identity.

A rented server must show the identity prepared for it soon after it starts. This one did not, so Farseed did not sign in and sent it nothing. Delete this server and order another.

**Next step:** Copy details. Delete the server where it was ordered, then order another. Keep the details for help.

Details: Refusal "host-introduction-expired" (the time for the first connection passed) or "host-certificate-refused" (the certificate presented is not the one authorized for this server).

Shown for: refusals `host-introduction-expired`, refusals `host-certificate-refused`.

## Your server restarted into its new system.

It answered with the identity its reinstall was expected to give it, so this connection to the old system ended.

**Next step:** Resume. Resume connects to the new system.

Details: Refusal "reset-landed": the host key presented is the one the reset was expected to produce. That is recorded.

Shown for: refusals `reset-landed`.

## Your server did not accept this phone’s key.

The pairing command was not run for this login, or the login’s .ssh folder can be changed by others, so SSH ignores it.

**Next step:** Copy the command again. Run the pairing command again as the same login.

Details: SSH public-key authentication refused. The check command reports "authorized_keys" as failed.

Shown for: refusals `failed: authentication refused`, trial `key_refused`, diag `keys missing`, diag `keys mode`.

Lab fault: key not authorized.

## This phone has no key for this server yet.

The key for this server was not made on this phone, or the vault was opened somewhere else.

**Next step:** Copy the command again.

Details: No pin or no SSH client key or relay key: refused before any sign-in to the server.

Shown for: refusals `no-pin`, refusals `no-credentials`, trial `keys`.

## Administrator access on your server needs a password.

Farseed installs as administrator without typing passwords, so it needs passwordless sudo for this login.

**Next step:** Copy the sudo command. Run it on the server, then try again. Without it, Farseed can only read the server.

```sh
echo 'LOGIN ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/farseed
```

Details: "sudo -n true" failed: sudo asks for a password, or the login is not in sudoers.

Shown for: trial `sudo`, diag `sudo false`.

Lab fault: sudo asks for a password.

## The connection stopped answering.

The network dropped or the server froze. Nothing is run twice: an unfinished step is checked first.

**Next step:** Try again.

Details: Nothing arrived for 45 seconds, so the page closed the link (the browser-timer keepalive).

Shown for: refusals `failed: connection stalled`, trial `stalled`.

Lab fault: connection stalled.

## A service stopped after it was installed.

It crashed or failed to start. Its log usually says why.

**Next step:** View log. Read the log, then use Diagnose & fix problem on the server’s page.

Details: A bundle unit that this phone saw running is not active in the latest health reading.

Shown for: health `a service is not running`.

Lab fault: service failed after install.

## Your server runs a system the Standard AI Bundle does not install on.

The bundle installs on Debian, Ubuntu and Arch Linux with systemd. Other systems can be connected and checked, not set up.

**Next step:** Copy the system check. Use a Debian, Ubuntu or Arch Linux server with systemd for the bundle.

```sh
cat /etc/os-release; ls -d /run/systemd/system
```

Details: os-release ID or ID_LIKE is not debian, ubuntu or arch, or /run/systemd/system is missing.

Shown for: diag `os unsupported`, diag `init other`.

Lab fault: unsupported distribution.

## Your server’s disk is almost full.

Installs, logs and restore points need free space; at 90% full Farseed stops changing the server.

**Next step:** Copy the disk check. Find the largest folders and free some space.

```sh
df -h /; sudo du -xh --max-depth=2 / 2>/dev/null | sort -h | tail -n 15
```

Details: Disk use is 90% or more in the health reading or the check command.

Shown for: health `disk 90% full`, diag `disk_used 90 or more`.

Lab fault: disk full.

## Your server’s disk is full.

Farseed writes a record of each command on the server before the command runs. There was no space left for it, so the step could not start.

**Next step:** Copy the disk check. Free some space on the server by hand, then tap Resume: it checks the step again without running anything twice.

```sh
df -h /; sudo du -xh --max-depth=2 / 2>/dev/null | sort -h | tail -n 15
```

Details: The server answered No space left on device when the page started a step.

Shown for: reason `No space left on device`, refusals `unresolved: No space left on device`.

## Your server has no Ed25519 identity.

Its SSH service has no Ed25519 host key, which Farseed uses to recognise it.

**Next step:** Copy the key command.

```sh
sudo ssh-keygen -A && sudo systemctl restart ssh
```

Details: /etc/ssh/ssh_host_ed25519_key.pub is missing or unreadable.

Shown for: diag `host_key false`.

## The connection to your server dropped.

The network, the relay or the server ended the connection before the step finished. Nothing is run twice.

**Next step:** Try again.

Details: The SSH transport or channel ended early.

Shown for: refusals `failed`, refusals `failed: connection_lost`, trial `connection`, health `connection`.

## Some of the server details are not valid.

The host must be a DNS name or IPv4 address, the login a plain user name and the relay address must start with wss:// and end in /.

**Next step:** Change the details. Go back to Connect your server, paste the pairing code again or correct the details by hand.

Details: The worker refused the server details before connecting: invalid relay URL, target host, port or user.

Shown for: trial `invalid server details`.

## Your server answered, but its health could not be read.

A tool the reading uses is missing on the server, or its answer was not in the expected form.

**Next step:** Check now.

Details: The fixed health read returned a failing status or output the page does not understand.

Shown for: trial `reading`, health `reading`.

## This work session no longer covers this server.

The session ended, or the server was saved after it started.

**Next step:** Open the server. Start the work again from the server’s page.

Details: Refusal "unbound", "no-entry" or "provenance": the machine is not bound to the session or has no approved entry.

Shown for: refusals `unbound`, refusals `no-entry`, refusals `provenance`.

## This step needs your approval first.

It can change or erase something, or it waits on an earlier step, so Farseed asks before it is sent.

**Next step:** Review the step.

Details: Refusal "signature-lowering", "disposition", "barrier" or a held answer: the step was stopped before sending.

Shown for: refusals `signature-lowering`, refusals `disposition`, refusals `barrier`, refusals `held`.

## The command was too long to send.

The AI proposed a command longer than a server accepts in one go.

**Next step:** Resume. Resume asks the AI for a shorter command.

Details: Refusal "launch-too-long".

Shown for: refusals `launch-too-long`.

## The result of an earlier command is not known yet.

The connection ended while it ran. Farseed checks the server for its record before anything else; it never runs it twice.

**Next step:** Resume.

Details: Refusal "unresolved" or a historical record: the pending call is collected before any new command.

Shown for: refusals `unresolved`, refusals `historical`.

## This phone could not record the step safely.

The browser’s storage refused a write, or the vault was locked meanwhile. Nothing was sent.

**Next step:** Reload page.

Details: Refusal "journal": the append was refused, so no exec was sent.

Shown for: refusals `journal`.

## Farseed stopped this step.

Something happened that has no plain explanation yet.

**Next step:** Copy details. Keep the details for help.

Details: Any reason not listed above. Its text is kept for Copy details and never shown as the message.

