# The standard setup

The Standard AI Bundle is set up by fixed steps that Farseed carries, on Ubuntu, Debian and Arch
Linux. No AI takes part unless a step fails and you ask for it, so it needs no AI connection and
no AI credit. Written instructions ("Anything else you'd like set up?") make the whole setup the
AI's work instead.

Hermes and T3 Code are preselected. T3 Code is the app in which you talk to the agents on the server,
from a phone or a computer; every tool can be left out, T3 Code too.

## What it does

| Step | What it does |
| --- | --- |
| Prepare the server | Installs `curl`, `ca-certificates` and `git`, and Node.js 24 when a chosen tool needs it and no Node.js 22.16 or newer is there. On Arch Linux the server's own packages may be brought up to date first. Where no password can sign in, it also turns off OpenSSH's waiting time after failed sign-ins (see below). |
| Install | Runs the tool's official installer, or `npm install`, as the login user, into that user's home. A tool that already answers its version check stays as it is. A login that does not look in `~/.local/bin` gets that folder added to its profile; the earlier profile is copied beside itself first. |
| Settings | OpenClaw only: `gateway.mode`, `gateway.bind` and `gateway.port`. The earlier file is copied beside itself first and put back if OpenClaw refuses the new one. |
| Service file | Writes `hermes.service`, `openclaw.service` and `t3code.service`. An earlier file is copied beside itself first. An enabled service that already does the job stays as it is. |
| Start | Enables and starts the service and waits until it listens, on this server only: Hermes on port 8787, OpenClaw on port 18789, T3 Code on port 3773. A gateway left over on that port is stopped first. Every other gateway and program is left alone, and named when it is in the way. A service that other computers could reach is stopped, and disabled when this step enabled it. |
| Checks | Each tool's own checks. |
| Last look | After all the tools: each service still runs, and alone listens on its port, on this server only. Where Hermes and T3 Code are both there, Hermes is entered once in T3 Code's settings. |

The names, paths, ports and sources are data in `src/poc/standard_setup.rs`, beside the scripts;
the page chooses only which tools. Every step is one recorded job of the ordinary task runner: it
reports its real exit code, has a time limit, and can be run again, changing only what is missing
or wrong. A step longer than five minutes is collected by the next one. It is never started twice, also when
the page loses sight of it: the server refuses a step while an earlier one still runs.

OpenSSH 9.8 and newer refuses an address for a while after failed sign-ins. Through a relay all its
customers have the same address, so one of them could keep you out of your server. The first step
therefore writes `PerSourcePenalties no` to `/etc/ssh/sshd_config.d/10-farseed.conf`, but only when
SSH takes keys alone, or when all accounts are local and none has a password. SSH must accept the
file first, and connections stay open. The step changes nothing when SSH's configuration already has
a value for this option, or includes files from another place. **If you allow sign-in with a
password later, delete the file and reload SSH**; the next setup writes it again only where no
password can sign in. Going back to a restore point leaves the file there, as it leaves the
installed system packages.

You approve once what the setup needs: the services, their ports, the ports already open on the
server, outgoing web and name-lookup connections, and for T3 Code outgoing connections on port 7844. A restore point is saved before the first
step, and rolling back to it works as for every other change.

A restore point copies settings, sign-ins and data. The program files that Hermes and Codex keep in
their settings folders, about 3 GB, are not copied: the point shares them with the server through hard
links. A point of the whole bundle then takes about 200 MB instead of 3.6 GB. The Python and
shell scripts of Hermes' own folder are copied, without its tests and dependencies, so an edit made to
them on the server goes back too. An edit made in place to a file that is shared also changes the point.
Going back puts the settings and these program files of that time back together, without downloading
them. After an update, a point that holds the earlier version
keeps that version's files, up to 3 GB, until the point is deleted.

While the steps run, the setup screen says at its top which one runs and how many are done. They go
on by themselves: between two steps nothing asks for a press. A setup in which no AI replied never
speaks of one.

Delivery is decided by the same checks as for any other work. The steps cannot deliver anything
by themselves.

## When it is ready

The setup installs the tools and starts the services. It signs in nowhere and enters no key. Two
steps are left, each one press on the result or on the server's page.

**Connect T3 Code.** T3 Code on the server asks T3's service for a link with a short code. The page
shows the code and one button that opens the link; you sign in to a T3 account there and approve the
request. T3's page does not always show the code, so approve only a request that you opened from
Farseed yourself. The page notices it by itself and calls T3 Code connected only when T3 Code on the
server says that other devices can reach it. Until then it says that T3 Code is linked to your account:
after an approval or a restart of the server that can last some minutes, and T3 Code often works
already. Then open `https://app.t3.codes` or T3's phone app, sign in with the same account and choose
the server. A list of servers that was already open shows the new one after you pull it down.

- Whoever is signed in to that T3 account controls the server. The connection goes through T3's own
  service, not through Farseed, and leaves the server from the inside: no port is opened. A free T3
  account connects up to three machines.
- A link lasts ten minutes; one press replaces it. You can leave, lock or reload the page: a link that
  still waits is shown again, and an approval counts also while the page is closed.
- A rollback leaves the connection as it is: a connected server stays connected, and one that was
  disconnected stays disconnected, whatever it was when the restore point was saved. A rollback that
  removes T3 Code ends its connection on the server, and undoing that does not bring it back.
- The code gives control of the server. The page shows it only while the vault is unlocked and keeps it
  in memory. No journal record, log, diagnostic line or AI request holds it. On the server it lies in a
  folder only `root` reads, until it is used or has expired.
- **Disconnect T3 Code** on the server's page signs the server out of the T3 account. Its threads and
  agents stay on the server.

**Give Hermes an AI key.** Hermes needs an AI connection before it can answer. The page offers a key
that your AI credit pays, with the same approval card and monthly limit as every other key. Fixed
steps try the key with one short question, enter it in Hermes' settings and start Hermes again; if
Hermes refuses it, its earlier settings are put back. T3 Code reads Hermes' models only when it starts,
so it is started again too. Claude Code and Codex need your own account:
sign in to them in T3 Code, under **Settings**, **Providers**.

T3 Code finds Claude Code and Codex by itself when it starts. When a setup adds one later, it starts
T3 Code again once, which interrupts an answer that is being written there. An entry you change or
remove there stays as you left it. OpenClaw is not added to T3 Code.

The result and the server's page say for each tool what it is and what it still needs. The commands
for a terminal are in a closed fold. These words are data in `www/ui/recipes.js` and follow each tool's
own help. Farseed has no terminal, and a rented server lets in only the devices added to Farseed.

Beside the result the page says what was checked: that the approved services run and that only
the approved TCP ports are open. A sign-in, an AI answer and a restart of the server are not tried.

## A server that is already set up

The server's page offers **Add T3 Code**. It runs the same fixed steps for T3 Code alone, saves a
restore point first, and asks you to approve only what is new: the service, its port and its outgoing
connections. What you approved before stays as it is, and working tools are not touched. Other tools
are added the same way from the bundle card.

## A tool this server cannot run

Antigravity's build needs a processor feature (`pclmulqdq`) that some rented servers do not have.
The setup reads that before installing it. A tool whose own version check stops for the same kind
of reason is treated alike. The result says "not supported on this server" with the reason, the
tool is never counted as working, and the other tools are delivered. The page keeps saying so on the
server's page, in the tool pickers and on the first screens, and no picker preselects that tool
again. A person can still choose it, and the setup then reads the server afresh.

## When a step fails

The setup stops, says how much is done and names the tool, the step and the server's message. Nothing
goes on by itself and nothing is charged:

- **Try again** runs that step again. It is free, as often as you like.
- **Roll back to the restore point** shows while the server still lists the point saved before this setup
  and no other restore point step is open.
  It goes to the rollback card, which says what the point puts back and what it leaves. It is free too.
- **Use AI to diagnose & finish setup** gives the AI that step's name and output, and at most 15 replies.
  It also sees what its own commands return.
  It can run commands and ask you questions, and nothing else. It does not ask before each command; the
  task lists every one. When it says it is done, or the replies
  are used, Farseed's own step runs again and decides. This needs your own AI key or AI credit;
  without either, the press opens the screen for both, and the help starts once one is there. An own key works in a setup
  under way only with the model that setup started with, and while no other open session uses a different one. For
  another model, end the session, turn on your AI, then finish the setup. After a
  second failed try this button comes first. A setup started with no AI connection says so instead and offers no credit: end its session, turn on
  your own AI, then finish the setup.

When the server restarts during a step, that step's result is lost. The setup says that the step was
cut off, and **Try again** runs it again; what was finished before stays. On Arch Linux, a system
upgrade that was cut after its package lists were refreshed is always finished as a full upgrade.

## Finishing a setup an AI began

An unfinished bundle setup shows **Finish with the standard setup**. It ends the open work session
and runs the fixed steps for the same tools on the same server. What already works stays. The
restore point saved before the first setup is used again when it covers the chosen tools; otherwise
a new one is saved first. Requirements approved earlier stay in force; what a chosen tool
needs beside them is asked for on its own.
