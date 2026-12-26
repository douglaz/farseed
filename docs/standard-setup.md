# The standard setup

The Standard AI Bundle is set up by fixed steps that Farseed carries, on Ubuntu, Debian and Arch
Linux. No AI takes part unless a step fails and you ask for it, so it needs no AI connection and
no AI credit. Written instructions ("Anything else you'd like set up?") make the whole setup the
AI's work instead.

## What it does

| Step | What it does |
| --- | --- |
| Prepare the server | Installs `curl`, `ca-certificates` and `git`, and Node.js 24 when a chosen tool needs it and no Node.js 22.16 or newer is there. On Arch Linux the server's own packages may be brought up to date first. |
| Install | Runs the tool's official installer, or `npm install`, as the login user, into that user's home. A tool that already answers its version check stays as it is. A login that does not look in `~/.local/bin` gets that folder added to its profile; the earlier profile is copied beside itself first. |
| Settings | OpenClaw only: `gateway.mode`, `gateway.bind` and `gateway.port`. The earlier file is copied beside itself first and put back if OpenClaw refuses the new one. |
| Service file | Writes `hermes.service` and `openclaw.service`. An earlier file is copied beside itself first. An enabled service that already does the job stays as it is. |
| Start | Enables and starts the service and waits until it listens, on this server only: Hermes on port 8787, OpenClaw on port 18789. A gateway left over on that port is stopped first. Every other gateway and program is left alone, and named when it is in the way. A service that other computers could reach is stopped, and disabled when this step enabled it. |
| Checks | Each tool's own checks. |
| Last look | After all the tools: each service still runs, and alone listens on its port, on this server only. |

The names, paths, ports and sources are data in `src/poc/standard_setup.rs`, beside the scripts;
the page chooses only which tools. Every step is one recorded job of the ordinary task runner: it
reports its real exit code, has a time limit, and can be run again, changing only what is missing
or wrong. A step longer than five minutes is collected by the next one. It is never started twice, also when
the page loses sight of it: the server refuses a step while an earlier one still runs.

You approve once what the setup needs: the two services, their ports, the ports already open on the
server, and outgoing web and name-lookup connections. A restore point is saved before the first
step, and rolling back to it works as for every other change.

While the steps run, the setup screen says at its top which one runs and how many are done. They go
on by themselves: between two steps nothing asks for a press. A setup in which no AI replied never
speaks of one.

Delivery is decided by the same checks as for any other work. The steps cannot deliver anything
by themselves.

## When it is ready

The setup installs the tools and starts the two services. It signs in nowhere and enters no key, so
no tool can use an AI yet. The result and the server's page say for each tool what it is, what it
still needs, and the two commands that connect and open it. The words and commands are data in
`www/ui/recipes.js` and follow each tool's own help. The commands are typed in a terminal on the
server; Farseed has none. A rented server lets in only the devices added to Farseed. Hermes can also
get its AI connection through Farseed's AI, which asks before it makes a key that the AI credit pays.

Beside the result the page says what was checked: that the approved services run and that only
the approved TCP ports are open. A sign-in, an AI answer and a restart of the server are not tried.

## A tool this server cannot run

Antigravity's build needs a processor feature (`pclmulqdq`) that some rented servers do not have.
The setup reads that before installing it. A tool whose own version check stops for the same kind
of reason is treated alike. The result says "not supported on this server" with the reason, the
tool is never counted as working, and the other tools are delivered. The page keeps saying so on the
server's page, in the tool pickers and on the first screens, and no picker preselects that tool
again. A person can still choose it, and the setup then reads the server afresh.

## When a step fails

The setup stops and names the tool, the step and the server's message. Nothing goes on by itself:

- **Try again** runs that step again.
- **Let the AI look at it** gives the AI that step's name and output, and at most 15 replies. It
  can run commands and ask you questions, and nothing else. When it says it is done, or the replies
  are used, Farseed's own step runs again and decides. This needs an AI connection or AI credit. A
  setup started with no AI connection says so instead and offers no credit: end its session, turn on
  your own AI, then finish the setup.

When the server restarts during a step, that step's result is lost. The setup says that the step was
cut off, and **Try again** runs it again; what was finished before stays. On Arch Linux, a system
upgrade that was cut after its package lists were refreshed is always finished as a full upgrade.

## Finishing a setup an AI began

An unfinished bundle setup shows **Finish with the standard setup**. It ends the open work session
and runs the fixed steps for the same tools on the same server. What already works stays. The
restore point saved before the first setup is used again when it covers the chosen tools; otherwise
a new one is saved first. Requirements approved earlier stay in force: when they do not name a port
a chosen tool needs, the setup says so and stops.
