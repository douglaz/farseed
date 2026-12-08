# Reproduce the Farseed journey locally

For readers checking the browser journey on x86_64 Linux with Nix. Start with a public clone and the pinned web shell.

```sh
git clone --recurse-submodules https://github.com/douglaz/farseed.git
cd farseed
nix --extra-experimental-features 'nix-command flakes' develop .#web
```

While online, prepare the locked build inputs once with `cargo fetch --locked`. Once the shell and inputs are cached, enter the same shell with `nix develop --offline .#web` and run with the network disconnected.

```sh
scripts/reproduce-local.sh
```

The command starts and ends with `SYNTHETIC: provider, invoice, payment, model and identities`. It prints `PASS` or `FAIL` for A, B, C and the overall result. A failure returns a nonzero exit status. Each case opens its own browser store.

| Scenario | What you should see |
| --- | --- |
| A | A fresh store creates a provider account from the local settings. One approved order produces one invoice. A simulated payment unlocks setup through the local relay and SSH server. The task card shows `Delivered (service and TCP checks only)` for the purchased fixture machine. |
| B | The command case reopens the store and collects the original job without launching it again. In a separate request case, freezing and waking leaves a cut-off model request paused until one explicit Resume sends it once. |
| C | The fake provider issues one invoice, sends the response headers and part of the body, then drops the connection. The page reports an unknown outcome. Reopening reconciles through payment history without another order or invoice in this fixture. |

The provider, invoice, payment, model and identities are synthetic. The SSH server and relay run locally, and the setup command writes mock service status and a listener record. The results cover the browser flow with these fixtures only. Real provider behavior, settled payments and real model responses require their own evidence. The web job covers the served bundle's policy and network behavior. See the README's [local checks](README.md#building-and-checking-it-locally).

The fixture drivers inject worker instrumentation, the banner and the synthetic payment control. They tell the page its local link remains available in a loopback-only namespace and prevent browser name resolution and proxy traffic from reaching external hosts. The reopen driver also relaxes the page policy.

The SSH fixture accepts only the harness's complete job wrappers for the commands below. It runs them without elevation in the temporary machine directory and maps their job and boot paths into it. The wrappers use Linux process metadata for job liveness. Fixture shims replace `ss` and `systemctl`.

```sh
printf '%s\n' active > active &&
printf '%s\n' enabled > enabled &&
printf '%s\n' 'tcp LISTEN 0 128 127.0.0.1:8080 *:*' > listeners
ss -H -n -l -t -u
systemctl is-active -- 'fixture-service'.service
systemctl is-enabled -- 'fixture-service'.service
while [ ! -f continue ]; do sleep 0.1; done; printf installed
```

Use `scripts/reproduce-local.sh serve` to open the same purchase fixture page manually. The command prints its address, local settings, ports and two public-key pins. Open the address with the browser from the dev shell in a fresh profile and pass both pins as `--ignore-certificate-errors-spki-list=<page-pin>,<relay-pin>`. Name the machine `machine-a` to match the scripted model, and use the printed synthetic inference key. Press **Mark synthetic invoice paid** on the fixture page once the invoice appears.

Press Ctrl-C to stop either mode. The command closes its listeners and removes the temporary stores and profiles it owns. If you opened `serve` in your own browser, you can clear its fixture site data there. Build artifacts remain in `target/` and `dist/tracer/` for subsequent runs.

## Real demonstration
