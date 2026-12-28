//! Loopback fixtures for the independent durable-page browser checks.
use crate::{fixtures, json};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use tau_web::jobs::{self, Elevation};
use tau_web::poc::restore_points::{Step, shipped, valid_name};

// Use the harness's exact framing for the fixed list of approved fixture reads.
// The fixture has no use for the decoder or frame writer in the same source.
#[allow(dead_code)]
#[path = "../../src/poc/check_batch.rs"]
mod check_batch;

const LISTENERS: &str = "ss -H -n -l -t -u";
const SERVICE_ACTIVE: &str = "systemctl is-active -- 'fixture-service'.service";
const SERVICE_ENABLED: &str = "systemctl is-enabled -- 'fixture-service'.service";

#[derive(Clone, Copy)]
pub enum LocalCommands {
    Purchase,
    Reopen,
}

impl LocalCommands {
    fn elevation(self) -> Elevation {
        match self {
            Self::Purchase => Elevation::SudoNoninteractive,
            Self::Reopen => Elevation::None,
        }
    }

    /// Whether a command the stand-in model would ask `machine-a` to run passes `authorize`: the
    /// complete job wrapper the page sends for it, compared whole. A scripted command is checked
    /// this way before the script is accepted, so nothing else can reach the fixture's sshd.
    pub fn allows_model_command(self, command: &str) -> bool {
        let id = "0".repeat(48);
        let wrapper =
            jobs::launch_with_elevation(&id, "machine-a", command.as_bytes(), self.elevation());
        self.authorize(wrapper.as_bytes(), &Mutex::default())
            .is_some()
    }

    /// `saves` holds the machine's admitted restore point saves. A page of an earlier version, as
    /// the upgrade check loads first, sends the reader of 1.0.0: only that part may differ, and it
    /// is that reader that runs.
    pub fn authorize(self, data: &[u8], saves: &Mutex<BTreeSet<String>>) -> Option<String> {
        let script = std::str::from_utf8(data).ok()?;
        let earlier = jobs::read_1_0();
        let present = with_reader(script, &earlier, jobs::READ);
        let allowed = self.allow(&present, saves)?;
        Some(if present == script {
            allowed
        } else {
            with_reader(&allowed, jobs::READ, &earlier)
        })
    }

    fn allow(self, script: &str, saves: &Mutex<BTreeSet<String>>) -> Option<String> {
        let elevation = self.elevation();
        if matches!(self, Self::Purchase)
            && let Some(command) = restore_point(script, elevation, saves)
        {
            return Some(command);
        }
        let body = match elevation {
            Elevation::SudoNoninteractive => script.strip_prefix("sudo -n sh -c '"),
            Elevation::None => Some(script),
        };
        let (header, _) = body?.split_once('\n')?;
        // Execute the canonical unprivileged wrapper. This keeps fixture paths
        // out of an already quoted sudo argument and avoids invoking host sudo.
        if let Some(id) = header.strip_prefix("# tau-web job read ") {
            return (jobs::valid_id(id) && jobs::collect_with_elevation(id, elevation) == script)
                .then(|| jobs::collect(id));
        }
        let id = header
            .strip_prefix("# tau-web job launch ")
            .filter(|id| jobs::valid_id(id))?;
        let (payload, checks): (_, &[&str]) = match self {
            Self::Purchase => (
                include_str!("../testdata/reproduction-setup.sh").trim_end(),
                &[SERVICE_ACTIVE, SERVICE_ENABLED, LISTENERS],
            ),
            Self::Reopen => (
                "while [ ! -f continue ]; do sleep 0.1; done; printf installed",
                &[LISTENERS],
            ),
        };
        let checks = checks
            .iter()
            .map(|check| (*check).to_owned())
            .collect::<Vec<_>>();
        let batch = check_batch::command(&checks, 0);
        [LISTENERS, payload, &batch]
            .into_iter()
            .find_map(|command| {
                (jobs::launch_with_elevation(id, "machine-a", command.as_bytes(), elevation)
                    == script)
                    .then(|| jobs::launch(id, "machine-a", command.as_bytes()))
            })
    }
}

/// A script with the reader `from` replaced by `to`, bare or inside a quoted argument.
fn with_reader(script: &str, from: &str, to: &str) -> String {
    let quoted = |text: &str| text.replace('\'', "'\\''");
    script.replace(&quoted(from), &quoted(to)).replace(from, to)
}

/// The restore point steps this machine runs: the listing, a save of shipped tools, and a save's
/// read-back. Each is rebuilt by the page's own code and compared whole. A save runs as the
/// stand-in login user, whose home is in the fixture directory, and looks for unit files there.
/// A read-back can cancel a job that has not started, so it is refused for any job but a save
/// admitted here before.
fn restore_point(
    script: &str,
    elevation: Elevation,
    saves: &Mutex<BTreeSet<String>>,
) -> Option<String> {
    let local = |command: &str| command.replace("/etc/systemd/system", "units");
    let list = Step::List.command().ok()?;
    if jobs::fixed_read(&list, elevation) == script {
        return Some(jobs::fixed_read(&local(&list), Elevation::None));
    }
    let id_after = |header: &str| {
        let id = script.split_once(header)?.1.split_once('\n')?.0;
        jobs::valid_id(id).then_some(id)
    };
    if let Some(id) = id_after("# tau-web job read ") {
        return (saves.lock().expect("saves lock").contains(id)
            && jobs::collect_fixed(id, elevation) == script)
            .then(|| jobs::collect_fixed(id, Elevation::None));
    }
    let id = id_after("# tau-web job launch ")?;
    // The command is the first operand, in octal. Only its name and tool ids are taken from it.
    let operand = script.split_once("\\0")?.1.split_once('\'')?.0;
    let bytes = operand
        .split("\\0")
        .map(|byte| u8::from_str_radix(byte, 8).ok())
        .collect::<Option<Vec<_>>>()?;
    let sent = String::from_utf8(bytes).ok()?;
    let name = sent
        .split_once("[ ! -e \"$B/")?
        .1
        .split_once('"')?
        .0
        .to_owned();
    let known = shipped();
    let tools = sent
        .lines()
        .filter_map(|line| line.strip_prefix("tb "))
        .map(|id| known.iter().find(|tool| tool.id == id).cloned())
        .collect::<Option<Vec<_>>>()?;
    if !valid_name(&name) {
        return None;
    }
    let command = Step::Snapshot { name, tools }.command().ok()?;
    if jobs::launch_fixed(id, "machine-a", command.as_bytes(), elevation) != script {
        return None;
    }
    saves.lock().expect("saves lock").insert(id.to_owned());
    Some(jobs::launch_fixed(
        id,
        "machine-a",
        local(&command).as_bytes(),
        Elevation::None,
    ))
}

/// A machine outside the fixture, for `poc-fixtures purchase --machine-ssh HOST:PORT`: only
/// `127.0.0.1` or `[::1]`, with a nonzero port.
pub fn machine_endpoint(text: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = text
        .parse()
        .map_err(|_| format!("--machine-ssh must be 127.0.0.1:PORT or [::1]:PORT, not {text:?}"))?;
    let loopback = match address.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST,
    };
    if !loopback || address.port() == 0 {
        return Err(format!(
            "--machine-ssh must be 127.0.0.1:PORT or [::1]:PORT, not {text:?}"
        ));
    }
    Ok(address)
}

/// The page's own rule for a purchased machine's published host key (`published_pin`), applied to
/// `--machine-host-key "<type> <base64>"`; the fingerprint the page will pin.
pub fn check_host_key(text: &str) -> Result<String, String> {
    use base64::Engine;
    use sha2::Digest;
    let refused = || "--machine-host-key is not an Ed25519 host key the page accepts".to_string();
    let (key_type, encoded) = text.split_once(' ').ok_or_else(refused)?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| refused())?;
    let fingerprint = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(&blob))
    );
    let vm = json!({"host_ssh_keys":[{"key_type":key_type,"public_key":encoded,"fingerprint_sha256":fingerprint}]});
    tau_web::poc::provisioning::published_pin(&vm)
        .map(|(_, pin)| pin)
        .map_err(|_| refused())
}

/// Whether the page can launch `command` on a purchased machine: its own size rule for the
/// complete `sudo -n` job wrapper.
pub fn model_command_fits(command: &str) -> bool {
    jobs::launch_fits(jobs::launch_size_with_elevation(
        "machine-a",
        command.as_bytes(),
        Elevation::SudoNoninteractive,
    ))
}

pub async fn serve(args: &[&str]) -> Result<(), String> {
    let mut machine = None;
    let mut relay_alias = None;
    let mut rest = args;
    while let [flag, value, tail @ ..] = rest {
        match (*flag, *value) {
            ("--machine-ssh", value) if machine.is_none() => {
                machine = Some(machine_endpoint(value)?)
            }
            ("--relay-alias", value)
                if relay_alias.is_none() && tau_web::poc::targets::valid_relay(value) =>
            {
                relay_alias = Some(value)
            }
            _ => return Err("invalid serve fixture option".into()),
        }
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("missing serve fixture option value".into());
    }
    run(Some(LocalCommands::Purchase), machine, relay_alias).await
}

pub async fn run(
    commands: Option<LocalCommands>,
    machine: Option<SocketAddr>,
    relay_alias: Option<&str>,
) -> Result<(), String> {
    let seen = fixtures::Observed::default();
    let tls = fixtures::tls();
    let inference =
        crate::aggregator::Aggregator::start(tls.acceptor.clone(), tls.cert.clone()).await;
    let sshd = fixtures::sshd_with_commands(seen.clone(), commands).await;
    let relay =
        fixtures::relay_with_alias(seen.clone(), tls.acceptor, vec![], false, relay_alias).await;
    if matches!(commands, Some(LocalCommands::Reopen)) {
        *relay.fixture_port.lock().unwrap() = Some(sshd.port);
    }
    if let Some(machine) = machine {
        if machine == SocketAddr::from((Ipv4Addr::LOCALHOST, sshd.port)) {
            return Err("--machine-ssh names the fixture's own SSH server".into());
        }
        // Commands go to the machine. The fixture's own sshd accepts nothing more, and the
        // relay refuses every destination but the machine's.
        sshd.stop_listening();
        *relay.machine.lock().unwrap() = Some(machine);
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(sshd.machine.root.join("bin")).map_err(|e| e.to_string())?;
    for (name, script) in [
        (
            "systemctl",
            "#!/bin/sh\ncd \"$(dirname \"$0\")/..\" || exit 2\ncase \"$1\" in\n is-active) cat active; exit \"$(cat active-exit)\";;\n is-enabled) cat enabled; exit \"$(cat enabled-exit)\";;\n stop) if [ \"$2\" = example-stock ]; then cp listeners-after listeners; else printf inactive > active; fi; exit 0;;\n *) exit 2;;\nesac\n",
        ),
        (
            "ss",
            "#!/bin/sh\ncd \"$(dirname \"$0\")/..\" || exit 2\nif [ -f hold-read ]; then while [ ! -f continue ]; do sleep 0.1; done; fi\ncat listeners; exit \"$(cat listeners-exit)\"\n",
        ),
    ] {
        let path = sshd.machine.root.join("bin").join(name);
        std::fs::write(
            &path,
            script.replacen(
                "#!/bin/sh\n",
                &format!(
                    "#!/bin/sh\nsleep {}\n",
                    fixtures::Limits::bundle().min_spacing.as_secs_f64() + 0.05
                ),
                1,
            ),
        )
        .map_err(|e| e.to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }
    if commands.is_some() {
        // The approved job wrappers and shims use just these host shell utilities.
        // Do not let the shell search for a host ss or systemctl if a shim cannot run.
        let path = std::env::var_os("PATH").ok_or("local fixture requires PATH")?;
        for tool in [
            "cat",
            "chmod",
            "cut",
            "date",
            "df",
            "dirname",
            "du",
            "env",
            "grep",
            "head",
            "ln",
            "mkdir",
            "mktemp",
            "mv",
            "od",
            "readlink",
            "rm",
            "setsid",
            "sh",
            "sha256sum",
            "sleep",
            "tail",
            "tar",
            "timeout",
            "tr",
            "wc",
        ] {
            let source = std::env::split_paths(&path)
                .map(|directory| directory.join(tool))
                .find(|candidate| {
                    candidate.metadata().is_ok_and(|metadata| {
                        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                    })
                })
                .ok_or_else(|| format!("local fixture requires {tool}"))?;
            let source = std::fs::canonicalize(source).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(source, sshd.machine.root.join("bin").join(tool))
                .map_err(|e| e.to_string())?;
        }
        // Restore points are saved in the login user's home. This one is the fixture's own, so
        // no file of the user running the fixture is read or written.
        std::fs::create_dir(sshd.machine.root.join("home")).map_err(|e| e.to_string())?;
        for (name, script) in [
            ("id", "#!/bin/sh\necho fixture\n"),
            (
                "getent",
                "#!/bin/sh\nhome=$(cd \"$(dirname \"$0\")/../home\" && pwd -P) || exit 2\ncase $home in *:*) exit 2 ;; esac\nprintf 'fixture:x:1000:1000::%s:/bin/sh\\n' \"$home\"\n",
            ),
        ] {
            let path = sshd.machine.root.join("bin").join(name);
            std::fs::write(&path, script).map_err(|e| e.to_string())?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
    }
    for (name, value) in [
        ("active", "active"),
        ("active-exit", "0"),
        ("enabled", "enabled"),
        ("enabled-exit", "0"),
        ("listeners", ""),
        ("listeners-exit", "0"),
    ] {
        std::fs::write(sshd.machine.root.join(name), value).map_err(|e| e.to_string())?;
    }
    inference.state.lock().unwrap().poc_declaration =
        Some(serde_json::to_value(tau_web::declaration::ad_hoc_minimum()).unwrap());

    let size = |n| tau_web::jobs::launch(&"0".repeat(48), "machine-a", &vec![b'x'; n]).len();
    let (mut low, mut high) = (0, tau_web::jobs::MAX_LAUNCH_BYTES);
    while low + 1 < high {
        let middle = (low + high) / 2;
        if size(middle) <= tau_web::jobs::MAX_LAUNCH_BYTES {
            low = middle;
        } else {
            high = middle;
        }
    }
    let largest = low;
    let mut info = json!({"relay":relay.url,"port":sshd.port,"spki":tls.spki_sha256,"host_key":crate::keys::ed25519(&crate::keys::HOST_KEY_PINNED).public_key().to_openssh().expect("public host key"),
        "pin":tau_web::testonly::PINS[0].1,"ecdsa_host_key":crate::keys::ecdsa().public_key().to_openssh().expect("public host key"),"largest":largest,"directory":sshd.machine.root,"inference":format!("{}/completion",inference.origin),"relay_spacing_ms":fixtures::Limits::bundle().min_spacing.as_millis()});
    if let Some(machine) = machine {
        // The fixture's own sshd no longer listens, so it publishes no port.
        info["port"] = Value::Null;
        info["machine"] = machine.to_string().into();
    }
    println!("{info}");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    while let Some(line) = receive.recv().await {
        let value: Value =
            serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        if value["stop"] == true {
            break;
        }
        let result = if let Some(config) = value.get("inference") {
            let mut state = inference.state.lock().unwrap();
            if let Some(key) = config["key"].as_str()
                && !state.keys.iter().any(|k| k.value == key)
            {
                state.keys.push(crate::aggregator::Key {
                    id: "byo-fixture".into(),
                    value: key.into(),
                    cap: None,
                    expires: None,
                    spent: 0,
                    revoked: false,
                });
            }
            if let Some(commands) = config["commands"].as_array() {
                state.script.clear();
                for (n, command) in commands.iter().enumerate() {
                    let (name, arguments) = if let Some(command) = command.as_str() {
                        ("exec", json!({"machine":"machine-a","command":command}))
                    } else if let Some(checks) = command.get("checks") {
                        ("done", json!({"machine":"machine-a","checks":checks}))
                    } else {
                        ("done", json!({"machine":"machine-a"}))
                    };
                    state
                        .script
                        .push_back(json!({"id":format!("loopback-call-{n}"),"type":"function",
                        "function":{"name":name,"arguments":arguments.to_string()}}));
                }
            }
            if let Some(declaration) = config.get("declaration") {
                state.poc_declaration = Some(declaration.clone());
            }
            state.poc_correction = config["correction"] == true;
            state.hold_completion = config["hold"] == true;
            json!({"inference_configured":true})
        } else if let Some(reads) = value.get("reads") {
            for name in [
                "active",
                "active-exit",
                "enabled",
                "enabled-exit",
                "listeners",
                "listeners-exit",
                "listeners-after",
            ] {
                if let Some(value) = reads[name].as_str() {
                    std::fs::write(sshd.machine.root.join(name), value)
                        .map_err(|e| e.to_string())?;
                }
            }
            if reads["hold"] == true {
                std::fs::write(sshd.machine.root.join("hold-read"), "fixture")
                    .map_err(|e| e.to_string())?;
            }
            json!({"reads_configured":true})
        } else if value["provisioning"] == true {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(sshd.machine.root.join("provisioning"), "fixture")
                .map_err(|e| e.to_string())?;
            std::fs::create_dir_all(sshd.machine.root.join("bin")).map_err(|e| e.to_string())?;
            let shim = sshd.machine.root.join("bin/sudo");
            std::fs::write(
                &shim,
                "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
            )
            .map_err(|e| e.to_string())?;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
            if machine.is_none() {
                *relay.fixture_port.lock().unwrap() = Some(sshd.port);
            }
            json!({"provisioning":true})
        } else if let Some(wrong) = value["wrong_host_key"].as_bool() {
            sshd.present_other
                .store(wrong, std::sync::atomic::Ordering::SeqCst);
            json!({"changed":true})
        } else if let Some(only) = value["ecdsa_host_key"].as_bool() {
            sshd.present_ecdsa
                .store(only, std::sync::atomic::Ordering::SeqCst);
            json!({"changed":true})
        } else if let Some(port) = value["ssh_proxy_port"].as_u64() {
            let port = u16::try_from(port)
                .ok()
                .filter(|port| *port != 0)
                .ok_or("fixture requires a nonzero SSH proxy port")?;
            *relay.fixture_port.lock().unwrap() = Some(port);
            json!({"proxy_installed":true})
        } else if value.get("keys").is_some()
            || (machine.is_some() && value.get("relay_pass").is_some())
        {
            let relay_key = if let Some(keys) = value.get("keys") {
                let authorized = keys["authorized_keys"].as_str().ok_or("SSH public key")?;
                if machine.is_none() {
                    std::fs::write(sshd.machine.root.join("authorized_keys"), authorized)
                        .map_err(|e| e.to_string())?;
                }
                &keys["relay_pubkey"]
            } else {
                &value["relay_pass"]
            };
            relay.passes.lock().unwrap().push(fixtures::Pass {
                key: hex::decode(relay_key.as_str().ok_or("relay public key")?)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "relay key length")?,
                hosts: if sshd.machine.root.join("provisioning").is_file() {
                    vec!["192.0.2.10".into()]
                } else {
                    vec!["127.0.0.1".into()]
                },
                expires: SystemTime::now() + Duration::from_secs(3600),
            });
            json!({"installed":true})
        } else if let Some(requested) = value["model_commands"].as_array() {
            let allowed = requested
                .iter()
                .map(|command| {
                    command.as_str().is_some_and(|command| {
                        commands.is_some_and(|rule| rule.allows_model_command(command))
                    })
                })
                .collect::<Vec<_>>();
            let fits = requested
                .iter()
                .map(|command| command.as_str().is_some_and(model_command_fits))
                .collect::<Vec<_>>();
            json!({"allowed":allowed,"fits":fits})
        } else if let Some(output) = value["output"].as_str() {
            let name = if value["second"] == true {
                "second-output"
            } else {
                "ordinary-output"
            };
            std::fs::write(sshd.machine.root.join(name), output).map_err(|e| e.to_string())?;
            json!({"command":format!("cat '{}/{}'", sshd.machine.root.display(), name)})
        } else if value["release"] == true {
            std::fs::write(sshd.machine.root.join("continue"), "ready")
                .map_err(|e| e.to_string())?;
            json!({"released":true})
        } else if value["verify"] == true {
            std::fs::write(sshd.machine.root.join("verified"), "ready")
                .map_err(|e| e.to_string())?;
            json!({"verified":true})
        } else {
            let launches = sshd
                .machine
                .launches()
                .into_iter()
                .map(|(id, job)| json!({"job":id,"command":String::from_utf8_lossy(&job.command)}))
                .collect::<Vec<_>>();
            let observed = seen.lock().unwrap();
            let inference_requests = inference
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with(b"POST /completion "))
                .count();
            let inference_bodies: Vec<_> = inference
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with(b"POST /completion "))
                .filter_map(|r| {
                    r.windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .and_then(|n| serde_json::from_slice::<Value>(&r[n + 4..]).ok())
                })
                .collect();
            json!({"launches":launches,"inference_requests":inference_requests,"inference_bodies":inference_bodies,"ssh_connections":observed.ssh_connections,"ssh_ends":observed.ssh_ends.len(),"execs":observed.ssh_exec.iter().map(|e|String::from_utf8_lossy(e).into_owned()).collect::<Vec<_>>(),"contacts":observed.relay_accepted,"authentication":observed.ssh_auth,"host_key_offers":observed.ssh_host_key_offers,"wire_errors":observed.relay_wire_errors,"binary_sizes":observed.relay_binary_sizes,"dials":observed.relay_dials})
        };
        println!("{result}");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
    }
    if !sshd.cleanup_at(None).await {
        return Err("fixture connections did not end".into());
    }
    sshd.machine.cleanup();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_endpoint_accepts_only_exact_loopback_with_a_port() {
        assert_eq!(
            machine_endpoint("127.0.0.1:2222").unwrap(),
            "127.0.0.1:2222".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            machine_endpoint("[::1]:2222").unwrap(),
            "[::1]:2222".parse::<SocketAddr>().unwrap()
        );
        for refused in [
            "127.0.0.2:2222",
            "0.0.0.0:2222",
            "192.0.2.10:22",
            "[::]:2222",
            "[::ffff:127.0.0.1]:2222",
            "localhost:2222",
            "127.0.0.1:0",
            "127.0.0.1",
            "127.0.0.1:65536",
            "",
        ] {
            assert!(machine_endpoint(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn host_keys_are_checked_by_the_page_rule() {
        use base64::Engine;
        let pinned = crate::keys::ed25519(&crate::keys::HOST_KEY_PINNED)
            .public_key()
            .to_openssh()
            .unwrap();
        assert_eq!(
            check_host_key(&pinned).unwrap(),
            tau_web::testonly::PINS[0].1
        );
        let framed = |point: [u8; 32]| {
            let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
            blob.extend_from_slice(&point);
            format!(
                "ssh-ed25519 {}",
                base64::engine::general_purpose::STANDARD.encode(blob)
            )
        };
        // Correct framing, but small-order points the page refuses as weak.
        let mut identity = [0; 32];
        identity[0] = 1;
        for refused in [
            framed([0; 32]),
            framed(identity),
            pinned.replacen("ssh-ed25519", "ssh-rsa", 1),
            pinned.replacen(' ', "  ", 1),
            "ssh-ed25519".into(),
        ] {
            assert!(check_host_key(&refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn model_commands_fit_by_the_page_launch_rule_for_sudo() {
        let largest = |fits: &dyn Fn(usize) -> bool| {
            let (mut low, mut high) = (0, jobs::MAX_LAUNCH_BYTES);
            while low + 1 < high {
                let middle = (low + high) / 2;
                if fits(middle) {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            low
        };
        let plain = largest(&|n| {
            jobs::launch(&"0".repeat(48), "machine-a", "x".repeat(n).as_bytes()).len()
                <= jobs::MAX_LAUNCH_BYTES
        });
        let sudo = largest(&|n| model_command_fits(&"x".repeat(n)));
        assert!(sudo > 0 && model_command_fits(&"x".repeat(sudo)));
        // The longest command the plain wrapper takes does not fit the page's sudo wrapper,
        // so a check against the plain wrapper would accept it.
        assert!(sudo < plain);
        assert!(!model_command_fits(&"x".repeat(plain)));
        assert!(
            jobs::launch_size_with_elevation(
                "machine-a",
                "x".repeat(plain).as_bytes(),
                Elevation::SudoNoninteractive
            ) > jobs::MAX_LAUNCH_BYTES
        );
    }

    #[test]
    fn model_commands_are_admitted_only_by_the_whole_wrapper_comparison() {
        let setup = include_str!("../testdata/reproduction-setup.sh").trim_end();
        let rule = LocalCommands::Purchase;
        assert!(rule.allows_model_command(setup));
        assert!(rule.allows_model_command(LISTENERS));
        for refused in [
            "id",
            "cat /etc/passwd",
            "true",
            "",
            SERVICE_ACTIVE,
            &format!("{setup}\nid"),
            &format!("{setup} "),
            &format!("{LISTENERS}; id"),
        ] {
            assert!(!rule.allows_model_command(refused), "{refused:?}");
        }
    }

    #[test]
    fn restore_point_saves_match_the_page_and_nothing_else() {
        let (id, name) = ("1".repeat(48), "20261104T053012Z-0a1b2c3d".to_owned());
        let sudo = Elevation::SudoNoninteractive;
        let launch =
            |machine, command: &str| jobs::launch_fixed(&id, machine, command.as_bytes(), sudo);
        let saves = Mutex::default();
        let allowed = |script: &str| LocalCommands::Purchase.authorize(script.as_bytes(), &saves);
        for tools in [shipped(), vec![shipped().remove(3)]] {
            let save = Step::Snapshot {
                name: name.clone(),
                tools,
            }
            .command()
            .unwrap();
            let script = launch("machine-a", &save);
            let local = save.replace("/etc/systemd/system", "units");
            assert_ne!(local, save);
            assert_eq!(
                allowed(&script),
                Some(jobs::launch_fixed(
                    &id,
                    "machine-a",
                    local.as_bytes(),
                    Elevation::None
                ))
            );
            assert!(
                LocalCommands::Reopen
                    .authorize(script.as_bytes(), &saves)
                    .is_none()
            );
            for refused in [
                format!("{script}\nfalse"),
                launch("machine-b", &save),
                launch("machine-a", &format!("{save}id\n")),
                launch(
                    "machine-a",
                    &save.replace("codex --version", "codex --help"),
                ),
                launch("machine-a", &save.replace(&name, "elsewhere")),
            ] {
                assert!(allowed(&refused).is_none(), "{refused}");
            }
        }
        let prune = Step::Prune { keep: 5 }.command().unwrap();
        assert!(allowed(&launch("machine-a", &prune)).is_none());
        let list = Step::List.command().unwrap();
        assert!(allowed(&jobs::fixed_read(&list, sudo)).is_some());
        assert!(allowed(&jobs::fixed_read(&format!("{list}id\n"), sudo)).is_none());
        let read = jobs::collect_fixed(&id, sudo);
        assert_eq!(
            allowed(&read),
            Some(jobs::collect_fixed(&id, Elevation::None))
        );
        assert!(allowed(&format!("{read}\nfalse")).is_none());
    }

    #[test]
    fn only_an_admitted_save_has_a_restore_point_read_back() {
        let sudo = Elevation::SudoNoninteractive;
        let saves = Mutex::default();
        let allowed = |script: &str| LocalCommands::Purchase.authorize(script.as_bytes(), &saves);
        let (saved, listeners, unknown) = ("1".repeat(48), "2".repeat(48), "3".repeat(48));
        let save = Step::Snapshot {
            name: "20261104T053012Z-0a1b2c3d".to_owned(),
            tools: shipped(),
        }
        .command()
        .unwrap();
        let read = |id: &str| jobs::collect_fixed(id, sudo);
        let launch = |machine| jobs::launch_fixed(&saved, machine, save.as_bytes(), sudo);
        // Neither a save not sent yet nor a refused one opens the read-back.
        assert!(allowed(&read(&saved)).is_none());
        assert!(allowed(&launch("machine-b")).is_none());
        assert!(allowed(&read(&saved)).is_none());
        assert!(allowed(&launch("machine-a")).is_some());
        assert_eq!(
            allowed(&read(&saved)),
            Some(jobs::collect_fixed(&saved, Elevation::None))
        );
        // Another job, admitted or not, keeps its plain read only.
        let other =
            jobs::launch_with_elevation(&listeners, "machine-a", LISTENERS.as_bytes(), sudo);
        assert!(allowed(&other).is_some());
        assert!(allowed(&jobs::collect_with_elevation(&listeners, sudo)).is_some());
        assert!(allowed(&read(&listeners)).is_none());
        assert!(allowed(&read(&unknown)).is_none());
    }

    #[test]
    fn local_commands_match_entire_wrappers_and_payloads() {
        let id = "1".repeat(48);
        let listeners = "ss -H -n -l -t -u";
        let saves = Mutex::default();
        for (rule, elevation) in [
            (LocalCommands::Purchase, Elevation::SudoNoninteractive),
            (LocalCommands::Reopen, Elevation::None),
        ] {
            let launch = |machine, command: &str| {
                jobs::launch_with_elevation(&id, machine, command.as_bytes(), elevation)
            };
            let allowed = launch("machine-a", listeners);
            let read = jobs::collect_with_elevation(&id, elevation);
            assert_eq!(
                rule.authorize(allowed.as_bytes(), &saves),
                Some(jobs::launch(&id, "machine-a", listeners.as_bytes()))
            );
            assert_eq!(
                rule.authorize(read.as_bytes(), &saves),
                Some(jobs::collect(&id))
            );
            assert!(rule.authorize(listeners.as_bytes(), &saves).is_none());
            assert!(
                rule.authorize(launch("machine-b", listeners).as_bytes(), &saves)
                    .is_none()
            );
            assert!(
                rule.authorize(launch("machine-a", "cat /etc/passwd").as_bytes(), &saves)
                    .is_none()
            );
            assert!(
                rule.authorize(format!("{allowed}\nfalse").as_bytes(), &saves)
                    .is_none()
            );
            assert!(
                rule.authorize(format!("{read}\nfalse").as_bytes(), &saves)
                    .is_none()
            );
            // What a page of 1.0.0 sends runs with that version's reader, and nothing else may differ.
            let earlier = |command: &str, elevation| {
                let command = command.as_bytes();
                jobs::launch_with_input_1_0(&id, "machine-a", command, elevation, false)
            };
            assert_eq!(
                rule.authorize(earlier(listeners, elevation).as_bytes(), &saves),
                Some(earlier(listeners, Elevation::None))
            );
            assert!(
                rule.authorize(earlier("cat /etc/passwd", elevation).as_bytes(), &saves)
                    .is_none()
            );
            let batch = check_batch::command(&[listeners.to_owned()], 0);
            assert_eq!(
                rule.authorize(launch("machine-a", &batch).as_bytes(), &saves)
                    .is_some(),
                matches!(rule, LocalCommands::Reopen)
            );
        }
    }
}
