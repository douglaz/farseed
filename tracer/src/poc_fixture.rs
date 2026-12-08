//! Loopback fixtures for the independent durable-page browser checks.
use crate::{fixtures, json};
use serde_json::Value;
use std::io::{BufRead, Write};
use std::time::{Duration, SystemTime};
use tau_web::jobs::{self, Elevation};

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
    pub fn authorize(self, data: &[u8]) -> Option<String> {
        let script = std::str::from_utf8(data).ok()?;
        let elevation = match self {
            Self::Purchase => Elevation::SudoNoninteractive,
            Self::Reopen => Elevation::None,
        };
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

pub async fn run(commands: Option<LocalCommands>) -> Result<(), String> {
    let seen = fixtures::Observed::default();
    let tls = fixtures::tls();
    let inference =
        crate::aggregator::Aggregator::start(tls.acceptor.clone(), tls.cert.clone()).await;
    let sshd = fixtures::sshd_with_commands(seen.clone(), commands).await;
    let relay = fixtures::relay(seen.clone(), tls.acceptor, vec![], false).await;
    if matches!(commands, Some(LocalCommands::Reopen)) {
        *relay.fixture_port.lock().unwrap() = Some(sshd.port);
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
            "cat", "chmod", "dirname", "mkdir", "mktemp", "mv", "od", "rm", "setsid", "sh",
            "sleep", "tr", "wc",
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
    println!(
        "{}",
        json!({"relay":relay.url,"port":sshd.port,"spki":tls.spki_sha256,"host_key":crate::keys::ed25519(&crate::keys::HOST_KEY_PINNED).public_key().to_openssh().expect("public host key"),
        "pin":tau_web::testonly::PINS[0].1,"largest":largest,"directory":sshd.machine.root,"inference":format!("{}/completion",inference.origin),"relay_spacing_ms":fixtures::Limits::bundle().min_spacing.as_millis()})
    );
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
            *relay.fixture_port.lock().unwrap() = Some(sshd.port);
            json!({"provisioning":true})
        } else if let Some(wrong) = value["wrong_host_key"].as_bool() {
            sshd.present_other
                .store(wrong, std::sync::atomic::Ordering::SeqCst);
            json!({"changed":true})
        } else if let Some(keys) = value.get("keys") {
            std::fs::write(
                sshd.machine.root.join("authorized_keys"),
                keys["authorized_keys"].as_str().ok_or("SSH public key")?,
            )
            .map_err(|e| e.to_string())?;
            relay.passes.lock().unwrap().push(fixtures::Pass {
                key: hex::decode(keys["relay_pubkey"].as_str().ok_or("relay public key")?)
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
            json!({"launches":launches,"inference_requests":inference_requests,"inference_bodies":inference_bodies,"ssh_connections":observed.ssh_connections,"ssh_ends":observed.ssh_ends.len(),"execs":observed.ssh_exec.iter().map(|e|String::from_utf8_lossy(e).into_owned()).collect::<Vec<_>>(),"contacts":observed.relay_accepted,"authentication":observed.ssh_auth,"wire_errors":observed.relay_wire_errors,"binary_sizes":observed.relay_binary_sizes})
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
    fn local_commands_match_entire_wrappers_and_payloads() {
        let id = "1".repeat(48);
        let listeners = "ss -H -n -l -t -u";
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
                rule.authorize(allowed.as_bytes()),
                Some(jobs::launch(&id, "machine-a", listeners.as_bytes()))
            );
            assert_eq!(rule.authorize(read.as_bytes()), Some(jobs::collect(&id)));
            assert!(rule.authorize(listeners.as_bytes()).is_none());
            assert!(
                rule.authorize(launch("machine-b", listeners).as_bytes())
                    .is_none()
            );
            assert!(
                rule.authorize(launch("machine-a", "cat /etc/passwd").as_bytes())
                    .is_none()
            );
            assert!(
                rule.authorize(format!("{allowed}\nfalse").as_bytes())
                    .is_none()
            );
            assert!(
                rule.authorize(format!("{read}\nfalse").as_bytes())
                    .is_none()
            );
            let batch = check_batch::command(&[listeners.to_owned()], 0);
            assert_eq!(
                rule.authorize(launch("machine-a", &batch).as_bytes())
                    .is_some(),
                matches!(rule, LocalCommands::Reopen)
            );
        }
    }
}
