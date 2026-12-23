use farseed_relay::{agent, auth::Secret, config, net, server};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "usage:
  farseed-relay --version
  farseed-relay licenses
  farseed-relay serve --config <relay.toml>
  farseed-relay check-config --config <relay.toml>
  farseed-relay paid-admin --config <paid.toml> --action <find|revoke|block>
  farseed-relay paid-health --config <paid.toml> --probe <live|ready>
  farseed-relay agent --relay <wss://…/> --key-file <path> --target <host:port> --local <address:port> [--ca-file <pem>]
  farseed-relay keygen --out <path>
  farseed-relay pubkey --key-file <path>
The agent reads its key from --key-file, or from FARSEED_RELAY_KEY_HEX when --key-file is absent.";

fn options(arguments: &[String], allowed: &[&str]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let (name, value) = match word.split_once('=') {
            Some((name, value)) => (name.to_string(), value.to_string()),
            None => (
                word.clone(),
                words.next().ok_or(format!("{word} needs a value"))?.clone(),
            ),
        };
        if !allowed.contains(&name.as_str()) {
            return Err(format!("unknown option {name}"));
        }
        if map.insert(name.clone(), value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    Ok(map)
}

fn required<'a>(map: &'a HashMap<String, String>, name: &str) -> Result<&'a str, String> {
    map.get(name)
        .map(String::as_str)
        .ok_or(format!("{name} is required"))
}

/// Reads a hex secret from a file only its owner can read.
fn read_key(path: &Path) -> Result<Secret, String> {
    use std::io::Read;
    let mut text = String::new();
    config::owner_only(path)?
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Secret::from_hex(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn keygen(out: &Path) -> Result<String, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let secret = Secret::generate();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    file.write_all(format!("{}\n", secret.to_hex()).as_bytes())
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(secret.public_hex())
}

/// The release this binary was built as, from the crate's own version.
fn version() -> String {
    format!("farseed-relay {}", env!("CARGO_PKG_VERSION"))
}

/// The licence texts of Farseed and of everything linked in here, so they travel with the binary.
/// Written by scripts/third_party_notices.py.
const LICENCES: &str = include_str!("../THIRD-PARTY-NOTICES.txt");

/// A refused configuration needs its reason only; any other failure also shows the usage.
enum Failure {
    Refused(String),
    Other(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Failure {
        Failure::Other(error)
    }
}

impl From<&str> for Failure {
    fn from(error: &str) -> Failure {
        Failure::Other(error.into())
    }
}

async fn run(arguments: Vec<String>) -> Result<(), Failure> {
    let (command, rest) = arguments.split_first().ok_or("no command")?;
    match command.as_str() {
        "serve" => {
            let map = options(rest, &["--config"])?;
            let path = required(&map, "--config")?;
            let config = config::Config::load(Path::new(path)).map_err(Failure::Refused)?;
            // Also check automatic restarts and direct container starts.
            config
                .check()
                .map_err(|error| Failure::Refused(format!("{path}: {error}")))?;
            server::serve(config)
                .await
                .map_err(|error| Failure::Refused(format!("{path}: {error}")))
        }
        "paid-admin" => {
            let map = options(rest, &["--config", "--action"])?;
            let config = config::Config::load(Path::new(required(&map, "--config")?))
                .map_err(Failure::Refused)?;
            server::paid_admin(config, required(&map, "--action")?)
                .await
                .map_err(Failure::Refused)
        }
        "paid-health" => {
            let map = options(rest, &["--config", "--probe"])?;
            let config = config::Config::load(Path::new(required(&map, "--config")?))
                .map_err(Failure::Refused)?;
            server::paid_health(config, required(&map, "--probe")?)
                .await
                .map_err(Failure::Refused)
        }
        "check-config" => {
            let map = options(rest, &["--config"])?;
            let path = required(&map, "--config")?;
            let summary = config::Config::load(Path::new(path))
                .and_then(|config| config.check().map_err(|e| format!("{path}: {e}")))
                .map_err(Failure::Refused)?;
            println!("{path} is valid: {summary}");
            Ok(())
        }
        "agent" => {
            let map = options(
                rest,
                &["--relay", "--key-file", "--target", "--local", "--ca-file"],
            )?;
            let (relay, _) = config::relay_url(required(&map, "--relay")?)?;
            let target = config::Target::parse(required(&map, "--target")?)
                .ok_or("--target must be host:port")?;
            let local = required(&map, "--local")?;
            local
                .parse::<std::net::SocketAddr>()
                .map_err(|_| "--local must be an address:port such as 127.0.0.1:22")?;
            let secret = match map.get("--key-file") {
                Some(path) => read_key(Path::new(path))?,
                None => Secret::from_hex(
                    &std::env::var("FARSEED_RELAY_KEY_HEX")
                        .map_err(|_| "give --key-file or set FARSEED_RELAY_KEY_HEX")?,
                )?,
            };
            let roots = net::roots(map.get("--ca-file").map(PathBuf::from).as_deref())?;
            eprintln!("farseed-relay agent: key {}", secret.public_hex());
            agent::run(agent::Options {
                relay,
                secret,
                target,
                local: local.to_string(),
                roots: Some(Arc::new(roots)),
            })
            .await;
            Ok(())
        }
        "keygen" => {
            let map = options(rest, &["--out"])?;
            let public = keygen(Path::new(required(&map, "--out")?))?;
            println!("{public}");
            Ok(())
        }
        "pubkey" => {
            let map = options(rest, &["--key-file"])?;
            println!(
                "{}",
                read_key(Path::new(required(&map, "--key-file")?))?.public_hex()
            );
            Ok(())
        }
        _ => Err(format!("unknown command {command}").into()),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if matches!(arguments.as_slice(), [flag] if flag == "--version" || flag == "-V") {
        println!("{}", version());
        return ExitCode::SUCCESS;
    }
    if matches!(arguments.as_slice(), [word] if word == "licenses") {
        use std::io::Write;
        // A pager or `head` may close the pipe early.
        let _ = std::io::stdout().write_all(LICENCES.as_bytes());
        return ExitCode::SUCCESS;
    }
    if arguments.is_empty() || arguments[0] == "--help" {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match run(arguments).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Refused(error)) => {
            eprintln!("farseed-relay: {error}");
            ExitCode::from(2)
        }
        Err(Failure::Other(error)) => {
            eprintln!("farseed-relay: {error}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_names_the_crate_release() {
        assert_eq!(super::version(), "farseed-relay 1.0.0");
    }
}
