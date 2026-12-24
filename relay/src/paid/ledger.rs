use super::*;
use std::{
    fs::{self, Permissions},
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
};
use tokio::net::{UnixListener, UnixStream};

const ADMIN_SOCKET: &str = "admin.sock";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    pub passes: Book,
    pub blocked: BTreeSet<String>,
}

pub(super) fn private_dir(path: &Path) -> Result<(), ()> {
    let meta = fs::metadata(path).map_err(|_| ())?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(());
    }
    Ok(())
}

pub(super) fn load<T: serde::de::DeserializeOwned>(path: PathBuf) -> Result<Option<T>, ()> {
    if !path.try_exists().map_err(|_| ())? {
        return Ok(None);
    }
    serde_json::from_reader(crate::config::owner_only(&path).map_err(|_| ())?)
        .map(Some)
        .map_err(|_| ())
}

pub(super) fn replace(dir: &Path, name: &str, data: &impl Serialize) -> Result<(), ()> {
    let tmp = dir.join(format!("{name}.new"));
    let mut file = File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| ())?;
    serde_json::to_writer(&mut file, data).map_err(|_| ())?;
    file.sync_all().map_err(|_| ())?;
    fs::rename(tmp, dir.join(name)).map_err(|_| ())
}

fn copies(dir: &Path) -> Result<Vec<(u64, PathBuf)>, ()> {
    let mut copies = Vec::new();
    for entry in fs::read_dir(dir).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        if let Some(number) = name
            .to_str()
            .and_then(|n| n.strip_prefix("ledger-"))
            .and_then(|n| n.strip_suffix(".json"))
            .filter(|n| n.len() == 20)
            .and_then(|n| n.parse::<u64>().ok())
        {
            copies.push((number, entry.path()));
        }
    }
    copies.sort_unstable();
    Ok(copies)
}

/// Whether passes or blocks are missing here that a kept copy holds or may hold. Starting would
/// forget them, and the next copies would replace the good ones. The relay never removes either
/// kind of record, so an empty file counts as missing.
pub(super) fn lost(config: &Settings) -> Result<bool, ()> {
    let passes = load::<Book>(config.state_dir.join("passes.json"))?.is_none_or(|p| p.is_empty());
    let blocked = load::<BTreeSet<String>>(config.state_dir.join("blocked.json"))?
        .is_none_or(|b| b.is_empty());
    if !(passes || blocked) || !config.backup_dir.try_exists().map_err(|_| ())? {
        return Ok(false);
    }
    Ok(copies(&config.backup_dir)?
        .into_iter()
        .any(|(_, path)| match load::<Snapshot>(path) {
            Ok(Some(copy)) => {
                passes && !copy.passes.is_empty() || blocked && !copy.blocked.is_empty()
            }
            _ => true,
        }))
}

pub(super) fn copy(dir: &Path, snapshot: &Snapshot) -> Result<(), ()> {
    let directory = File::open(dir).map_err(|_| ())?;
    let previous = copies(dir)?;
    let sequence = previous
        .last()
        .map_or(Ok(1), |(n, _)| n.checked_add(1).ok_or(()))?;
    // If publication succeeded before the previous task stopped, recover its retention first.
    let excess = previous.len().saturating_sub(timing().backup_keep);
    for (_, path) in previous.iter().take(excess) {
        fs::remove_file(path).map_err(|_| ())?;
    }
    replace(dir, &format!("ledger-{sequence:020}.json"), snapshot)?;
    directory.sync_all().map_err(|_| ())?;
    if previous.len() >= timing().backup_keep {
        fs::remove_file(&previous[excess].1).map_err(|_| ())?;
        directory.sync_all().map_err(|_| ())?;
    }
    Ok(())
}

pub(super) fn admin_listener(path: &Path) -> Result<UnixListener, String> {
    let path = path.join(ADMIN_SOCKET);
    let unavailable = "local paid administration socket unavailable";
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => {
            fs::remove_file(&path).map_err(|_| unavailable)?
        }
        Ok(_) => return Err(unavailable.into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(unavailable.into()),
    }
    let listener = UnixListener::bind(&path).map_err(|_| unavailable)?;
    fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|_| unavailable)?;
    Ok(listener)
}

#[derive(Serialize, Deserialize)]
pub(super) enum Admin {
    Find(String),
    Revoke(String),
    Block(String),
}

async fn read<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
    limit: u64,
) -> Result<T, ()> {
    let mut request = Vec::new();
    stream
        .take(limit + 1)
        .read_to_end(&mut request)
        .await
        .map_err(|_| ())?;
    if request.len() as u64 > limit {
        return Err(());
    }
    serde_json::from_slice(&request).map_err(|_| ())
}

impl<B: Invoices> Paid<B> {
    pub(super) fn administer(&self, command: Admin) -> Result<Vec<String>, ()> {
        match command {
            Admin::Find(host) if policy::canonical(&host) => {
                let state = self.state.lock().unwrap();
                let mut keys: Vec<_> = state
                    .book
                    .iter()
                    .filter(|(_, pass)| pass.hosts.contains(&host))
                    .map(|(key, _)| key.clone())
                    .collect();
                keys.sort_unstable();
                Ok(keys)
            }
            Admin::Revoke(key) => {
                crate::config::public_key(&key).map_err(|_| ())?;
                self.revoke(&key)?;
                Ok(Vec::new())
            }
            Admin::Block(host) if policy::canonical(&host) => {
                let mut state = self.state.lock().unwrap();
                if !state.durable {
                    return Err(());
                }
                let mut next = state.blocked.clone();
                if next.insert(host) {
                    replace(&self.config.state_dir, "blocked.json", &next)?;
                    state.blocked = next;
                    state.durable = self.directory.sync_all().is_ok();
                    state.changes.send_replace(());
                }
                state.durable.then(Vec::new).ok_or(())
            }
            _ => Err(()),
        }
    }

    pub(crate) async fn admin(&self, listener: UnixListener) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            };
            let _ = tokio::time::timeout(timing().handshake_timeout, async {
                let reply = read(&mut stream, 512)
                    .await
                    .and_then(|request| self.administer(request));
                if let Ok(reply) = serde_json::to_vec(&reply) {
                    let _ = stream.write_all(&reply).await;
                }
            })
            .await;
        }
    }
}

pub(crate) async fn command(dir: &Path, op: &str) -> Result<(), String> {
    use std::io::{BufRead, IsTerminal, Read};
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err("paid-admin requires an interactive terminal".into());
    }
    let kind = match op {
        "find" => Admin::Find,
        "revoke" => Admin::Revoke,
        "block" => Admin::Block,
        _ => return Err("paid-admin action must be find, revoke or block".into()),
    };
    eprintln!("Enter the exact recorded destination or pass public key:");
    let mut input = String::new();
    std::io::stdin()
        .lock()
        .take(256)
        .read_line(&mut input)
        .map_err(|_| "cannot read command")?;
    let data = serde_json::to_vec(&kind(input.trim().into())).map_err(|_| "invalid command")?;
    let result = tokio::time::timeout(timing().handshake_timeout, async {
        let mut socket = UnixStream::connect(dir.join(ADMIN_SOCKET))
            .await
            .map_err(|_| ())?;
        socket.write_all(&data).await.map_err(|_| ())?;
        socket.shutdown().await.map_err(|_| ())?;
        read::<Result<Vec<String>, ()>>(&mut socket, 8 * 1024 * 1024).await?
    })
    .await
    .map_err(|_| "local administration timed out")?
    .map_err(|_| "local paid administration refused or unavailable")?;
    if op == "find" {
        for key in result {
            println!("{key}");
        }
    } else {
        println!("Applied.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn administration_and_copies_survive_restart() {
        let mut cfg = super::super::tests::fixture();
        cfg.backup_dir = cfg.state_dir.join("copies");
        fs::create_dir(&cfg.backup_dir).unwrap();
        let paid = Paid::load(&cfg, super::super::tests::Lab::default()).unwrap();
        let keys: Vec<_> = (0..2)
            .map(|_| auth::Secret::generate().public_hex())
            .collect();
        let destination = "destination.example";
        for key in &keys {
            paid.update(key, |_, _| {
                Ok(Pass {
                    expires: auth::now() + 100,
                    revoked: false,
                    hosts: BTreeSet::from([destination.into()]),
                    pending: None,
                    bound_invoice: None,
                })
            })
            .unwrap();
        }
        let matches = paid.administer(Admin::Find(destination.into())).unwrap();
        assert_eq!(
            matches.into_iter().collect::<BTreeSet<_>>(),
            keys.iter().cloned().collect()
        );
        {
            let stop = paid.terminated(&keys[0], destination, None);
            tokio::pin!(stop);
            tokio::select! { _ = &mut stop => panic!("stopped before revocation"), _ = tokio::task::yield_now() => {} }
            paid.administer(Admin::Revoke(keys[0].clone())).unwrap();
            tokio::time::timeout(timing().handshake_timeout, &mut stop)
                .await
                .unwrap();
        }
        {
            let stop = paid.terminated(&keys[1], destination, None);
            tokio::pin!(stop);
            tokio::select! { _ = &mut stop => panic!("stopped before block"), _ = tokio::task::yield_now() => {} }
            paid.administer(Admin::Block(destination.into())).unwrap();
            tokio::time::timeout(timing().handshake_timeout, &mut stop)
                .await
                .unwrap();
        }
        assert_eq!(
            paid.state
                .lock()
                .unwrap()
                .allowed(&keys[1], destination, auth::now()),
            Err(Refusal::Address)
        );
        {
            let state = paid.state.lock().unwrap();
            let snapshot = Snapshot {
                passes: state.book.clone(),
                blocked: state.blocked.clone(),
            };
            for _ in 0..(timing().backup_keep + 2) {
                copy(&cfg.backup_dir, &snapshot).unwrap();
            }
            let files = copies(&cfg.backup_dir).unwrap();
            assert_eq!(files.len(), timing().backup_keep);
            let copy: Snapshot = serde_json::from_reader(
                crate::config::owner_only(&files.last().unwrap().1).unwrap(),
            )
            .unwrap();
            assert_eq!(copy.passes.len(), 2);
            assert!(copy.passes[&keys[0]].revoked);
            assert_eq!(copy.blocked, snapshot.blocked);
        }
        drop(paid);
        let restored = Paid::load(&cfg, super::super::tests::Lab::default()).unwrap();
        assert_eq!(
            restored
                .state
                .lock()
                .unwrap()
                .allowed(&keys[0], destination, auth::now()),
            Err(Refusal::Pass)
        );
        assert_eq!(
            restored
                .state
                .lock()
                .unwrap()
                .allowed(&keys[1], destination, auth::now()),
            Err(Refusal::Address)
        );
        drop(restored);
        fs::remove_dir_all(cfg.state_dir).unwrap();
    }

    #[test]
    fn missing_records_stop_the_start_while_a_copy_holds_them() {
        let pass = r#"{"expires":1,"revoked":true,"hosts":[]}"#;
        let key = auth::Secret::generate().public_hex();
        let passes = format!(r#"{{"{key}":{pass}}}"#);
        let full = format!(r#"{{"passes":{passes},"blocked":["blocked.example"]}}"#);
        let no_blocks = format!(r#"{{"passes":{passes},"blocked":[]}}"#);
        let empty = r#"{"passes":{},"blocked":[]}"#;
        let blocks = r#"["blocked.example"]"#;
        // Kept copies from old to new, passes.json, blocked.json, and whether the relay starts.
        type Case<'a> = (&'a [&'a str], Option<&'a str>, Option<&'a str>, bool);
        let cases: [Case; 13] = [
            (&[&full], None, None, false),
            (&[&full, empty], None, None, false),
            (&[&full], Some(&passes), None, false),
            (&[&full], None, Some(blocks), false),
            (&[&full], Some("{}"), Some(blocks), false),
            (&[&full], Some(&passes), Some("[]"), false),
            (&["{"], None, None, false),
            (&[&no_blocks, "{"], Some(&passes), None, false),
            (&[&full], Some(&passes), Some(blocks), true),
            (&["{"], Some(&passes), Some(blocks), true),
            (&[&no_blocks], Some(&passes), None, true),
            (&[empty], Some("{}"), None, true),
            (&[], None, None, true),
        ];
        for (number, (kept, passes, blocked, starts)) in cases.into_iter().enumerate() {
            let mut cfg = super::super::tests::fixture();
            cfg.backup_dir = cfg.state_dir.join("copies");
            fs::create_dir(&cfg.backup_dir).unwrap();
            let write = |path: PathBuf, text: &str| {
                fs::write(&path, text).unwrap();
                fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
            };
            for (n, text) in kept.iter().enumerate() {
                write(cfg.backup_dir.join(format!("ledger-{n:020}.json")), text);
            }
            for (name, text) in [("passes.json", passes), ("blocked.json", blocked)] {
                if let Some(text) = text {
                    write(cfg.state_dir.join(name), text);
                }
            }
            let relay = Paid::load(&cfg, super::super::tests::Lab::default());
            assert_eq!(relay.is_ok(), starts, "case {number}");
            assert_eq!(lost(&cfg), Ok(!starts), "case {number}");
            drop(relay);
            fs::remove_dir_all(cfg.state_dir).unwrap();
        }
    }
}
