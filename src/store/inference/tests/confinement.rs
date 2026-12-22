use super::*;
use std::io::Write;

fn emit(row: impl FnOnce() -> String) {
    if let Some(path) = std::env::var_os("FARSEED_JOURNAL") {
        let mut log = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(log, "{}", row()).unwrap();
    }
}

pub(crate) fn ending(id: &str) {
    emit(|| format!("end {id}"));
}

pub(super) fn sent(r: &Request) {
    if r.path == "/revoke" {
        emit(|| "cleanup".into());
    } else if !r.body.is_empty() && !r.session.is_empty() {
        emit(|| format!("body {}", r.session));
    }
}

pub(crate) fn committed<S: Storage>(store: &Store<S>, event: &Event) {
    use InferenceIntent::*;
    if std::env::var_os("FARSEED_JOURNAL").is_none() {
        return;
    }
    match event {
        Event::Seed { .. } => emit(|| "begin".into()),
        Event::Exposure(e) => emit(|| format!("open {}", e.session)),
        Event::End(e) => ending(&e.session),
        Event::Intent(i) => {
            if let Some(id) = i.provenance.as_ref().and_then(|p| p.session.as_ref()) {
                emit(|| format!("command {id}"));
            }
        }
        Event::InferenceIntent(AccountRead { session, call }) => {
            emit(|| format!("read {session} {call}"));
        }
        Event::InferenceIntent(Mint { session, cap, .. }) => emit(|| {
            let limits = store.inference.limits.borrow();
            let approved = limits[session].confirmed.cap_hundredths;
            format!("mint {session} {approved} {cap}")
        }),
        Event::InferenceTerminal(t) => match &store.inference.calls[&t.call].intent {
            AccountRead { session, call } => emit(|| {
                let off = (200..300).contains(&t.status) && t.automatic_top_up == Some(false);
                format!("answer {session} {call} {off}")
            }),
            Completion { session, .. } => {
                if let Some(amount) = &t.spend {
                    emit(|| format!("charge {session} {amount}"));
                }
            }
            _ => {}
        },
        _ => {}
    }
}
