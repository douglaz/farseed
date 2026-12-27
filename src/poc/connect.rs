//! Connects T3 Code on a server to the person's T3 account, for the page. T3 Code gives a link with a
//! short code; whoever opens it and approves controls the server. So the code goes from the server to
//! the unlocked page that asked and nowhere else: no journal record, log line or AI request holds it.
//! On the server it lies in a folder that only root reads, until it is used or expires.
use serde::{Deserialize, Serialize};

const LINK: &str = "https://accounts.t3.codes/device?user_code=";
/// T3 Code gives a link ten minutes.
const LINK_SECONDS: u32 = 600;

/// What one session does. The command is written here from this word alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// How T3 Code stands now, with a link that still waits.
    Read,
    /// The link that still waits, or a new one.
    Link,
    /// Waits a while for the person's approval, and says at once when it came.
    Wait,
    /// Signs T3 Code on this server out of the T3 account.
    Disconnect,
}

impl Step {
    /// A look or a wait leaves the server as it is, and work may start beside it.
    pub fn changes(self) -> bool {
        matches!(self, Step::Link | Step::Disconnect)
    }
}

/// What the server said of T3 Code's connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum State {
    /// T3 Code itself says that other devices reach this server through the account.
    Connected,
    /// The account holds this server, but T3 Code's own check does not reach it now. That check also fails
    /// for minutes after an approval or a restart, and at times while devices do reach the server.
    Linked,
    /// Approved, but not taken up by the account yet.
    Joining,
    /// A link waits for the person.
    Waiting {
        url: String,
        code: String,
        seconds: u32,
    },
    /// Not connected, and what became of the last link when that is known.
    Off {
        why: Option<Ended>,
    },
    /// T3 Code was not set up here as Farseed's service, or its service does not run.
    Missing,
    Stopped,
    /// The person's own service file does not keep T3 Code on this server alone. Once connected, T3 Code
    /// would also listen on the network, so no link is asked for.
    Open,
    /// T3 Code did not do what was asked.
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    Expired,
    Denied,
    Failed,
}

// `$R` waits for the approval as a unit of its own, so it outlives this connection, and then starts T3
// Code again, which is how T3 Code takes the approval up. The "yes" answers its one question: whether
// it may download the tunnel program that the person approved with the setup.
const SCRIPT: &str = r#"set -uf
LC_ALL=C
export LC_ALL
umask 077
@LOGIN@
X=farseed-t3-link
D=/run/farseed-t3
T=$H/.local/bin/t3
say() { echo "t3 $*"; exit 0; }
[ "$(id -u)" = 0 ] || say failed
[ -x "$T" ] && [ -e /etc/systemd/system/t3code.service ] || say missing
systemctl is-active --quiet t3code.service || say stopped
t3() { t=$1; shift; au env T3CODE_HOME="$H/.t3" timeout -k 5 "$t" "$T" connect "$@"; }
look() {
j=$(t3 40 status --json 2>/dev/null | tr -d ' \t\r\n')
S=failed
has '"desired":' || return 0
S=off
has '"desired":true' && ! has '"revoked":true' || return 0
S=joining
has '"linked":true' || return 0
S=linked
if has '"status":"reachable"'; then S=on; fi
}
has() { case $j in *"$1"*) ;; *) return 1 ;; esac; }
live() { systemctl is-active --quiet $X; }
shown() {
live || return 1
u=$(grep -o 'https://accounts\.t3\.codes/device?user_code=[A-Za-z0-9-]*' "$D/out" 2>/dev/null | head -n 1)
[ -n "$u" ] || return 1
l=$((@SECONDS@ - $(date +%s) + $(cat "$D/start")))
[ $l -gt 0 ]
}
# What became of a link whose unit has ended.
ended() {
live || rm -f "$D/out"
w=$(cat "$D/why" 2>/dev/null)
}
case @STEP@ in
read)
if shown; then say waiting $l "$u"; fi
look
ended
[ $S = off ] || say $S
say off $w ;;
link)
if shown; then say waiting $l "$u"; fi
look
case $S in on|linked) say $S ;; esac
systemctl show -p Environment -p ExecStart t3code.service | grep -Eq '(T3CODE_HOST=|--host[= ])(127\.0\.0\.1|localhost|::1)([ ;]|$)' || say open
systemctl stop $X 2>/dev/null
rm -rf "$D"
mkdir -m 700 "$D" || say failed
date +%s >"$D/start"
cat >"$D/run" <<R
yes y | { sudo -n -u '$U' -H env T3CODE_HOME='$H/.t3' PATH='$H/.local/bin:/usr/bin:/bin' '$T' connect link --headless; echo \$? >$D/end; }
if [ "\$(cat $D/end)" = 0 ]; then rm -f $D/out; systemctl restart t3code.service; exit; fi
w=failed
if grep -qi 'timed out' $D/out; then w=expired; fi
if grep -qi 'denied' $D/out; then w=denied; fi
echo \$w >$D/why
rm -f $D/out
R
systemd-run -q --collect -u $X -p RuntimeMaxSec=900 -p StandardOutput=append:$D/out -p StandardError=append:$D/out sh "$D/run" >/dev/null 2>&1 || say failed
i=0
until shown; do
live && [ $i -lt 60 ] || { systemctl stop $X 2>/dev/null; rm -rf "$D"; say failed; }
i=$((i+1)); sleep 1
done
say waiting $l "$u" ;;
wait)
i=0
while live && [ $i -lt 22 ]; do i=$((i+1)); sleep 2; done
if shown; then say waiting $l "$u"; fi
ended
[ -z "$w" ] || say off $w
n=$(($(date +%s) + 20))
while look; { [ $S = joining ] || [ $S = linked ]; } && [ $(($(date +%s) + 3)) -lt $n ]; do sleep 3; done
say $S ;;
disconnect)
systemctl stop $X 2>/dev/null
rm -rf "$D"
t3 60 logout >/dev/null 2>&1
look
[ $S = off ] || say failed
say off ;;
esac
"#;

impl Step {
    pub fn command(self) -> String {
        let word = match self {
            Step::Read => "read",
            Step::Link => "link",
            Step::Wait => "wait",
            Step::Disconnect => "disconnect",
        };
        SCRIPT
            .replace("@LOGIN@", super::restore_points::LOGIN)
            .replace("@SECONDS@", &LINK_SECONDS.to_string())
            .replace("@STEP@", word)
    }
}

impl State {
    /// The script's one line. Anything else, also a link to another place, is no answer.
    pub fn read(exit: Option<u32>, output: &str) -> Option<State> {
        let line = output.trim_end().strip_prefix("t3 ")?;
        if exit != Some(0) || line.contains('\n') {
            return None;
        }
        Some(match line.split(' ').collect::<Vec<_>>()[..] {
            ["on"] => State::Connected,
            ["linked"] => State::Linked,
            ["joining"] => State::Joining,
            ["off"] => State::Off { why: None },
            ["off", "expired"] => State::Off {
                why: Some(Ended::Expired),
            },
            ["off", "denied"] => State::Off {
                why: Some(Ended::Denied),
            },
            ["off", "failed"] => State::Off {
                why: Some(Ended::Failed),
            },
            ["missing"] => State::Missing,
            ["stopped"] => State::Stopped,
            ["open"] => State::Open,
            ["failed"] => State::Failed,
            ["waiting", seconds, url] => {
                let code = url.strip_prefix(LINK)?;
                let known = (4..=32).contains(&code.len())
                    && code
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
                let seconds = seconds.parse().ok().filter(|left| *left <= LINK_SECONDS)?;
                known.then(|| State::Waiting {
                    url: url.into(),
                    code: code.into(),
                    seconds,
                })?
            }
            _ => return None,
        })
    }
}

#[cfg(target_arch = "wasm32")]
mod page {
    use super::{State, Step};
    use crate::harness::Refusal;
    use crate::worker::local;
    use serde_json::json;

    const OUTPUT_LIMIT: usize = 4096;
    const DEADLINE_MS: i32 = 130_000;
    const LOCKED: &str = "Unlock before connecting T3 Code.";
    const NO_ANSWER: &str = "The server did not answer. Check that it is on, then try again.";

    async fn session(machine: &str, step: Step) -> Result<State, String> {
        let continuation = crate::lifecycle::owner().continuation()?;
        let (session, target, pins) = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer.store().ok_or(LOCKED)?;
            let opened = store.connect_open(machine, step).await.map_err(|why| {
                if why != "already bound" {
                    why
                } else if store.machine_bound(machine) {
                    "A work session is open on this server. End it first, then connect T3 Code."
                        .into()
                } else {
                    "This server is being read right now. Try again in a moment.".into()
                }
            })?;
            let session = store.live_probe_session(&opened)?;
            match crate::poc::targets::resolve(store, machine) {
                Ok((target, pins)) => (session, target, pins),
                Err(why) => {
                    store.probe_close(&opened);
                    return Err(why);
                }
            }
        };
        let outcome = crate::harness::probe_read(
            &pins,
            &mut crate::poc::health::FixedJournal,
            &target,
            &session,
            OUTPUT_LIMIT,
            false,
            DEADLINE_MS,
        )
        .await;
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        let current = store.check_probe_session(&session).is_ok() && continuation.check().is_ok();
        store.probe_close(&session.identity);
        if !current {
            return Err(NO_ANSWER.into());
        }
        match outcome {
            Ok((bytes, status, false)) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| State::read(status, text))
                .ok_or_else(|| {
                    "T3 Code on this server gave an answer that Farseed does not know. Try again; if it stays, a newer Farseed may be needed.".into()
                }),
            Err(Refusal::HostKey { .. }) => Err("The server answered with a different host key than the saved one, so nothing was sent. If you reinstalled it, pair it again with a fresh pairing code.".into()),
            _ => Err(NO_ANSWER.into()),
        }
    }

    /// One request of the page about T3 Code's connection: a closed word, never command text.
    #[wasm_bindgen::prelude::wasm_bindgen]
    pub async fn poc_connect(machine: String, step: String) -> String {
        let step = serde_json::from_value(json!(step));
        match step {
            Ok(step) => match session(&machine, step).await {
                Ok(state) => json!({"connection": state}),
                Err(why) => json!({"error": why}),
            },
            Err(_) => json!({"error": "This is not a request about T3 Code."}),
        }
        .to_string()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
