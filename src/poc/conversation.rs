//! The AI gate's conversation: one chat-completions request per turn, answered through the one
//! offered `reply` tool. A reply only names a card for the page to open; it never runs, pays,
//! rents, pairs, installs or removes anything (security matrix A stays tap-to-confirm).
//!
//! The page keeps the transcript in memory and sends it with each turn; nothing here is written
//! to the journal. Secret-shaped text is refused before any request is built.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// One typed or spoken turn.
pub const TURN_BYTES: usize = 1400;
/// Earlier messages sent with a turn: the newest ones, within both bounds.
pub const HISTORY_MESSAGES: usize = 24;
pub const HISTORY_BYTES: usize = 24 * 1024;
/// What the page shows and speaks for one reply.
pub const SPEAK_BYTES: usize = 700;
pub const COMPLETION_TOKENS: u32 = 1024;
pub const RESPONSE_BYTES: usize = 256 * 1024;
/// A turn that has not answered by then counts as an AI that is not answering.
pub const TIMEOUT_MS: i32 = 60_000;

/// Error codes the page acts on.
pub const SECRET: &str = "secret";
pub const NO_AI: &str = "no_ai";
pub const INVALID: &str = "invalid";
pub const MALFORMED: &str = "malformed";
pub const WITHHELD: &str = "withheld";
/// The AI was lost: its credit ran out, your own AI refused the request, or it stopped answering.
pub const EXHAUSTED: &str = "exhausted";
pub const REFUSED: &str = "refused";
pub const DOWN: &str = "down";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Pt,
    Es,
}

impl Lang {
    fn name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Pt => "Brazilian Portuguese",
            Lang::Es => "Spanish",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Assistant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: Role,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Turn {
    pub lang: Lang,
    #[serde(default)]
    pub history: Vec<Message>,
    /// Absent for the opening question.
    #[serde(default)]
    pub text: Option<String>,
    /// How many servers the vault holds: a count, never a name or address.
    #[serde(default)]
    pub servers: u32,
}

impl Turn {
    pub fn parse(request: &str) -> Result<Self, &'static str> {
        let turn: Turn = serde_json::from_str(request).map_err(|_| INVALID)?;
        if turn.history.len() > HISTORY_MESSAGES {
            return Err(INVALID);
        }
        let mut total = 0usize;
        for message in &turn.history {
            if message.text.trim().is_empty() || message.text.len() > SPEAK_BYTES.max(TURN_BYTES) {
                return Err(INVALID);
            }
            total += message.text.len();
        }
        if total > HISTORY_BYTES {
            return Err(INVALID);
        }
        if let Some(text) = &turn.text
            && (text.trim().is_empty() || text.len() > TURN_BYTES)
        {
            return Err(INVALID);
        }
        // Earlier user turns were checked when typed, but check again: the page is not trusted
        // to have dropped them.
        let user_texts = turn
            .history
            .iter()
            .filter(|message| message.role == Role::User)
            .map(|message| message.text.as_str())
            .chain(turn.text.as_deref());
        for text in user_texts {
            if secret_shaped(text) {
                return Err(SECRET);
            }
        }
        Ok(turn)
    }
}

/// Where a reply may lead: each names one existing card, which acts only after a tap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    AddCredit,
    RentServer,
    PairServer,
    CheckHealth,
    OpenServer,
    InstallTools,
    EnterSecret,
    RemoveServer,
}

const ACTIONS: [&str; 8] = [
    "add_credit",
    "rent_server",
    "pair_server",
    "check_health",
    "open_server",
    "install_tools",
    "enter_secret",
    "remove_server",
];

const TOOLS: [&str; 6] = [
    "hermes",
    "openclaw",
    "claude-code",
    "codex",
    "antigravity",
    "t3code",
];

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Reply {
    pub speak: String,
    pub ui_card: Option<Action>,
    pub card_payload: Value,
    pub proposed_action: Option<Action>,
}

fn system_prompt(lang: Lang, servers: u32) -> String {
    format!(
        "You are the setup assistant inside Farseed, a phone app that rents a new Linux server or \
connects one the user already has, and installs the Standard AI Bundle on it: Hermes (the default \
assistant), OpenClaw, Claude Code, Codex, Antigravity, and T3 Code, the app in which the user talks \
to these agents from the phone. The user has {servers} saved server(s).\n\
Answer only by calling the reply tool.\n\
- speak: at most three short sentences in {language}, plain text for the screen and for speech. \
No commands, file paths, web addresses or markdown.\n\
- Ask one question at a time and lead the user to a working server: rented or their own, region, \
image and tools are yours to propose.\n\
- You never pay, rent, pair, install, change or remove anything. To move on, set proposed_action \
and the user confirms it on the card: add_credit (top up AI credit), rent_server (choose and order \
a new cloud server), pair_server (connect a server the user already has), check_health (show the \
saved servers' health), open_server (one saved server; card_payload.machine), install_tools \
(card_payload.tools from hermes, openclaw, claude-code, codex, antigravity, t3code; always with \
t3code unless the user does not want it), remove_server \
(card_payload.machine).\n\
- Never ask for a password, passphrase, key, token, recovery words or pairing code. If one is \
needed, set proposed_action to enter_secret and say it goes in the protected field.",
        language = lang.name(),
    )
}

fn reply_tool() -> Value {
    json!({
        "type": "function",
        "function": {
            "name": "reply",
            "description": "What to show and say to the user, and the one card to offer, if any.",
            "parameters": {
                "type": "object",
                "properties": {
                    "speak": {"type": "string", "description": "Plain text, at most three short sentences."},
                    "proposed_action": {"type": ["string", "null"], "enum": [
                        "add_credit", "rent_server", "pair_server", "check_health", "open_server",
                        "install_tools", "enter_secret", "remove_server", null]},
                    "card_payload": {"type": ["object", "null"], "properties": {
                        "machine": {"type": "string"},
                        "tools": {"type": "array", "items": {"type": "string", "enum": TOOLS}},
                        "region": {"type": "string"},
                        "image": {"type": "string"},
                        "plan": {"type": "string"}
                    }, "additionalProperties": false}
                },
                "required": ["speak"],
                "additionalProperties": false
            }
        }
    })
}

const OPENING: &str = "[The user has just turned on the AI. Greet them in one short sentence and ask \
what they want to set up.]";

/// The chat-completions body for one turn. Only the model id, the turn and its history go out.
pub fn request_body(model: &str, turn: &Turn) -> Value {
    let mut messages =
        vec![json!({"role": "system", "content": system_prompt(turn.lang, turn.servers)})];
    for message in &turn.history {
        let role = match message.role {
            Role::User => "user",
            Role::Assistant => "assistant",
        };
        messages.push(json!({"role": role, "content": message.text}));
    }
    messages.push(json!({"role": "user", "content": turn.text.as_deref().unwrap_or(OPENING)}));
    json!({
        "model": model,
        "max_tokens": COMPLETION_TOKENS,
        "messages": messages,
        "tools": [reply_tool()],
        "tool_choice": {"type": "function", "function": {"name": "reply"}},
    })
}

fn plain(text: &str, limit: usize) -> Option<&str> {
    let text = text.trim();
    (!text.is_empty()
        && text.len() <= limit
        && text
            .chars()
            .all(|c| !c.is_control() && !matches!(c, '<' | '>' | '`')))
    .then_some(text)
}

fn action(value: &Value) -> Result<Option<Action>, &'static str> {
    match value {
        Value::Null => Ok(None),
        Value::String(name) if name.is_empty() || name == "none" => Ok(None),
        Value::String(name) if ACTIONS.contains(&name.as_str()) => {
            serde_json::from_value(value.clone()).map_err(|_| MALFORMED)
        }
        _ => Err(MALFORMED),
    }
}

/// Keeps only the payload fields a card can use, each in its own narrow shape.
fn payload(value: &Value) -> Value {
    let Some(object) = value.as_object() else {
        return Value::Null;
    };
    let mut kept = serde_json::Map::new();
    if let Some(machine) = object.get("machine").and_then(Value::as_str)
        && !machine.is_empty()
        && machine.len() <= 64
        && machine
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        kept.insert("machine".into(), machine.into());
    }
    if let Some(tools) = object.get("tools").and_then(Value::as_array) {
        let mut chosen: Vec<&str> = Vec::new();
        for tool in tools.iter().filter_map(Value::as_str) {
            if TOOLS.contains(&tool) && !chosen.contains(&tool) {
                chosen.push(tool);
            }
        }
        if !chosen.is_empty() {
            kept.insert("tools".into(), chosen.into());
        }
    }
    for field in ["region", "image", "plan"] {
        if let Some(text) = object
            .get(field)
            .and_then(Value::as_str)
            .and_then(|t| plain(t, 64))
        {
            kept.insert(field.into(), text.into());
        }
    }
    if kept.is_empty() {
        Value::Null
    } else {
        Value::Object(kept)
    }
}

fn shorten(text: &str) -> String {
    let text = text.trim();
    if text.len() <= SPEAK_BYTES {
        return text.into();
    }
    let mut end = SPEAK_BYTES - '…'.len_utf8();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", text[..end].trim_end())
}

/// A provider response as a reply: the `reply` tool call, or, from a model without tools, its
/// plain text. Anything else is malformed.
pub fn parse_reply(bytes: &[u8]) -> Result<Reply, &'static str> {
    let response: Value = serde_json::from_slice(bytes).map_err(|_| MALFORMED)?;
    let message = &response["choices"][0]["message"];
    let call = message["tool_calls"]
        .as_array()
        .and_then(|calls| calls.iter().find(|c| c["function"]["name"] == "reply"));
    let (speak, proposed, card_payload) = if let Some(call) = call {
        let arguments: Value = match &call["function"]["arguments"] {
            Value::String(text) => serde_json::from_str(text).map_err(|_| MALFORMED)?,
            Value::Object(_) => call["function"]["arguments"].clone(),
            _ => return Err(MALFORMED),
        };
        let speak = arguments["speak"].as_str().ok_or(MALFORMED)?.to_owned();
        let proposed = action(&arguments["proposed_action"])?;
        (speak, proposed, payload(&arguments["card_payload"]))
    } else {
        let text = message["content"].as_str().ok_or(MALFORMED)?.to_owned();
        (text, None, Value::Null)
    };
    let speak: String = speak
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    let speak = shorten(&speak);
    if speak.is_empty() {
        return Err(MALFORMED);
    }
    Ok(Reply {
        speak,
        ui_card: proposed,
        card_payload,
        proposed_action: proposed,
    })
}

/// Which loss a refused or failed request means: the credit ran out, your own AI refused the
/// key or the request, or the AI is not answering.
pub fn lost(status: Option<u16>, credit: bool, balance: Option<f64>) -> &'static str {
    match status {
        Some(401..=403 | 429) if credit && balance.is_some_and(|b| b <= 0.0) => EXHAUSTED,
        Some(402) if credit => EXHAUSTED,
        Some(401 | 403) if !credit => REFUSED,
        _ => DOWN,
    }
}

fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            'ñ' => 'n',
            other => other,
        })
        .collect()
}

const SECRET_WORDS: [&str; 15] = [
    "password",
    "passphrase",
    "senha",
    "contrasena",
    "clave",
    "chave",
    "token",
    "api key",
    "apikey",
    "secret",
    "segredo",
    "secreto",
    "seed phrase",
    "recovery phrase",
    "frase de recuperacao",
];
const LINKS: [&str; 7] = ["is", "e", "es", "equals", "=", ":", "eh"];
const OWNERS: [&str; 6] = ["my", "minha", "meu", "mi", "mis", "our"];

fn token_shaped(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let tail =
        |prefix: &str, min: usize| lower.starts_with(prefix) && word.len() >= prefix.len() + min;
    if tail("sk-", 8)
        || tail("sk_", 8)
        || tail("xoxb-", 8)
        || tail("xoxp-", 8)
        || tail("glpat-", 12)
        || tail("github_pat_", 12)
        || tail("nsec1", 40)
        || tail("tskey-", 10)
    {
        return true;
    }
    if ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|p| tail(p, 16))
    {
        return true;
    }
    if lower.starts_with("akia")
        && word.len() == 20
        && word[4..].bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    if lower.starts_with("eyj") && word.matches('.').count() == 2 && word.len() >= 24 {
        return true;
    }
    // A long run of letters and digits mixed together reads as a key, not a word.
    word.len() >= 32
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_+/=".contains(&b))
        && word.bytes().any(|b| b.is_ascii_digit())
        && word.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Text that looks like a secret: a passphrase, a key or token, recovery words, or a pairing or
/// access code. It is never sent to the AI or kept in a transcript.
pub fn secret_shaped(text: &str) -> bool {
    let folded = fold(text);
    if folded.contains("farseed-pair-v1") || folded.contains("farseed-access-v1") {
        return true;
    }
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || "\"'`,;()[]{}<>".contains(c))
        .filter(|w| !w.is_empty())
        .collect();
    if words
        .iter()
        .any(|w| token_shaped(w.trim_end_matches(['.', '!', '?'])))
    {
        return true;
    }
    let plain: Vec<String> = folded
        .split(|c: char| !(c.is_alphanumeric() || c == '=' || c == ':'))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect();
    let joined = format!(" {} ", plain.join(" "));
    if joined.contains(" bearer ") {
        return true;
    }
    for word in SECRET_WORDS {
        let mut rest = joined.as_str();
        while let Some(at) = rest.find(&format!(" {word}")) {
            let before = rest[..at].split(' ').next_back().unwrap_or("");
            let after = rest[at + word.len() + 1..].trim_start();
            let mut next = after.split(' ');
            let first = next.next().unwrap_or("");
            let second = next.next().unwrap_or("");
            // "password: x", "my password is x", "minha senha é x", "token=x"
            if (first.starts_with(':') || first.starts_with('=')) && first.len() > 1
                || LINKS.contains(&first) && !second.is_empty()
                || OWNERS.contains(&before) && !first.is_empty()
            {
                return true;
            }
            rest = &rest[at + 1..];
        }
    }
    // Eight or more recovery-phrase words in a row.
    let list = crate::seed::english_words();
    let mut run = 0;
    for word in folded.split(|c: char| !c.is_ascii_lowercase()) {
        if word.is_empty() {
            continue;
        }
        if list.binary_search(&word).is_ok() {
            run += 1;
            if run >= 8 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod browser;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
