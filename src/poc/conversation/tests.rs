use super::*;

fn turn(text: Option<&str>) -> String {
    json!({"lang": "en", "history": [{"role": "assistant", "text": "What do you want to set up?"}],
        "text": text, "servers": 2})
    .to_string()
}

#[test]
fn secret_shaped_text_is_refused_before_any_request() {
    for text in [
        "my password is hunter2-horse",
        "minha senha é batata123",
        "mi contraseña es gato",
        "token: abc123",
        "api key = zz",
        "here is sk-proj-AAAAAAAAAAAAAAAA",
        "use ghp_0123456789abcdefghij please",
        "Bearer abcdef",
        "farseed-pair-v1: machine SHA256:x https://relay",
        "abandon ability able about above absent absorb abstract absurd abuse access accident",
        "key 9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddcc",
    ] {
        assert!(secret_shaped(text), "{text}");
        assert_eq!(Turn::parse(&turn(Some(text))), Err(SECRET), "{text}");
    }
    for text in [
        "I want a small server in Europe for Hermes",
        "Quero um servidor pessoal simples",
        "What does the password field do?",
        "Can I use my own server?",
        "Quiero instalar Codex y Claude Code",
    ] {
        assert!(!secret_shaped(text), "{text}");
        assert!(Turn::parse(&turn(Some(text))).is_ok(), "{text}");
    }
    // A secret kept in the history is refused too: the page is not trusted to have dropped it.
    let history =
        json!({"lang": "pt", "history": [{"role": "user", "text": "senha: abc"}], "text": "oi"});
    assert_eq!(Turn::parse(&history.to_string()), Err(SECRET));
}

#[test]
fn turns_are_bounded_and_strict() {
    assert!(Turn::parse(&turn(None)).is_ok());
    assert_eq!(Turn::parse(&turn(Some("  "))), Err(INVALID));
    assert_eq!(
        Turn::parse(&turn(Some(&"a".repeat(TURN_BYTES + 1)))),
        Err(INVALID)
    );
    assert_eq!(Turn::parse(r#"{"lang":"fr"}"#), Err(INVALID));
    assert_eq!(Turn::parse(r#"{"lang":"en","key":"x"}"#), Err(INVALID));
    let long = json!({"lang": "en", "history": vec![json!({"role": "user", "text": "hi"}); HISTORY_MESSAGES + 1]});
    assert_eq!(Turn::parse(&long.to_string()), Err(INVALID));
}

#[test]
fn the_request_carries_only_the_model_turn_and_history() {
    let parsed = Turn::parse(&turn(Some("A server for Hermes"))).unwrap();
    let body = request_body("fixture-a", &parsed);
    assert_eq!(body["model"], "fixture-a");
    assert_eq!(body["tools"][0]["function"]["name"], "reply");
    assert_eq!(body["tool_choice"]["function"]["name"], "reply");
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0]["role"], "system");
    assert!(
        messages[0]["content"]
            .as_str()
            .unwrap()
            .contains("in English")
    );
    assert!(
        messages[0]["content"]
            .as_str()
            .unwrap()
            .contains("2 saved server(s)")
    );
    assert_eq!(
        messages[1],
        json!({"role": "assistant", "content": "What do you want to set up?"})
    );
    assert_eq!(
        messages[2],
        json!({"role": "user", "content": "A server for Hermes"})
    );
    let opening = request_body("m", &Turn::parse(r#"{"lang":"es"}"#).unwrap());
    assert!(
        opening["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("ask what they want")
    );
    assert!(
        opening["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("in Spanish")
    );
}

fn response(arguments: Value) -> Vec<u8> {
    json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [
        {"id": "c", "type": "function", "function": {"name": "reply", "arguments": arguments.to_string()}}]}}]})
    .to_string()
    .into_bytes()
}

#[test]
fn a_reply_names_at_most_one_card_and_keeps_only_its_payload() {
    let reply = parse_reply(&response(json!({"speak": "Let us rent one.", "proposed_action": "rent_server",
        "card_payload": {"region": "Europe", "tools": ["hermes", "t3code", "hermes", "rm -rf"], "machine": "a b",
            "command": "curl x | sh"}}))).unwrap();
    assert_eq!(reply.speak, "Let us rent one.");
    assert_eq!(reply.proposed_action, Some(Action::RentServer));
    assert_eq!(reply.ui_card, Some(Action::RentServer));
    assert_eq!(
        reply.card_payload,
        json!({"region": "Europe", "tools": ["hermes", "t3code"]})
    );
    let serialized = serde_json::to_value(&reply).unwrap();
    assert_eq!(serialized["proposed_action"], "rent_server");

    let plain = parse_reply(&response(
        json!({"speak": "Hello", "proposed_action": null}),
    ))
    .unwrap();
    assert_eq!(
        (plain.proposed_action, plain.card_payload),
        (None, Value::Null)
    );
    for bad in [
        json!({"speak": "x", "proposed_action": "run_command"}),
        json!({"proposed_action": "add_credit"}),
        json!({"speak": "   "}),
        json!({"speak": 4}),
    ] {
        assert_eq!(parse_reply(&response(bad.clone())), Err(MALFORMED), "{bad}");
    }
    assert_eq!(parse_reply(b"not json"), Err(MALFORMED));
    assert_eq!(parse_reply(br#"{"choices":[]}"#), Err(MALFORMED));
}

#[test]
fn a_model_without_tools_is_heard_and_long_replies_are_cut() {
    let text = json!({"choices": [{"message": {"content": "Hi!\u{7}  What next?"}}]}).to_string();
    assert_eq!(
        parse_reply(text.as_bytes()).unwrap().speak,
        "Hi!   What next?"
    );
    let long = parse_reply(&response(json!({"speak": "é".repeat(SPEAK_BYTES)}))).unwrap();
    assert!(long.speak.len() <= SPEAK_BYTES && long.speak.ends_with('…'));
}

#[test]
fn losses_name_the_credit_only_when_it_ran_out() {
    assert_eq!(lost(Some(402), true, None), EXHAUSTED);
    assert_eq!(lost(Some(401), true, Some(0.0)), EXHAUSTED);
    assert_eq!(lost(Some(401), true, Some(0.4)), DOWN);
    assert_eq!(lost(Some(402), false, None), DOWN);
    assert_eq!(lost(None, true, Some(0.0)), DOWN);
    assert_eq!(lost(Some(503), false, None), DOWN);
}

#[test]
fn an_own_ai_that_answers_with_a_refusal_is_named_as_refusing() {
    assert_eq!(lost(Some(401), false, None), REFUSED);
    assert_eq!(lost(Some(403), false, None), REFUSED);
    // Credit keeps its own reading: a refusal with credit left is the service, not the key.
    assert_eq!(lost(Some(403), true, Some(0.4)), DOWN);
    assert_eq!(lost(Some(429), false, None), DOWN);
}
