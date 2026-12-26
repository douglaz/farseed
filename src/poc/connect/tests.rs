use super::*;

#[test]
fn only_the_scripts_own_lines_are_an_answer_and_only_t3s_own_link_is_shown() {
    let read = |line: &str| State::read(Some(0), line);
    assert_eq!(
        read("t3 waiting 540 https://accounts.t3.codes/device?user_code=ABCD-1234\n"),
        Some(State::Waiting {
            url: format!("{LINK}ABCD-1234"),
            code: "ABCD-1234".into(),
            seconds: 540
        })
    );
    assert_eq!(read("t3 on\n"), Some(State::Connected));
    assert_eq!(read("t3 linked\n"), Some(State::Linked));
    assert_eq!(
        read("t3 off denied\n"),
        Some(State::Off {
            why: Some(Ended::Denied)
        })
    );
    for other in [
        "",
        "t3 on\nt3 off",
        "t3 connected",
        "t3 waiting 540 https://accounts.t3.codes.example/device?user_code=ABCD-1234",
        "t3 waiting 540 https://accounts.t3.codes/device?user_code=ABCD&next=1",
        "t3 waiting 9999 https://accounts.t3.codes/device?user_code=ABCD-1234",
    ] {
        assert_eq!(read(other), None, "{other}");
    }
    assert_eq!(State::read(Some(1), "t3 on"), None);
}

#[test]
fn every_step_is_valid_shell() {
    for step in [Step::Read, Step::Link, Step::Wait, Step::Disconnect] {
        let shell = std::process::Command::new("sh")
            .args(["-n", "-c", &step.command()])
            .status()
            .unwrap();
        assert!(shell.success(), "{step:?}");
    }
}
