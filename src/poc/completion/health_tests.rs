use super::*;

const GOOD: &str = "load 0.42\ncores 4\nmem_total 8000000\nmem_available 6000000\nuptime 86400\nboot 0123abcd-0123-4abc-8def-0123456789ab\ndisk 40000000 30000000\nfailed nginx.service\nunit hermes active enabled\nunit openclaw inactive disabled\nunit demo-harness unknown not-found\nunit t3code active enabled\nend\n";

#[test]
fn vitals_are_read_from_the_fixed_script_only() {
    let command = Read::Vitals.command();
    for source in [
        "/proc/loadavg",
        "/proc/meminfo",
        "/proc/uptime",
        "/proc/sys/kernel/random/boot_id",
        "$(nproc)",
        "df -P -k /",
        "systemctl --failed --no-legend",
        "for unit in hermes openclaw demo-harness t3code; do",
    ] {
        assert!(command.contains(source), "{source}");
    }
    assert_eq!(command, Read::Vitals.command());
    assert_eq!(
        Read::Vitals.observe(0, GOOD),
        Observation::Vitals {
            load1: 42,
            cores: 4,
            mem_total: 8_000_000,
            mem_available: 6_000_000,
            disk_total: 40_000_000,
            disk_available: 30_000_000,
            uptime_secs: 86_400,
            boot_id: "0123abcd-0123-4abc-8def-0123456789ab".into(),
            failed_units: vec!["nginx.service".into()],
            units: vec![
                UnitState {
                    unit: Unit::Hermes,
                    active: true,
                    enabled: true
                },
                UnitState {
                    unit: Unit::Openclaw,
                    active: false,
                    enabled: false
                },
                UnitState {
                    unit: Unit::DemoHarness,
                    active: false,
                    enabled: false
                },
                UnitState {
                    unit: Unit::T3code,
                    active: true,
                    enabled: true
                },
            ],
        }
    );
}

#[test]
fn a_reading_that_is_cut_off_or_altered_is_no_reading() {
    let without = |key: &str| {
        GOOD.lines()
            .filter(|line| !line.starts_with(key))
            .map(|line| format!("{line}\n"))
            .collect::<String>()
    };
    let mut bad = vec![
        GOOD.strip_suffix("end\n").unwrap().to_owned(),
        format!("{GOOD}extra\n"),
        GOOD.replace("load 0.42", "load 0.42\nload 0.50"),
        GOOD.replace("load 0.42", "load high"),
        GOOD.replace("cores 4", "cores 0"),
        GOOD.replace("mem_available 6000000", "mem_available 9000000"),
        GOOD.replace("disk 40000000 30000000", "disk 40000000 50000000"),
        GOOD.replace("boot 0123abcd", "boot 0123ABCD"),
        GOOD.replace("failed nginx.service", "failed $(reboot)"),
        GOOD.replace(
            "unit openclaw inactive disabled",
            "unit sshd active enabled",
        ),
        GOOD.replace("unit hermes active enabled", "unit hermes ACTIVE enabled"),
        GOOD.replace("uptime 86400", "uptime 86400 extra"),
        String::new(),
    ];
    for key in [
        "load",
        "cores",
        "mem_total",
        "mem_available",
        "uptime",
        "boot",
        "disk",
        "unit hermes",
    ] {
        bad.push(without(key));
    }
    for output in bad {
        assert!(
            matches!(Read::Vitals.observe(0, &output), Observation::Failed(_)),
            "{output}"
        );
    }
    assert!(matches!(
        Read::Vitals.observe(1, GOOD),
        Observation::Failed(_)
    ));
}

#[test]
fn the_vitals_script_runs_on_this_host() {
    if !std::path::Path::new("/proc/loadavg").exists() {
        return;
    }
    let Ok(output) = std::process::Command::new("sh")
        .args(["-c", &Read::Vitals.command()])
        .output()
    else {
        return;
    };
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        matches!(
            Read::Vitals.observe(output.status.code().unwrap() as u32, &stdout),
            Observation::Vitals { .. }
        ),
        "{stdout}"
    );
}

#[test]
fn a_log_read_names_only_a_bundle_unit() {
    for unit in Unit::ALL {
        assert_eq!(
            Read::UnitLog { service: unit }.command(),
            format!(
                "journalctl -u {}.service -n 200 --no-pager -o short-iso",
                unit.name()
            )
        );
        assert_eq!(Unit::parse(&format!("{}.service", unit.name())), Some(unit));
    }
    for other in [
        "sshd",
        "hermes; reboot",
        "hermes.service.service",
        "../hermes",
        "HERMES",
        "",
    ] {
        assert_eq!(Unit::parse(other), None, "{other}");
        // No text reaches the read: the type has no room for it.
        assert!(
            serde_json::from_value::<Read>(serde_json::json!({"kind":"unit_log","service":other}))
                .is_err()
        );
    }
    assert!(
        serde_json::from_value::<Read>(
            serde_json::json!({"kind":"unit_log","service":"hermes","command":"id"})
        )
        .is_err()
    );
    assert!(Read::Vitals.model_free());
    assert!(
        Read::UnitLog {
            service: Unit::Hermes
        }
        .model_free()
    );
    assert!(!Read::Listeners.model_free());
}

#[test]
fn a_log_keeps_its_newest_lines_without_terminal_controls() {
    let read = Read::UnitLog {
        service: Unit::Hermes,
    };
    let many: String = (0..250).map(|n| format!("line {n}\n")).collect();
    let Observation::UnitLog { lines, truncated } = read.observe(0, &many) else {
        panic!("log")
    };
    assert_eq!(lines.len(), LOG_LINES);
    assert_eq!(lines[0], "line 50");
    assert_eq!(lines[199], "line 249");
    assert!(truncated);

    let wide = format!("\u{1b}[31mfailed\u{1b}[0m to\tstart\n{}\n", "x".repeat(600));
    let Observation::UnitLog { lines, truncated } = read.observe(0, &wide) else {
        panic!("log")
    };
    assert_eq!(lines[0], "failed to start");
    assert_eq!(lines[1].len(), 500);
    assert!(truncated);

    assert_eq!(
        read.observe(0, "-- No entries --\n"),
        Observation::UnitLog {
            lines: vec!["-- No entries --".into()],
            truncated: false
        }
    );
    assert!(matches!(read.observe(1, ""), Observation::Failed(_)));
}
