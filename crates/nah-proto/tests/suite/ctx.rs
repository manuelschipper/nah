use nah_proto::ctx::AbsolutePath;
use nah_proto::ctx::Ctx;
use nah_proto::ctx::Platform;
use nah_proto::ctx::SchemaVersion;
use nah_proto::ctx::{GuardSettings, RuleSwitch};
use serde_json::json;

#[test]
fn ctx_retains_its_context_state() {
    let ctx = Ctx::new(
        Platform::Linux,
        absolute("/home/test"),
        settings(json!({"rules": {"secrets/env-files-read": "off"}})),
    )
    .unwrap();
    assert_eq!(ctx.platform(), Platform::Linux);
    assert_eq!(ctx.home().as_str(), "/home/test");
    assert_eq!(
        ctx.guard_settings().switch("secrets/env-files-read"),
        Some(RuleSwitch::Off)
    );
}

fn settings(value: serde_json::Value) -> GuardSettings {
    serde_json::from_value(value).unwrap()
}

/// A rule runs at its default unless the operator switched it, and a nap
/// pauses it whatever the switch says.
#[test]
fn a_switch_replaces_the_default_and_a_nap_pauses_the_rule() {
    let defaults = GuardSettings::default();
    assert!(defaults.rule_on("work/stash-clear", true));
    assert!(!defaults.rule_on("work/branch-delete", false));
    assert!(!defaults.rule_on("unknown", true));

    let posture = settings(json!({
        "rules": {"work/branch-delete": "on", "machine/system-halt": "off"},
    }));
    for (rule, default, on) in [
        ("work/branch-delete", false, true),
        ("machine/system-halt", true, false),
        ("machine/disk-overwrite", true, true),
    ] {
        assert_eq!(posture.rule_on(rule, default), on, "{rule}");
    }
    let mut napped = posture.clone();
    napped.pause("work/branch-delete");
    assert!(!napped.rule_on("work/branch-delete", false));
    assert_eq!(
        serde_json::to_value(&posture).unwrap(),
        json!({"rules": {"machine/system-halt": "off", "work/branch-delete": "on"}})
    );

    for invalid in [
        json!({"rules": {"": "on"}}),
        json!({"rules": {"work/stash-clear": "enabled"}}),
    ] {
        assert!(serde_json::from_value::<GuardSettings>(invalid).is_err());
    }
}

#[test]
fn wire_versions_reject_zero() {
    let error = serde_json::from_str::<SchemaVersion>("0").expect_err("zero schema version");
    assert!(error.to_string().contains("zero-version"));
}

#[test]
fn removed_policy_kind_fields_are_rejected() {
    let shipped = json!({"rules": {}, "kind": "guard"});
    assert!(
        serde_json::from_value::<GuardSettings>(shipped)
            .unwrap_err()
            .to_string()
            .contains("unknown field")
    );
}

#[test]
fn windows_unc_paths_require_server_and_share() {
    for invalid in [r"\\", r"\\server"] {
        assert!(AbsolutePath::new(Platform::Windows, invalid).is_err());
        assert!(serde_json::from_value::<AbsolutePath>(json!(invalid)).is_err());
    }
    assert!(AbsolutePath::new(Platform::Windows, r"\\server\share").is_ok());
}

#[test]
fn windows_extended_and_device_namespaces_are_not_policy_paths() {
    for path in [
        r"\\?\C:\Users\test",
        r"\\?\UNC\server\share",
        r"\\.\PhysicalDrive0",
    ] {
        assert!(
            AbsolutePath::new(Platform::Windows, path).is_err(),
            "{path}"
        );
        assert!(
            serde_json::from_value::<AbsolutePath>(json!(path)).is_err(),
            "{path}"
        );
    }
}

fn absolute(path: &str) -> AbsolutePath {
    AbsolutePath::new(Platform::Linux, path).expect("absolute path")
}
