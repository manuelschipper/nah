//! `apt-get download` and `apt-get source`: a fetch from the configured
//! repositories into the working directory, under a file name the
//! repository completes.

use effinterp_engine::Engine;
use effinterp_proto::{
    AttrValue, BoundaryReason, Plan, Subject, UNNAMED_DOWNLOAD_DIRECTORY,
    UNNAMED_DOWNLOAD_NAME_GLOBS, UNNAMED_DOWNLOAD_RECURSIVE,
};

fn shell(source: &str) -> Plan {
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: source.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    plan
}

/// Each write's unnamed download folder, name globs, and whether it may
/// fill subfolders.
fn unnamed_writes(plan: &Plan) -> Vec<(String, Option<String>, bool)> {
    plan.effects
        .iter()
        .filter(|effect| effect.operation.0 == "filesystem.write")
        .map(|effect| {
            let text = |name: &str| match effect.attributes.get(name) {
                Some(AttrValue::String(value)) => Some(value.clone()),
                Some(AttrValue::List(values)) => Some(format!(
                    "[{}]",
                    values
                        .iter()
                        .map(|value| match value {
                            AttrValue::String(value) => value.as_str(),
                            _ => "?",
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
                _ => None,
            };
            (
                text(UNNAMED_DOWNLOAD_DIRECTORY).unwrap_or_default(),
                text(UNNAMED_DOWNLOAD_NAME_GLOBS),
                effect.attributes.get(UNNAMED_DOWNLOAD_RECURSIVE) == Some(&AttrValue::Bool(true)),
            )
        })
        .collect()
}

fn downloads(plan: &Plan) -> usize {
    plan.effects
        .iter()
        .filter(|effect| effect.operation.0 == "network.download")
        .count()
}

#[test]
fn apt_download_stores_each_package_under_the_name_its_operand_fixes() {
    let stored = |glob: &str| ("/w".to_owned(), Some(glob.to_owned()), false);
    for (command, writes) in [
        ("apt-get download curl", vec![stored("curl_*_*.deb")]),
        ("apt download curl", vec![stored("curl_*_*.deb")]),
        ("apt-get -qq download curl", vec![stored("curl_*_*.deb")]),
        (
            "apt-get -o Acquire::Retries=3 download curl",
            vec![stored("curl_*_*.deb")],
        ),
        (
            "apt-get download curl:arm64 wget=1:2.0-1 jq/bookworm",
            vec![
                stored("[curl_*_arm64.deb, curl_*_all.deb]"),
                stored("wget_1%3a2.0-1_*.deb"),
                stored("jq_*_*.deb"),
            ],
        ),
        (
            "apt-get download curl:native jq:any",
            vec![stored("curl_*_*.deb"), stored("jq_*_*.deb")],
        ),
        (
            "apt-get --print-uris=false download curl",
            vec![stored("curl_*_*.deb")],
        ),
        ("apt-get download \"$PKG\"", vec![stored("*_*_*.deb")]),
        (
            "apt-get --download-only=no source curl",
            vec![("/w".to_owned(), None, true)],
        ),
        (
            "apt-get source -d curl",
            vec![("/w".to_owned(), None, false)],
        ),
        ("apt-get source curl", vec![("/w".to_owned(), None, true)]),
    ] {
        let plan = shell(command);
        assert_eq!(downloads(&plan), 1, "{command}");
        assert_eq!(unnamed_writes(&plan), writes, "{command}");
    }
    // `--print-uris` prints from the local package lists and fetches nothing.
    for command in [
        "apt-get download --print-uris curl",
        "apt-get download --print-uris=true curl",
        "apt-get --print-uris source curl",
    ] {
        let plan = shell(command);
        assert_eq!(downloads(&plan), 0, "{command}");
        assert!(unnamed_writes(&plan).is_empty(), "{command}");
    }
    // Building the unpacked source runs its build scripts.
    let built = shell("apt-get source --compile curl");
    assert!(
        built
            .boundaries
            .iter()
            .any(|boundary| boundary.reason == BoundaryReason::PACKAGE_SCRIPTS)
    );
}
