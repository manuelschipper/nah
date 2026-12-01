use effinterp_engine::{Engine, default_limits};
use effinterp_proto::{AttrValue, ExecutionContent, HostContext, OsDialect, Plan, Subject};

fn shell(source: &str) -> Plan {
    shell_with_limits(source, None)
}

fn shell_with_limits(source: &str, max_source_bytes: Option<u64>) -> Plan {
    let mut limits = default_limits();
    if let Some(max_source_bytes) = max_source_bytes {
        limits.insert("max_source_bytes".to_string(), max_source_bytes);
    }
    let plan = Engine::with_limits(limits)
        .unwrap()
        .with_causality_detail(true)
        .analyze(&Subject::Shell {
            source: source.to_string(),
            cwd: Some("/w".to_string()),
            context: Default::default(),
        })
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    plan
}

fn deleted(plan: &Plan) -> Vec<String> {
    let mut paths = plan
        .effects
        .iter()
        .filter(|effect| effect.operation.as_str() == "filesystem.delete")
        .map(|effect| effinterp_proto::display_resource(&effect.resource))
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

#[test]
fn homebrew_translation_and_listing_preserve_shell_evidence() {
    for program in ["tr", "gtr"] {
        let plan = shell(&format!("printf '%s' notes | {program} n N | xargs cat"));
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && effinterp_proto::display_resource(&effect.resource) == "fs:/w/Notes"
            }),
            "{program}"
        );
    }
    for program in ["find", "gfind"] {
        let plan = shell(&format!("{program} . -name notes"));
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && effect.attributes.get("metadata") == Some(&AttrValue::Bool(true))
            }),
            "{program}"
        );
    }
}

#[test]
fn mixed_printf_formats_repeat_through_pipes_and_written_scripts() {
    let piped = shell("printf '%s %b\\n' rm '-rf /mixed' rm '-rf /repeated' | sh");
    assert_eq!(deleted(&piped), ["fs:/mixed", "fs:/repeated"]);

    // External printf copies `%s` arguments verbatim, so a backslash there
    // needs no shared-escape check, including when the format repeats.
    let external = shell(r"/usr/bin/printf '%s\n' 'r\m -rf /one' 'r\m -rf /two' | sh");
    assert_eq!(deleted(&external), ["fs:/one", "fs:/two"]);
    let external = shell(r"/usr/bin/printf '%s' 'r\m -rf /etc' > build.sh; sh build.sh");
    assert_eq!(deleted(&external), ["fs:/etc"]);
    // `%c` writes only its argument's first character.
    let first_character = shell("printf '%c%s' rm 'm -rf /first-character' | sh");
    assert_eq!(deleted(&first_character), ["fs:/first-character"]);
    let external = shell("/usr/bin/printf '%c%s' rm 'm -rf /first-character' | sh");
    assert_eq!(deleted(&external), ["fs:/first-character"]);

    let source = "rm -rf /written-one\nrm -rf /written-two\n";
    let written = shell(
        "printf '%s %b\\n' rm '-rf /written-one' rm '-rf /written-two' > generated.sh; sh generated.sh",
    );
    assert_eq!(deleted(&written), ["fs:/written-one", "fs:/written-two"]);
    assert!(written.execution_graph.nodes.iter().any(|node| {
        node.selected_source_path() == Some("/w/generated.sh")
            && node.input.as_ref().is_some_and(|input| {
                input.content
                    == ExecutionContent::Predicted {
                        digest: effinterp_proto::content_digest(source.as_bytes()),
                        written_from_subject: true,
                    }
            })
    }));
}

#[test]
fn literal_output_decodes_only_bounded_ascii_escapes() {
    for (source, expected) in [
        (r"echo -ne 'rm\x20-rf\x20/echo' | sh", "fs:/echo"),
        (r"printf '\162\155\040-rf\040/octal' | sh", "fs:/octal"),
        (r"printf '\562\555\440-rf\440/wrapped' | sh", "fs:/wrapped"),
        (r"printf '\x72\x6d\x20-rf\x20/hex' | sh", "fs:/hex"),
        (
            r"printf '\u0072\u006d\u0020-rf\u0020/unicode' | sh",
            "fs:/unicode",
        ),
        (
            r"printf '\U00000072\U0000006d\U00000020-rf\U00000020/wide' | sh",
            "fs:/wide",
        ),
        (
            r"printf '%b' '\0162\0155\0040-rf\0040/percent-b' | sh",
            "fs:/percent-b",
        ),
        // Standard-directory twins of the builtins write the same bytes.
        (
            r"/usr/bin/printf '%b' '\162\155\040-rf\040/usr-printf' | sh",
            "fs:/usr-printf",
        ),
        (r"/bin/echo -n 'rm -rf /bin-echo' | sh", "fs:/bin-echo"),
        (r"/bin/cat <<< 'rm -rf /bin-cat' | sh", "fs:/bin-cat"),
    ] {
        assert_eq!(deleted(&shell(source)), [expected], "{source}");
    }
}

#[test]
fn uncertain_printf_semantics_do_not_invent_executed_source() {
    for source in [
        r"printf '%d' 'rm -rf /numeric' | sh",
        r"printf '%b' 'rm -rf /\u0000tmp' > payload.sh; sh payload.sh",
        r"printf '%2s' 'rm -rf /width' | sh",
        r"printf '%.1s' 'rm -rf /precision' | sh",
        r"printf '\xffrm -rf /hex-locale' | sh",
        r"printf '\377rm -rf /octal-locale' | sh",
        r"printf '\u0080rm -rf /unicode-locale' | sh",
        r#"printf '%b' 'rm -rf \"/escaped-quote\"' | sh"#,
        r"printf '%b' 'rm\c -rf /stop-output' | sh",
        r"echo -e 'rm\c -rf /stop-echo' | sh",
    ] {
        let plan = shell(source);
        assert!(deleted(&plan).is_empty(), "{source}");
        assert!(!plan.boundaries.is_empty(), "{source}");
    }
    // An empty or missing `%c` writes NUL in Bash 5 and nothing in Bash 3.2,
    // which splits or joins NUL-separated operands.
    for source in [
        r"printf '%s%c%s' /etc '' /../tmp/cache | xargs -0 rm -rf",
        r"printf '%s%c%s' /e '' tc | xargs -0 rm -rf",
        r"printf '%s%c' /etc | xargs -0 rm -rf",
    ] {
        let plan = shell(source);
        assert!(
            deleted(&plan)
                .iter()
                .all(|path| !path.contains("/etc") && !path.contains("/tmp")),
            "{source}"
        );
        assert!(!plan.boundaries.is_empty(), "{source}");
    }
}

#[test]
fn exact_output_requires_a_resolved_builtin_producer() {
    for source in [
        "printf(){ echo safe; }; printf '%s' 'rm -rf /shadowed' | sh",
        r#""$PRODUCER" '%s' 'rm -rf /unknown-producer' | sh"#,
        r#"printf "$FORMAT" 'rm -rf /unknown-format' | sh"#,
        r#"printf '%b' "$PAYLOAD" | sh"#,
        "/usr/local/bin/printf '%s' 'rm -rf /nonstandard-dir' | sh",
        // BSD echo prints `-e` and a second `-n` where GNU reads options.
        "/bin/echo -e 'rm -rf /bsd-echo' | sh",
        "/bin/echo -n -n 'rm -rf /bsd-echo' | sh",
        // BSD printf prints `\x`, `\u`, and `\U` escapes literally, and reads
        // `\0NNN` with one digit fewer than GNU under `%b`.
        r"/usr/bin/printf '\x72\x6d\x20-rf\x20/bsd-hex' | sh",
        r"/usr/bin/printf '%b' '\u0072\u006d\u0020-rf\u0020/bsd-unicode' | sh",
        r"/usr/bin/printf '%b' '\0162\0155\0040-rf\0040/bsd-octal' | sh",
    ] {
        let plan = shell(source);
        assert!(deleted(&plan).is_empty(), "{source}");
        assert!(!plan.boundaries.is_empty(), "{source}");
    }
}

#[test]
fn repeated_format_output_stops_at_the_source_byte_limit() {
    let format = format!("{}%s\\n", "true;".repeat(20));
    let source = format!("printf '{format}' '' '' '' 'rm -rf /past-limit' | sh");
    assert!(source.len() < 256);
    let plan = shell_with_limits(&source, Some(256));
    assert!(deleted(&plan).is_empty());
    assert!(!plan.boundaries.is_empty());
}

#[test]
fn literal_bytes_through_an_open_descriptor_are_the_file_content() {
    for source in [
        r#"exec 3>/tmp/c; printf '%s' 'TOOL=rm' >&3; exec 3>&-; source /tmp/c; "$TOOL" -rf /fd"#,
        r#"exec 3>/tmp/c; printf '%s' 'TOOL=' >&3; printf '%s' 'rm' 1>&3; exec 3>&-; source /tmp/c; "$TOOL" -rf /fd"#,
        r#"exec {out}>/tmp/c; echo TOOL=rm >&$out; exec {out}>&-; . /tmp/c; "$TOOL" -rf /fd"#,
    ] {
        assert_eq!(deleted(&shell(source)), ["fs:/fd"], "{source}");
    }
    // Another program may write to the open descriptor, and a conditional
    // write may not happen.
    for source in [
        r#"exec 3>/tmp/c; printf '%s' 'TOOL=rm' >&3; "$WRITER"; exec 3>&-; source /tmp/c; "$TOOL" -rf /fd"#,
        r#"exec 3>/tmp/c; true && printf '%s' 'TOOL=rm' >&3; exec 3>&-; source /tmp/c; "$TOOL" -rf /fd"#,
    ] {
        assert!(deleted(&shell(source)).is_empty(), "{source}");
    }
}

/// Observed host files are empty, so only a predicted write supplies source.
struct EmptyFiles;

impl effinterp_engine::SourceResolver for EmptyFiles {
    fn resolve(&self, _: effinterp_engine::SourceRequest<'_>) -> effinterp_engine::SourceResponse {
        effinterp_engine::SourceResponse::Source(Vec::new())
    }

    fn siblings(&self, _: &str) -> Option<Vec<String>> {
        None
    }
}

fn observed_shell(source: &str) -> Plan {
    observed_shell_on(source, OsDialect::Unknown)
}

fn observed_shell_on(source: &str, os_dialect: OsDialect) -> Plan {
    let plan = Engine::new()
        .with_resolver(Box::new(EmptyFiles))
        .analyze(&Subject::Shell {
            source: source.to_string(),
            cwd: Some("/w".to_string()),
            context: HostContext {
                os_dialect,
                ..Default::default()
            },
        })
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    plan
}

#[test]
fn literal_bytes_piped_into_tee_are_the_file_content() {
    for source in [
        "printf '%s' 'rm -rf /tee' | tee downloaded.sh >/dev/null; sh downloaded.sh",
        "echo 'rm -rf /tee' | tee downloaded.sh; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | tee -a downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | sudo tee -a downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | tee copy.sh downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | sudo tee downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | env nice tee downloaded.sh >/dev/null; sh downloaded.sh",
        "printf 'rm -rf ' > downloaded.sh; printf '/tee' | sudo tee -a downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | systemd-run --wait --pipe tee downloaded.sh >/dev/null; sh downloaded.sh",
    ] {
        assert_eq!(deleted(&observed_shell(source)), ["fs:/tee"], "{source}");
    }
    // A read inside the pipeline races the write, background work may not
    // have written yet, a second write of the file in the region leaves its
    // bytes unknown. An expanded word that may be `-a` keeps whatever the
    // file held before; BSD tee takes an option after a
    // file as another file, and rejects GNU's other options without writing
    // anything. A systemd service reads its own stdin unless
    // `--pipe` hands it the caller's, and `sudo -S` reads a password first.
    for source in [
        "printf '%s' 'rm -rf /tee' | tee downloaded.sh | sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | tee downloaded.sh & sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | tee downloaded.sh | tee downloaded.sh >/dev/null; sh downloaded.sh",
        "\"$PRODUCER\" | tee downloaded.sh >/dev/null; sh downloaded.sh",
        "\"$PRODUCER\" | sudo tee downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '#' > downloaded.sh; printf '%s' 'rm -rf /tee' | tee \"$FLAG\" downloaded.sh >/dev/null; sh downloaded.sh",
        "printf 'rm -rf ' > downloaded.sh; printf '/tee' | tee downloaded.sh -a >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | tee -p downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | tee --ignore-interrupts=true downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | sudo -S tee downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | systemd-run --wait tee downloaded.sh >/dev/null; sh downloaded.sh",
        "printf '%s' 'rm -rf /tee' | systemd-run --wait --pipe -p StandardInputText=true tee downloaded.sh >/dev/null; sh downloaded.sh",
    ] {
        assert!(
            !deleted(&observed_shell(source)).contains(&"fs:/tee".to_string()),
            "{source}"
        );
    }
}

#[test]
fn tee_reads_an_option_after_a_file_as_the_host_tee_does() {
    let source = "printf '%s' 'rm -rf /tee' | tee downloaded.sh -a >/dev/null; sh ./-a";
    // Each file written below the working directory, with whether its write
    // appends.
    let writes = |plan: &Plan| {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.write")
            .map(|effect| {
                (
                    effinterp_proto::display_resource(&effect.resource),
                    effect.attributes.get("append") == Some(&AttrValue::Bool(true)),
                )
            })
            .filter(|(path, _)| path.starts_with("fs:/w/"))
            .collect::<Vec<_>>()
    };
    // macOS tee stops reading options at the first file: it empties
    // downloaded.sh and writes stdin to it and to a file named `-a`.
    let plan = observed_shell_on(source, OsDialect::Macos);
    assert_eq!(
        writes(&plan),
        [
            ("fs:/w/downloaded.sh".to_string(), false),
            ("fs:/w/-a".to_string(), false)
        ]
    );
    assert_eq!(deleted(&plan), ["fs:/tee"]);
    // GNU tee appends to downloaded.sh and writes no `-a`, unless
    // POSIXLY_CORRECT makes it read `-a` as a file, so that file's bytes
    // stay unknown.
    let plan = observed_shell_on(source, OsDialect::Linux);
    assert_eq!(writes(&plan), [("fs:/w/downloaded.sh".to_string(), true)]);
    assert!(deleted(&plan).is_empty());
    // An unknown host may run either tee, so both files are written.
    let plan = observed_shell(source);
    assert_eq!(
        writes(&plan),
        [
            ("fs:/w/downloaded.sh".to_string(), true),
            ("fs:/w/-a".to_string(), false)
        ]
    );
    assert!(deleted(&plan).is_empty());
    // GNU tee reads `-p`, which macOS tee rejects. A rejected option is read
    // as absent, so `tee output` also writes the bytes it is given, beside
    // the uncertain writes of the command as written.
    let uncertain = observed_shell("printf x | tee -p output --extra");
    assert_eq!(
        writes(&uncertain),
        [
            ("fs:/w/output".to_string(), false),
            ("fs:/w/output".to_string(), false),
            ("fs:/w/--extra".to_string(), false)
        ]
    );
    assert!(
        uncertain
            .boundaries
            .iter()
            .any(|b| b.reason.as_str() == "unrecognized_arguments")
    );
    let source = "printf '%s' 'rm -rf /tee' | tee -p downloaded.sh >/dev/null; sh downloaded.sh";
    assert_eq!(
        deleted(&observed_shell_on(source, OsDialect::Linux)),
        ["fs:/tee"]
    );
    assert!(deleted(&observed_shell_on(source, OsDialect::Macos)).is_empty());
    // GNU tee rejects a value given to an option that takes none, before it
    // writes anything.
    for option in ["--ignore-interrupts=true", "--append=true"] {
        let source = format!(
            "printf '%s' 'rm -rf /tee' | tee {option} downloaded.sh >/dev/null; sh downloaded.sh"
        );
        assert!(
            deleted(&observed_shell_on(&source, OsDialect::Linux)).is_empty(),
            "{option}"
        );
    }
}
