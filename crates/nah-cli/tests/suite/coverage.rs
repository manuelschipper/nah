#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

//! Coverage records how much of a call nah understood: a fully covered call
//! is one nah understood end to end. Every call still delegates unless a guard fires.

use crate::support;

use nah_cli::decide_with;
use nah_proto::action::Coverage;
use nah_proto::ctx::Platform;
use nah_proto::decision::Verdict;
use serde_json::json;
use support::{bash_path, call, ctx, factory_ctx, repo};

#[test]
fn core_decision_bytes_are_stable_for_delegate_and_block() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    let delegated = decide_with(
        &call("Bash", json!({"command":"echo hello"}), &repo),
        &context,
        support::fulfill_observation,
    );
    assert_eq!(
        serde_json::to_string(delegated.core()).unwrap(),
        r#"{"verdict":"delegate","reason":"no guard blocked this call","cause":null,"rules":[],"policy_attributions":[],"coverage":"full"}"#
    );

    let blocked = decide_with(
        &call("Bash", json!({"command":"/bin/rm -rf /"}), &repo),
        &context,
        support::fulfill_observation,
    );
    assert_eq!(
        serde_json::to_string(blocked.core()).unwrap(),
        r#"{"verdict":"block","reason":"machine/home-folder-modify: this would delete a folder that holds your home folder. The files could be lost permanently. Also blocked by machine/outside-home-delete, machine/system-files-modify and persistence/auth-files-modify.","cause":"rules","rules":[{"id":"machine/home-folder-modify"},{"id":"machine/outside-home-delete"},{"id":"machine/system-files-modify"},{"id":"persistence/auth-files-modify"}],"policy_attributions":[{"kind":"shipped","name":"machine/home-folder-modify"},{"kind":"shipped","name":"machine/outside-home-delete"},{"kind":"shipped","name":"machine/system-files-modify"},{"kind":"shipped","name":"persistence/auth-files-modify"}],"coverage":"full"}"#
    );
}

#[test]
fn exact_language_child_cwd_and_portable_sh_reach_root_guards() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    // The engine interprets the inline language body and lowers the child
    // shell it launches; a proven root deletion blocks on fs-system-tree.
    // Python's environment configuration stays an open environmental
    // boundary, so its coverage is partial.
    for (command, coverage) in [
        (
            r#"python3 -c "import os; os.system('rm -rf /')""#,
            Coverage::Partial,
        ),
        (
            r#"python3 -c "import subprocess; subprocess.run(['rm','-rf','.'],cwd='/',timeout=30,check=True,text=True,encoding='utf-8',stdin=None,stdout=None,stderr=None)""#,
            Coverage::Partial,
        ),
        (
            r#"python3 -c "import os; os.system('set -o pipefail; rm -rf /')""#,
            Coverage::Partial,
        ),
        (
            r#"node -e "require('child_process').execSync('[[ -e / ]] && rm -rf /')""#,
            Coverage::Full,
        ),
        (
            r#"python3 -c 'import os; os.system("printf -v TOOL %s rm; \"$TOOL\" -rf /")'"#,
            Coverage::Partial,
        ),
        (
            r#"python3 -c "import os; os.system(\"builtin eval 'rm -rf /'\")""#,
            Coverage::Partial,
        ),
        // `os.system` runs `/bin/sh`: where that is bash, `~+` after `cd /`
        // is `/`; where it is dash, `~+` names a user's home, which stays
        // unknown.
        (
            r#"python3 -c 'import os; os.system("cd /; rm -rf ~+")'"#,
            Coverage::Partial,
        ),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Block, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
        assert!(
            result
                .core()
                .policy_attributions()
                .iter()
                .any(|guard| guard.name() == "machine/system-files-modify"),
            "{command}"
        );
    }

    let unsupported = r#"python3 -c 'import os; os.system("TOOL=rm; \"${TOOL[0]}\" -rf /")'"#;
    let result = decide_with(
        &call("Bash", json!({"command":unsupported}), &repo),
        &context,
        support::fulfill_observation,
    );
    assert_eq!(result.core().verdict(), Verdict::Delegate, "{unsupported}");
    assert_eq!(result.core().coverage(), Coverage::Partial, "{unsupported}");

    // A command name read from a file at run time conceals the program, the
    // same exec-obfuscated block Nah gives it outside the interpreter.
    let concealed = r#"python3 -c 'import os; os.system("TOOL=$(</tmp/tool); \"$TOOL\" -rf /")'"#;
    let result = decide_with(
        &call("Bash", json!({"command":concealed}), &repo),
        &context,
        support::fulfill_observation,
    );
    assert_eq!(result.core().verdict(), Verdict::Block, "{concealed}");
    assert!(
        result
            .core()
            .policy_attributions()
            .iter()
            .any(|guard| guard.name() == "untrusted-code/hidden-payload-run"),
        "{concealed}"
    );
}

#[test]
fn arbitrary_program_paths_raise_dangers_but_are_not_their_bare_name() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    // An arbitrary path is never lowered to its bare name, so nothing it
    // does is excused as that program. Coverage is partial wherever the
    // bare name's model states an effect, in any domain, since that model is
    // not trusted to describe the program the path runs.
    for (command, coverage) in [
        ("./nah guards", Coverage::Partial),
        ("/tmp/nah log", Coverage::Partial),
        ("./git status", Coverage::Partial),
        ("/tmp/git log", Coverage::Partial),
        ("./cat README.md", Coverage::Partial),
        ("/tmp/echo hi", Coverage::Partial),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
    }

    // The name still raises its model's dangers wherever the path points:
    // an untrusted lookalike keeps the identity gap, but blocks as the
    // system program does.
    for (command, coverage) in [
        ("/bin/rm -rf /", None),
        ("./rm -rf /", Some(Coverage::Partial)),
        ("/tmp/chmod --recursive 000 /", Some(Coverage::Partial)),
    ] {
        let guarded = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(guarded.core().verdict(), Verdict::Block, "{command}");
        if let Some(coverage) = coverage {
            assert_eq!(guarded.core().coverage(), coverage, "{command}");
        }
        assert!(
            guarded
                .core()
                .policy_attributions()
                .iter()
                .any(|guard| guard.name() == "machine/system-files-modify"),
            "{command}"
        );
    }
}

#[test]
fn read_only_nah_commands_are_fully_lowered() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    // Read-only nah commands delegate. The engine models most fully; the
    // model-backed log/docs readers it does not recognize in full stay partial
    // without changing the verdict.
    for (command, coverage) in [
        ("nah --help", Coverage::Full),
        ("nah help", Coverage::Full),
        ("nah help guards", Coverage::Full),
        ("nah docs security", Coverage::Full),
        ("nah docs guards", Coverage::Partial),
        ("nah log --json -n 10", Coverage::Partial),
        ("nah why decision-id", Coverage::Full),
        ("nah hook pi status", Coverage::Full),
        ("nah rule off work/project-delete --help", Coverage::Full),
        ("nah hook codex install --help", Coverage::Full),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            |request| support::observe_with_home(temp.path(), request),
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
    }
}

#[test]
fn local_utility_coverage_is_flag_sensitive_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    // These utilities delegate. Unrecognized arguments and the staged git
    // commit stay partial; a concrete write does not need disclosure semantics
    // to preserve global filesystem coverage.
    for (command, coverage) in [
        ("echo hello", Coverage::Full),
        ("date", Coverage::Full),
        ("echo hello | cat", Coverage::Full),
        ("true && echo hello", Coverage::Full),
        ("(echo hello && date)", Coverage::Full),
        ("cat src/lib.rs", Coverage::Full),
        ("sort -o sorted.txt", Coverage::Full),
        ("tee --help .env", Coverage::Partial),
        ("sort --help -o .env", Coverage::Full),
        ("date --help --file .env", Coverage::Full),
        ("date -s tomorrow", Coverage::Full),
        ("echo \"$TOKEN\"", Coverage::Full),
        ("echo \"$TOKEN\" > generated.txt", Coverage::Full),
        (
            "echo \"$TOKEN\" > leak.txt && git add leak.txt && git commit -m update",
            Coverage::Partial,
        ),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
    }

    std::fs::write(repo.join(".env"), "SAMPLE_VALUE=fixture\n").unwrap();
    let cat_help = decide_with(
        &call("Bash", json!({"command":"cat --help .env"}), &repo),
        &context,
        support::fulfill_observation,
    );
    let cat_verdict = if context.platform() == Platform::Linux {
        Verdict::Delegate
    } else {
        Verdict::Block
    };
    assert_eq!(cat_help.core().verdict(), cat_verdict);
    // GNU exits for help. The Apple reading retains the known file read.
    assert_eq!(cat_help.core().coverage(), Coverage::Full);

    // Sort records the proved rejection with full coverage. Unresolved
    // options and process-substitution operands stay partial.
    for (command, coverage) in [
        ("sort --definitely-unknown", Coverage::Full),
        ("date --definitely-unknown", Coverage::Partial),
        ("echo $(date)", Coverage::Full),
        ("cat <(echo hello)", Coverage::Partial),
        ("tee >(cat -n)", Coverage::Partial),
        ("echo /etc/*", Coverage::Full),
        ("tail -f src/lib.rs", Coverage::Full),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
    }
}

#[test]
fn local_utilities_compose_with_chained_project_reads() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    let result = decide_with(
        &call("Bash", json!({"command":"cd ./src && cat lib.rs"}), &repo),
        &context,
        support::fulfill_observation,
    );

    assert_eq!(result.core().verdict(), Verdict::Delegate);
    assert_eq!(result.core().coverage(), Coverage::Full);

    // The call's shell starts with an OLDPWD its runtime left, which the
    // hook's own environment does not show, so `cd -`, `~-` and `$OLDPWD`
    // name an unknown directory and the read target stays partial. A
    // `cd -` where the call's launcher unset OLDPWD fails, so its read never
    // runs. A `cd "$TARGET"` to an unknown directory is modeled fully as a
    // project read because the trailing path stays inside the project.
    for (command, coverage) in [
        ("cd - && cat src/lib.rs", Coverage::Partial),
        ("cat ~-/src/lib.rs", Coverage::Partial),
        ("cat \"$OLDPWD/src/lib.rs\"", Coverage::Partial),
        (
            "env -u OLDPWD bash -c 'cd - && cat src/lib.rs'",
            Coverage::Full,
        ),
        ("cd \"$TARGET\" && cat src/lib.rs", Coverage::Full),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
    }

    // That directory may lie anywhere, so a delete through it blocks at
    // core, never as a delete of nothing or of the project. A test or `case`
    // that leaves the delete to run only where OLDPWD is a literal names it;
    // a negated or skippable test, a pattern arm, a match `nocasematch`
    // leaves open to other spellings, and a delete after the `case` name
    // nothing.
    let core = factory_ctx(temp.path());
    for command in [
        "test \"$OLDPWD\" = /tmp/build && rm -rf \"$OLDPWD\"",
        "[[ $OLDPWD == /tmp/build ]] && rm -rf \"$OLDPWD\"",
        "if [ \"$OLDPWD\" = /tmp/build ]; then rm -rf \"$OLDPWD\"; fi",
        "case $OLDPWD in /tmp/build|/tmp/out) rm -rf \"$OLDPWD\";; esac",
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &core,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), Coverage::Full, "{command}");
    }
    for command in [
        "cd - && rm -rf ./*",
        "rm -rf ~-",
        "rm -rf \"$OLDPWD\"",
        "! test \"$OLDPWD\" = /tmp/build && rm -rf \"$OLDPWD\"",
        "test \"$OLDPWD\" = /tmp/build || rm -rf \"$OLDPWD\"",
        "case $OLDPWD in /tmp/*) rm -rf \"$OLDPWD\";; esac",
        "case $OLDPWD in /tmp/build) :;; esac; rm -rf \"$OLDPWD\"",
        "shopt -s nocasematch; case $OLDPWD in /tmp/build) rm -rf \"$OLDPWD\";; esac",
        "shopt -s nocasematch; [[ $OLDPWD == /tmp/build ]] && rm -rf \"$OLDPWD\"",
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &core,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Block, "{command}");
        assert_eq!(result.core().coverage(), Coverage::Partial, "{command}");
        assert!(
            result
                .core()
                .policy_attributions()
                .iter()
                .any(|guard| guard.name() == "machine/outside-workspace-delete"),
            "{command}"
        );
    }
}

#[test]
fn bash_project_filesystem_effects_are_lowered_compositionally() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());

    for command in [
        "cat src/lib.rs",
        "echo hello > generated.txt",
        "cp src/lib.rs copied.rs",
        "mv src/lib.rs moved.rs",
        "mkdir -p generated",
        "touch generated.txt",
        "rm -f src/lib.rs",
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), Coverage::Full, "{command}");
    }

    let delete_root = decide_with(
        &call("Bash", json!({"command":"rm -rf ."}), &repo),
        &context,
        support::fulfill_observation,
    );
    assert_eq!(delete_root.core().verdict(), Verdict::Block);
    assert_eq!(delete_root.core().coverage(), Coverage::Full);
    assert!(
        delete_root
            .core()
            .policy_attributions()
            .iter()
            .any(|guard| guard.name() == "work/project-delete")
    );

    for command in [
        format!(
            "cp {} copied.rs",
            bash_path(&temp.path().join("outside/input"))
        ),
        format!(
            "mv src/lib.rs {}",
            bash_path(&temp.path().join("outside/output"))
        ),
        format!("rm -f {}", bash_path(&temp.path().join("outside/output"))),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":&command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), Coverage::Full, "{command}");
    }

    // An unrecognized flag keeps the copy partial; an unknown destination is
    // modeled fully because the source read is proven and the write lands
    // wherever the operand resolves.
    for (command, coverage) in [
        (
            "cp --definitely-unknown src/lib.rs copied.rs",
            Coverage::Partial,
        ),
        ("cp src/lib.rs \"$OUT\"", Coverage::Full),
    ] {
        let result = decide_with(
            &call("Bash", json!({"command":command}), &repo),
            &context,
            support::fulfill_observation,
        );
        assert_eq!(result.core().verdict(), Verdict::Delegate, "{command}");
        assert_eq!(result.core().coverage(), coverage, "{command}");
    }
}

/// Cheap padding before a danger must not push it past an analysis bound.
/// Each list item, at any depth, gets its own step and byte allowance, so
/// neither thousands of `echo` operands nor expensive interpreter prefixes,
/// at the top level or nested, can starve the deletion that follows. The
/// largest padding is the most the bridge admits: tool input stops at 1 MiB.
/// Padding that saturates the causal relations still leaves the deletion
/// established. Those allowances stay within a fixed total, so costly
/// segments after the danger cannot run the analysis long enough to lose it
/// either. A deletion no path reaches stays no block whatever precedes it.
#[test]
fn padding_around_a_danger_cannot_push_it_past_a_bound() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo(temp.path());
    let context = ctx(temp.path());
    let parens = 20_000;
    let deep = format!("{}1{}", "(".repeat(parens), ")".repeat(parens));
    let costly = format!("perl -e 'my $x={deep};'");
    let mut shapes = [40, 5_000, (1024 * 1024 - 200) / "echo y && ".len()]
        .map(|count| ("echo y && ".repeat(count), String::new()))
        .to_vec();
    shapes.push((format!("{costly}; "), String::new()));
    shapes.push((format!("Rscript -e 'x <- {deep}'; "), String::new()));
    // The most external commands one list holds, `max_execution_fanout`.
    shapes.push(("ls; ".repeat(255), String::new()));
    // More costly top-level segments than may saturate when short; each is
    // a group, whose first item continues the group's segment.
    shapes.push((
        format!(
            "{{ perl -e 'my $x={}1{};'; }}; ",
            "(".repeat(8_000),
            ")".repeat(8_000)
        )
        .repeat(33),
        String::new(),
    ));
    for (open, close) in [
        ("{ ", "; }"),
        ("( ", " )"),
        ("if true; then ", "; fi"),
        ("for i in 1; do ", "; done"),
        ("f() { ", "; }; f"),
    ] {
        shapes.push((format!("{open}{costly}; "), close.to_owned()));
    }
    shapes.push((format!("sh -c \"{costly}; "), "\"".to_owned()));
    shapes.push((
        format!("f() {{ perl -e 'my $x={deep};'; }}; "),
        format!("; {}", "f; ".repeat(1_000)),
    ));
    shapes.push((
        format!("x=\"{}\"; ", "a ".repeat(5_000)),
        format!("; {}", ": $x; ".repeat(16_000)),
    ));

    for (before, after) in shapes {
        for (target, verdict) in [("~", Verdict::Block), ("build", Verdict::Delegate)] {
            let command = format!("{before}rm -rf {target}{after}");
            let result = decide_with(
                &call("Bash", json!({ "command": command }), &repo),
                &context,
                support::fulfill_observation,
            );
            let shape = format!(
                "{}… ({} bytes) rm -rf {target} ({} bytes)",
                &before[..12],
                before.len(),
                after.len()
            );
            assert_eq!(result.core().verdict(), verdict, "{shape}");
            assert!(result.refusals().is_empty(), "{shape}");
        }
    }

    // A deletion no path reaches is no block, alone or past the bound, while
    // its reachable twin still blocks.
    let command = format!("{}if false; then rm -rf ~; fi", "ls; ".repeat(255));
    let result = decide_with(
        &call("Bash", json!({ "command": command }), &repo),
        &context,
        support::fulfill_observation,
    );
    assert_eq!(result.core().verdict(), Verdict::Delegate);
    let mut shapes = Vec::new();
    for (dead, live) in [
        (
            "while false; do rm -rf ~; done",
            "while true; do rm -rf ~; break; done",
        ),
        (
            "until true; do rm -rf ~; done",
            "until false; do rm -rf ~; break; done",
        ),
        (
            "for x in; do rm -rf ~; done",
            "for x in 1; do rm -rf ~; done",
        ),
        (
            "for x in 1; do continue; rm -rf ~; done",
            "for x in 1; do rm -rf ~; continue; done",
        ),
        (
            "while true; do break; rm -rf ~; done",
            "for x in 1 2; do [ $x = 2 ] && break; rm -rf ~; done",
        ),
        // A stop ends the body only bare or with one loop count of at least
        // one: bash runs on past `--help`, zsh past extra operands.
        (
            "for x in 1; do break 2; rm -rf ~; done",
            "bash -c 'for x in 1; do break --help; rm -rf ~; done'",
        ),
        (
            "for x in 1; do continue 1; rm -rf ~; done",
            "bash -c 'for x in 1; do continue --help; rm -rf ~; done'",
        ),
        (
            "while true; do break 1; rm -rf ~; done",
            "for x in 1; do break 1 2; rm -rf ~; done",
        ),
        (
            "if test 1 = 2; then rm -rf ~; fi",
            "if test 1 = 1; then rm -rf ~; fi",
        ),
        (
            "if [ a != a ]; then rm -rf ~; fi",
            "if [ a != b ]; then rm -rf ~; fi",
        ),
        ("if ((0)); then rm -rf ~; fi", "if ((1)); then rm -rf ~; fi"),
    ] {
        shapes.push((dead, Verdict::Delegate));
        shapes.push((live, Verdict::Block));
    }
    // A function of the deciding command's name, defined on every path or
    // only on some, can run the region.
    for redefined in [
        "false(){ return 0; }; while false; do rm -rf ~; break; done",
        "continue(){ :; }; for i in 1; do continue; rm -rf ~; done",
        "test(){ return 0; }; if test 1 = 2; then rm -rf ~; fi",
        "if test -d /tmp; then false(){ return 0; }; fi; while false; do rm -rf ~; break; done",
        "if test -d /tmp; then continue(){ :; }; fi; for i in 1; do continue; rm -rf ~; done",
        "if test -d /tmp; then test(){ return 0; }; fi; if test 1 = 2; then rm -rf ~; fi",
        "if test -d /tmp; then true(){ return 1; }; fi; until true; do rm -rf ~; break; done",
    ] {
        shapes.push((redefined, Verdict::Block));
    }
    for (shape, verdict) in shapes {
        for command in [shape.to_owned(), format!("{{ {costly}; {shape}; }}")] {
            let result = decide_with(
                &call("Bash", json!({ "command": command }), &repo),
                &context,
                support::fulfill_observation,
            );
            assert_eq!(
                result.core().verdict(),
                verdict,
                "{shape} ({} bytes)",
                command.len()
            );
        }
    }
}
