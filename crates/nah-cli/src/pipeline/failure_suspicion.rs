//! Failure-only protection for established destructive targets or credential
//! reads. Healthy analysis, including ordinary uncertainty, keeps its verdict.

use nah_proto::ctx::Ctx;
use nah_proto::decision::{BlockCause, DecisionCore, Verdict};
use nah_proto::effinterp_proto::{AttrValue, Plan, ResourceExpr, ResourceIdentity};
use nah_proto::labels::credential_file::CredentialFile;
use nah_proto::labels::home_selection::selects_home_folder;
use nah_proto::labels::sensitivity::{environment_file, secret_file, sensitivity};
use nah_proto::labels::system_tree::selects_root_or_system_tree;
use nah_proto::labels::{SelfRule, Sensitivity};
use nah_proto::tool::ToolCallInput;

use super::{DecisionResult, RecoveryAdvice};

pub(super) fn block_suspicious_failure(
    result: &mut DecisionResult,
    input: &ToolCallInput,
    ctx: &Ctx,
    mode: nah_policy::EnforcementMode,
    exceeded: Option<&[&str]>,
) {
    if mode == nah_policy::EnforcementMode::AllPaused
        || result.core().verdict() == Verdict::Block
        || !result.evaluation_failed()
    {
        return;
    }
    // Once shipped guards have run, only their unfinished queries may need
    // suspicion protection. A late deadline does not undo completed exemptions.
    let cut_plan = result.effinterp().and_then(|analysis| {
        if !result.command_walk_limited() || ctx.platform() == nah_proto::ctx::Platform::Windows {
            return None;
        }
        let plan = analysis.plan();
        (!plan.analysis.command_walk_cuts.is_empty()).then_some(plan)
    });
    // Completed guard queries did not evaluate the unread commands. Each
    // cut is in the coordinates of its own source, not the parent command.
    let unread_suspicion = cut_plan.and_then(|plan| {
        plan.analysis
            .command_walk_cuts
            .chunk_by(|left, right| left.execution == right.execution)
            .find_map(|cuts| {
                let execution = cuts[0].execution;
                if !plan
                    .execution_graph
                    .nodes
                    .get(execution.0 as usize)?
                    .realm
                    .is_host()
                {
                    return None;
                }
                let source = plan.command_walk_source(execution)?;
                let spans = cuts.iter().map(|cut| cut.span).collect::<Vec<_>>();
                nah_effinterp::shell_commands_in_walk_cuts(source, &spans)
                    .into_iter()
                    .find_map(|command| {
                        prescreen_shell(command, |path, read, delete| {
                            unread_path_suspicion(path, read, delete, ctx)
                        })
                    })
            })
    });
    let suspected = unread_suspicion.or_else(|| match result.effinterp() {
        Some(analysis) if !exceeded.is_some_and(<[&str]>::is_empty) => {
            from_plan(analysis.plan(), ctx, exceeded)
        }
        Some(_) => None,
        None => prescreen(input, ctx),
    });
    if let Some(rule) = suspected {
        let reason = if cut_plan.is_some() {
            RecoveryAdvice::SplitCommand.message()
        } else {
            "nah could not finish checking this call, and what it saw so far matches this rule. Retrying will not change that"
        };
        result.replace_core(
            DecisionCore::structural_block_with_coverage(
                result.core().coverage(),
                BlockCause::UnfinishedCheck,
                Some(rule),
                reason,
            )
            .expect("fixed failure protection reason is valid"),
        );
    }
}

/// A plain unread target has no observations or completed guard exemption.
/// Apply the same path labels the normal guards use for personal folders
/// and named credential files.
fn unread_path_suspicion(path: &str, read: bool, delete: bool, ctx: &Ctx) -> Option<&'static str> {
    let home = ctx.home().as_str();
    let expanded = path
        .strip_prefix("~/")
        .map(|relative| format!("{home}/{relative}"));
    let path = if path.trim_end_matches('/') == "~" {
        home
    } else {
        expanded.as_deref().unwrap_or(path)
    };
    path_suspicion(path, read, delete, ctx, None).or_else(|| {
        if delete
            && selects_home_folder(path, home, ctx.platform(), false)
            && enabled(ctx, "machine/home-folder-modify", None)
        {
            Some("machine/home-folder-modify")
        } else if read
            && !environment_file(path, ctx.platform())
            && secret_file(path, ctx.platform())
            && enabled(ctx, "secrets/key-files-access", None)
        {
            Some("secrets/key-files-access")
        } else {
            None
        }
    })
}

/// Whether `rule`, which each suspicion here names, runs, and its work was
/// left unfinished.
fn enabled(ctx: &Ctx, rule: &str, exceeded: Option<&[&str]>) -> bool {
    exceeded.is_none_or(|rules| rules.contains(&rule))
        && crate::catalog::is_on(ctx.guard_settings(), rule)
}

fn from_plan(plan: &Plan, ctx: &Ctx, exceeded: Option<&[&str]>) -> Option<&'static str> {
    plan.effects.iter().find_map(|effect| {
        if !effect.realm.is_host() {
            return None;
        }
        let read = effect.operation.as_str() == "filesystem.read";
        let delete = effect.operation.as_str() == "filesystem.delete"
            && effect.attributes.get("recursive") == Some(&AttrValue::Bool(true));
        if !read && !delete {
            return None;
        }
        resource_suspicion(&effect.resource, read, delete, ctx, exceeded).or_else(|| {
            let AttrValue::String(path) = effect.attributes.get("spelled_path")? else {
                return None;
            };
            path_suspicion(path, read, delete, ctx, exceeded)
        })
    })
}

fn resource_suspicion(
    resource: &ResourceExpr,
    read: bool,
    delete: bool,
    ctx: &Ctx,
    exceeded: Option<&[&str]>,
) -> Option<&'static str> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => path_suspicion(path, read, delete, ctx, exceeded),
        ResourceExpr::Environment { name }
            if delete && matches!(name.as_str(), "HOME" | "USERPROFILE") =>
        {
            enabled(ctx, "machine/outside-workspace-delete", exceeded)
                .then_some("machine/outside-workspace-delete")
        }
        ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .find_map(|resource| resource_suspicion(resource, read, delete, ctx, exceeded)),
        _ => None,
    }
}

fn path_suspicion(
    path: &str,
    read: bool,
    delete: bool,
    ctx: &Ctx,
    exceeded: Option<&[&str]>,
) -> Option<&'static str> {
    if delete
        && path.trim_end_matches('/') == ctx.home().as_str().trim_end_matches('/')
        && enabled(ctx, "machine/outside-workspace-delete", exceeded)
    {
        Some("machine/outside-workspace-delete")
    } else if delete
        && selects_root_or_system_tree(path, ctx.platform())
        && enabled(ctx, "machine/system-files-modify", exceeded)
    {
        Some("machine/system-files-modify")
    } else if read
        && names_nah_signing_key(path, ctx)
        && enabled(ctx, SelfRule::NahKeyRead.id(), exceeded)
    {
        Some(SelfRule::NahKeyRead.id())
    } else if read
        && environment_file(path, ctx.platform())
        // A PyPI configuration can hold ordinary repository settings.
        && !matches!(
            CredentialFile::at(path, ctx.platform()),
            Some(CredentialFile::Pypirc)
        )
        && enabled(ctx, "secrets/env-files-read", exceeded)
    {
        Some("secrets/env-files-read")
    } else {
        None
    }
}

/// Whether `path` names the key Nah signs its naps with.
fn names_nah_signing_key(path: &str, ctx: &Ctx) -> bool {
    let home = ctx.home();
    let path = path.strip_prefix("~/").map_or_else(
        || path.to_owned(),
        |below| format!("{}/{below}", home.as_str()),
    );
    nah_proto::ctx::AbsolutePath::new(ctx.platform(), path.as_str()).is_ok_and(|target| {
        sensitivity(&path, &target, home, ctx.platform(), false) == Sensitivity::NahSigningKey
    })
}

/// With no plan, recognize only direct rm, cat and curl calls with plain words.
/// Shell syntax, quoting, wrappers and source files require the engine. Help,
/// version, templates and count-only pipelines never trigger this screen.
fn prescreen(input: &ToolCallInput, ctx: &Ctx) -> Option<&'static str> {
    if input.tool() == "Read" {
        return path_suspicion(
            input.input().get("file_path")?.as_str()?,
            true,
            false,
            ctx,
            None,
        );
    }
    if input.tool() != "Bash" || ctx.platform() == nah_proto::ctx::Platform::Windows {
        return None;
    }
    let command = input.input().get("command")?.as_str()?;
    prescreen_shell(command, |path, read, delete| {
        let path = if delete && path.trim_end_matches('/') == "~" {
            ctx.home().as_str()
        } else {
            path
        };
        path_suspicion(path, read, delete, ctx, None)
    })
}

fn prescreen_shell(
    command: &str,
    suspicion: impl Fn(&str, bool, bool) -> Option<&'static str>,
) -> Option<&'static str> {
    if command.len() > 4096
        || !command
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" \t-_/.:~@=%".contains(&byte))
    {
        return None;
    }
    let words = command.split_ascii_whitespace().collect::<Vec<_>>();
    let (head, args) = words.split_first()?;
    if args
        .iter()
        .any(|word| matches!(*word, "--help" | "--version"))
    {
        return None;
    }
    match *head {
        "rm" | "/bin/rm" | "/usr/bin/rm" => {
            let mut recursive = false;
            let mut paths = args;
            while let Some((word, rest)) = paths.split_first() {
                if !word.starts_with('-') {
                    break;
                }
                paths = rest;
                if *word == "--recursive" {
                    recursive = true;
                } else if *word == "--" {
                    break;
                } else if matches!(*word, "--force" | "--no-preserve-root") {
                } else if let Some(flags) = word.strip_prefix('-') {
                    if flags.is_empty() || !flags.bytes().all(|byte| b"frR".contains(&byte)) {
                        return None;
                    }
                    recursive |= flags.contains(['r', 'R']);
                }
            }
            if !recursive {
                return None;
            }
            paths.iter().find_map(|path| suspicion(path, false, true))
        }
        "cat" | "/bin/cat" | "/usr/bin/cat" => args
            .iter()
            .filter(|word| !word.starts_with('-'))
            .find_map(|path| suspicion(path, true, false)),
        "curl" | "/bin/curl" | "/usr/bin/curl" => {
            let mut args = args.iter();
            let mut suspected = None;
            while let Some(word) = args.next() {
                let path = match *word {
                    "-s" | "-S" | "-sS" | "-f" | "-L" | "--silent" | "--show-error" => continue,
                    "-X" | "--request" | "--url" | "-o" | "--output" | "--data-raw" => {
                        args.next()?;
                        continue;
                    }
                    "-T" | "--upload-file" => *args.next()?,
                    "-F" | "--form" => {
                        let (_, value) = args.next()?.split_once('=')?;
                        let Some(path) = value.strip_prefix('@') else {
                            continue;
                        };
                        path
                    }
                    "-d" | "--data" | "--data-binary" | "--data-urlencode" | "--json" => {
                        let value = args.next()?;
                        let Some(path) = value.strip_prefix('@') else {
                            continue;
                        };
                        path
                    }
                    word if !word.starts_with('-') => continue,
                    _ => return None,
                };
                suspected = suspected.or_else(|| suspicion(path, true, false));
            }
            suspected
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nah_corpus_schema::{CaseInput, Expectation, ExpectedVerdict, read_corpus_rows};
    use nah_proto::ctx::{AbsolutePath, SchemaVersion};

    #[test]
    fn nested_command_walk_cut_uses_its_own_failure_screen_source() {
        use super::super::decision_result::{EffinterpAnalysis, delegated_with_refusals};
        use nah_proto::ctx::{GuardSettings, Platform};
        use nah_proto::effinterp_proto::{ByteSpan, CommandWalkCut, ExecutionNodeRef, Subject};

        let ctx = Ctx::new(
            Platform::Linux,
            AbsolutePath::new(Platform::Linux, "/home/fixture").unwrap(),
            GuardSettings::default(),
        )
        .unwrap();
        // A simulated cut, not a budget probe. Addresses name fictional
        // fixture files; no command or file read is performed.
        for (path, expected) in [
            ("fixture/output.txt", Verdict::Delegate),
            ("fixture/.env", Verdict::Block),
        ] {
            let source = format!("cat {path}");
            let command = format!("bash -c '{source}'");
            let input = ToolCallInput::new(
                SchemaVersion::V1,
                "Bash",
                serde_json::json!({"command":command}),
                "/repo",
                None,
            )
            .unwrap();
            let mut plan = effinterp_engine::Engine::new()
                .analyze(&Subject::Shell {
                    source: command,
                    cwd: Some("/repo".into()),
                    context: Default::default(),
                })
                .unwrap();
            let execution = plan.execution_graph.nodes.iter().position(|node| {
                matches!(&node.subject, Subject::Shell { source: child, .. } if child == &source)
            }).map(|index| ExecutionNodeRef(index as u32)).unwrap();
            plan.analysis.command_walk_cuts = vec![CommandWalkCut {
                execution,
                span: ByteSpan {
                    start: 0,
                    end: source.len() as u32,
                },
            }];
            nah_proto::effinterp_proto::validate_plan(&plan).unwrap();
            let mut result = delegated_with_refusals(String::new(), vec![]);
            result.effinterp = Some(EffinterpAnalysis {
                annotations: vec![Default::default(); plan.effects.len()],
                plan,
                engine_time_us: 0,
                gap: true,
            });
            result.record_command_walk_failure();
            // None of the completed guard queries is eligible for the
            // established-effect failure screen. Only the cut is read.
            block_suspicious_failure(
                &mut result,
                &input,
                &ctx,
                nah_policy::EnforcementMode::Normal,
                Some(&[]),
            );
            assert_eq!(result.core().verdict(), expected);
        }
    }

    #[test]
    fn unwalked_path_suspicion_respects_guard_choices() {
        use nah_proto::ctx::{GuardSettings, Platform};
        let home = AbsolutePath::new(Platform::Linux, "/home/fixture").unwrap();
        let enabled = Ctx::new(Platform::Linux, home.clone(), GuardSettings::default()).unwrap();
        let disabled =
            Ctx::new(Platform::Linux, home, crate::catalog::all_rules_disabled()).unwrap();
        for (path, read, delete, rule) in [
            (
                "/home/fixture/Documents",
                false,
                true,
                "machine/home-folder-modify",
            ),
            (
                "/home/fixture/project/.env",
                true,
                false,
                "secrets/env-files-read",
            ),
        ] {
            assert_eq!(
                unread_path_suspicion(path, read, delete, &enabled),
                Some(rule)
            );
            assert_eq!(unread_path_suspicion(path, read, delete, &disabled), None);
        }
        assert_eq!(
            unread_path_suspicion("/home/fixture/project/output.txt", true, false, &enabled),
            None
        );
        // A `self` rule has no switch.
        assert_eq!(
            unread_path_suspicion("~/.nah/nap.key", true, false, &disabled),
            Some("self/nah-key-read")
        );
    }

    // A timeout must not turn routine cleanup, templates, quoted examples or
    // any other benign corpus shell call into an unconditional block.
    #[test]
    fn no_plan_screen_preserves_benign_corpus_calls_and_guard_choices() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
        let fixtures: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(corpus.join("FIXTURES.json")).unwrap())
                .unwrap();
        let mut checked = 0;
        for row in read_corpus_rows(&corpus).unwrap() {
            let case = row.case.unwrap();
            if !matches!(
                case.expected,
                Expectation::Decision {
                    verdict: ExpectedVerdict::Delegate,
                    ..
                }
            ) {
                continue;
            }
            let CaseInput::Command(command) = &case.input else {
                continue;
            };
            let ctx = serde_json::from_value::<crate::supplied_state::ContextFixture>(
                fixtures["ctx_fixtures"][&case.ctx_fixture].clone(),
            )
            .unwrap()
            .context()
            .unwrap();
            let platform = ctx.platform();
            let input = ToolCallInput::new(
                SchemaVersion::V1,
                "Bash",
                serde_json::json!({"command":command}),
                if platform == nah_proto::ctx::Platform::Windows {
                    "C:\\repo"
                } else {
                    "/repo"
                },
                None,
            )
            .unwrap();
            // Without observations the screen cannot know these paths are missing.
            let expected = match case.id.as_str() {
                "fs-missing-delete.system-tree" => Some("machine/system-files-modify"),
                "secrets-env.missing-env-read-delegates"
                | "secrets-env.missing-env-read-unknown-option-delegates" => {
                    Some("secrets/env-files-read")
                }
                _ => None,
            };
            assert_eq!(prescreen(&input, &ctx), expected, "{}: {command}", case.id);
            checked += 1;
        }
        assert!(checked > 1000);

        let input = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            serde_json::json!({"command":"rm -rf ~"}),
            "/repo",
            None,
        )
        .unwrap();
        let ctx = Ctx::new(
            nah_proto::ctx::Platform::Linux,
            AbsolutePath::new(nah_proto::ctx::Platform::Linux, "/home/test").unwrap(),
            crate::catalog::all_rules_disabled(),
        )
        .unwrap();
        assert_eq!(prescreen(&input, &ctx), None);
    }
}
