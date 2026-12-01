use std::collections::BTreeMap;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceKind, ProvenanceRef,
    ResourceExpr, ResourceIdentity, Subject,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, code_execution, opaque_source_with_provenance};
use crate::nest::{SourceResolution, Transition};
use crate::paths::fs_resource_uses_cwd;
use crate::value::fs_path_resource;
use crate::word::{Word, WordPart};

use super::super::scheduled_job_source;

const CRON_MONTHS: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const CRON_DAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const CRON_SPECIALS: &[&str] = &[
    "@reboot",
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
];
struct CronCommand {
    source: String,
    environment: BTreeMap<String, String>,
    home_may_be_overridden: bool,
}

fn cron_atom(value: &str, min: u8, max: u8, names: &[&str]) -> bool {
    value
        .parse::<u8>()
        .is_ok_and(|value| (min..=max).contains(&value))
        || names.iter().any(|name| value.eq_ignore_ascii_case(name))
}

fn cron_field(value: &str, min: u8, max: u8, names: &[&str]) -> bool {
    value.split(',').all(|part| {
        if part.is_empty() {
            return false;
        }
        let mut stepped = part.split('/');
        let base = stepped.next().unwrap();
        if let Some(step) = stepped.next()
            && (step.parse::<u16>().ok().is_none_or(|step| step == 0) || stepped.next().is_some())
        {
            return false;
        }
        if base == "*" {
            return true;
        }
        if let Some((start, end)) = base.split_once('-') {
            return cron_atom(start, min, max, names) && cron_atom(end, min, max, names);
        }
        cron_atom(base, min, max, names)
    })
}

fn cron_word(value: &str) -> Option<(&str, &str)> {
    let value = value.trim_start_matches(char::is_whitespace);
    let end = value.find(char::is_whitespace).unwrap_or(value.len());
    (end != 0).then(|| (&value[..end], &value[end..]))
}

fn cron_command(line: &str) -> Option<&str> {
    let (first, mut rest) = cron_word(line)?;
    if first.starts_with('@') {
        return CRON_SPECIALS
            .contains(&first)
            .then(|| rest.trim_start_matches(char::is_whitespace))
            .filter(|command| !command.is_empty());
    }
    let mut fields = [first, "", "", "", ""];
    for field in &mut fields[1..] {
        (*field, rest) = cron_word(rest)?;
    }
    let valid = cron_field(fields[0], 0, 59, &[])
        && cron_field(fields[1], 0, 23, &[])
        && cron_field(fields[2], 1, 31, &[])
        && cron_field(fields[3], 1, 12, CRON_MONTHS)
        && cron_field(fields[4], 0, 7, CRON_DAYS);
    valid
        .then(|| rest.trim_start_matches(char::is_whitespace))
        .filter(|command| !command.is_empty())
}

fn cron_environment(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once('=')?;
    let name = name.trim();
    let mut chars = name.chars();
    let valid_name = chars
        .next()
        .is_some_and(|character| character.is_ascii_alphabetic() || character == '_')
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_');
    valid_name.then(|| {
        let value = value.trim_start_matches(char::is_whitespace);
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
            })
            .unwrap_or(value);
        (name, value)
    })
}

fn crontab_commands(source: &str, home_may_be_overridden: bool) -> (Vec<CronCommand>, bool) {
    let mut environment = BTreeMap::new();
    let mut commands = Vec::new();
    let mut complete = true;
    for line in source.lines() {
        let line = line.trim_start_matches(char::is_whitespace);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, value)) = cron_environment(line) {
            environment.insert(name.to_string(), value.to_string());
            continue;
        }
        let Some(command) = cron_command(line) else {
            complete = false;
            continue;
        };
        if command
            .char_indices()
            .any(|(index, character)| character == '%' && !command[..index].ends_with('\\'))
        {
            complete = false;
            continue;
        }
        commands.push(CronCommand {
            source: command.replace("\\%", "%"),
            environment: environment.clone(),
            home_may_be_overridden,
        });
    }
    (commands, complete)
}

/// Analyze the commands a crontab schedules as the shell will run them, each
/// in the scheduled user's home, with the environment set by the crontab.
fn nest_cron_commands(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    provenance: &[ProvenanceRef],
    commands: Vec<CronCommand>,
    origin: Option<&str>,
    target_user: Option<Option<&str>>,
) {
    let host = ctx.nest.context.filter(|_| builder.is_host_realm());
    let invoking_account = builder.preserves_invoking_identity(Some(builder.current_execution()));
    let invoking_user = host
        .and_then(|host| host.process_identity.as_ref())
        .and_then(|identity| identity.user.as_deref())
        .filter(|_| invoking_account);
    let user = target_user.unwrap_or(invoking_user);
    let account_home = user
        .and_then(|user| host?.user_homes.get(user).map(String::as_str))
        .or_else(|| {
            (invoking_account && (target_user.is_none() || user.is_some() && user == invoking_user))
                .then(|| ctx.nest.account_home())
                .flatten()
        });
    let mut cwd_is_unobserved = false;
    let mut needs_account_home = false;
    for CronCommand {
        source,
        mut environment,
        home_may_be_overridden,
    } in commands
    {
        let account_default = !home_may_be_overridden && !environment.contains_key("HOME");
        if account_default && let Some(home) = account_home {
            environment.insert("HOME".into(), home.into());
        }
        for name in ["LOGNAME", "USER"] {
            if let Some(user) = user {
                environment.insert(name.into(), user.into());
            } else {
                environment.remove(name);
            }
        }
        let mut environment_nodes: BTreeMap<_, _> = environment
            .keys()
            .map(|name| (name.clone(), node))
            .collect();
        if account_default && account_home.is_some() {
            let evidence = builder.node(
                ProvenanceKind::HostContext {
                    name: "HOME".into(),
                },
                &[],
            );
            environment_nodes.insert("HOME".into(), evidence);
        }
        let cwd = environment
            .get("HOME")
            .filter(|home| home.starts_with('/'))
            .cloned();
        let cwd_resource = cwd.as_deref().map_or_else(
            || ResourceExpr::Parameter { name: "cwd".into() },
            |cwd| fs_path_resource(&crate::paths::normalize_cwd(cwd)),
        );
        let mut transition = Transition::file(Subject::Shell {
            source,
            cwd: cwd.clone(),
            context: Default::default(),
        })
        .source_cwd(cwd.as_deref())
        .runtime_cwd(cwd.as_deref())
        .cwd(cwd_resource, environment_nodes.get("HOME").copied())
        .independent_environment()
        .environment(
            environment
                .into_iter()
                .map(|(name, value)| (name, Some(ResourceExpr::Literal { value })))
                .collect(),
            environment_nodes,
            Default::default(),
        );
        if let Some(origin) = origin {
            transition = transition.origin(origin.to_string());
        }
        let start = builder.effects_len();
        ctx.nest.nest(builder, transition, provenance, ctx.depth);
        if cwd.is_none()
            && (start..builder.effects_len()).any(|index| {
                builder.effect_resource(index).is_some_and(|resource| {
                    fs_resource_uses_cwd(resource)
                        || matches!(resource, ResourceExpr::Concrete {
                            identity: ResourceIdentity::EnvironmentVariable { name },
                        } if name == "HOME")
                })
            })
        {
            cwd_is_unobserved = true;
            needs_account_home |= account_default && account_home.is_none();
        }
    }
    if cwd_is_unobserved {
        let affected_resource = if needs_account_home {
            user.map(|user| ResourceIdentity::UserHome { user: user.into() })
                .or_else(|| {
                    (invoking_account && target_user.is_none()).then(|| {
                        ResourceIdentity::EnvironmentVariable {
                            name: "HOME".into(),
                        }
                    })
                })
                .map(|identity| ResourceExpr::Concrete { identity })
        } else {
            None
        };
        let mut domains = vec![Domain::new("filesystem")];
        if matches!(
            &affected_resource,
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { .. },
            })
        ) {
            domains.push(Domain::new("environment"));
        }
        builder.boundary(Boundary {
            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            domains,
            affected_resource,
            callee: None,
            provenance: provenance.to_vec(),
            limit: None,
            detail: Some("crontab job working directory is unobserved".into()),
        });
    }
}

/// A crontab file that replaces the user's crontab schedules its commands,
/// which run later as the shell runs them; a line outside the modeled
/// grammar, or a file whose bytes are not read here, leaves what it runs
/// unknown.
pub(super) fn crontab_file_commands(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    index: usize,
    user: Option<Option<&str>>,
) {
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        node,
        Some(index as u32),
        "file",
        Attrs::new(),
    );
    let arg = crate::models::common::arg_node(builder, ctx, index as u32);
    let provenance = [node, arg];
    const DOMAINS: [&str; 5] = ["environment", "filesystem", "network", "process", "system"];
    let resolved = ctx
        .script_operand_path(&ctx.argv[index])
        .map_or(SourceResolution::Unavailable, |path| {
            ctx.resolve_source_operand(builder, &path, SourcePurpose::InvocationInput)
        });
    match resolved {
        SourceResolution::Source { origin, source } => {
            let (commands, complete) = crontab_commands(&source, false);
            let input = scheduled_job_source(builder, node, &origin, source.as_bytes());
            nest_cron_commands(
                builder,
                ctx,
                node,
                &[node, arg, input],
                commands,
                Some(&origin),
                user,
            );
            if !complete {
                opaque_source_with_provenance(
                    builder,
                    &provenance,
                    &DOMAINS,
                    "one or more literal crontab lines are outside the modeled grammar",
                );
            }
        }
        SourceResolution::Refused(refusal) => {
            if let Some(detail) = crate::models::source_refusal_detail(
                builder,
                refusal,
                "crontab source is unavailable",
            ) {
                opaque_source_with_provenance(builder, &provenance, &DOMAINS, &detail);
            }
        }
        SourceResolution::UnsupportedEncoding => opaque_source_with_provenance(
            builder,
            &provenance,
            &DOMAINS,
            "crontab source is not valid UTF-8",
        ),
        SourceResolution::AlreadySelected => {}
        SourceResolution::Unavailable => opaque_source_with_provenance(
            builder,
            &provenance,
            &DOMAINS,
            "crontab source is unavailable",
        ),
    }
}

/// Analyze scheduled shell commands from a crontab replacement on stdin.
/// A gap leaves the cron environment unknown and only complete known lines survive.
pub(super) fn crontab_stdin_commands(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    user: Option<Option<&str>>,
) {
    code_execution(
        effinterp_proto::RequestAssurance::Conservative,
        builder,
        ctx,
        node,
        None,
        "stdin",
        Attrs::new(),
    );
    let mut provenance = vec![node];
    provenance.extend(
        ctx.stdin
            .into_iter()
            .flat_map(|stdin| stdin.provenance.iter().copied()),
    );
    if let Some(stdin) = ctx.stdin {
        // Only complete known lines survive gaps in a stream.
        // Each gap also leaves the cron environment unknown.
        let mut commands = Vec::new();
        let mut complete = true;
        let recovered = (stdin.word.as_literal().is_none())
            .then(|| ctx.stdin_source(builder).map(Word::literal))
            .flatten();
        let word = recovered.as_ref().unwrap_or(&stdin.word);
        for (index, part) in word.parts.iter().enumerate() {
            if let WordPart::Literal(source) = part {
                let mut source = source.as_str();
                if index > 0 {
                    source = source.split_once('\n').map_or("", |(_, tail)| tail);
                }
                if index + 1 < word.parts.len() {
                    source = source.rsplit_once('\n').map_or("", |(head, _)| head);
                }
                let (selected, parsed) = crontab_commands(source, index > 0);
                commands.extend(selected);
                complete &= parsed;
            } else {
                complete = false;
            }
        }
        nest_cron_commands(builder, ctx, node, &provenance, commands, None, user);
        if !complete {
            opaque_source_with_provenance(
                builder,
                &provenance,
                &["environment", "filesystem", "network", "process", "system"],
                if word.as_literal().is_some() {
                    "one or more literal crontab lines are outside the modeled grammar"
                } else {
                    "crontab source is not statically recoverable"
                },
            );
        }
    } else {
        opaque_source_with_provenance(
            builder,
            &provenance,
            &["environment", "filesystem", "network", "process", "system"],
            "crontab reads scheduled shell source from stdin",
        );
    }
}
