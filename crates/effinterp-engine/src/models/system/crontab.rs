mod cron_commands;

use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect, operand_effect, unrecognized_arguments_boundary};
use crate::paths::resolve_fs_word_with_cwd;
use crate::word::{Word, WordPart};

use super::{SCHEDULED_JOB_DELETE, SCHEDULED_JOB_WRITE};
use cron_commands::{crontab_file_commands, crontab_stdin_commands};

/// Model crontab operations. Replacements analyze the new job source before recording the backup.
pub(super) fn model_crontab(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let mut attributes = Attrs::new();
    // cronie's crontab(1) takes one action: a file operand, or `-`
    // and by default stdin, replaces the crontab; -l lists, -r
    // removes and -e edits it; -T only checks a new crontab, and
    // -n/-c set and query the cluster host kept in the spool. -u
    // names whose crontab instead of the invoking user's, and -b
    // skips the backup a replacement or removal saves. getopt
    // rejects any other option, and -V prints the version, before
    // any action runs.
    let mut user = None;
    let mut backup = true;
    let mut actions = Vec::new();
    let mut operands = Vec::new();
    let mut unknown = Vec::new();
    let mut options = true;
    let mut i = 1;
    while i < ctx.argv.len() {
        match ctx.argv[i].as_literal() {
            Some("--") if options => options = false,
            Some(word) if options && word.len() > 1 && word.starts_with('-') => {
                for (at, flag) in word.char_indices().skip(1) {
                    match flag {
                        // Debugging builds take -x debug flags.
                        'u' | 'x' => {
                            let value = if word.len() > at + 1 {
                                Some(&word[at + 1..])
                            } else {
                                i += 1;
                                let Some(value) = ctx.argv.get(i) else {
                                    unknown.push(((i - 1) as u32, format!("-{flag}")));
                                    if flag == 'u' {
                                        user = Some(None);
                                    }
                                    break;
                                };
                                value.as_literal()
                            };
                            if flag == 'u' {
                                user = Some(value);
                            }
                            break;
                        }
                        'l' | 'r' | 'e' | 'T' | 'n' | 'c' => actions.push(flag),
                        'b' => backup = false,
                        'i' | 's' => {}
                        'V' => return,
                        _ => {
                            unknown.push((i as u32, word.to_string()));
                            break;
                        }
                    }
                }
            }
            _ => operands.push(i),
        }
        i += 1;
    }
    if !unknown.is_empty() {
        builder.argument_rejection(node, "crontab may reject these arguments");
        unrecognized_arguments_boundary(
            builder,
            node,
            &["filesystem", "process", "system"],
            &unknown,
        );
        if actions.is_empty() && operands.is_empty() && user == Some(None) {
            return; // No user or replacement input was named.
        }
    }
    let action = match actions.as_slice() {
        [] => None,
        [action] => Some(*action),
        _ => return,
    };
    let resource = ResourceExpr::Concrete {
        identity: ResourceIdentity::ScheduledJob {
            scheduler: "cron".into(),
            owner: user.flatten().map(str::to_string),
        },
    };
    // Each crontab is a file in the cron spool, named from its user
    // in a layout that differs between cron implementations. A
    // replacement, edit or removal is the scheduled-job effect on
    // the user's crontab and names no spool file; listing and the
    // cluster host have no scheduled-job operation, so they keep
    // the unresolved spool entry.
    let spool = resolve_fs_word_with_cwd(
        &Word::new(vec![
            WordPart::Literal("/var/spool/cron/".into()),
            WordPart::Unknown,
        ]),
        None,
    );
    let (job, file_operation) = match action {
        Some('l' | 'c') => (None, Some("filesystem.read")),
        Some('n') => (None, Some("filesystem.write")),
        Some('r') => (Some(SCHEDULED_JOB_DELETE), None),
        Some('e') | None => (Some(SCHEDULED_JOB_WRITE), None),
        _ => (None, None),
    };
    if action == Some('e') {
        // The editor is whatever VISUAL or EDITOR names.
        ctx.nest_exec(
            builder,
            &[Word::new(vec![WordPart::Unknown])],
            ctx.cwd,
            None,
            &[node],
        );
    }
    if let Some(job) = job {
        if action.is_none()
            && user.is_none()
            && builder.preserves_invoking_identity(Some(builder.current_execution()))
        {
            attributes.insert("invoking_account".into(), AttrValue::Bool(true));
        }
        arg_effect(builder, ctx, node, 0, job, resource, attributes);
    }
    if let Some(operation) = file_operation {
        arg_effect(builder, ctx, node, 0, operation, spool, Attrs::new());
    }
    // A replacement parses the new crontab before it saves the
    // current one.
    if action.is_none()
        && let Some(i) = operands
            .first()
            .copied()
            .filter(|&i| ctx.argv[i].as_literal() != Some("-"))
    {
        crontab_file_commands(builder, ctx, node, i, user);
    }
    // A replacement or -T check reads the new crontab from the
    // operand, or from stdin when there is none or it is `-`.
    let file = operands.first().copied();
    let stdin = file.is_none_or(|i| ctx.argv[i].as_literal() == Some("-"));
    if action.is_none() && stdin {
        crontab_stdin_commands(builder, ctx, node, user);
    }
    if backup && matches!(action, None | Some('r' | 'e')) {
        // Replacing, editing or removing first saves the current
        // crontab under $XDG_CACHE_HOME, else $HOME/.cache.
        let mut cache = ResourceExpr::Join {
            parts: vec![
                ctx.environment_value("HOME")
                    .unwrap_or(ResourceExpr::Environment {
                        name: "HOME".into(),
                    }),
                ResourceExpr::Literal {
                    value: "/.cache".into(),
                },
            ],
        };
        cache = match ctx.environment_value("XDG_CACHE_HOME") {
            Some(ResourceExpr::Literal { value }) => ctx.resolve_fs_word(&Word::literal(value)),
            Some(value) => value,
            None if !ctx.tracks_host_context_environment()
                && !ctx.nest.environment_is_closed()
                && !ctx
                    .nest
                    .current_environment_unsets()
                    .contains("XDG_CACHE_HOME") =>
            {
                ResourceExpr::Union {
                    alternatives: vec![
                        ResourceExpr::Environment {
                            name: "XDG_CACHE_HOME".into(),
                        },
                        cache,
                    ],
                }
            }
            None => cache,
        };
        let mut name = Word::literal("crontab/crontab.bak");
        if let Some(user) = user {
            // The name carries -u's user only when it is not the
            // invoking user.
            let named = match user {
                Some(user) => Word::literal(format!("crontab/crontab.{user}.bak")),
                None => Word::new(vec![
                    WordPart::Literal("crontab/crontab.".into()),
                    WordPart::Unknown,
                    WordPart::Literal(".bak".into()),
                ]),
            };
            name = Word::new(vec![WordPart::Union(vec![name, named])]);
        }
        arg_effect(
            builder,
            ctx,
            node,
            0,
            "filesystem.write",
            resolve_fs_word_with_cwd(&name, Some(cache)),
            Attrs::new(),
        );
    }
    if action.is_some_and(|action| action != 'T') {
        return;
    }
    if let Some(i) = file.filter(|_| !stdin) {
        operand_effect(
            builder,
            ctx,
            node,
            i as u32,
            &ctx.argv[i],
            "filesystem.read",
            Attrs::new(),
        );
    }
}
