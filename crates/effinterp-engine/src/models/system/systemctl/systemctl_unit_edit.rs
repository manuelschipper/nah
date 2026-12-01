use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect};
use crate::paths::resolve_fs_word_with_cwd;
use crate::word::Word;

use super::super::{has_system_flag, system_unmodeled_subcommand};

/// Model systemctl unit edits from stdin. The scope chooses the unit directory,
/// and a full edit replaces a single unit file.
pub(super) fn systemctl_unit_edit(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    units: &[(usize, &Word)],
    drop_in: Option<&str>,
) {
    // A user unit is edited under $XDG_CONFIG_HOME, else
    // $HOME/.config.
    let user_config = has_system_flag(ctx, "--user").then(|| {
        let config = ResourceExpr::Join {
            parts: vec![
                ctx.environment_value("HOME")
                    .unwrap_or(ResourceExpr::Environment {
                        name: "HOME".into(),
                    }),
                ResourceExpr::Literal {
                    value: "/.config".into(),
                },
            ],
        };
        match ctx.environment_value("XDG_CONFIG_HOME") {
            Some(ResourceExpr::Literal { value }) => ctx.resolve_fs_word(&Word::literal(value)),
            Some(value) => value,
            None if !ctx.tracks_host_context_environment()
                && !ctx.nest.environment_is_closed()
                && !ctx
                    .nest
                    .current_environment_unsets()
                    .contains("XDG_CONFIG_HOME") =>
            {
                ResourceExpr::Union {
                    alternatives: vec![
                        ResourceExpr::Environment {
                            name: "XDG_CONFIG_HOME".into(),
                        },
                        config,
                    ],
                }
            }
            None => config,
        }
    });
    let base = if user_config.is_some() {
        "systemd/user"
    } else if has_system_flag(ctx, "--runtime") {
        "/run/systemd/system"
    } else if has_system_flag(ctx, "--global") {
        "/etc/systemd/user"
    } else {
        "/etc/systemd/system"
    };
    let drop_in = match drop_in {
        None | Some("") => "override.conf".to_string(),
        Some(name) if name.ends_with(".conf") => name.to_string(),
        Some(name) => format!("{name}.conf"),
    };
    if units.is_empty() || has_system_flag(ctx, "--full") && units.len() != 1 {
        system_unmodeled_subcommand(builder, node);
        return;
    }
    for (i, w) in units {
        let Some(name) = w.as_literal() else {
            system_unmodeled_subcommand(builder, node);
            continue;
        };
        // --full replaces a copy of the whole unit file.
        let path = if has_system_flag(ctx, "--full") {
            format!("{base}/{name}")
        } else {
            format!("{base}/{name}.d/{drop_in}")
        };
        let resource = match &user_config {
            Some(config) => resolve_fs_word_with_cwd(&Word::literal(path), Some(config.clone())),
            None => ctx.resolve_fs_word(&Word::literal(path)),
        };
        arg_effect(
            builder,
            ctx,
            node,
            *i as u32,
            "filesystem.write",
            resource,
            Attrs::new(),
        );
    }
}
