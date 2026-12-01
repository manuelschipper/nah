use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::args::inner_start;
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};

/// A sandbox launcher. With no options its command runs on the host as given,
/// with at most some of its access denied. Its options remap the filesystem,
/// identity or network the command sees, so a command given any option is
/// left unanalyzed rather than analyzed as if it ran on the host.
pub(super) struct SandboxLauncher {
    id: &'static str,
    names: &'static [&'static str],
}

impl CommandModel for SandboxLauncher {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        self.id
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.names
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let (start, unknown) = inner_start(ctx.argv, 1, &[], false);
        if !unknown.is_empty() {
            unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
            return;
        }
        nest_wrapped_command(builder, ctx, model_node, start);
    }
}

/// Firejail argv is modeled when the launcher has no options.
pub(super) const FIREJAIL_MODEL: SandboxLauncher = SandboxLauncher {
    id: "firejail/firejail@v0",
    names: &["firejail"],
};

/// PRoot argv is modeled when the launcher has no options.
pub(super) const PROOT_MODEL: SandboxLauncher = SandboxLauncher {
    id: "proot/proot@v0",
    names: &["proot"],
};
