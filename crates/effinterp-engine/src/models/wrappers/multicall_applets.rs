use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// A multi-call binary: the first operand names the applet that runs, and the
/// rest of argv is that applet's own argv.
pub(super) struct BusyboxToybox;

impl CommandModel for BusyboxToybox {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "busybox/busybox@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["busybox", "toybox"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // Each binary looks its applet up by the operand's last path
        // component, and a name prefixed with its own dispatcher name runs the
        // dispatcher again (BusyBox `libbb/appletlib.c`, Toybox `toy_find`).
        // Neither has the other's dispatcher as an applet.
        let (dispatcher, foreign) = match ctx.argv.first().and_then(Word::as_literal) {
            Some(name)
                if name
                    .rsplit('/')
                    .next()
                    .unwrap_or(name)
                    .starts_with("toybox") =>
            {
                ("toybox", "busybox")
            }
            _ => ("busybox", "toybox"),
        };
        let mut start = 1;
        let mut unknown = Vec::new();
        loop {
            if dispatcher == "busybox" {
                while let Some(flag) = ctx.argv.get(start).and_then(Word::as_literal) {
                    if flag == "--help" || flag.starts_with("--list") {
                        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                        return;
                    }
                    if !flag.starts_with('-') || flag == "--install" {
                        break;
                    }
                    unknown.push((start as u32, flag.to_string()));
                    start += 1;
                }
            }
            let Some(applet) = ctx.argv.get(start) else {
                unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
                builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                return;
            };
            // Installation, a symbolic first word and the other dispatcher
            // do not establish an applet whose argv we can hand on.
            let name = applet
                .as_literal()
                .filter(|name| !name.starts_with('-'))
                .map(|name| name.rsplit('/').next().unwrap_or(name))
                .filter(|name| !name.is_empty() && !name.starts_with(foreign));
            let Some(name) = name else {
                unknown.push((start as u32, applet.render_raw()));
                unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
                return;
            };
            if name.starts_with(dispatcher) {
                start += 1;
                continue;
            }
            unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
            if applet.as_literal() == Some(name) {
                nest_wrapped_command(builder, ctx, model_node, start);
                return;
            }
            // A path operand runs the applet it names, not that file.
            let mut words = ctx.argv[start..].to_vec();
            words[0] = Word::literal(name);
            let arg = arg_node(builder, ctx, start as u32);
            let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
            ctx.nest_exec(
                builder,
                &words,
                ctx.cwd,
                Some(argv_provenance.as_slice()),
                &[model_node, arg],
            );
            return;
        }
    }
}
