use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_value_indices};
use crate::models::common::{
    Attrs, arg_effect, boundary, reviewed_source_node, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;

const WINGET_SOURCE: &str = "https://learn.microsoft.com/windows/package-manager/winget/";
const PACKAGE_SELECTORS: &[&str] = &["-q", "--query", "--id", "--name", "--moniker"];

/// WinGet selects installed packages through its inventory. The request can
/// name a package even when the inventory and its install path are unknown.
pub(super) struct Winget;

impl CommandModel for Winget {
    fn id(&self) -> &'static str {
        "windows/winget@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["winget"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "network", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>, node: ProvenanceRef) {
        let value_flags = [
            PACKAGE_SELECTORS,
            &[
                "-m",
                "--manifest",
                "--product-code",
                "-v",
                "--version",
                "-s",
                "--source",
                "--scope",
                "-o",
                "--log",
                "--header",
                "--authentication-mode",
                "--authentication-account",
                "--proxy",
                "-a",
                "--architecture",
                "--installer-type",
                "--locale",
                "--custom",
                "--override",
                "-l",
                "--location",
                "--dependency-source",
            ],
        ]
        .concat();
        let mut parsed = scan_with_value_indices(
            ctx.argv,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &value_flags,
                known_flags: &[
                    "-?",
                    "--help",
                    "-e",
                    "--exact",
                    "-i",
                    "--interactive",
                    "-h",
                    "--silent",
                    "--force",
                    "--purge",
                    "--preserve",
                    "--all",
                    "--all-versions",
                    "--wait",
                    "--open-logs",
                    "--logs",
                    "--verbose",
                    "--verbose-logs",
                    "--nowarn",
                    "--ignore-warnings",
                    "--disable-interactivity",
                    "--accept-source-agreements",
                    "--accept-package-agreements",
                    "--uninstall-previous",
                    "--no-upgrade",
                ],
            },
            true,
        );
        let attached_help = parsed
            .flags
            .iter()
            .filter(|flag| {
                flag.name == "--help"
                    && ctx.argv[flag.index as usize]
                        .as_literal()
                        .is_some_and(|word| word.contains('='))
            })
            .map(|flag| (flag.index, flag.name.to_owned()));
        parsed.unknown_flags.extend(attached_help);
        unrecognized_arguments_boundary(builder, node, self.domains(), &parsed.unknown_flags);
        if parsed.proves_literal_switch(ctx.argv, &["-?", "--help"]) {
            return;
        }
        let Some((&(verb_index, verb), operands)) = parsed.operands.split_first() else {
            return;
        };
        let verb = verb.as_literal().unwrap_or_default().to_ascii_lowercase();
        let remove = matches!(verb.as_str(), "uninstall" | "remove" | "rm");
        let upgrade = matches!(verb.as_str(), "upgrade" | "update");
        if !(remove || upgrade || matches!(verb.as_str(), "install" | "add")) {
            if !matches!(verb.as_str(), "list" | "show" | "search") {
                boundary(
                    builder,
                    node,
                    BoundaryReason::UNMODELED_SUBCOMMAND,
                    BoundaryClass::Unmodeled,
                    self.domains(),
                    "WinGet command is outside the modeled package mutation surface",
                );
            }
            return;
        }
        let node = reviewed_source_node(builder, ctx, node, WINGET_SOURCE);
        let selectors = parsed.values_of(PACKAGE_SELECTORS);
        let selected = operands
            .iter()
            .copied()
            .filter(|(index, _)| !parsed.may_be_unknown_option_value(ctx.argv, *index))
            .chain(selectors);
        let by_inventory = parsed.has(&["-m", "--manifest", "--product-code"]);
        if remove {
            let mut requested = false;
            for (index, package) in selected {
                requested = true;
                arg_effect(
                    builder,
                    ctx,
                    node,
                    index,
                    "filesystem.delete",
                    unresolved_resource("filesystem"),
                    super::requested_package_attrs(package.as_literal()),
                );
            }
            if !requested && !by_inventory {
                return;
            }
            if !requested {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    verb_index,
                    "filesystem.delete",
                    unresolved_resource("filesystem"),
                    Attrs::new(),
                );
            }
        } else {
            let Some(index) = selected.map(|(index, _)| index).next().or_else(|| {
                (by_inventory || upgrade && parsed.has(&["--all"])).then_some(verb_index)
            }) else {
                // An unqualified upgrade lists packages with available versions.
                return;
            };
            arg_effect(
                builder,
                ctx,
                node,
                index,
                "network.download",
                unresolved_resource("network"),
                Attrs::new(),
            );
            arg_effect(
                builder,
                ctx,
                node,
                index,
                "filesystem.write",
                unresolved_resource("filesystem"),
                Attrs::new(),
            );
        }
        boundary(
            builder,
            node,
            BoundaryReason::PACKAGE_SCRIPTS,
            BoundaryClass::Unmodeled,
            self.domains(),
            "WinGet runs the selected package's installer or uninstaller",
        );
    }
}
