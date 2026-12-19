use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_effect, fs_full_no_spawn, system_full};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::{POWER, host_system, set_system_change_attrs, text_attr};

/// Windows `rundll32 DLL,ENTRYPOINT [ARGUMENTS]` loads DLL and calls the
/// named export. Only `powrprof.dll,SetSuspendState`, which suspends or
/// hibernates the computer whatever arguments follow (rundll32 hands the
/// export its command line, not the three flags it declares), is modeled;
/// any other export runs code the models do not know, so it stays the
/// unmodeled command it was. The DLL name ignores case and may carry a
/// directory or omit `.dll`; the export name is looked up exactly
/// (`rundll32_target` reads both).
pub(super) struct Rundll32Power;

impl CommandModel for Rundll32Power {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process", "system"]
    }

    fn id(&self) -> &'static str {
        "windows/rundll32-power@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["rundll32", "rundll32.exe"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let suspends = rundll32_target(ctx.argv).is_some_and(|(dll, export)| {
            let dll = dll.rsplit(['\\', '/']).next().unwrap_or(&dll);
            let dll = dll.to_ascii_lowercase();
            matches!(dll.as_str(), "powrprof" | "powrprof.dll") && export == "SetSuspendState"
        });
        if !suspends {
            crate::exec::unmodeled(
                builder,
                model_node,
                "no model for command \"rundll32\": it calls a DLL export the models do not name",
            );
            return;
        }
        fs_full_no_spawn(builder);
        system_full(builder);
        let mut attributes = Attrs::new();
        text_attr(&mut attributes, "action", "suspend");
        set_system_change_attrs(&mut attributes, true, false, false, false, false);
        arg_effect(
            builder,
            ctx,
            model_node,
            1,
            POWER,
            host_system(),
            attributes,
        );
    }
}

/// The DLL and export a rundll32 command line names. rundll32 reads its
/// arguments as one command line and ends the DLL name at the first comma or
/// blank, then skips commas and blanks before the export, so
/// `powrprof.dll,SetSuspendState`, `powrprof.dll, SetSuspendState` and
/// `powrprof.dll SetSuspendState` name the same export. `None` when a word
/// it reads is not literal.
fn rundll32_target(argv: &[Word]) -> Option<(String, String)> {
    let line = argv
        .get(1..)?
        .iter()
        .map(|word| word.as_literal())
        .collect::<Option<Vec<_>>>()?
        .join(" ");
    let separator = |character: char| character == ',' || character.is_whitespace();
    let (dll, rest) = line.split_once(separator)?;
    let rest = rest.trim_start_matches(separator);
    let export = rest.split(separator).next()?;
    (!dll.is_empty() && !export.is_empty()).then(|| (dll.to_string(), export.to_string()))
}
