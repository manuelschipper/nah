//! Windows services: what a stop, start, start-type change, program change or
//! deletion does to a service the Service Control Manager runs, and the native
//! tools that ask for one (`sc`, `net`). The service cmdlets in
//! `powershell_services.rs` emit through the same
//! [`emit_windows_service_change`].

use effinterp_proto::{
    BoundaryClass, BoundaryReason, CoverageLevel, Domain, Field, ProvenanceRef, ResourceExpr,
    ResourcePattern,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::models::common::{Attrs, arg_node, boundary, fs_full_no_spawn, system_full};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::{
    SERVICE_DISABLE, SERVICE_ENABLE, SERVICE_START, SERVICE_STOP, flag_attr, service_unit,
    set_system_change_attrs, text_attr,
};

/// The `manager` of every Windows service resource: the Service Control Manager.
const SERVICE_CONTROL_MANAGER: &str = "scm";

/// A Windows service start type: when the Service Control Manager starts the
/// service without anyone asking.
#[derive(Clone, Copy)]
pub(super) enum WindowsStartType {
    Boot,
    System,
    Automatic,
    AutomaticDelayed,
    Manual,
    Disabled,
}

impl WindowsStartType {
    /// Boot, system, automatic and delayed-automatic services start with
    /// Windows, after this session ends: the persistent start types. A manual
    /// service starts only when something asks, and a disabled one never.
    pub(super) fn persistent(self) -> bool {
        matches!(
            self,
            Self::Boot | Self::System | Self::Automatic | Self::AutomaticDelayed
        )
    }

    fn attribute(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::System => "system",
            Self::Automatic => "automatic",
            Self::AutomaticDelayed => "automatic_delayed",
            Self::Manual => "manual",
            Self::Disabled => "disabled",
        }
    }

    /// The values `sc`'s `start=` option takes.
    fn from_sc(value: &str) -> Option<Self> {
        let value = value.to_ascii_lowercase();
        Some(match value.as_str() {
            "boot" => Self::Boot,
            "system" => Self::System,
            "auto" => Self::Automatic,
            "delayed-auto" => Self::AutomaticDelayed,
            "demand" => Self::Manual,
            "disabled" => Self::Disabled,
            _ => return None,
        })
    }

    /// The names `-StartupType` binds: PowerShell 7's `ServiceStartupType`
    /// and Windows PowerShell's `ServiceStartMode`, which adds Boot and
    /// System. A number converts too, and is left unread.
    pub(super) fn from_startup_type(value: &str) -> Option<Self> {
        let value = value.to_ascii_lowercase();
        Some(match value.as_str() {
            "boot" => Self::Boot,
            "system" => Self::System,
            "automatic" => Self::Automatic,
            "automaticdelayedstart" => Self::AutomaticDelayed,
            "manual" => Self::Manual,
            "disabled" => Self::Disabled,
            _ => return None,
        })
    }
}

/// One change to a Windows service. `program` is the program the change
/// sets, where the request spells it literally.
#[derive(Clone, Copy)]
pub(super) enum WindowsServiceChange<'a> {
    Stop,
    Start,
    /// The start type of an existing service, or of the one a create installs.
    StartType {
        start_type: WindowsStartType,
        created: bool,
        program: Option<&'a str>,
    },
    /// A new program for a service whose start type the request does not
    /// show: the program the service runs (`sc config binPath=`, or a create
    /// or config whose `start=` is unknown text), or the one the Service
    /// Control Manager runs when the service fails (`sc failure command=`).
    Program {
        program: Option<&'a str>,
        on_failure: bool,
    },
    Delete,
}

/// The Windows service of this name. Service names and display names both
/// name one service; Windows matches them without regard to case.
pub(super) fn windows_service(name: &str) -> ResourceExpr {
    service_unit(SERVICE_CONTROL_MANAGER, &Word::literal(name))
}

/// The Windows services whose names match a wildcard; `*` stands for a set
/// of services the request does not name, such as the ones a pipeline sends.
pub(super) fn windows_services_matching(glob: &str) -> ResourceExpr {
    ResourceExpr::Pattern {
        pattern: ResourcePattern::ServiceUnit {
            manager: Field::Exact {
                value: SERVICE_CONTROL_MANAGER.into(),
            },
            name_glob: glob.into(),
        },
    }
}

/// Emit what one change does to `service`. A stop or a start acts on the
/// running service now. A persistent start type enables the service the way
/// `systemctl enable` does; a manual or disabled one, and a deletion, take it
/// out of the boot the way `systemctl disable` and `mask` do. A service
/// created with a manual or disabled start type does not start with Windows,
/// so its creation emits nothing. A new program for a service of unknown
/// start type enables that program too: the Service Control Manager runs it
/// whenever it starts the service, at boot for an automatic one, or whenever
/// the service fails, after this session ends.
pub(super) fn emit_windows_service_change(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    change: WindowsServiceChange,
    service: ResourceExpr,
) {
    let mut attributes = Attrs::new();
    let operation = match change {
        WindowsServiceChange::Stop => {
            set_system_change_attrs(&mut attributes, true, false, false, false, false);
            SERVICE_STOP
        }
        WindowsServiceChange::Start => SERVICE_START,
        WindowsServiceChange::StartType {
            start_type,
            created,
            program,
        } => {
            text_attr(&mut attributes, "start_type", start_type.attribute());
            if created {
                flag_attr(&mut attributes, "create");
            }
            if let Some(program) = program {
                text_attr(&mut attributes, "program", program);
            }
            match (start_type.persistent(), created) {
                (true, _) => SERVICE_ENABLE,
                (false, true) => return,
                (false, false) => SERVICE_DISABLE,
            }
        }
        WindowsServiceChange::Program {
            program,
            on_failure,
        } => {
            flag_attr(
                &mut attributes,
                if on_failure {
                    "failure_command"
                } else {
                    "binary_path"
                },
            );
            if let Some(program) = program {
                text_attr(&mut attributes, "program", program);
            }
            SERVICE_ENABLE
        }
        WindowsServiceChange::Delete => {
            flag_attr(&mut attributes, "delete");
            SERVICE_DISABLE
        }
    };
    crate::models::infrastructure::emit_with_attributes(
        builder, provenance, operation, service, attributes,
    );
}

/// Record a form of a Windows tool these models do not describe. Such a
/// form can do whatever a program can, so it leaves every domain as an
/// unmodeled command does: process partly covered, every other domain not.
pub(super) fn windows_unmodeled_form(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    reason: BoundaryReason,
    detail: &str,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
    for domain in KNOWN_DOMAINS {
        if domain != "process" {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::None);
        }
    }
    boundary(
        builder,
        node,
        reason,
        BoundaryClass::Unmodeled,
        &KNOWN_DOMAINS,
        detail,
    );
}

/// Whether the invocation runs the Windows tool of its name: on a Windows
/// host. The same names on a POSIX host are other programs (`sc` is a
/// spreadsheet there, `net` is Samba's), which these models do not describe.
/// Unsupported: the Windows tools reached through WSL interop as `NAME.exe`,
/// which the launch already reduces to the bare name.
pub(super) fn runs_windows_tool(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    if builder.path_platform() == effinterp_proto::PathPlatform::Windows
        || ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows
    {
        return true;
    }
    windows_unmodeled_form(
        builder,
        node,
        BoundaryReason::UNMODELED_COMMAND,
        "this program is the Windows tool of that name only on Windows",
    );
    false
}

/// `/?` or `-?`, which makes the Windows tools print their help and change nothing.
pub(super) fn windows_help_requested(ctx: &InvocationCtx) -> bool {
    ctx.argv[1..]
        .iter()
        .any(|word| matches!(word.as_literal(), Some("/?" | "-?")))
}

/// The native Windows service controllers: `sc` and `net` (with `net1`,
/// which `net` runs).
pub(super) struct WindowsServiceControl;

impl CommandModel for WindowsServiceControl {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process", "system"]
    }

    fn id(&self) -> &'static str {
        "windows/service-control@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["sc", "net", "net1"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        if !runs_windows_tool(builder, ctx, node) {
            return;
        }
        fs_full_no_spawn(builder);
        system_full(builder);
        if windows_help_requested(ctx) {
            return;
        }
        // The tool is a Windows one here, so its name reads with Windows
        // separators and case (`C:\Windows\System32\SC.EXE` is `sc`).
        if crate::models::utility_name(ctx.argv, effinterp_proto::OsDialect::Windows) == "sc" {
            model_sc(builder, ctx, node);
        } else {
            model_net_service(builder, ctx, node);
        }
    }
}

/// `sc` verbs that only read service state.
const SC_QUERIES: &[&str] = &[
    "query",
    "queryex",
    "qc",
    "qdescription",
    "qfailure",
    "qfailureflags",
    "qsidtype",
    "qprivs",
    "qtriggerinfo",
    "qpreferrednode",
    "qmanagedaccount",
    "qprotection",
    "quserservice",
    "getdisplayname",
    "getkeyname",
    "enumdepend",
    "sdshow",
    "showsid",
];

/// The `option= value` settings `sc failure` takes. `command=` is the
/// program a `run` failure action starts.
const SC_FAILURE_SETTINGS: &[&str] = &["reset=", "reboot=", "command=", "actions="];

/// The `option= value` settings `sc create` and `sc config` take.
const SC_SETTINGS: &[&str] = &[
    "type=",
    "start=",
    "error=",
    "binpath=",
    "group=",
    "tag=",
    "depend=",
    "obj=",
    "displayname=",
    "password=",
];

/// Model `sc [\\server] VERB SERVICE [option= value ...]`. Without a service
/// name a verb prints its usage. A setting is written `name= value`, with the
/// value as the next word.
fn model_sc(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let Some(verb) = ctx.argv.get(1) else {
        return;
    };
    let Some(verb) = verb.as_literal() else {
        windows_unmodeled_subcommand(builder, node);
        return;
    };
    // `\\server` runs the verb on another machine, which is not modeled.
    if verb.starts_with("\\\\") {
        windows_unmodeled_subcommand(builder, node);
        return;
    }
    let verb = verb.to_ascii_lowercase();
    if SC_QUERIES.contains(&verb.as_str()) {
        return;
    }
    let Some(name) = ctx.argv.get(2) else {
        return;
    };
    let change = match verb.as_str() {
        // Words after the name are start arguments or a stop reason.
        "stop" => WindowsServiceChange::Stop,
        "start" => WindowsServiceChange::Start,
        "delete" => WindowsServiceChange::Delete,
        "failure" => {
            let Some(settings) = sc_settings(builder, ctx, node, SC_FAILURE_SETTINGS) else {
                return;
            };
            match sc_setting(&settings, "command=") {
                // An empty command takes the failure program away.
                Some(command) if command.as_literal() == Some("") => return,
                Some(command) => WindowsServiceChange::Program {
                    program: command.as_literal(),
                    on_failure: true,
                },
                // Reset periods, reboot messages and actions alone change
                // what a failure does without naming a program; a `run`
                // action runs a command the request does not show.
                None => {
                    windows_unmodeled_subcommand(builder, node);
                    return;
                }
            }
        }
        "create" | "config" => {
            let Some(settings) = sc_settings(builder, ctx, node, SC_SETTINGS) else {
                return;
            };
            let binary_path = sc_setting(&settings, "binpath=");
            if verb == "create" && binary_path.is_none() {
                return;
            }
            let program = binary_path.and_then(Word::as_literal);
            match sc_setting(&settings, "start=").map(Word::as_literal) {
                Some(Some(value)) => match WindowsStartType::from_sc(value) {
                    Some(start_type) => WindowsServiceChange::StartType {
                        start_type,
                        created: verb == "create",
                        program,
                    },
                    None => {
                        builder.argument_rejection(node, "sc rejects this start type");
                        return;
                    }
                },
                // A create without `start=` installs a manual service.
                None if verb == "create" => WindowsServiceChange::StartType {
                    start_type: WindowsStartType::Manual,
                    created: true,
                    program,
                },
                // A config that points the service at another program and
                // leaves its start type alone runs that program whenever
                // the service starts.
                None if binary_path.is_some() => WindowsServiceChange::Program {
                    program,
                    on_failure: false,
                },
                // A start type whose text is unknown may be a boot start:
                // the program is set all the same, beside the unread form.
                Some(None) if binary_path.is_some() => {
                    windows_unmodeled_subcommand(builder, node);
                    WindowsServiceChange::Program {
                        program,
                        on_failure: false,
                    }
                }
                // A config of other settings alone changes a service whose
                // start type the request does not show.
                _ => {
                    windows_unmodeled_subcommand(builder, node);
                    return;
                }
            }
        }
        _ => {
            windows_unmodeled_subcommand(builder, node);
            return;
        }
    };
    let argument = arg_node(builder, ctx, 2);
    emit_windows_service_change(
        builder,
        &[argument, node],
        change,
        service_unit(SERVICE_CONTROL_MANAGER, name),
    );
}

/// The `name= value` settings after `sc VERB SERVICE`, each matched against
/// `known` without regard to case. None where sc refuses one before it
/// changes anything (an unknown setting, one with no value) or a setting
/// word's text is unknown, which may name any setting; either is recorded.
fn sc_settings<'w>(
    builder: &mut PlanBuilder,
    ctx: &'w InvocationCtx,
    node: ProvenanceRef,
    known: &[&'static str],
) -> Option<Vec<(&'static str, &'w Word)>> {
    let mut settings = Vec::new();
    let mut words = ctx.argv[3..].iter();
    while let Some(setting) = words.next() {
        let Some(setting) = setting.as_literal() else {
            windows_unmodeled_subcommand(builder, node);
            return None;
        };
        let setting = setting.to_ascii_lowercase();
        let name = known.iter().find(|name| **name == setting);
        let (Some(name), Some(value)) = (name, words.next()) else {
            builder.argument_rejection(node, "sc rejects this service setting");
            return None;
        };
        settings.push((*name, value));
    }
    Some(settings)
}

/// The value of the last `name=` setting, which sc applies.
fn sc_setting<'w>(settings: &[(&'static str, &'w Word)], name: &str) -> Option<&'w Word> {
    settings
        .iter()
        .rev()
        .find(|(setting, _)| *setting == name)
        .map(|(_, value)| *value)
}

/// Model `net stop SERVICE` and `net start SERVICE`. `net start` alone lists
/// the running services and `net stop` alone prints its syntax. `/y` and
/// `/n` answer the prompt to stop dependent services first.
fn model_net_service(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let Some(verb) = ctx.argv.get(1).and_then(Word::as_literal) else {
        windows_unmodeled_subcommand(builder, node);
        return;
    };
    let change = match verb.to_ascii_lowercase().as_str() {
        "stop" => WindowsServiceChange::Stop,
        "start" => WindowsServiceChange::Start,
        "help" | "helpmsg" => return,
        _ => {
            windows_unmodeled_subcommand(builder, node);
            return;
        }
    };
    let mut operands = Vec::new();
    for (index, word) in ctx.argv.iter().enumerate().skip(2) {
        match word.as_literal() {
            Some(option) if option.starts_with('/') => {
                if !matches!(
                    option.to_ascii_lowercase().as_str(),
                    "/y" | "/yes" | "/n" | "/no"
                ) {
                    windows_unmodeled_subcommand(builder, node);
                    return;
                }
            }
            _ => operands.push((index, word)),
        }
    }
    match operands.as_slice() {
        [] => {}
        [(index, name)] => {
            let argument = arg_node(builder, ctx, *index as u32);
            emit_windows_service_change(
                builder,
                &[argument, node],
                change,
                service_unit(SERVICE_CONTROL_MANAGER, name),
            );
        }
        // An unquoted display name splits into words, which net refuses.
        _ => builder.argument_rejection(node, "net takes one service name"),
    }
}

/// A verb or option of a Windows service or task tool these models do not
/// describe.
pub(super) fn windows_unmodeled_subcommand(builder: &mut PlanBuilder, node: ProvenanceRef) {
    windows_unmodeled_form(
        builder,
        node,
        BoundaryReason::UNMODELED_SUBCOMMAND,
        "this form of the Windows tool is not modeled",
    );
}
