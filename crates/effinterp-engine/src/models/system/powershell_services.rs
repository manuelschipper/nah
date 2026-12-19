//! The PowerShell service cmdlets `Stop-Service`, `Start-Service`,
//! `Set-Service` and `New-Service`, entered from the PowerShell walker's
//! `statement` as a whole statement. They emit through the Windows service
//! emitter that `sc` and `net` use.

use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::lang::{Cmdlet, PsBoundParameters, PsWord, ps_statement_words, read_cmdlet_parameters};
use crate::value::unresolved_resource;

use super::windows_services::{
    WindowsServiceChange, WindowsStartType, emit_windows_service_change, windows_service,
    windows_services_matching,
};

/// The parameters that select the services `Stop-Service` and
/// `Start-Service` act on.
const SERVICE_SELECTION: &[&str] = &[
    "Name",
    "ServiceName",
    "DisplayName",
    "InputObject",
    "Include",
    "Exclude",
];

const STOP_SERVICE: Cmdlet = Cmdlet {
    name: "Stop-Service",
    switches: &["Force", "NoWait", "PassThru"],
    values: SERVICE_SELECTION,
    positions: &["Name"],
};

const START_SERVICE: Cmdlet = Cmdlet {
    name: "Start-Service",
    switches: &["PassThru"],
    values: SERVICE_SELECTION,
    positions: &["Name"],
};

/// `Path` is an alias of `-BinaryPathName`, and `sd` of
/// `-SecurityDescriptorSddl`.
const NEW_SERVICE: Cmdlet = Cmdlet {
    name: "New-Service",
    switches: &[],
    values: &[
        "Name",
        "ServiceName",
        "BinaryPathName",
        "Path",
        "DisplayName",
        "Description",
        "StartupType",
        "Credential",
        "DependsOn",
        "SecurityDescriptorSddl",
        "sd",
    ],
    positions: &["Name", "BinaryPathName"],
};

/// `StartMode`, `SM`, `ST` and `StartType` are aliases of `-StartupType`, and
/// `ComputerName` (`cn`) is Windows PowerShell's alone.
const SET_SERVICE: Cmdlet = Cmdlet {
    name: "Set-Service",
    switches: &["Force", "PassThru"],
    values: &[
        "Name",
        "ServiceName",
        "DisplayName",
        "InputObject",
        "Credential",
        "Description",
        "StartupType",
        "StartMode",
        "SM",
        "ST",
        "StartType",
        "Status",
        "SecurityDescriptorSddl",
        "ComputerName",
        "cn",
    ],
    positions: &["Name"],
};

/// Which service cmdlet a statement runs.
#[derive(Clone, Copy, PartialEq)]
enum ServiceCmdlet {
    Stop,
    Start,
    Set,
    New,
}

impl ServiceCmdlet {
    fn named(command: &str) -> Option<(Self, &'static Cmdlet)> {
        [
            (Self::Stop, &STOP_SERVICE),
            (Self::Start, &START_SERVICE),
            (Self::Set, &SET_SERVICE),
            (Self::New, &NEW_SERVICE),
        ]
        .into_iter()
        .find(|(_, cmdlet)| command.eq_ignore_ascii_case(cmdlet.name))
    }
}

/// Model a service cmdlet statement; `command` is its name after aliases
/// (`spsv`, `sasv`). Returns whether the statement was one of these cmdlets
/// and fully understood; otherwise the walker goes on and records what it
/// could not read. `-?` prints help and `-WhatIf` only describes the change,
/// so neither emits an effect.
pub(crate) fn powershell_service_cmdlet(
    builder: &mut PlanBuilder,
    command: &str,
    statement: &str,
    node: ProvenanceRef,
) -> bool {
    let Some((kind, cmdlet)) = ServiceCmdlet::named(command) else {
        return false;
    };
    let Ok(parsed) = ps_statement_words(statement) else {
        return false;
    };
    let arguments = &parsed.words[1..];
    let unredirected = parsed.redirections.is_empty();
    if arguments
        .iter()
        .any(|word| word.text == "-?" && !word.quoted)
    {
        return unredirected;
    }
    let Ok(bound) = read_cmdlet_parameters(arguments, cmdlet) else {
        return false;
    };
    builder.declare_coverage(Domain::new("system"), CoverageLevel::Full);
    if bound.switch("WhatIf") {
        return unredirected && !bound.has_unknown() && bound.unbound == 0;
    }
    let mut complete = unredirected && !bound.has_unknown() && bound.unbound == 0;
    let model = builder.node(
        effinterp_proto::ProvenanceKind::ModelApplication {
            model: "windows/service-cmdlets@v1".into(),
        },
        &[node],
    );
    if kind == ServiceCmdlet::New {
        // The service is created whether or not the rest of the statement
        // was read, so the effect stands either way.
        let created = new_service(builder, &[node, model], &bound, arguments);
        return complete && created;
    }
    let stops = kind == ServiceCmdlet::Stop;
    let changes: Vec<WindowsServiceChange> = if stops {
        vec![WindowsServiceChange::Stop]
    } else if kind == ServiceCmdlet::Start {
        vec![WindowsServiceChange::Start]
    } else {
        // Set-Service on another computer changes no service here.
        if let Some(computers) = bound.values("ComputerName").or(bound.values("cn"))
            && !computers
                .iter()
                .all(|computer| computer == "." || computer.eq_ignore_ascii_case("localhost"))
        {
            return false;
        }
        // A new security descriptor or logon account changes who may control
        // the service and what it runs as, which no effect here states.
        complete &= !bound.bound("SecurityDescriptorSddl") && !bound.bound("Credential");
        let mut changes = Vec::new();
        let startup = ["StartupType", "StartMode", "SM", "ST", "StartType"]
            .into_iter()
            .find_map(|name| bound.value(name).ok().flatten());
        if let Some(startup) = startup {
            match WindowsStartType::from_startup_type(startup) {
                Some(start_type) => changes.push(WindowsServiceChange::StartType {
                    start_type,
                    created: false,
                    program: None,
                }),
                None => complete = false,
            }
        }
        match bound.value("Status").ok().flatten() {
            Some(status) if status.eq_ignore_ascii_case("Stopped") => {
                changes.push(WindowsServiceChange::Stop)
            }
            Some(status) if status.eq_ignore_ascii_case("Running") => {
                changes.push(WindowsServiceChange::Start)
            }
            // A paused service keeps running; pausing is not modeled.
            Some(_) => complete = false,
            None => {}
        }
        changes
    };
    let (services, named) = selected_services(&bound, arguments, kind);
    complete &= named;
    for service in services {
        for &change in &changes {
            emit_windows_service_change(builder, &[node, model], change, service.clone());
        }
    }
    complete
}

/// Model `New-Service`, which installs a service that runs
/// `-BinaryPathName` and starts with Windows unless `-StartupType` says
/// otherwise: its default is Automatic. Returns whether the request names
/// the service and its start type; a missing name or program is one
/// PowerShell prompts for, which is not modeled.
fn new_service(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    bound: &PsBoundParameters,
    arguments: &[PsWord],
) -> bool {
    let bound_of = |parameters: [&'static str; 2]| {
        parameters
            .into_iter()
            .find(|parameter| bound.bound(parameter))
    };
    let (Some(name), Some(path)) = (
        bound_of(["Name", "ServiceName"]),
        bound_of(["BinaryPathName", "Path"]),
    ) else {
        return false;
    };
    let name = bound.literal_value(arguments, name);
    let mut complete = name.is_some()
        // A new security descriptor or logon account changes who may
        // control the service and what it runs as, which no effect states.
        && !bound.bound("SecurityDescriptorSddl")
        && !bound.bound("sd")
        && !bound.bound("Credential");
    let start_type = match bound.value("StartupType").ok().flatten() {
        None => WindowsStartType::Automatic,
        Some(value) => WindowsStartType::from_startup_type(value).unwrap_or_else(|| {
            // A start type the request does not spell is read as the
            // persistent one PowerShell picks without it.
            complete = false;
            WindowsStartType::Automatic
        }),
    };
    let service = name.map_or_else(|| unresolved_resource("system"), windows_service);
    emit_windows_service_change(
        builder,
        provenance,
        WindowsServiceChange::StartType {
            start_type,
            created: true,
            program: bound.literal_value(arguments, path),
        },
        service,
    );
    complete
}

/// The services a service cmdlet acts on, and whether the request names each
/// one. `-Name` names them, and so do `Stop-Service`'s and `Start-Service`'s
/// `-DisplayName`, each with wildcards there; `Set-Service` takes no
/// wildcard, and its `-DisplayName` is the new display name. A service
/// object from `-InputObject` or the pipeline is one the request does not
/// name: any service, `*`. `-Include` and `-Exclude` only narrow the set.
fn selected_services(
    bound: &PsBoundParameters,
    arguments: &[PsWord],
    kind: ServiceCmdlet,
) -> (Vec<ResourceExpr>, bool) {
    let mut services = Vec::new();
    let mut named = true;
    let wildcards = matches!(kind, ServiceCmdlet::Stop | ServiceCmdlet::Start);
    let selectors: &[&str] = if wildcards {
        &["Name", "ServiceName", "DisplayName"]
    } else {
        &["Name", "ServiceName"]
    };
    for &parameter in selectors {
        let Some(values) = bound.values(parameter) else {
            continue;
        };
        let expandable = bound.word(parameter).map_or_else(
            || values.iter().any(|value| value.contains('$')),
            |index| arguments[index].expandable,
        );
        for value in values {
            if expandable {
                named = false;
                services.push(unresolved_resource("system"));
            } else if wildcards && value.contains(['*', '?', '[']) {
                services.push(windows_services_matching(value));
            } else {
                services.push(windows_service(value));
            }
        }
    }
    if services.is_empty() {
        services.push(windows_services_matching("*"));
    }
    (services, named)
}
