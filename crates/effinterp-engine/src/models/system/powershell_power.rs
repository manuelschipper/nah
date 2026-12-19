use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::lang::{PsWord, ps_statement_words};
use crate::models::common::Attrs;

use super::{POWER, host_system, set_system_change_attrs, text_attr};

// Switches and value parameters both power cmdlets bind in PowerShell 7,
// including the common parameters.
const POWER_SWITCHES: &[&str] = &["force", "confirm", "verbose", "debug"];
const POWER_VALUE_PARAMETERS: &[&str] = &["computername", "credential", "wsmanauthentication"];

/// The common parameters every cmdlet binds that take a value. `-Verbose`,
/// `-Debug` and `-Confirm` are the common switches.
pub(super) const COMMON_VALUE_PARAMETERS: &[&str] = &[
    "erroraction",
    "warningaction",
    "informationaction",
    "progressaction",
    "errorvariable",
    "warningvariable",
    "informationvariable",
    "outvariable",
    "outbuffer",
    "pipelinevariable",
];

// Closed value sets the binder enforces: WsmanAuthentication's ValidateSet
// and the ActionPreference names the *Action common parameters take.
const WSMAN_AUTHENTICATION: &[&str] = &[
    "Default",
    "Basic",
    "Negotiate",
    "CredSSP",
    "Digest",
    "Kerberos",
];
const ACTION_PREFERENCES: &[&str] = &[
    "SilentlyContinue",
    "Stop",
    "Continue",
    "Inquire",
    "Ignore",
    "Break",
];

/// Retain the named power action, then let the frontend finish any statement
/// whose arguments are not fully understood. A preview names no power effect.
pub(crate) fn powershell_power(
    builder: &mut PlanBuilder,
    source: &str,
    node: ProvenanceRef,
) -> bool {
    let source = source.trim();
    let action = match source.split_ascii_whitespace().next() {
        Some(command) if command.eq_ignore_ascii_case("Stop-Computer") => "poweroff",
        Some(command) if command.eq_ignore_ascii_case("Restart-Computer") => "reboot",
        _ => return false,
    };
    if source.contains(['\n', '\r']) {
        return false;
    }
    let restart = action == "reboot";
    let mut what_if = None;
    let mut wait = false;
    let mut waiting_parameter = false;
    // PowerShell rejects the whole command before any power action.
    let mut rejected = false;
    let parsed = ps_statement_words(source).ok();
    let mut complete = parsed.is_some();
    let mut words = parsed
        .iter()
        .flat_map(|statement| &statement.words[1..])
        .peekable();
    let mut named_local = None;
    let mut positional_local = None;
    let mut seen = Vec::new();
    let mut parameters = true;
    while let Some(word) = words.next() {
        if parameters && word.text == "--" && !word.quoted {
            parameters = false;
            continue;
        }
        let Some((name, inline)) = named_parameter(word).filter(|_| parameters) else {
            // ComputerName is the first positional parameter. The shared
            // lexer keeps quoted words and comma collections together.
            if positional_local.is_none() && !word.expandable {
                positional_local = Some(local_computers(&word.text));
            } else {
                complete = false;
            }
            continue;
        };
        if name == "?" && inline.is_none() {
            return parsed.is_some_and(|statement| statement.redirections.is_empty());
        }
        let Some(name) = power_parameter(name, restart) else {
            complete = false;
            continue;
        };
        if seen.contains(&name) {
            rejected = true;
            complete = false;
            if name == "whatif" {
                what_if = None;
            }
            continue;
        }
        seen.push(name);
        let switch = match inline {
            None => Some(true),
            Some(value) if !word.quoted && value.eq_ignore_ascii_case("$true") => Some(true),
            Some(value) if !word.quoted && value.eq_ignore_ascii_case("$false") => Some(false),
            Some(_) => None,
        };
        if name == "whatif" {
            what_if = switch;
            complete &= switch.is_some();
        } else if name == "wait" {
            wait = switch.unwrap_or(false);
            complete &= switch.is_some();
        } else if POWER_SWITCHES.contains(&name) {
            complete &= switch.is_some();
        } else {
            let value = if inline.is_some() {
                inline.filter(|_| !word.expandable)
            } else {
                words
                    .next_if(|value| named_parameter(value).is_none())
                    .filter(|value| !value.expandable)
                    .map(|value| value.text.as_str())
            };
            let Some(value) = value.filter(|value| !value.is_empty()) else {
                complete = false;
                continue;
            };
            if name == "computername" {
                named_local = Some(local_computers(value));
                continue;
            }
            let allowed = match name {
                "wsmanauthentication" => Some(WSMAN_AUTHENTICATION),
                "erroraction" | "warningaction" | "informationaction" | "progressaction" => {
                    Some(ACTION_PREFERENCES)
                }
                _ => None,
            };
            let alphabetic = value.bytes().all(|byte| byte.is_ascii_alphabetic());
            if let Some(allowed) = allowed
                && !allowed
                    .iter()
                    .any(|known| value.eq_ignore_ascii_case(known))
            {
                // Numeric values and Suspend depend on conversions and version rules.
                if !alphabetic || value.eq_ignore_ascii_case("Suspend") {
                    complete = false;
                } else {
                    rejected = true;
                }
            }
            if name == "outbuffer" {
                match value.parse::<i64>() {
                    Ok(size) => rejected |= !(0..=i64::from(i32::MAX)).contains(&size),
                    Err(_) if alphabetic => rejected = true,
                    Err(_) => complete = false,
                }
            }
            if matches!(name, "delay" | "timeout" | "for") {
                waiting_parameter = true;
                let range = match name {
                    "delay" => Some(1..=i64::from(i16::MAX)),
                    "timeout" => Some(-1..=i64::from(i32::MAX)),
                    _ => None,
                };
                if let Some(range) = range {
                    match value.parse::<i64>() {
                        Ok(number) => rejected |= !range.contains(&number),
                        Err(_) => complete = false,
                    }
                } else {
                    rejected |= !["Wmi", "WinRM", "PowerShell"]
                        .iter()
                        .any(|service| value.eq_ignore_ascii_case(service));
                }
            }
        }
    }
    let local = named_local.or(positional_local).unwrap_or(true);
    rejected |= named_local.is_some() && positional_local.is_some();
    // -Delay, -Timeout and -For are valid only with -Wait.
    rejected |= waiting_parameter && !wait || wait && local;
    for domain in ["system", "process"] {
        builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
    }
    if !what_if.unwrap_or(false) {
        let model = builder.node(
            effinterp_proto::ProvenanceKind::ModelApplication {
                model: "system/powershell-power@v1".into(),
            },
            &[node],
        );
        let mut attributes = Attrs::new();
        text_attr(&mut attributes, "action", action);
        if rejected {
            // Cmdlets run inside the PowerShell process.
            text_attr(
                &mut attributes,
                "argument_rejection",
                "PowerShell can reject these power cmdlet arguments",
            );
        }
        set_system_change_attrs(&mut attributes, true, false, false, false, false);
        crate::models::infrastructure::emit_with_attributes(
            builder,
            &[node, model],
            POWER,
            host_system(),
            attributes,
        );
    }
    complete && parsed.is_some_and(|statement| statement.redirections.is_empty())
}

/// A quoted word or signed number binds as a value, not a parameter.
pub(super) fn named_parameter(word: &PsWord) -> Option<(&str, Option<&str>)> {
    let parameter = word.text.strip_prefix('-')?;
    if parameter.is_empty()
        || word.leading_quote
        || parameter.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(match parameter.split_once(':') {
        Some((name, value)) => (name, Some(value)),
        None => (parameter, None),
    })
}

fn power_parameter(name: &str, restart: bool) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    if name == "cn" {
        return Some("computername");
    }
    let restart_parameters: &[&str] = if restart {
        &["wait", "delay", "timeout", "for"]
    } else {
        &[]
    };
    let parameters = ["whatif"]
        .iter()
        .chain(POWER_SWITCHES)
        .chain(POWER_VALUE_PARAMETERS)
        .chain(COMMON_VALUE_PARAMETERS)
        .chain(restart_parameters)
        .copied();
    bound_parameter(&name, parameters)
}

/// The parameter a lowercase `name` binds among `parameters`: its exact
/// match, or the one it is a prefix of, as PowerShell's binder accepts an
/// unambiguous abbreviation.
pub(super) fn bound_parameter(
    name: &str,
    parameters: impl Iterator<Item = &'static str> + Clone,
) -> Option<&'static str> {
    if let Some(exact) = parameters.clone().find(|candidate| *candidate == name) {
        return Some(exact);
    }
    let mut prefixed = parameters.filter(|candidate| candidate.starts_with(name));
    let first = prefixed.next()?;
    prefixed.next().is_none().then_some(first)
}

fn local_computers(names: &str) -> bool {
    names
        .split(',')
        .all(|computer| computer == "." || computer.eq_ignore_ascii_case("localhost"))
}
