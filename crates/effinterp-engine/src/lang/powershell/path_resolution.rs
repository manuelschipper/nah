//! PowerShell path resolution: provider paths, `~`, `$HOME` and `$env:`
//! expansion, and the filesystem resource and effect a bound path names.

use effinterp_proto::{
    CoverageLevel, Domain, Effect, Modality, Operation, PathPlatform, ProvenanceKind,
    ProvenanceRef, RequestAssurance, ResourceExpr, ResourceIdentity, ResourcePattern,
    filesystem_path, normalize_path, windows_local_path,
};

use crate::builder::PlanBuilder;
use crate::nest::Nest;

use super::cmdlet_parameters::{
    Cmdlet, PsBoundParameters, attached_what_if_value, read_cmdlet_parameters,
};
use super::ps_words::{
    EnvironmentValueRanges, PsExpansion, PsStatement, PsVariable, PsWord, ps_variable, ps_word,
    variable_index,
};
use super::{Session, powershell_boundary, session_variable};

/// A filesystem resource for a Windows or POSIX path that a command expanded
/// as a wildcard, or took literally.
fn path_resource(path: &str, windows: bool, wildcards: bool) -> ResourceExpr {
    let path = filesystem_provider_path(path);
    // The `?` of a `\\?\` device prefix is part of the name, not a wildcard.
    if windows && let Some(device) = windows_storage_device(path) {
        return filesystem_path(device, None, PathPlatform::Windows);
    }
    let (path, platform) = if windows {
        (windows_local_path(path), PathPlatform::Windows)
    } else {
        (path.into(), PathPlatform::Posix)
    };
    if wildcards && path.contains(['*', '?', '[']) {
        return ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath {
                glob: normalize_path(&path, platform),
                narrowing: Default::default(),
            },
        };
    }
    filesystem_path(path, None, platform)
}

/// Remove only a named filesystem provider; registry and environment
/// qualifiers must remain unresolved as filesystem paths.
fn filesystem_provider_path(path: &str) -> &str {
    path.split_once("::")
        .filter(|(provider, _)| {
            provider.eq_ignore_ascii_case("FileSystem")
                || provider.eq_ignore_ascii_case("Microsoft.PowerShell.Core\\FileSystem")
        })
        .map_or(path, |(_, path)| path)
}

/// Whether a path establishes an absolute filesystem location.
pub(super) fn absolute_filesystem_path(path: &str, cwd: Option<&str>) -> Option<bool> {
    let path = windows_local_path(filesystem_provider_path(path));
    if windows_storage_device(&path).is_some() {
        return Some(true);
    }
    if path.starts_with("\\\\") {
        let mut parts = path.trim_start_matches('\\').split('\\');
        return (parts
            .next()
            .is_some_and(|part| !part.is_empty() && !matches!(part, "?" | "."))
            && parts.next().is_some_and(|part| !part.is_empty()))
        .then_some(true);
    }
    let windows = path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && (path.get(1..3) == Some(":\\") || path.get(1..3) == Some(":/"))
        && !path[2..].contains(':');
    let posix = path.starts_with('/') && !cwd.is_some_and(|cwd| cwd.contains(':'));
    (windows || posix).then_some(windows)
}

/// The backslash spelling of a path that names a whole disk or volume in the
/// Win32 device namespace: `\\.\PhysicalDriveN` or `\\.\X:` (or the `\\?\`
/// prefix), which a write reaches below every filesystem. Win32 reads `/` as
/// `\` here too, so `//./PhysicalDrive0` names the same disk. Other device
/// names, such as a named pipe `\\.\pipe\NAME`, are not filesystem paths here.
fn windows_storage_device(path: &str) -> Option<String> {
    let path = path.replace('/', "\\");
    let device = path
        .strip_prefix("\\\\.\\")
        .or_else(|| path.strip_prefix("\\\\?\\"))?;
    let drive = device
        .get(..13)
        .filter(|prefix| prefix.eq_ignore_ascii_case("PhysicalDrive"))
        .map(|_| &device[13..]);
    let storage = match drive {
        Some(number) => !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()),
        None => {
            device.len() == 2 && device.as_bytes()[0].is_ascii_alphabetic() && device.ends_with(':')
        }
    };
    storage.then_some(path)
}

/// `$HOME` of the analyzed host, which PowerShell expands `~` to. A Windows
/// environment usually has no `HOME`; there PowerShell takes the home
/// directory from `USERPROFILE` instead. Whichever of the two is set decides,
/// so a `HOME` this analysis cannot recover does not fall through to the other.
fn home(nest: &Nest) -> Option<String> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .find_map(|name| environment(nest, name))
        .flatten()
}

/// One environment variable of the analyzed host: `None` where it is not set,
/// `Some(None)` where it is set to a value this analysis cannot recover. The
/// nest's lookup matches the name without regard to case on a Windows host,
/// as Windows does.
fn environment(nest: &Nest, name: &str) -> Option<Option<String>> {
    Some(match nest.environment_value(name)? {
        ResourceExpr::Literal { value } => Some(value),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    })
}

/// Expand `$HOME`, `$env:NAME`, the boolean constants and the variables
/// whose values the session knows (`Session::value`) in the expandable
/// words and redirection targets of `statement`, in place. A word that is one
/// variable whose value its text cannot hold keeps its text and states that
/// value in its `expansion` instead (`whole_word_expansion`); only a command
/// argument may be a variable the analysis does not establish. Returns
/// whether every expansion was established; a word that was not keeps its
/// text behind a boundary.
pub(super) fn expand_environment_words(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    requests_web: bool,
    statement: &mut PsStatement,
    node: ProvenanceRef,
) -> bool {
    let mut complete = true;
    let arguments = statement.words.len();
    for (index, word) in statement
        .words
        .iter_mut()
        .chain(
            statement
                .redirections
                .iter_mut()
                .filter_map(|redirection| redirection.target.as_mut()),
        )
        .enumerate()
    {
        // A hashtable literal expands each value on its own; the word holds
        // every read its values do.
        if !word.entries.is_empty() {
            let first = builder.effects_len();
            for entry in &mut word.entries {
                if !entry.value.expandable {
                    continue;
                }
                let entry_first = builder.effects_len();
                if !expand_environment_word(builder, nest, session, &mut entry.value, false, node) {
                    entry.value.expansion = PsExpansion::Unestablished;
                    complete = false;
                }
                entry.value.environment_reads = environment_reads_from(builder, entry_first);
            }
            word.environment_reads = environment_reads_from(builder, first);
            continue;
        }
        // A variable holding file content stays for the parameter that
        // consumes it, and a web request reads its own variables.
        if !word.expandable
            || session.content(word).is_some()
            || requests_web && session_variable(word)
            || attached_what_if_value(word)
        {
            continue;
        }
        if let Some(values) = bound_word_values(session, word) {
            bind_word_values(word, values);
            continue;
        }
        let first = builder.effects_len();
        if !expand_environment_word(builder, nest, session, word, index >= arguments, node) {
            word.expansion = PsExpansion::Unestablished;
            complete = false;
        }
        word.environment_reads = environment_reads_from(builder, first);
    }
    complete
}

/// The `environment.read` effects stated from effect `first` on.
fn environment_reads_from(builder: &PlanBuilder, first: usize) -> Vec<u32> {
    (first..builder.effects_len())
        .filter(|effect| builder.effect_operation(*effect) == Some("environment.read"))
        .map(|effect| effect as u32)
        .collect()
}

/// Expand one expandable word in place, as [`expand_environment_words`]
/// describes; `target` says it names a redirection's file, which must be a
/// value the analysis establishes. Returns whether its expansion was
/// established.
fn expand_environment_word(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    word: &mut PsWord,
    target: bool,
    node: ProvenanceRef,
) -> bool {
    // PowerShell passes a variable's value as one argument, never as a
    // parameter name, so a word that starts with a variable stays an
    // operand whatever its value spells, `-Name:value` included
    // (`parameter_name` reads a leading quote as an operand).
    let starts_with_variable = !word.quoted && word.text.starts_with('$');
    match whole_word_expansion(builder, nest, word, node) {
        Some(Ok(PsExpansion::Unestablished)) if target => {
            powershell_boundary(
                builder,
                node,
                "PowerShell expandable string contains an unmodeled variable",
            );
            return false;
        }
        Some(Ok(expansion)) => {
            word.expansion = expansion;
            return true;
        }
        Some(Err(detail)) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
        None => {}
    }
    match expand_home_variable_with_ranges(builder, nest, Some(session), &word.text, node) {
        Ok((text, ranges)) => {
            word.text = text;
            word.environment_value_ranges = ranges;
            word.quoted |= starts_with_variable;
            word.leading_quote |= starts_with_variable;
            true
        }
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            false
        }
    }
}

/// The values a word that is one session variable alone, `$name` or
/// `"$name"`, holds where the session bound it (`Session::values`). A quoted
/// word joins several values into one string, which is not read.
fn bound_word_values<'s>(session: &'s Session, word: &PsWord) -> Option<&'s [String]> {
    let name = word
        .text
        .strip_prefix('$')
        .filter(|_| word.elements.is_empty())?;
    let (variable, length) = ps_variable(name)?;
    let values = match variable {
        PsVariable::Session if length == name.len() => {
            session.value(name.trim_matches(['{', '}']))?
        }
        _ => return None,
    };
    // An empty array binds no path: PowerShell refuses it, which no path
    // stands for.
    (!values.is_empty() && (!word.quoted || values.len() == 1)).then_some(values)
}

/// Give a word the values its variable holds. A variable's value is never a
/// parameter name, so the word reads as a quoted value; several values are
/// a collection, one element each.
fn bind_word_values(word: &mut PsWord, values: &[String]) {
    word.text = values.join(",");
    word.elements = if values.len() > 1 {
        values.to_vec()
    } else {
        Vec::new()
    };
    word.quoted = true;
    word.leading_quote = true;
    word.expandable = false;
}

/// The text of an expandable string with its variables replaced, or the
/// reason a variable in it is not modeled. A session variable expands where
/// `session` bound it to one value and nothing after it could read a
/// property, an index, a call or a drive of it (`$d.Name`, `$d[0]`,
/// `$d(...)`, `$d:x`), which argument mode would read as part of the
/// expression.
pub(super) fn expand_home_variable(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: Option<&Session>,
    text: &str,
    node: ProvenanceRef,
) -> Result<String, &'static str> {
    expand_home_variable_with_ranges(builder, nest, session, text, node).map(|(text, _)| text)
}

/// Expand a PowerShell string and retain the exact bytes supplied by each
/// environment read before a child environment can replace the value.
fn expand_home_variable_with_ranges(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: Option<&Session>,
    text: &str,
    node: ProvenanceRef,
) -> Result<(String, EnvironmentValueRanges), &'static str> {
    let mut expanded = String::new();
    let mut rest = text;
    let mut incomplete = None;
    let mut read = Vec::<(String, u32)>::new();
    let mut ranges = Vec::new();
    let mut environment_read_once = |builder: &mut PlanBuilder, name: &str| -> Option<u32> {
        if let Some((_, effect)) = read.iter().find(|(read, _)| read == name) {
            return Some(*effect);
        }
        let effect = ps_environment_read(builder, node, name)?;
        read.push((name.to_string(), effect));
        Some(effect)
    };
    while let Some(start) = rest.find('$') {
        expanded.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let (found, length) = ps_variable(after)
            .ok_or("PowerShell expandable string contains an unmodeled variable")?;
        let token = &rest[start..start + 1 + length];
        rest = &after[length..];
        // An unknown value still leaves any later variable reads in the
        // string visible to the command that uses it.
        let (value, value_reads) = match found {
            // A switch value stays the literal the parameter binder reads.
            PsVariable::Boolean => {
                expanded.push_str(token);
                continue;
            }
            // `$HOME` is PowerShell's automatic variable for the user's home
            // directory: HOME where the host sets it, otherwise USERPROFILE.
            PsVariable::Home => {
                let home_read = environment_read_once(builder, "HOME");
                let profile_read = environment(nest, "HOME")
                    .is_none()
                    .then(|| environment_read_once(builder, "USERPROFILE"))
                    .flatten();
                (
                    home(nest).ok_or("PowerShell HOME is not supplied by the host environment"),
                    profile_read.or(home_read).into_iter().collect::<Vec<_>>(),
                )
            }
            PsVariable::Session => {
                let name = token[1..].trim_matches(['{', '}']);
                // Braces end the name, so `${drive}:` is the value and a
                // colon.
                let braced = token.starts_with("${");
                let accessed =
                    rest.starts_with(['.', '[', '(']) || !braced && rest.starts_with(':');
                (
                    match session.and_then(|session| session.value(name)) {
                        Some([value]) if !accessed => Ok(value.clone()),
                        _ => Err("PowerShell expandable string contains an unmodeled variable"),
                    },
                    Vec::new(),
                )
            }
            PsVariable::Null => (
                Err("PowerShell expandable string contains an unmodeled variable"),
                Vec::new(),
            ),
            // The profile path is one of two, which one string cannot hold.
            PsVariable::Profile => (
                Err("PowerShell profile variable is part of a longer string"),
                Vec::new(),
            ),
            PsVariable::Environment(name) => {
                let read = environment_read_once(builder, name);
                (
                    environment(nest, name).flatten().ok_or(
                        "PowerShell environment variable is not supplied by the host environment",
                    ),
                    read.into_iter().collect(),
                )
            }
        };
        match value {
            Ok(value) => {
                let start = expanded.len();
                expanded.push_str(&value);
                if start < expanded.len() {
                    ranges.extend(
                        value_reads
                            .into_iter()
                            .map(|read| (start..expanded.len(), read)),
                    );
                }
            }
            Err(detail) => {
                incomplete.get_or_insert(detail);
            }
        }
    }
    if let Some(detail) = incomplete {
        return Err(detail);
    }
    expanded.push_str(rest);
    builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
    Ok((expanded, ranges))
}

/// The value of an expandable word that is one variable alone, where the
/// word's text cannot hold it: `$PROFILE`, or unquoted `$PROFILE.SCOPE`, is
/// one of the profile paths of the two PowerShell hosts
/// (`current_user_profiles`); any other variable the source may assign, alone
/// or indexed (`$target`, `$args[0]`), is a value the analysis does not
/// establish. `None` for any other word.
fn whole_word_expansion(
    builder: &mut PlanBuilder,
    nest: &Nest,
    word: &PsWord,
    node: ProvenanceRef,
) -> Option<Result<PsExpansion, &'static str>> {
    let rest = word
        .text
        .strip_prefix('$')
        .filter(|_| word.elements.is_empty())?;
    let (variable, length) = ps_variable(rest)?;
    let after = &rest[length..];
    match variable {
        PsVariable::Profile => {
            // In argument mode a property follows the variable; inside a
            // double-quoted string it is literal text after it.
            let scope = match after.strip_prefix('.') {
                None if after.is_empty() => "CurrentUserCurrentHost",
                Some(scope) if !word.quoted => scope,
                _ => return None,
            };
            Some(current_user_profiles(builder, nest, node, scope).map(PsExpansion::OneOf))
        }
        PsVariable::Session => {
            (after.is_empty() || variable_index(after)).then_some(Ok(PsExpansion::Unestablished))
        }
        _ => None,
    }
}

/// The profile scripts `$PROFILE` names for the current user (about_Profiles):
/// `CurrentUserCurrentHost`, the variable's own value, or
/// `CurrentUserAllHosts`, under the user's Documents folder, taken as the
/// `Documents` folder of the host's home. PowerShell 7 keeps them in
/// `Documents\PowerShell` and Windows PowerShell in
/// `Documents\WindowsPowerShell`; which of the two runs the source is not
/// known, so both are returned. The all-users scopes live in the running
/// host's installation folder, which is not known either.
fn current_user_profiles(
    builder: &mut PlanBuilder,
    nest: &Nest,
    node: ProvenanceRef,
    scope: &str,
) -> Result<Vec<String>, &'static str> {
    if nest.path_platform != PathPlatform::Windows {
        return Err("PowerShell profile path off Windows is not modeled");
    }
    let file = if scope.eq_ignore_ascii_case("CurrentUserCurrentHost") {
        "Microsoft.PowerShell_profile.ps1"
    } else if scope.eq_ignore_ascii_case("CurrentUserAllHosts") {
        "profile.ps1"
    } else {
        return Err("PowerShell profile scope is not modeled");
    };
    let home = expand_home_variable(builder, nest, None, "$HOME", node)?;
    let home = home.trim_end_matches(['\\', '/']);
    Ok(["PowerShell", "WindowsPowerShell"]
        .iter()
        .map(|host| format!("{home}\\Documents\\{host}\\{file}"))
        .collect())
}

/// Resolve the path a bound word names, as `resolved_path` resolves `path`:
/// a word that is one of several values (`PsExpansion::OneOf`) names exactly
/// one of the paths they resolve to. A word the analysis does not establish
/// names no path, which the caller states.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolved_word_path(
    builder: &mut PlanBuilder,
    nest: &Nest,
    word: Option<&PsWord>,
    path: &str,
    wildcards: bool,
    location: Option<&str>,
    node: ProvenanceRef,
    command: &str,
) -> Option<ResourceExpr> {
    let Some(PsExpansion::OneOf(paths)) = word.map(|word| &word.expansion) else {
        return resolved_path(builder, nest, path, wildcards, location, node, command);
    };
    let alternatives = paths
        .iter()
        .map(|path| resolved_path(builder, nest, path, wildcards, location, node, command))
        .collect::<Option<Vec<_>>>()?;
    Some(ResourceExpr::Union { alternatives })
}

/// The argument word that bound the path parameter `parameter` (or
/// `-LiteralPath`) as a word of its own, where it holds a value its text is
/// not (`PsExpansion`). Such a value reaches only that parameter: one on any
/// other argument, or a variable the analysis does not establish where
/// `unestablished` does not admit one, raises the boundary that says so and
/// returns `Err`.
pub(super) fn expanded_path_word<'a>(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    arguments: &'a [PsWord],
    bound: &PsBoundParameters,
    parameter: &str,
    unestablished: bool,
) -> Result<Option<&'a PsWord>, ()> {
    let path = bound.word(parameter).or_else(|| bound.word("LiteralPath"));
    let mut found = None;
    for (index, word) in arguments.iter().enumerate() {
        let admitted = Some(index) == path
            && match word.expansion {
                PsExpansion::OneOf(_) => true,
                PsExpansion::Unestablished => unestablished,
                PsExpansion::Text | PsExpansion::Subexpression => false,
            };
        match &word.expansion {
            PsExpansion::Text => {}
            // A computed sibling argument is still passed to the cmdlet. Its
            // binder records that parameter as unestablished; it does not
            // erase a known path another argument names.
            PsExpansion::Unestablished
                if !admitted
                    && Some(index) != path
                    && (!bound.binds_word(index) || !super::unestablished_session_word(word)) => {}
            PsExpansion::Subexpression if !admitted && Some(index) != path => {}
            _ if admitted => found = Some(word),
            expansion => {
                refused_expansion(builder, node, expansion);
                return Err(());
            }
        }
    }
    Ok(found)
}

/// Raise the boundary for a word whose value a parameter does not read.
pub(super) fn refused_expansion(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    expansion: &PsExpansion,
) {
    powershell_boundary(
        builder,
        node,
        match expansion {
            PsExpansion::OneOf(_) => {
                "PowerShell variable with several values reaches an unmodeled parameter"
            }
            PsExpansion::Subexpression => {
                "PowerShell argument contains an expansion, comment, or expression operator"
            }
            _ => "PowerShell expandable string contains an unmodeled variable",
        },
    );
}

/// An `environment.read` of the host variable `name`, which a `$env:NAME`
/// expansion reads. Resource normalization spells the name as the host does
/// (`canonical_environment_name`), so on Windows `$env:github_token` reads
/// `GITHUB_TOKEN`.
fn ps_environment_read(builder: &mut PlanBuilder, node: ProvenanceRef, name: &str) -> Option<u32> {
    let effect = builder.effects_len();
    builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("environment.read"),
        resource: ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
        },
        attributes: Default::default(),
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node],
    });
    (builder.effects_len() > effect).then_some(effect as u32)
}

/// Resolve one bound path to the filesystem resource it names, raising the
/// boundary that says why not where it does not name one. A relative path
/// names an item under `location`, the current filesystem location where it
/// is known. A drive or provider qualifier (`Env:`, `HKLM:`) or a rooted path
/// is not relative to it.
pub(super) fn resolved_path(
    builder: &mut PlanBuilder,
    nest: &Nest,
    path: &str,
    wildcards: bool,
    location: Option<&str>,
    node: ProvenanceRef,
    command: &str,
) -> Option<ResourceExpr> {
    let Some(path) = expand_home(builder, nest, path, node) else {
        powershell_boundary(
            builder,
            node,
            "PowerShell ~ has no home directory in the host context",
        );
        return None;
    };
    let path = match location {
        Some(location)
            if absolute_filesystem_path(&path, None).is_none()
                && !path.contains(':')
                && !path.starts_with(['/', '\\']) =>
        {
            match absolute_filesystem_path(location, None) {
                Some(true) => format!("{}\\{path}", location.trim_end_matches(['/', '\\'])),
                // PowerShell also separates paths with `\` on a POSIX host.
                _ => format!(
                    "{}/{}",
                    location.trim_end_matches('/'),
                    path.replace('\\', "/")
                ),
            }
        }
        _ => path,
    };
    let Some(windows) = absolute_filesystem_path(&path, None) else {
        powershell_boundary(
            builder,
            node,
            &format!(
                "PowerShell {command} path does not establish an absolute filesystem provider"
            ),
        );
        return None;
    };
    Some(path_resource(&path, windows, wildcards))
}

/// Record one filesystem effect a cmdlet model states. `model` is the model
/// id recorded as the effect's provenance. Returns the effect slot, or
/// `None` when the plan refused the effect.
pub(super) fn filesystem_effect(
    builder: &mut PlanBuilder,
    operation: &str,
    resource: ResourceExpr,
    attributes: crate::models::common::Attrs,
    node: ProvenanceRef,
    model: &str,
) -> Option<u32> {
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: model.into(),
        },
        &[node],
    );
    builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node, model],
    })
}

/// `~` and `~\rest` name the home directory of the analyzed host.
fn expand_home(
    builder: &mut PlanBuilder,
    nest: &Nest,
    path: &str,
    node: ProvenanceRef,
) -> Option<String> {
    let rest = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['\\', '/']) => rest,
        _ => return Some(path.to_string()),
    };
    let model = builder.node(
        ProvenanceKind::ModelApplication {
            model: "powershell/home-expansion@v1".into(),
        },
        &[node],
    );
    for name in ["HOME", "USERPROFILE"] {
        builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new("environment.read"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
            },
            attributes: Default::default(),
            modality: Modality::May,
            request_assurance: RequestAssurance::Exact,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance: vec![node, model],
        });
    }
    builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
    Some(format!("{}{rest}", home(nest)?))
}

/// Raise a boundary where a collection binds several paths: PowerShell
/// accesses each of them, but the grammar does not model the collection's
/// own evaluation.
pub(super) fn binds_single_path(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    paths: &[String],
) -> bool {
    if paths.len() > 1 {
        powershell_boundary(
            builder,
            node,
            "PowerShell collection argument binds several paths",
        );
        return false;
    }
    true
}

/// Whether `resource` is the one path `location` names or one of its
/// ancestors. Windows compares paths without case.
pub(super) fn names_location_or_ancestor(resource: &ResourceExpr, location: &str) -> bool {
    let (
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        },
        Some(windows),
    ) = (resource, absolute_filesystem_path(location, None))
    else {
        return false;
    };
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: location },
    } = path_resource(location, windows, false)
    else {
        return false;
    };
    let (path, location) = if windows {
        (path.to_ascii_lowercase(), location.to_ascii_lowercase())
    } else {
        (path.clone(), location)
    };
    let path = path.trim_end_matches('/');
    location == path
        || location
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `path` is rooted at a Windows drive, as `C:/`.
pub(super) fn drive_rooted(path: &str) -> bool {
    path.as_bytes().get(1) == Some(&b':')
}

/// The filesystem path an item path names: the path itself, or the rest of a
/// path qualified by the FileSystem provider. `None` for a path qualified by
/// another provider.
pub(super) fn filesystem_item(path: &str) -> Option<&str> {
    for provider in ["Microsoft.PowerShell.Core\\FileSystem::", "FileSystem::"] {
        if path
            .get(..provider.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(provider))
        {
            return Some(&path[provider.len()..]);
        }
    }
    (!path.contains(':') || absolute_filesystem_path(path, None).is_some()).then_some(path)
}

/// What an `Env:` drive path names: every variable (`Env:`, `Env:\`,
/// `Env:*`), or one variable by name (`Env:NAME`, `Env:\NAME`). `None` for a
/// path off the drive; `Some(Err(()))` for a wildcard selection of some
/// variables, which no one read states.
fn environment_drive_item(path: &str) -> Option<Result<Option<&str>, ()>> {
    let rest = path
        .get(..4)
        .filter(|drive| drive.eq_ignore_ascii_case("Env:"))
        .map(|_| &path[4..])?;
    let rest = rest.trim_start_matches(['\\', '/']);
    Some(match rest {
        "" | "*" => Ok(None),
        name if name.contains(['*', '?', '[', '\\', '/']) => Err(()),
        name => Ok(Some(name)),
    })
}

/// A reader of the environment provider (about_Environment_Provider):
/// `Get-ChildItem Env:` lists every variable with its value, and
/// `Get-ChildItem`, `Get-Item` or `Get-Content` of `Env:NAME` returns one.
/// Each is an environment read whose value reaches the output where
/// `printed` says the success stream does. `None` where `cmdlet` binds no
/// `Env:` path, so the caller reads it as the cmdlet it is.
pub(super) fn environment_provider_read(
    builder: &mut PlanBuilder,
    cmdlet: &Cmdlet,
    arguments: &[PsWord],
    printed: bool,
    node: ProvenanceRef,
) -> Option<bool> {
    let bound = read_cmdlet_parameters(arguments, cmdlet).ok()?;
    let (paths, _) = bound.paths("Path").ok()??;
    let items = paths
        .iter()
        .map(|path| environment_drive_item(path))
        .collect::<Vec<_>>();
    if items.iter().all(Option::is_none) {
        return None;
    }
    let names = items
        .into_iter()
        .map(|item| item.and_then(Result::ok))
        .collect::<Option<Vec<_>>>();
    let filtered = ["Filter", "Include", "Exclude"]
        .iter()
        .any(|parameter| bound.bound(parameter));
    let (Some(names), false) = (names, filtered) else {
        powershell_boundary(
            builder,
            node,
            "PowerShell environment drive path selects variables the grammar cannot name",
        );
        return Some(false);
    };
    for name in names {
        if printed {
            crate::models::environment_disclosure(builder, name, vec![node]);
            continue;
        }
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new("environment.read"),
            resource: match name {
                Some(name) => ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                },
                None => ResourceExpr::Pattern {
                    pattern: ResourcePattern::EnvironmentVariable {
                        name_glob: "*".into(),
                    },
                },
            },
            attributes: Default::default(),
            modality: Modality::May,
            request_assurance: RequestAssurance::Exact,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance: vec![node],
        });
    }
    Some(bound.unbound == 0 && !bound.has_unknown())
}

/// `$env:NAME = VALUE` (or `${env:NAME} = VALUE`) sets the variable in the
/// PowerShell process's own environment (about_Environment_Variables), which
/// later `$env:NAME` reads and every program the session starts after it see. An empty string or
/// `$null` removes the variable. A value whose text the analysis cannot
/// recover leaves the variable set to an unknown value, behind the boundary
/// that says why. `None` for any other statement; `+=` and other compound
/// operators stay with the command grammar.
pub(super) fn environment_assignment(
    builder: &mut PlanBuilder,
    nest: &Nest,
    statement: &str,
    node: ProvenanceRef,
) -> Option<bool> {
    let (name, value) = environment_assignment_parts(statement)?;
    let (assigned, complete) = match ps_word(value) {
        _ if value.eq_ignore_ascii_case("$null") => (Err(()), true),
        Ok((word, rest)) if rest.trim().is_empty() && word.elements.is_empty() => {
            let text = if word.expandable {
                expand_home_variable(builder, nest, None, &word.text, node)
            } else {
                Ok(word.text)
            };
            match text {
                Ok(text) if text.is_empty() => (Err(()), true),
                Ok(text) => (Ok(Some(ResourceExpr::Literal { value: text })), true),
                Err(detail) => {
                    powershell_boundary(builder, node, detail);
                    (Ok(None), false)
                }
            }
        }
        _ => {
            powershell_boundary(
                builder,
                node,
                "PowerShell environment variable is assigned a value the grammar cannot read",
            );
            (Ok(None), false)
        }
    };
    builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
    nest.set_current_environment_value(name, assigned, node);
    Some(complete)
}

/// Whether the statement assigns a PowerShell environment variable. The
/// caller uses this to run any value subexpressions before applying the
/// assignment itself.
pub(super) fn assigns_environment(statement: &str) -> bool {
    environment_assignment_parts(statement).is_some()
}

/// The environment variable and value text of `$env:NAME = VALUE`.
fn environment_assignment_parts(statement: &str) -> Option<(&str, &str)> {
    // The target is read as a `$env:NAME` read is, braced (`${env:NAME}`)
    // or not.
    let target = statement.trim().strip_prefix('$')?;
    let (PsVariable::Environment(name), length) = ps_variable(target)? else {
        return None;
    };
    let value = target[length..].trim_start().strip_prefix('=')?;
    (!value.starts_with('=')).then(|| (name, value.trim()))
}
