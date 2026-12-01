//! Filesystem effects of path creation, metadata, file transfer and filehandle builtins.

use std::collections::{BTreeMap, BTreeSet};

use crate::resource_transfer::TransferBinding;

use super::statement_dispatch::unsupported_perl_call;
use super::tracked_values::PerlTrackedValue;
use super::{PerlCompiler, PerlFailure, PerlPendingEffect, PerlPendingStep};
use crate::lang::perl::token_shapes::{
    brackets_balance, is_filehandle, numeric_tokens, perl_literal_text, perl_number,
};
use crate::lang::perl::tokenize::PerlToken;

impl PerlCompiler<'_, '_> {
    /// A scalar becomes a filehandle before its open arguments are resolved.
    pub(super) fn filesystem_call(
        &mut self,
        name: &str,
        args: &[&[PerlToken]],
    ) -> Result<(), PerlFailure> {
        let budget = self.budget;
        let mut opened = None;
        if matches!(name, "open" | "sysopen")
            && let Some(PerlToken::Variable(name)) = args.first().and_then(|arg| arg.last())
        {
            // A filehandle replaces a scalar value; it is no longer a path.
            self.variables.remove(name);
            self.tracked_values.remove(name);
            if let Some(text) = self.decoded.get_mut(name) {
                *text = None;
            }
            opened = Some(name);
        }
        let tracked_values = &mut self.tracked_values;
        let variables = &self.variables;
        let path = |i: usize| perl_path_argument(args.get(i).copied(), variables, budget);
        let imports = &self.imports;
        let effects = &mut self.pending;
        let transfers = &mut self.transfers;
        match name {
            "mkdir" if args.len() == 1 || (args.len() == 2 && numeric_tokens(args[1])) => effects
                .push(PerlPendingStep::Effect(PerlPendingEffect::new(
                    "filesystem.create",
                    path(0)?,
                ))),
            // A mode the grammar cannot evaluate still leaves the change to
            // the established paths, so it is kept with a boundary. Only a
            // plain variable is known to change nothing else; any other
            // expression may, so nothing after it is compiled.
            // A malformed number (`099`) fails to compile, so nothing runs.
            "chmod"
                if args.len() >= 2
                    && brackets_balance(args[0])
                    && (numeric_tokens(args[0]) || !matches!(args[0], [PerlToken::Number(_)])) =>
            {
                let paths = (1..args.len()).map(path).collect::<Result<Vec<_>, _>>()?;
                let grants = match args[0] {
                    [PerlToken::Number(mode)] => crate::permission_mode::granted(
                        crate::permission_mode::numeric(perl_number(mode)?),
                    )
                    .collect(),
                    mode => {
                        self.refusals.insert(
                            "Perl chmod mode is not a numeric literal, so the permissions it grants are unknown"
                                .into(),
                        );
                        if !matches!(mode, [PerlToken::Variable(_)]) {
                            self.halted = true;
                        }
                        Vec::new()
                    }
                };
                for path in paths {
                    let mut metadata = PerlPendingEffect::new("filesystem.metadata", path);
                    metadata.action = Some("chmod");
                    metadata.grants = grants.clone();
                    effects.push(PerlPendingStep::Effect(metadata));
                }
            }
            "rename" | "copy" | "move" | "File::Copy::copy" | "File::Copy::move"
                if args.len() == 2 =>
            {
                if name != "rename" && !imports.owns(name) {
                    return Err(format!("Perl {name} has no File::Copy import ownership").into());
                }
                let source = path(0)?;
                let destination = path(1)?;
                if name != "rename" {
                    let source_slot = effects.len() as u32;
                    let mut read = PerlPendingEffect::new("filesystem.read", source.clone());
                    if name.ends_with("copy") {
                        read.access_purpose = Some("program_input");
                    }
                    effects.push(PerlPendingStep::Effect(read));
                    if name.ends_with("copy") {
                        let destination_slot = effects.len() as u32;
                        transfers.push(TransferBinding::exact(source_slot, destination_slot));
                    }
                }
                if !name.ends_with("copy") {
                    effects.push(PerlPendingStep::Effect(PerlPendingEffect::new(
                        "filesystem.move",
                        source.clone(),
                    )));
                    effects.push(PerlPendingStep::Effect(PerlPendingEffect::new(
                        "filesystem.delete",
                        source,
                    )));
                }
                let mut write = PerlPendingEffect::new("filesystem.write", destination);
                if name.ends_with("copy") {
                    write.disclosure = Some("contents");
                }
                effects.push(PerlPendingStep::Effect(write));
            }
            "open" if matches!(args.len(), 2 | 3) && is_filehandle(args[0]) => {
                let value = perl_literal_text(args[1], variables, budget)?;
                let (mode, path) = if args.len() == 3 {
                    (value.as_str(), path(2)?)
                } else {
                    let value = value.trim();
                    let mode = ["+>>", "+>", "+<", ">>", ">", "<"]
                        .into_iter()
                        .find(|mode| value.starts_with(mode))
                        .ok_or("Perl two-argument open has no explicit filesystem mode")?;
                    let path = value[mode.len()..].trim();
                    if path.is_empty()
                        || path.contains('\0')
                        || path.starts_with(['&', '|'])
                        || path.ends_with('|')
                    {
                        return Err("Perl two-argument open selects a stream or pipe".into());
                    }
                    (mode, path.to_string())
                };
                let (read, write) = match mode {
                    "<" => (true, false),
                    ">" | ">>" => (false, true),
                    "+<" | "+>" | "+>>" => (true, true),
                    _ => {
                        return Err(
                            "Perl open mode does not establish a plain filesystem access".into(),
                        );
                    }
                };
                if path == "-" {
                    return Err("Perl open path selects a standard stream".into());
                }
                // A handle opened for reading hands the file's contents to
                // the program, as Python's `open(path).read()` does; `+>`
                // truncates first, so no prior contents are read.
                if read {
                    let mut read = PerlPendingEffect::new("filesystem.read", path.clone());
                    if mode != "+>" {
                        read.access_purpose = Some("program_input");
                        // What `<$handle>` later reads is this file's contents.
                        if let Some(handle) = opened {
                            tracked_values.insert(
                                handle.clone(),
                                PerlTrackedValue::Handle(effects.len() as u32),
                            );
                        }
                    }
                    effects.push(PerlPendingStep::Effect(read));
                }
                if write {
                    effects.push(PerlPendingStep::Effect(PerlPendingEffect::new(
                        "filesystem.write",
                        path,
                    )));
                }
            }
            "sysopen"
                if (args.len() == 3 || (args.len() == 4 && numeric_tokens(args[3])))
                    && is_filehandle(args[0]) =>
            {
                let path = path(1)?;
                let mut flags = BTreeSet::new();
                for flag in args[2].split(|token| *token == PerlToken::Punct('|')) {
                    let [PerlToken::Name(flag)] = flag else {
                        return Err("Perl sysopen flags are runtime-selected".into());
                    };
                    if !flag.starts_with("O_") || !imports.owns(flag) {
                        return Err(format!(
                            "Perl sysopen flag {flag:?} has no Fcntl import ownership"
                        )
                        .into());
                    }
                    flags.insert(flag.as_str());
                }
                let modes = ["O_RDONLY", "O_WRONLY", "O_RDWR"]
                    .iter()
                    .filter(|flag| flags.contains(**flag))
                    .count();
                if modes != 1 {
                    return Err("Perl sysopen flags do not establish one access mode".into());
                }
                if !flags.contains("O_WRONLY") {
                    let mut read = PerlPendingEffect::new("filesystem.read", path.clone());
                    if !flags.contains("O_TRUNC") {
                        read.access_purpose = Some("program_input");
                    }
                    effects.push(PerlPendingStep::Effect(read));
                }
                if flags
                    .iter()
                    .any(|flag| matches!(*flag, "O_WRONLY" | "O_RDWR" | "O_CREAT" | "O_TRUNC"))
                {
                    effects.push(PerlPendingStep::Effect(PerlPendingEffect::new(
                        "filesystem.write",
                        path,
                    )));
                }
            }
            "truncate" if args.len() == 2 && numeric_tokens(args[1]) => effects.push(
                PerlPendingStep::Effect(PerlPendingEffect::new("filesystem.write", path(0)?)),
            ),
            _ => return Err(unsupported_perl_call(name)),
        }
        Ok(())
    }
}

/// Resolve a path operand using the current literal bindings.
pub(super) fn perl_path_argument(
    operand: Option<&[PerlToken]>,
    variables: &BTreeMap<String, String>,
    budget: &crate::nest::Budget,
) -> Result<String, PerlFailure> {
    let path = perl_literal_text(
        operand.ok_or("Perl call lacks a required path")?,
        variables,
        budget,
    )?;
    if path.is_empty() || path.contains('\0') {
        return Err("Perl path is empty or contains NUL".into());
    }
    Ok(path)
}
