//! Compile-time declarations and entry into named subs, string eval and Perl files.

use super::filesystem_calls::perl_path_argument;
use super::{MAX_CALL_DEPTH, PerlCompiler, PerlFailure, PerlImports, PerlPendingStep};
use crate::lang::perl::token_shapes::{perl_closing_brace, perl_literal_text};
use crate::lang::perl::tokenize::{PerlToken, tokenize};

/// Builtins and module functions this grammar models. A user `sub` with one of
/// these names makes calls to it ambiguous, so the program is not claimed.
const MODELED_NAMES: [&str; 21] = [
    "unlink",
    "realpath",
    "truncate",
    "rmdir",
    "mkdir",
    "chmod",
    "rename",
    "copy",
    "move",
    "open",
    "sysopen",
    "system",
    "exec",
    "eval",
    "remove_tree",
    "rmtree",
    "mkpath",
    "make_path",
    "glob",
    "socket",
    "connect",
];

/// One top-level statement: a named `sub` with its body, or any other
/// statement up to its `;`.
pub(super) enum PerlStatement<'t> {
    Sub(&'t str, &'t [PerlToken]),
    Simple(&'t [PerlToken]),
}

/// Split tokens into `;`-terminated statements and named `sub NAME { ... }`
/// definitions. Balanced braces within a simple statement stay with it for the
/// statement handler to interpret.
pub(super) fn split_perl_statements(
    tokens: &[PerlToken],
) -> Result<Vec<PerlStatement<'_>>, String> {
    let mut statements = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if let [
            PerlToken::Name(sub),
            PerlToken::Name(name),
            PerlToken::Punct('{'),
            ..,
        ] = &tokens[i..]
            && sub == "sub"
        {
            let close = i + 2 + perl_closing_brace(&tokens[i + 2..])?;
            statements.push(PerlStatement::Sub(name, &tokens[i + 3..close]));
            i = close + 1;
            continue;
        }
        let mut depth = 0u32;
        let mut end = i;
        while end < tokens.len() {
            match tokens[end] {
                PerlToken::Punct('{') => depth += 1,
                PerlToken::Punct('}') => {
                    depth = depth.checked_sub(1).ok_or("Perl braces are unbalanced")?
                }
                PerlToken::Punct(';') if depth == 0 => break,
                _ => {}
            }
            end += 1;
        }
        if depth != 0 {
            return Err("Perl braces are unbalanced".into());
        }
        if end > i {
            statements.push(PerlStatement::Simple(&tokens[i..end]));
        }
        i = end + 1;
    }
    Ok(statements)
}

/// `use strict`, `use warnings`, or a modeled module with an optional
/// `qw(...)`, string or empty import list.
fn use_statement(tokens: &[PerlToken], imports: &mut PerlImports) -> Result<(), String> {
    let [PerlToken::Name(module), list @ ..] = tokens else {
        return Err("Perl use statement names no module".into());
    };
    if matches!(module.as_str(), "strict" | "warnings") && list.is_empty() {
        return Ok(());
    }
    if let [PerlToken::Words(words)] = list {
        let names = words.iter().map(String::as_str).collect::<Vec<_>>();
        return imports.import(module, Some(&names));
    }
    let list = match list {
        [PerlToken::Punct('('), inner @ .., PerlToken::Punct(')')] => inner,
        other => other,
    };
    if list.is_empty() {
        return imports.import(module, if tokens.len() == 1 { None } else { Some(&[]) });
    }
    let mut names = Vec::new();
    for token in list {
        match token {
            PerlToken::Name(name) | PerlToken::Text(name, _) => names.push(name.as_str()),
            PerlToken::Punct(',') => {}
            _ => return Err("Perl use import list is not a literal name list".into()),
        }
    }
    imports.import(module, Some(&names))
}

impl PerlCompiler<'_, '_> {
    /// Compile one unit (the program or an `eval` string). Named subs and `use`
    /// imports take effect at compile time, before any statement runs.
    pub(super) fn compile_perl_unit(&mut self, tokens: &[PerlToken]) -> Result<(), PerlFailure> {
        let statements = split_perl_statements(tokens)?;
        for statement in &statements {
            match statement {
                PerlStatement::Sub(name, body) => {
                    if MODELED_NAMES.contains(name)
                        || self.imports.owns(name)
                        || self.subs.contains_key(*name)
                    {
                        return Err(
                            format!("Perl sub {name} redefines a modeled or earlier name").into(),
                        );
                    }
                    self.subs.insert((*name).to_string(), body.to_vec());
                }
                PerlStatement::Simple([PerlToken::Name(keyword), rest @ ..])
                    if keyword == "use" =>
                {
                    if self.imports.require_search.is_some() {
                        return Err(
                            "Perl compile-time imports under custom module paths are not modeled"
                                .into(),
                        );
                    }
                    use_statement(rest, &mut self.imports)?;
                }
                // `no` unimports at compile time; only pragmas are known inert.
                PerlStatement::Simple([PerlToken::Name(keyword), rest @ ..]) if keyword == "no" => {
                    if self.imports.require_search.is_some() {
                        return Err(
                            "Perl compile-time imports under custom module paths are not modeled"
                                .into(),
                        );
                    }
                    if !matches!(rest, [PerlToken::Name(pragma)] if matches!(pragma.as_str(), "strict" | "warnings"))
                    {
                        return Err(
                            "Perl no statement is outside the bounded literal grammar".into()
                        );
                    }
                }
                PerlStatement::Simple(_) => {}
            }
        }
        for statement in statements {
            match statement {
                PerlStatement::Simple([PerlToken::Name(keyword), ..])
                    if matches!(keyword.as_str(), "use" | "no") => {}
                PerlStatement::Simple(statement) => self.compile_perl_statement(statement)?,
                PerlStatement::Sub(..) => {}
            }
        }
        Ok(())
    }

    /// Run a named sub's body. Its argument list must be literal, and any
    /// variable it rebinds is no longer a known literal afterwards.
    pub(super) fn call_named_sub(
        &mut self,
        name: &str,
        body: &[PerlToken],
        args: &[&[PerlToken]],
    ) -> Result<(), PerlFailure> {
        for arg in args {
            perl_literal_text(arg, &self.variables, self.budget)?;
        }
        if self.depth >= MAX_CALL_DEPTH || !self.active_subs.insert(name.to_string()) {
            return Err(format!("Perl sub {name} recursion is not modeled").into());
        }
        let outer = self.snapshot_scalar_bindings();
        self.depth += 1;
        let result = split_perl_statements(body)
            .map_err(PerlFailure::Refused)
            .and_then(|statements| {
                statements
                    .into_iter()
                    .try_for_each(|statement| match statement {
                        PerlStatement::Simple(statement) => self.compile_perl_statement(statement),
                        PerlStatement::Sub(..) => {
                            Err("Perl nested named sub is not modeled".into())
                        }
                    })
            });
        self.depth -= 1;
        self.active_subs.remove(name);
        self.restore_scalar_bindings(outer);
        result
    }

    /// String `eval` compiles and runs a literal as Perl in the current scope.
    pub(super) fn compile_string_eval(&mut self, source: &str) -> Result<(), PerlFailure> {
        if self.depth >= MAX_CALL_DEPTH {
            return Err("Perl eval nesting is not modeled".into());
        }
        if !self
            .budget
            .try_charge_bytes((source.len() as u64).saturating_mul(64))
        {
            return Err(PerlFailure::AnalysisBytes);
        }
        let (tokens, stop) = tokenize(
            source,
            self.max_bytes,
            self.imports.require_search.is_some(),
            &mut self.env,
        )?;
        self.depth += 1;
        let result = self.compile_perl_unit(&tokens);
        self.depth -= 1;
        result?;
        // The unlexed rest of the eval refuses the eval statement itself.
        stop.map_or(Ok(()), |detail| Err(detail.into()))
    }

    /// A literal file or module load runs code that can change any later fact.
    pub(super) fn load_perl_file(
        &mut self,
        name: &str,
        operand: &[PerlToken],
    ) -> Result<(), PerlFailure> {
        let search = self.imports.require_search.is_some();
        if name == "require"
            && search
            && let [PerlToken::Name(module)] = operand
            && module.split("::").all(|part| {
                part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                    && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            })
        {
            self.pending.push(PerlPendingStep::SearchLoad {
                specifier: module.clone(),
                file: super::super::perl_module_file(module),
                prefer_pmc: true,
            });
        } else {
            let path = perl_path_argument(Some(operand), &self.variables, self.budget)?;
            if ["/", "./", "../"]
                .iter()
                .any(|prefix| path.starts_with(prefix))
            {
                self.pending.push(PerlPendingStep::Load {
                    path,
                    prefer_pmc: name == "require",
                });
            } else if search {
                self.pending.push(PerlPendingStep::SearchLoad {
                    specifier: path.clone(),
                    file: path,
                    prefer_pmc: name == "require",
                });
            } else {
                return Err(format!("Perl {name} searches @INC for its file").into());
            }
        }
        self.refusals
            .insert(format!("Perl file loaded by {name} is not analyzed"));
        self.halted = true;
        Ok(())
    }
}
