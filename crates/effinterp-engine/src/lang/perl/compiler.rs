//! The Perl statement compiler holds pending steps until the bounded program compiles.

use std::collections::{BTreeMap, BTreeSet};

use crate::resource_transfer::TransferBinding;

mod compilation_unit;
mod conditional_execution;
mod environment_output;
mod file_deletion;
mod filesystem_calls;
mod http_tiny;
mod process_execution;
mod scalar_bindings;
mod socket_io;
mod statement_dispatch;
mod tracked_values;

use super::tokenize::PerlToken;
use super::{PerlFailure, PerlImports};
use tracked_values::PerlTrackedValue;

/// One filesystem effect a compiled statement states, held until the whole
/// program compiles.
pub(super) struct PerlPendingEffect {
    pub(super) operation: &'static str,
    pub(super) path: String,
    pub(super) access_purpose: Option<&'static str>,
    pub(super) disclosure: Option<&'static str>,
    pub(super) action: Option<&'static str>,
    pub(super) recursive: bool,
    /// The delete is `rmdir`, which removes only an empty directory, as
    /// the shell's `rmdir` model states with the same `directory` mark.
    pub(super) directory: bool,
    pub(super) glob: bool,
    pub(super) canonical: bool,
    /// The path is a value the program reads at run time, such as a
    /// backtick's output or a line of input, so `path` holds nothing.
    pub(super) unresolved: bool,
    /// The permission grants a literal chmod mode sets.
    pub(super) grants: Vec<&'static str>,
}

impl PerlPendingEffect {
    fn new(operation: &'static str, path: String) -> Self {
        Self {
            operation,
            path,
            access_purpose: None,
            disclosure: None,
            action: None,
            recursive: false,
            directory: false,
            glob: false,
            canonical: false,
            unresolved: false,
            grants: Vec::new(),
        }
    }
}

/// One program step, published in source order once the whole program compiles.
pub(super) enum PerlPendingStep {
    Effect(PerlPendingEffect),
    /// `system STRING`, `exec STRING` or a backtick: the string is `sh -c`
    /// source. A backtick captures the child's stdout as its value.
    Shell {
        command: String,
        captured: bool,
        sockets: Vec<(u32, String)>,
    },
    /// `system LIST` or `exec LIST`: an exact argv run without a shell.
    Argv(Vec<String>),
    /// A decoder produces code for Perl or for a command it launches.
    DecodedCode {
        shell: bool,
    },
    /// An HTTP::Tiny request to a literal URL.
    Request {
        operation: &'static str,
        url: String,
    },
    /// `eval`, `system` or `exec` of an HTTP response body: code the request
    /// received, run by this interpreter or, for `shell`, by a shell.
    RemoteCode {
        shell: bool,
    },
    /// `print` of the bytes the step at this slot read or received: they
    /// reach standard output.
    Output(u32),
    EnvironmentOutput(Vec<String>),
    /// `do FILE` or `require FILE`: the file at this path is read and run as
    /// Perl.
    Load {
        path: String,
        prefer_pmc: bool,
    },
    /// A file selected through the established @INC search at run time.
    SearchLoad {
        specifier: String,
        file: String,
        prefer_pmc: bool,
    },
}

/// The program's steps and transfers, and why each refused statement was refused.
type CompiledPerlProgram = (Vec<PerlPendingStep>, Vec<TransferBinding>, BTreeSet<String>);

/// Named sub calls and string `eval`s nest at most this deep.
const MAX_CALL_DEPTH: u32 = 8;

/// Logical operators and statement modifiers nest at most this deep.
const MAX_NESTING: u32 = 64;

/// The Perl statement compiler and what it tracks across statements:
/// literal variable bindings, tracked values, named subs, and the pending
/// steps, transfers and refusals it has produced.
struct PerlCompiler<'a, 'e> {
    imports: PerlImports,
    budget: &'a crate::nest::Budget,
    max_bytes: usize,
    env: &'e mut dyn FnMut(&str) -> Option<String>,
    subs: BTreeMap<String, Vec<PerlToken>>,
    active_subs: BTreeSet<String>,
    variables: BTreeMap<String, String>,
    /// Variables bound to a value the program reads at run time: a
    /// backtick's output or a line of input. A delete of one deletes a path
    /// no analysis can name.
    runtime: BTreeSet<String>,
    /// Variables bound to a tracked value rather than literal text.
    tracked_values: BTreeMap<String, PerlTrackedValue>,
    /// Variables that may hold a decoder's result, with its text when known.
    decoded: BTreeMap<String, Option<String>>,
    socket_handles: BTreeMap<String, String>,
    standard_sockets: BTreeMap<u32, String>,
    pending: Vec<PerlPendingStep>,
    transfers: Vec<TransferBinding>,
    refusals: BTreeSet<String>,
    /// A refused statement could change any later fact (the cwd, the
    /// environment, a sub, or whether execution continues), so nothing after
    /// it is compiled.
    halted: bool,
    /// How many enclosing operands may not run.
    conditional: u32,
    /// How many operator splits enclose the statement being compiled.
    nesting: u32,
    depth: u32,
}

/// Compile a tokenized Perl program. `stop` is the lexer's refusal, if lexing
/// ended early; `env` reads one host environment variable.
pub(super) fn compile_perl_program(
    tokens: &[PerlToken],
    stop: Option<String>,
    imports: &PerlImports,
    budget: &crate::nest::Budget,
    max_bytes: usize,
    env: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<CompiledPerlProgram, PerlFailure> {
    let mut compiler = PerlCompiler {
        imports: imports.clone(),
        budget,
        max_bytes,
        env,
        subs: BTreeMap::new(),
        active_subs: BTreeSet::new(),
        variables: BTreeMap::new(),
        runtime: BTreeSet::new(),
        tracked_values: BTreeMap::new(),
        decoded: BTreeMap::new(),
        socket_handles: BTreeMap::new(),
        standard_sockets: BTreeMap::new(),
        pending: Vec::new(),
        transfers: Vec::new(),
        refusals: stop.into_iter().collect(),
        halted: false,
        conditional: 0,
        nesting: 0,
        depth: 0,
    };
    compiler.compile_perl_unit(tokens)?;
    Ok((compiler.pending, compiler.transfers, compiler.refusals))
}
