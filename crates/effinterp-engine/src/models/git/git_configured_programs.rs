//! The programs Git starts from settings the invocation supplies, planned
//! as launches in the subcommand that starts them:
//!
//! - the `core.fsmonitor` hook, which Git queries whenever it reads the
//!   index, so in every subcommand outside `INDEX_FREE_SUBCOMMANDS`; a
//!   boolean value is the built-in daemon or off, not a command
//!   (git-config(1));
//! - the external diff, `GIT_EXTERNAL_DIFF` before `diff.external`, which
//!   `git diff` runs unless `--no-ext-diff` comes last and any other
//!   diffing command only when `--ext-diff` does, for a patch or for
//!   `--quiet` and `--exit-code` (git(1), git-diff(1));
//! - the editor, `GIT_EDITOR`, `core.editor`, `VISUAL`, then `EDITOR`
//!   (git-var(1)), for every message or file `editor_request` names, and
//!   the sequence editor, `GIT_SEQUENCE_EDITOR` and `sequence.editor`
//!   before the editor, for an interactive rebase's todo list;
//! - the ssh command, `GIT_SSH_COMMAND`, `core.sshCommand`, then `GIT_SSH`
//!   (git(1)), for a transfer that may go over ssh, and every credential
//!   helper (`credential.helper`, `credential.<url>.helper`,
//!   gitcredentials(7)) for one that may go over HTTP. Git reads what they
//!   print over a pipe; a credential a helper prints there is the
//!   transfer's authentication input (`Output::CredentialAnswer`).
//!
//! A setting the invocation supplies is one in `Globals::configs` (`-c`,
//! `--config-env`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`, an earlier
//! `git config` write in the subject) or an environment variable the call
//! sets. Each command runs the way run-command runs it
//! (`git_run_command_argv`), from the work tree's top level. A value the
//! model cannot read is a gap.
//!
//! Unsupported: settings in configuration files already on disk; the pager
//! (`core.pager`, `GIT_PAGER`, `pager.<cmd>`), which Git starts only when
//! standard output is a terminal; `core.askPass`, `GIT_ASKPASS` and
//! `SSH_ASKPASS`; `gpg.program`; `core.gitProxy`; and the drivers that
//! `.gitattributes` selects (`diff.<driver>.command`, `filter.<driver>.*`,
//! `merge.<driver>.driver`).

use std::collections::BTreeMap;

use effinterp_proto::{
    ExecutionStream, ExecutionStreamRef, ExecutionStreams, ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, opaque_source};
use crate::word::{Word, WordPart};

use super::git_config::{config_values, git_bool, shell_alias_cwd};
use super::git_content_selection::{commit_is_dry_run, commit_options};
use super::git_history_rewrite::rebase_edits_todo;
use super::git_message::{commit_opens_editor, tag_opens_editor};
use super::git_push::PushArgs;
use super::git_read::{PrintedFileContent, diff_no_index, printed_file_content};
use super::{Globals, SubCtx, git_run_command_argv};

/// The subcommands that never read the index, so never query a
/// configured fsmonitor hook: they read objects, refs, configuration or a
/// remote. Any other subcommand may read the index, and Git queries the
/// hook whenever it reads one that lacks the hook's answer or refreshes it
/// from the work tree (fsmonitor.c `tweak_fsmonitor`, read-cache.c
/// `ie_match_stat`).
const INDEX_FREE_SUBCOMMANDS: &[&str] = &[
    "cat-file",
    "check-ref-format",
    "cherry",
    "config",
    "for-each-ref",
    "format-patch",
    "help",
    "init",
    "log",
    "ls-remote",
    "ls-tree",
    "merge-base",
    "name-rev",
    "range-diff",
    "reflog",
    "remote",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-branch",
    "show-ref",
    "symbolic-ref",
    "tag",
    "update-ref",
    "var",
    "verify-commit",
    "verify-tag",
    "whatchanged",
];

/// Where a launched program's standard output goes.
#[derive(Clone, Copy)]
enum Output {
    /// The invocation's own output, which the caller sees: an external
    /// diff's patch, an editor, `bisect run`'s command.
    Shown,
    /// A pipe Git reads: the fsmonitor hook's paths, the ssh connection's
    /// protocol stream.
    ReadByGit,
    /// A credential helper's answer, which Git reads over a pipe and sends
    /// only as the credential of the transfer that asked for it
    /// (gitcredentials(7)). A credential the helper prints there is that
    /// authentication input, not a value printed to the caller.
    CredentialAnswer,
}

/// The commands one command-valued setting may hold: each value the model
/// reads, and whether some value it cannot read is among them.
#[derive(Default)]
struct SettingCommands {
    commands: Vec<String>,
    unreadable: bool,
}

impl SettingCommands {
    fn extend(&mut self, other: SettingCommands) {
        self.commands.extend(other.commands);
        self.unreadable |= other.unreadable;
    }
}

/// Plans the programs `sub` may start from the invocation's settings.
pub(super) fn configured_programs(builder: &mut PlanBuilder, sub: &str, s: &SubCtx) {
    let mut launches = Vec::new();
    let mut unreadable = Vec::new();
    let reads_no_index =
        INDEX_FREE_SUBCOMMANDS.contains(&sub) || sub == "diff" && diff_no_index(s.rest);
    if !reads_no_index {
        let found = config_setting(s, "core.fsmonitor").0;
        // The hook takes the protocol version and the token of its last
        // answer.
        let args = vec![Word::literal("2"), unknown_word()];
        for command in &found.commands {
            if git_bool(command).is_none() && !command.is_empty() {
                launches.push((
                    git_run_command_argv(command, args.clone()),
                    Output::ReadByGit,
                ));
            }
        }
        if found.unreadable {
            unreadable.push("core.fsmonitor");
        }
    }
    if runs_external_diff(sub, s) {
        let mut found = SettingCommands::default();
        match environment_setting(s, "GIT_EXTERNAL_DIFF") {
            Some(set) => found.extend(set),
            None => found.extend(config_setting(s, "diff.external").0),
        }
        // path, old-file, old-hex, old-mode, new-file, new-hex, new-mode.
        let args = vec![unknown_word(); 7];
        for command in found.commands.iter().filter(|command| !command.is_empty()) {
            launches.push((git_run_command_argv(command, args.clone()), Output::Shown));
        }
        if found.unreadable {
            unreadable.push("diff.external");
        }
    }
    if let Some(sequence) = editor_request(sub, s) {
        let found = editor_commands(s, sequence);
        // The file holding the message or todo list to edit.
        for command in found
            .commands
            .iter()
            .filter(|command| !command.is_empty() && *command != ":")
        {
            launches.push((
                git_run_command_argv(command, vec![unknown_word()]),
                Output::Shown,
            ));
        }
        if found.unreadable {
            unreadable.push(if sequence {
                "sequence.editor"
            } else {
                "core.editor"
            });
        }
    }
    if let Some(transport) = transfer_transport(sub, s) {
        if matches!(transport, Transport::Ssh | Transport::Unknown) {
            ssh_launches(s, &mut launches, &mut unreadable);
        }
        if matches!(transport, Transport::Http | Transport::Unknown) {
            let found = credential_helpers(s);
            for helper in found.commands.iter().filter(|helper| !helper.is_empty()) {
                launches.push((
                    git_run_command_argv(&credential_helper_command(helper), Vec::new()),
                    Output::CredentialAnswer,
                ));
            }
            if found.unreadable {
                unreadable.push("credential.helper");
            }
        }
    }
    for setting in unreadable {
        opaque_source(
            builder,
            s.model_node,
            &format!("git setting value is not statically known: {setting}"),
        );
    }
    if launches.is_empty() {
        return;
    }
    let top = shell_alias_cwd(builder, s.ctx, s.globals, s.sub_index);
    for (argv, output) in launches {
        let launch = GitLaunch {
            top: top.as_deref(),
            argv,
            provenance: None,
            output,
        };
        launch_at_top_level(builder, s, launch);
    }
}

/// One program Git starts for the invocation.
pub(super) struct GitLaunch<'a> {
    /// The work tree's top level, where Git starts it; `None` when the
    /// model cannot establish one.
    pub(super) top: Option<&'a str>,
    pub(super) argv: Vec<Word>,
    /// Each word's source; by default every word comes from the subcommand.
    pub(super) provenance: Option<Vec<Vec<ProvenanceRef>>>,
    output: Output,
}

impl<'a> GitLaunch<'a> {
    /// A program whose output the caller sees, such as `bisect run`'s.
    pub(super) fn shown(
        top: Option<&'a str>,
        argv: Vec<Word>,
        provenance: Vec<Vec<ProvenanceRef>>,
    ) -> Self {
        Self {
            top,
            argv,
            provenance: Some(provenance),
            output: Output::Shown,
        }
    }
}

/// Starts `launch` the way Git starts a program it runs for the
/// invocation: from the work tree's top level, with the `-c` settings in
/// `GIT_CONFIG_PARAMETERS`, as every command Git runs receives them.
pub(super) fn launch_at_top_level(builder: &mut PlanBuilder, s: &SubCtx, launch: GitLaunch) {
    let command_node = arg_node(builder, s.ctx, s.sub_index);
    let provenance = launch
        .provenance
        .unwrap_or_else(|| vec![vec![s.model_node, command_node]; launch.argv.len()]);
    let cwd = launch
        .top
        .map(crate::value::fs_path_resource)
        .unwrap_or(ResourceExpr::Parameter {
            name: "git_toplevel".into(),
        });
    let mut transition = crate::nest::Transition::exec(
        launch.argv.iter().map(crate::nest::word_resource).collect(),
        launch.argv,
    )
    .cwd(cwd, None)
    .runtime_cwd(launch.top)
    .environment(
        command_parameters_environment(s.globals),
        Default::default(),
        Default::default(),
    )
    .argv_provenance(Some(&provenance));
    if let Output::ReadByGit | Output::CredentialAnswer = launch.output {
        let node = builder.current_execution();
        transition = transition.streams(ExecutionStreams {
            stderr: Some(ExecutionStreamRef {
                node,
                stream: ExecutionStream::Stderr,
            }),
            ..Default::default()
        });
    }
    let answer_record = matches!(launch.output, Output::CredentialAnswer)
        .then(|| builder.begin_stdout_effect_record());
    s.ctx.nest.nest(
        builder,
        transition,
        &[s.model_node, command_node],
        s.ctx.depth,
    );
    let Some(outer) = answer_record else {
        return;
    };
    for slot in builder.finish_stdout_effect_record(outer) {
        let slot = slot as usize;
        if builder.effect_operation(slot) == Some("credential.read_request")
            && builder.effect_string_attribute(slot, "output") == Some("stdout")
        {
            builder.set_effect_string_attribute(slot, "purpose", "authentication");
        }
    }
}

/// The `GIT_CONFIG_PARAMETERS` Git hands every command it runs when the
/// invocation's `-c` options add to it, as `Globals::command_parameters`
/// spells it.
pub(super) fn command_parameters_environment(
    globals: &Globals,
) -> BTreeMap<String, Option<ResourceExpr>> {
    globals
        .command_parameters
        .iter()
        .map(|parameters| {
            (
                "GIT_CONFIG_PARAMETERS".to_string(),
                parameters
                    .clone()
                    .map(|value| ResourceExpr::Literal { value }),
            )
        })
        .collect()
}

fn unknown_word() -> Word {
    Word::new(vec![WordPart::Unknown])
}

/// What the call's environment sets `name` to, `None` when it leaves it
/// unset.
fn environment_setting(s: &SubCtx, name: &str) -> Option<SettingCommands> {
    let mut found = SettingCommands::default();
    match s.ctx.environment_value(name)? {
        ResourceExpr::Literal { value } => found.commands.push(value),
        _ => found.unreadable = true,
    }
    Some(found)
}

/// The values the invocation's configuration may give `key`, and whether
/// one of them certainly reaches it (a `-c` or environment setting), which
/// hides the sources Git consults after it.
fn config_setting(s: &SubCtx, key: &str) -> (SettingCommands, bool) {
    let values = config_values(s.globals, key);
    let mut found = SettingCommands {
        unreadable: values.unknown,
        ..Default::default()
    };
    for value in values.values {
        match value {
            Some(value) => found.commands.push(value.to_string()),
            None => found.unreadable = true,
        }
    }
    (found, !values.unset)
}

/// The literal words of `sub`'s arguments before `--`.
fn option_words<'a>(s: &'a SubCtx) -> impl Iterator<Item = &'a str> {
    s.rest
        .iter()
        .take_while(|word| word.as_literal() != Some("--"))
        .filter_map(Word::as_literal)
}

/// Whether the last of `on` and `off` among `sub`'s options is one of `on`;
/// `None` when neither is given.
fn last_switch(s: &SubCtx, on: &[&str], off: &[&str]) -> Option<bool> {
    option_words(s)
        .filter(|word| on.contains(word) || off.contains(word))
        .last()
        .map(|word| on.contains(&word))
}

/// Whether `sub` may produce a patch through an external diff (diff.c
/// `allow_external`): `git diff` unless `--no-ext-diff` comes last, any
/// other diffing command when `--ext-diff` does. A summary needs no patch,
/// but `--quiet` and `--exit-code` may still run the program to learn
/// whether the files differ (`diff.trustExitCode`).
fn runs_external_diff(sub: &str, s: &SubCtx) -> bool {
    let switch = last_switch(s, &["--ext-diff"], &["--no-ext-diff"]);
    let allowed = if sub == "diff" {
        switch != Some(false)
    } else {
        switch == Some(true)
    };
    allowed
        && (printed_file_content(sub, s.rest) != PrintedFileContent::Summary
            || option_words(s).any(|word| matches!(word, "--quiet" | "--exit-code")))
}

/// Whether `sub` opens an editor: `Some(true)` for an interactive rebase's
/// sequence editor, `Some(false)` for a message editor. Git opens the
/// message editor for a commit without a message, an annotated tag, a
/// merge, pick or revert asked to edit (`GIT_MERGE_AUTOEDIT=yes` asks a
/// merge), a sequencer command that continues by committing,
/// `git config --edit`, a note without a message, a branch description,
/// `add --edit` and `replace --edit`.
fn editor_request(sub: &str, s: &SubCtx) -> Option<bool> {
    let edit = last_switch(s, &["-e", "--edit"], &["--no-edit"]);
    let action = s.rest.first().and_then(Word::as_literal);
    let opens = match sub {
        "commit" => {
            let parsed = commit_options(s);
            !commit_is_dry_run(&parsed) && commit_opens_editor(&parsed)
        }
        "tag" => tag_opens_editor(&s.parsed()?.args),
        "rebase" if rebase_edits_todo(&s.parsed()?.args) => return Some(true),
        "rebase" | "cherry-pick" | "revert" => {
            edit == Some(true) || option_words(s).any(|word| word == "--continue")
        }
        "merge" | "pull" => {
            edit.unwrap_or_else(|| {
                matches!(
                    s.ctx.environment_value("GIT_MERGE_AUTOEDIT"),
                    Some(ResourceExpr::Literal { value }) if value == "yes"
                )
            }) || sub == "merge" && option_words(s).any(|word| word == "--continue")
        }
        "config" => {
            action == Some("edit") || option_words(s).any(|word| word == "--edit" || word == "-e")
        }
        "notes" => {
            matches!(action, Some("add" | "append" | "edit"))
                && (edit == Some(true)
                    || !option_words(s).any(|word| {
                        matches!(
                            word,
                            "-m" | "--message" | "-F" | "--file" | "-C" | "--reuse-message"
                        )
                    }))
        }
        "branch" => option_words(s).any(|word| word == "--edit-description"),
        "add" | "stage" | "replace" => edit == Some(true),
        _ => false,
    };
    opens.then_some(false)
}

/// The editors Git may start, in git-var(1)'s order: the sequence editor
/// first for a todo list, then `GIT_EDITOR`, `core.editor`, `VISUAL` and
/// `EDITOR`. A source the invocation certainly sets hides those after it.
fn editor_commands(s: &SubCtx, sequence: bool) -> SettingCommands {
    const SEQUENCE: &[(&str, bool)] = &[("GIT_SEQUENCE_EDITOR", true), ("sequence.editor", false)];
    const MESSAGE: &[(&str, bool)] = &[
        ("GIT_EDITOR", true),
        ("core.editor", false),
        ("VISUAL", true),
        ("EDITOR", true),
    ];
    let first: &[(&str, bool)] = if sequence { SEQUENCE } else { &[] };
    let mut found = SettingCommands::default();
    for (name, environment) in first.iter().chain(MESSAGE) {
        let (commands, certain) = if *environment {
            match environment_setting(s, name) {
                Some(commands) => (commands, true),
                None => continue,
            }
        } else {
            config_setting(s, name)
        };
        found.extend(commands);
        if certain {
            break;
        }
    }
    found
}

/// The ssh command Git may start for a transfer: `GIT_SSH_COMMAND` or
/// `core.sshCommand` through the shell, or else the `GIT_SSH` program
/// itself, with the host and the remote Git command as arguments.
fn ssh_launches(s: &SubCtx, launches: &mut Vec<(Vec<Word>, Output)>, unreadable: &mut Vec<&str>) {
    let args = vec![unknown_word(), unknown_word()];
    let (mut found, certain) = match environment_setting(s, "GIT_SSH_COMMAND") {
        Some(set) => (set, true),
        None => config_setting(s, "core.sshCommand"),
    };
    for command in found.commands.iter().filter(|command| !command.is_empty()) {
        launches.push((
            git_run_command_argv(command, args.clone()),
            Output::ReadByGit,
        ));
    }
    if !certain && let Some(program) = environment_setting(s, "GIT_SSH") {
        // GIT_SSH names a program, which Git starts without the shell.
        for path in program.commands.iter().filter(|path| !path.is_empty()) {
            let mut argv = vec![Word::literal(path)];
            argv.extend(args.iter().cloned());
            launches.push((argv, Output::ReadByGit));
        }
        found.unreadable |= program.unreadable;
    }
    if found.unreadable {
        unreadable.push("core.sshCommand");
    }
}

/// Every credential helper the invocation's configuration may name, under
/// `credential.helper` or a URL's `credential.<url>.helper`, in order.
fn credential_helpers(s: &SubCtx) -> SettingCommands {
    let mut found = SettingCommands::default();
    for entry in &s.globals.configs {
        if entry.unobserved || entry.key.is_empty() {
            found.unreadable = true;
            continue;
        }
        let Some((section, rest)) = entry.key.split_once('.') else {
            continue;
        };
        let variable = rest.rsplit_once('.').map_or(rest, |(_, variable)| variable);
        if !section.eq_ignore_ascii_case("credential") || !variable.eq_ignore_ascii_case("helper") {
            continue;
        }
        match &entry.value {
            Some(helper) => found.commands.push(helper.clone()),
            None => found.unreadable = true,
        }
    }
    found
}

/// The command Git runs to ask `helper` for a credential
/// (credential.c `credential_do`): a `!` helper is shell code, an absolute
/// path is that program, and any other name is `git credential-<name>`.
fn credential_helper_command(helper: &str) -> String {
    if let Some(code) = helper.strip_prefix('!') {
        format!("{code} get")
    } else if crate::paths::is_absolute(helper) {
        format!("{helper} get")
    } else {
        format!("git credential-{helper} get")
    }
}

/// How a transfer reaches its remote.
pub(super) enum Transport {
    Ssh,
    Http,
    /// A local path, `git://`, `file://` or a remote helper's address.
    Other,
    /// A configured remote, or an address the model cannot read.
    Unknown,
}

/// The transport of the remote `sub` transfers with, `None` for a
/// subcommand that makes no transfer. `git remote update`, `prune`, `show`
/// and `set-head --auto` and `git submodule update` and `add` reach remotes
/// configuration names; `archive --remote` names its own.
fn transfer_transport(sub: &str, s: &SubCtx) -> Option<Transport> {
    let action = s.rest.first().and_then(Word::as_literal);
    let remote = match sub {
        "fetch" | "pull" | "clone" | "ls-remote" => {
            s.operands(false).first().map(|(_, word)| *word)
        }
        "push" => {
            let scan = PushArgs::scan(s);
            scan.remote.filter(|_| scan.complete).map(|(_, word)| word)
        }
        // A configured remote's transport is unknown.
        "remote" => {
            let reaches_remote = match action {
                Some("update" | "prune") => true,
                Some("show") => !option_words(s).any(|word| word == "-n"),
                Some("set-head") => option_words(s).any(|word| matches!(word, "-a" | "--auto")),
                Some("add") => option_words(s).any(|word| matches!(word, "-f" | "--fetch")),
                _ => false,
            };
            return reaches_remote.then_some(Transport::Unknown);
        }
        "submodule" => {
            return matches!(action, Some("update" | "add")).then_some(Transport::Unknown);
        }
        "archive" => {
            let mut words = s.rest.iter();
            let mut remote = None;
            while let Some(word) = words.next() {
                match word.as_literal() {
                    Some("--") => break,
                    Some("--remote") => remote = Some(words.next()),
                    Some(text) if text.starts_with("--remote=") => {
                        return Some(url_transport(&text["--remote=".len()..]));
                    }
                    Some(_) => {}
                    None if word.literal_prefix().starts_with("--remote=") => {
                        remote = Some(None);
                    }
                    None => {}
                }
            }
            remote?
        }
        _ => return None,
    };
    let Some(url) = remote.and_then(Word::as_literal) else {
        return Some(Transport::Unknown);
    };
    Some(url_transport(url))
}

/// The transport of a remote operand, the way Git's transport and connect
/// code tell them apart: a `<scheme>://` URL by its scheme, a
/// `<helper>::<address>` by its helper, an scp-like `[user@]host:path`
/// whose colon comes before any slash is ssh, a path is local, and a bare
/// name may be a configured remote.
pub(super) fn url_transport(url: &str) -> Transport {
    if let Some((scheme, _)) = url.split_once("://")
        && !scheme.contains(['/', ':'])
    {
        return match scheme.to_ascii_lowercase().as_str() {
            "ssh" | "git+ssh" | "ssh+git" => Transport::Ssh,
            "http" | "https" | "ftp" | "ftps" => Transport::Http,
            _ => Transport::Other,
        };
    }
    if let Some((helper, _)) = url.split_once("::")
        && !helper.contains('/')
    {
        return Transport::Other;
    }
    match (url.find(':'), url.find('/')) {
        (Some(colon), slash) if slash.is_none_or(|slash| colon < slash) => Transport::Ssh,
        (_, Some(_)) => Transport::Other,
        _ if url.starts_with('.') => Transport::Other,
        _ => Transport::Unknown,
    }
}
