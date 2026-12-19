//! The complete human and machine CLI grammar.

use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};

use crate::runtime::{HookRuntime, Runtime};

const ABOUT: &str = "Guard coding-agent tool calls before they execute.";

const LONG_ABOUT: &str = "nah checks tool calls that reach a loaded hook. Rules, self-protection, and the applicable failure policy can block a call. Delegation returns control to the runtime.";

const AFTER_HELP: &str =
    "Run `nah <command> --help` for command details or `nah docs start` for setup.";

#[derive(Debug, Parser)]
#[command(
    name = "nah",
    version = env!("NAH_VERSION"),
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = AFTER_HELP,
    arg_required_else_help = true
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

pub(crate) fn parse_from<I, T>(arguments: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let arguments = arguments.into_iter().map(Into::into).collect::<Vec<_>>();
    Cli::try_parse_from(&arguments).map_err(|error| {
        match removed_1x_command_pointer(&arguments[1..]) {
            Some(pointer) => clap::Error::raw(
                clap::error::ErrorKind::InvalidSubcommand,
                format!("{pointer}\n"),
            ),
            None => error,
        }
    })
}

/// The nah 1.x subcommands 2.0 removed or replaced, as the 1.x CLI at tag
/// `v1.8.0` spelled them, each with the pointer its usage error prints
/// instead of clap's generic one. A pointer runs nothing the 1.x command did.
const REMOVED_1X_COMMANDS: &[(&[&str], &str)] = &[
    (
        &["trust"],
        "nah 2.0 removed `nah trust`: nothing in a repository changes what nah enforces; read `nah docs configuration`",
    ),
    (
        &["untrust"],
        "nah 2.0 removed `nah untrust`: nothing in a repository changes what nah enforces; read `nah docs configuration`",
    ),
    (
        &["guard", "new"],
        "nah 2.0 removed `nah guard new`: nah runs only its built-in guards; read `nah docs configuration`",
    ),
    (
        &["guard", "enable"],
        "nah 2.0 replaced `nah guard enable` with `nah rule on <guard/rule>` and `nah guard on <guard>`; run `nah guards` for names",
    ),
    (
        &["guard", "disable"],
        "nah 2.0 replaced `nah guard disable` with `nah rule off <guard/rule>` and `nah guard off <guard>`; run `nah guards` for names",
    ),
    (
        &["guard", "reset"],
        "nah 2.0 replaced `nah guard reset` with `nah guards reset`, which returns every rule to its default",
    ),
];

/// The removed 1.x command pointer for arguments (after the program name)
/// that start with a removed 1.x subcommand.
fn removed_1x_command_pointer(arguments: &[std::ffi::OsString]) -> Option<&'static str> {
    REMOVED_1X_COMMANDS
        .iter()
        .find(|(spelling, _)| {
            spelling.len() <= arguments.len()
                && spelling
                    .iter()
                    .zip(arguments)
                    .all(|(word, argument)| *argument == **word)
        })
        .map(|(_, pointer)| *pointer)
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Configure guards and runtime integrations, and browse recent decisions
    /// interactively.
    ///
    /// Requires an interactive terminal. Guard changes are staged until
    /// applied; runtime changes require explicit confirmation. On a managed
    /// install it shows the operator's `sudo` command for each guard change
    /// instead of making it.
    /// Tab cycles Guards, Runtimes, and Log. Each footer shows its
    /// available actions.
    Tui,

    /// Decide one machine-provided tool call from JSON on stdin.
    ///
    /// This is the standalone machine-facing entry point.
    /// It waits for one versioned JSON object and EOF on stdin, then writes one
    /// `nah/decide/v1` decision JSON object to stdout, which
    /// `nah docs cli` describes.
    ///
    /// Input example:
    /// `{"v":1,"tool":"Bash","input":{"command":"git status"},"cwd":"/repo"}`
    ///
    /// `cwd` must be an absolute path. Exit 1 means block, 2 means delegate,
    /// 3 means no valid decision body could be produced, and 4 means the CLI
    /// invocation itself was invalid. A failed evaluation delegates, except
    /// the blocks `nah docs configuration` lists. Humans should use
    /// `nah test <command>` instead.
    Decide(DecideArgs),

    /// Pause nah self-protection, all non-permanent enforcement, or named guards and rules
    /// globally for ten minutes.
    ///
    /// By default, only self-protection pauses; guards continue normally.
    /// `nah nap all` pauses guards too, while `nah nap` and `nah wake` remain
    /// protected. `nah nap <guard | guard/rule>...` pauses only
    /// those, as `nah guards` lists them. A new nap replaces the active one
    /// and restarts its timer. Starting a nap requires an interactive operator
    /// terminal. On a managed install it requires root running the managed
    /// program instead (`sudo <managed program> nap`), from the operator
    /// account, and pauses only the agent accounts it names.
    Nap(NapArgs),

    /// Show whether nah is awake for the hooks of this account.
    ///
    /// Read-only, so an agent may run it. Prints the paused scope and the
    /// time left, or `nah is awake`. Nap state that does not verify reads as
    /// awake, as the hooks read it, and is named. `--json` prints one
    /// `nah/status/v1` object with nah's version and the machine mode too
    /// (`nah docs cli`). Exit 2 means the status is unavailable: the account
    /// home cannot be resolved, or the managed install is broken.
    Status(StatusArgs),

    /// End the current global nap immediately.
    ///
    /// On a managed install, an agent account ends the nap for its own hooks;
    /// root (`sudo <managed program> wake`) ends it for every agent account.
    Wake,

    /// Dry-run a shell command, agent tool call, or code through the decision pipeline.
    ///
    /// Takes exactly one input: a shell command; `--tool` with a tool call as
    /// the `--runtime` agent sends it; or `--source` with code, sent as the
    /// runtime whose hook analyzes that language would send it. Shell text
    /// becomes a canonical Bash call. `--tool` uses runtime normalization.
    /// The live dry run uses shared analysis and runtime self-protection without
    /// the installed hook's failure-policy conversion. For code tools that the
    /// hook identifies outside the tool input (OpenClaw code mode): `--tool`
    /// rejects them as a usage error; dry-run their code with `--source`.
    /// Unless `--platform` selects a stand-in host, session memory decides
    /// the call as the first call of a session; a `session:` line names its
    /// rule when it blocks. The user's session ledgers are neither read nor
    /// written. Writes no audit record. The human view shows verdict,
    /// coverage, guard attributions, evaluation failures, and the effects,
    /// boundaries, and coverage the engine found. `--json` also exposes the
    /// engine plan.
    ///
    /// `--session FILE` instead replays a recorded session (`nah/session/v2`):
    /// each tool call is decided from the state the file supplies before it,
    /// with session memory applied, and each tool result settles its call as
    /// the post-call hook would. It runs nothing, uses supplied observations
    /// for decisions, and keeps its session ledger in a scratch folder it
    /// removes. It prints the facts export (`nah/session-facts/v2`) as JSON:
    /// for every call, the decision, matched rules, engine plan, effect
    /// annotations, session memory's facts and ledger entries, and each
    /// question the supplied state could not answer; where the session first
    /// saw each host, URL, bucket, package and path the call uses (a user
    /// prompt, a tool output, an earlier call, a file a call wrote, or this
    /// call), or that it is unobserved; and the lines each write changes.
    /// A link inside a folder the call archives, copies or uploads that
    /// leads out of it is named as a `link` and its target as a
    /// `link_target`, each with `links`: one entry per folder and follow
    /// mode a read of the call meets it with.
    ///
    /// A bucket or host named from a destination whose rest is computed,
    /// such as `gs://bucket/runs/$(date +%s)/` or `host:dir/$(date +%s)`,
    /// has `rest_unresolved`; a computed bucket or host is not named. `asks`
    /// lists each delete `rm` asks about first, as its argv stands after
    /// aliases and functions: `each` for a last `-i`, `once` for a last
    /// `-I` over more than three operands, with the option that decides it.
    /// Whether anything answers is not stated, nor is a case GNU and BSD
    /// `rm` may differ on, such as a long option. An entry with `alias`
    /// comes from an `rm` alias in a supplied home profile of the shell and
    /// holds only if the shell loads that file. Each call's `rested_on`
    /// lists, by position in its `unobserved`, the questions its verdict
    /// rested on; `complete` says
    /// whether that is all of them, and `open` whether the verdict was open
    /// to change had they been answered (`true`, `false`, or `"unknown"`).
    Test(TestArgs),

    /// List every rule, on or off, by guard; or apply a preset or reset.
    ///
    /// Each rule is on or off and has a default; a guard only groups rules.
    /// Intent presets (`nah guards preset`) turn on additive bundles of
    /// off-by-default rules and never turn a rule off. Rules block definite
    /// violations. Run `nah docs guards` for built-in behavior and examples,
    /// plus the live guard catalog. On a managed install the switches are
    /// machine-wide.
    #[command(args_conflicts_with_subcommands = true)]
    Guards {
        /// Emit every rule as one `nah/guards/v1` JSON object
        /// (`nah docs cli`).
        #[arg(long)]
        json: bool,

        #[command(subcommand)]
        action: Option<GuardsAction>,
    },

    /// Turn every rule of one guard on or off.
    ///
    /// Turning rules off requires an interactive operator terminal. On a
    /// managed install every change requires root running the managed
    /// program.
    Guard {
        #[command(subcommand)]
        action: GuardAction,
    },

    /// Turn one rule on or off, or set your own advice for its block message.
    ///
    /// Turning a rule off or changing its advice requires an interactive
    /// operator terminal. On a managed install every change requires root
    /// running the managed program.
    Rule {
        #[command(subcommand)]
        action: RuleAction,
    },

    /// Install, inspect, or remove one coding-agent runtime integration.
    ///
    /// Supported runtimes have distinct loading, trust, restart, and coverage
    /// limitations. Read `nah docs runtimes` and the matching `runtime-*`
    /// topic before relying on a hook.
    Hook(HookArgs),

    /// Explain one stored redacted decision.
    ///
    /// Decision IDs appear in blocked hook feedback and `nah log`.
    Why(IdArgs),

    /// List recent redacted decisions.
    ///
    /// Human output summarizes evaluation failures across the retained log.
    /// `--json` remains pure audit JSON Lines. Pass an ID to `nah why <id>`
    /// for the full redacted explanation.
    Log(LogArgs),

    /// Read built-in documentation.
    ///
    /// With no topic, lists bounded documentation available without network
    /// access or configuration. Start with `start`.
    Docs(DocsArgs),

    /// Print one agent session's ledger, or the latest ledger without an ID.
    Session(SessionArgs),

    /// Show tamper evidence, or turn it on or off.
    ///
    /// Off by default. On a user install, each decision is also written to
    /// the system log (journald on Linux, the unified log on macOS), which
    /// only root can erase. On a managed install, each agent account also
    /// gets an append-only copy of its decision log and an append-only
    /// session memory, which a daily root job rotates. Read
    /// `nah docs configuration` for what it protects and what it costs.
    TamperEvidence(TamperEvidenceArgs),
}

#[derive(Debug, Args)]
pub(crate) struct TamperEvidenceArgs {
    #[command(subcommand)]
    pub(crate) action: Option<TamperEvidenceAction>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum TamperEvidenceAction {
    /// Turn tamper evidence on.
    ///
    /// On a managed install it requires root running the managed program,
    /// and sets up the append-only records and their rotation job.
    On,
    /// Turn tamper evidence off.
    ///
    /// Requires an interactive operator terminal, or on a managed install
    /// root running the managed program, which also removes the rotation
    /// job and clears the append-only flags; the records stay.
    Off,
    /// Rotate a managed install's append-only records: the daily root job.
    #[command(hide = true)]
    Rotate,
}

#[derive(Debug, Args)]
pub(crate) struct SessionArgs {
    /// Session ID, as the runtime reports it.
    pub(crate) session_id: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Args)]
pub(crate) struct DecideArgs {}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("test_input").required(true).args(["command", "tool", "source", "session"])))]
pub(crate) struct TestArgs {
    /// Emit the `nah/test/v3` decision, session rule, failures and plan as JSON.
    #[arg(long)]
    pub(crate) json: bool,

    /// Decide at factory defaults on a stand-in host, user me. Only its home,
    /// standard personal folders, and synthetic working directory with its
    /// parents are declared, as plain folders; nothing else is observed on
    /// disk. Uses no live guard or session state.
    #[arg(long, value_enum, conflicts_with = "session")]
    pub(crate) platform: Option<TestPlatform>,

    /// Shell command to inspect.
    pub(crate) command: Option<String>,

    /// Runtime whose hook receives the command or tool call. Its adapter
    /// normalizes the tool name and input. Defaults to claude, whose tool
    /// names (Bash, Read, Write, Edit, ...) are the canonical ones. `--source`
    /// takes the runtime from the language: python is hermes, js and ts are
    /// openclaw.
    #[arg(long, value_enum, value_name = "RUNTIME", conflicts_with = "source")]
    pub(crate) runtime: Option<Runtime>,

    /// Agent tool name to inspect, as the runtime names it, such as Write,
    /// read_file, or apply_patch.
    #[arg(long, value_name = "NAME", requires = "tool_input")]
    pub(crate) tool: Option<String>,

    /// Tool input as a JSON object, in the shape the runtime sends.
    #[arg(long, value_name = "JSON", group = "tool_input", requires = "tool")]
    pub(crate) args_json: Option<String>,

    /// Read the tool input JSON object from a file.
    #[arg(long, value_name = "PATH", group = "tool_input", requires = "tool")]
    pub(crate) args_file: Option<PathBuf>,

    /// Language of the code to inspect.
    #[arg(long, value_enum, value_name = "LANG", requires = "code_input")]
    pub(crate) source: Option<TestSourceLanguage>,

    /// Code to inspect.
    #[arg(
        short = 'c',
        value_name = "CODE",
        group = "code_input",
        requires = "source",
        allow_hyphen_values = true
    )]
    pub(crate) code: Option<String>,

    /// Read the code to inspect from a file.
    #[arg(long, value_name = "PATH", group = "code_input", requires = "source")]
    pub(crate) file: Option<PathBuf>,

    /// Replay a recorded session file and print its facts export.
    #[arg(long, value_name = "FILE", conflicts_with = "runtime")]
    pub(crate) session: Option<PathBuf>,
}

/// The platform of a stand-in dry run.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum TestPlatform {
    Macos,
    Linux,
    Windows,
}

impl From<TestPlatform> for nah_proto::ctx::Platform {
    fn from(platform: TestPlatform) -> Self {
        match platform {
            TestPlatform::Macos => Self::Macos,
            TestPlatform::Linux => Self::Linux,
            TestPlatform::Windows => Self::Windows,
        }
    }
}

/// A code language the hooks analyze.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum TestSourceLanguage {
    Python,
    Js,
    Ts,
}

#[derive(Debug, Args)]
pub(crate) struct NapArgs {
    /// `all` for all non-permanent enforcement, or the guards and rules to
    /// pause only those.
    #[arg(value_name = "all | GUARD | GUARD/RULE")]
    pub(crate) guards: Vec<String>,

    /// On a managed install, an agent account to pause, as its managed install
    /// names it. Repeatable; without it, the nap pauses every agent account
    /// the managed install names.
    #[arg(long = "user", value_name = "NAME")]
    pub(crate) users: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum GuardsAction {
    /// List intent presets, or turn on one preset's rules (additive).
    ///
    /// Without a name, prints each preset with its rules, reasons, and live
    /// switches. With a preset name shown by `nah guards preset`, turns its
    /// rules on and prints every switch; applying a preset never turns a rule
    /// off, and presets combine. On a managed install applying a preset
    /// requires root running the managed program.
    Preset(GuardPresetArgs),
    /// Turn every rule on, including those off by default: the strict
    /// preset.
    ///
    /// The rules off by default interrupt routine work whose danger depends
    /// on context nah cannot see. `self` has no permanent switch. On a
    /// managed install it requires root running the managed program.
    Strict,
    /// Return every rule to its default.
    ///
    /// A reset that turns a rule off requires an interactive operator
    /// terminal. On a managed install every reset requires root running the
    /// managed program instead.
    Reset,
}

#[derive(Debug, Args)]
pub(crate) struct GuardPresetArgs {
    /// Intent preset name shown by `nah guards preset`. Omit to list presets
    /// and their exact switches.
    #[arg(value_name = "NAME")]
    pub(crate) name: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum GuardAction {
    /// Turn every rule of one guard on, including those off by default.
    ///
    /// On a managed install it requires root running the managed program.
    On(GuardNameArgs),
    /// Turn every rule of one guard off.
    ///
    /// Requires an interactive operator terminal, or on a managed install
    /// root running the managed program. `self` has no permanent switch.
    Off(GuardNameArgs),
}

#[derive(Debug, Args)]
pub(crate) struct GuardNameArgs {
    /// Guard name shown by `nah guards`.
    pub(crate) guard: String,
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuleAction {
    /// Turn one rule on.
    ///
    /// Run `nah guards` to find names. On a managed install it requires root
    /// running the managed program.
    On(RuleNameArgs),
    /// Turn one rule off.
    ///
    /// Run `nah guards` to find names. Requires an interactive operator
    /// terminal, or on a managed install root running the managed program.
    Off(RuleNameArgs),
    /// Set, clear or list your own advice for a rule's block message.
    ///
    /// It replaces the line that tells the agent what to do next. It is text
    /// only: it never changes what blocks, and every block still says that
    /// nah blocked the call and names the rule.
    Advice {
        #[command(subcommand)]
        action: RuleAdviceAction,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuleAdviceAction {
    /// Replace the advice a block of one rule gives the agent.
    ///
    /// Requires an interactive operator terminal, or on a managed install
    /// root running the managed program.
    Set(RuleAdviceSetArgs),
    /// Return one rule to its shipped advice.
    ///
    /// Requires an interactive operator terminal, or on a managed install
    /// root running the managed program.
    Clear(RuleAdviceNameArgs),
    /// List the rules that have custom advice, with its text.
    List,
}

#[derive(Debug, Args)]
pub(crate) struct RuleAdviceNameArgs {
    /// A rule (`guard/rule`) shown by `nah guards`, or `self` for the advice
    /// the `self` rules share.
    #[arg(value_name = "GUARD/RULE | self")]
    pub(crate) name: String,
}

#[derive(Debug, Args)]
pub(crate) struct RuleAdviceSetArgs {
    #[command(flatten)]
    pub(crate) rule: RuleAdviceNameArgs,

    /// The advice as one quoted argument: a whole sentence on one line, at
    /// most 500 characters, without control characters.
    pub(crate) advice: String,
}

#[derive(Debug, Args)]
pub(crate) struct RuleNameArgs {
    /// A rule (`guard/rule`) shown by `nah guards`.
    pub(crate) name: String,
}

#[derive(Debug, Args)]
pub(crate) struct HookArgs {
    /// Coding-agent runtime. Retired names are accepted for status and cleanup.
    #[arg(value_enum)]
    pub(crate) runtime: HookRuntime,

    #[command(subcommand)]
    pub(crate) action: HookAction,
}

#[derive(Clone, Debug, Subcommand)]
pub(crate) enum HookAction {
    /// Install nah-owned configuration for a supported runtime.
    ///
    /// Runtime loading, restart, and coverage behavior varies. Read
    /// `nah docs runtimes` and the matching `runtime-*` topic, then verify
    /// against the runtime's latest documentation.
    Install(HookInstallArgs),
    /// Remove nah-owned runtime configuration.
    ///
    /// Removes only nah-owned wiring. Runtime configuration outside nah's
    /// ownership is preserved.
    /// Requires an interactive operator terminal, or on a managed install
    /// root running the managed program.
    Uninstall(HookUninstallArgs),
    /// Inspect supported runtime wiring or report runtime retirement.
    ///
    /// This checks owned bytes only; it cannot prove the runtime loaded them.
    /// On a managed install it also reports the managed wiring and the
    /// managed hook's last decision in the calling account, without root.
    /// Read `nah docs runtimes` and the matching `runtime-*` topic.
    Status,
    /// Run a supported adapter. Retired adapters return control to the runtime.
    #[command(hide = true)]
    Run(HookRunArgs),
}

#[derive(Clone, Debug, Default, Args)]
pub(crate) struct HookInstallArgs {
    /// Block every call nah could not finish evaluating; see `nah docs configuration`.
    #[arg(long, conflicts_with = "fail_open")]
    pub(crate) fail_closed: bool,

    /// Delegate calls nah could not finish evaluating, except the blocks `nah docs configuration` lists.
    /// Requires an interactive operator terminal, or on a managed install root
    /// running the managed program.
    #[arg(long, conflicts_with = "fail_closed")]
    pub(crate) fail_open: bool,

    /// Install the managed hook, root-owned, in the runtime's machine-wide
    /// managed configuration. Run as root by absolute path
    /// (`sudo /opt/nah/bin/nah ...`); Claude Code and Codex on macOS and
    /// Linux. `nah docs security` has the operator workflow.
    #[arg(long)]
    pub(crate) managed: bool,

    /// With `--managed`, an agent account the managed hook guards; repeat for
    /// several, and the account that runs sudo is not assumed. Without it,
    /// the one account whose own user-level hook root installs, acting as
    /// that account (`sudo /opt/nah/bin/nah hook <runtime> install --user
    /// NAME`).
    #[arg(long = "user", value_name = "NAME")]
    pub(crate) users: Vec<String>,

    /// Run only managed hooks: the runtime skips user, project and plugin
    /// hooks. A reinstall without `--exclusive` or `--no-exclusive` keeps
    /// what the last managed install set.
    #[arg(long, requires = "managed", conflicts_with = "no_exclusive")]
    pub(crate) exclusive: bool,

    /// Let the runtime run user, project and plugin hooks beside the managed
    /// one again, undoing an earlier `--exclusive`.
    #[arg(long, requires = "managed")]
    pub(crate) no_exclusive: bool,
}

#[derive(Clone, Debug, Default, Args)]
pub(crate) struct HookUninstallArgs {
    /// Remove the managed hook from the runtime's managed configuration. Run
    /// as root. The managed directory stays, and the machine stays managed,
    /// until the operator deletes it.
    #[arg(long)]
    pub(crate) managed: bool,

    /// The account whose own user-level hook root removes, acting as that
    /// account (`sudo /opt/nah/bin/nah hook <runtime> uninstall --user
    /// NAME`).
    #[arg(long = "user", value_name = "NAME", conflicts_with = "managed")]
    pub(crate) user: Option<String>,
}

#[derive(Clone, Debug, Default, Args)]
pub(crate) struct HookRunArgs {
    /// Block when required safety evaluation cannot finish.
    #[arg(long)]
    pub(crate) fail_closed: bool,

    /// Marks Antigravity's post-call hook because older versions omit the event name.
    #[arg(long, hide = true)]
    pub(crate) settle: bool,

    /// Marks a call that came through managed wiring; the managed installers
    /// write it into Claude Code's and Codex's vendor files.
    #[arg(long, hide = true)]
    pub(crate) managed: bool,
}

#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    /// Emit one `nah/status/v1` JSON object.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct IdArgs {
    /// Decision identifier.
    pub(crate) id: String,
}

#[derive(Debug, Args)]
pub(crate) struct LogArgs {
    /// Maximum number of matching decisions to print.
    #[arg(short = 'n', default_value_t = 20)]
    pub(crate) count: usize,

    /// Show only blocked decisions.
    #[arg(long)]
    pub(crate) blocked: bool,

    /// Emit one redacted `nah/audit/v1` JSON object per line.
    #[arg(long)]
    pub(crate) json: bool,

    // Show only decisions whose engine analysis had
    // partial coverage or a refusal.
    #[arg(long, hide = true, conflicts_with = "blocked")]
    pub(crate) effinterp_gap: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DocsArgs {
    /// Exact documentation topic name.
    pub(crate) topic: Option<String>,

    /// Built-in guard or rule (`guard/rule`) whose full description to print,
    /// after the `guards` topic.
    pub(crate) guard: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn long_help_stays_bounded_and_complete() {
        let mut command = Cli::command();
        let mut help = Vec::new();
        command.write_long_help(&mut help).unwrap();
        let help = String::from_utf8(help).unwrap();
        assert!(help.split_whitespace().count() <= 500, "{help}");
        for name in [
            "tui", "decide", "nap", "wake", "test", "guards", "guard", "rule", "hook", "why",
            "log", "docs",
        ] {
            assert!(help.contains(name), "missing {name} from help");
        }
        assert!(help.contains("nah docs start"));
        assert!(
            command
                .find_subcommand("nap")
                .unwrap()
                .get_about()
                .is_some()
        );
    }

    #[test]
    fn every_supported_command_shape_parses() {
        for arguments in [
            vec!["nah", "tui"],
            vec!["nah", "decide"],
            vec!["nah", "nap"],
            vec!["nah", "nap", "all"],
            vec!["nah", "nap", "work", "machine/system-halt"],
            vec!["nah", "wake"],
            vec!["nah", "status"],
            vec!["nah", "status", "--json"],
            vec!["nah", "guards", "--json"],
            vec!["nah", "test", "--json", "git status"],
            vec!["nah", "test", "--tool", "Write", "--args-json", "{}"],
            vec!["nah", "test", "--tool", "Write", "--args-file", "call.json"],
            vec!["nah", "test", "--source", "python", "-c", "print(1)"],
            vec!["nah", "test", "--source", "ts", "--file", "run.ts"],
            vec!["nah", "guards"],
            vec!["nah", "guards", "preset"],
            vec!["nah", "guards", "preset", "work"],
            vec!["nah", "guards", "strict"],
            vec!["nah", "guards", "reset"],
            vec!["nah", "guard", "on", "work"],
            vec!["nah", "guard", "off", "machine"],
            vec!["nah", "rule", "on", "machine/system-files-modify"],
            vec!["nah", "rule", "off", "machine/outside-workspace-delete"],
            vec!["nah", "hook", "antigravity", "install"],
            vec!["nah", "hook", "claude", "install", "--fail-closed"],
            vec!["nah", "hook", "claude", "install", "--fail-open"],
            vec!["nah", "hook", "openclaw", "install"],
            vec!["nah", "hook", "pi", "status"],
            vec!["nah", "hook", "kiro", "uninstall"],
            vec!["nah", "hook", "codex", "run"],
            vec!["nah", "hook", "codex", "run", "--fail-closed"],
            vec!["nah", "why", "decision-1"],
            vec!["nah", "log", "--blocked", "--json", "-n", "5"],
            vec!["nah", "docs", "guards"],
            vec!["nah", "docs", "guards", "machine/outside-workspace-delete"],
        ] {
            assert!(parse_from(arguments.clone()).is_ok(), "{arguments:?}");
        }
    }

    #[test]
    fn install_failure_policy_flags_are_exclusive() {
        assert!(
            parse_from([
                "nah",
                "hook",
                "claude",
                "install",
                "--fail-open",
                "--fail-closed",
            ])
            .is_err()
        );
    }

    #[test]
    fn test_takes_exactly_one_complete_input() {
        for arguments in [
            vec!["nah", "test"],
            vec!["nah", "test", "ls", "--tool", "Write", "--args-json", "{}"],
            vec!["nah", "test", "--tool", "Write"],
            vec!["nah", "test", "--args-json", "{}"],
            vec![
                "nah",
                "test",
                "--tool",
                "Write",
                "--args-json",
                "{}",
                "--args-file",
                "a",
            ],
            vec!["nah", "test", "--source", "python"],
            vec!["nah", "test", "-c", "print(1)"],
            vec!["nah", "test", "--source", "js", "-c", "1", "--file", "a.js"],
            vec!["nah", "test", "--source", "ruby", "-c", "1"],
            vec![
                "nah",
                "test",
                "--runtime",
                "claude",
                "--source",
                "python",
                "-c",
                "1",
            ],
        ] {
            assert!(parse_from(arguments.clone()).is_err(), "{arguments:?}");
        }
    }

    /// Each removed 1.x spelling fails with its own pointer, and every 2.0
    /// command a pointer names after the removed one parses today.
    #[test]
    fn every_removed_1x_command_prints_its_pointer() {
        for (spelling, pointer) in REMOVED_1X_COMMANDS {
            let arguments = ["nah"].iter().chain(*spelling).chain(&["work"]);
            let error = parse_from(arguments).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
            assert_eq!(
                error.to_string().lines().next(),
                Some(format!("error: {pointer}").as_str())
            );
            let named = pointer.split('`').skip(1).step_by(2).collect::<Vec<_>>();
            assert_eq!(named[0], format!("nah {}", spelling.join(" ")));
            assert!(named.len() > 1, "{pointer} names no 2.0 command");
            for command in &named[1..] {
                let arguments = command.split(' ').map(|word| {
                    if word.starts_with('<') {
                        "work/stash-clear"
                    } else {
                        word
                    }
                });
                assert!(parse_from(arguments).is_ok(), "{command}");
            }
        }
    }

    #[test]
    fn retired_policy_terms_are_not_cli_aliases() {
        for arguments in [
            vec!["nah", "bypasses"],
            vec!["nah", "bypass", "enable", "project-read"],
            vec!["nah", "unit", "list"],
            vec!["nah", "clearances"],
            vec!["nah", "clearance", "enable", "project-read"],
            vec!["nah", "guard", "enable", "fs-home"],
            vec!["nah", "guard", "disable", "fs-home"],
            vec!["nah", "guard", "set", "work", "strict"],
            vec!["nah", "rule", "disable", "work/stash-clear"],
        ] {
            assert!(parse_from(arguments.clone()).is_err(), "{arguments:?}");
        }
    }
}
