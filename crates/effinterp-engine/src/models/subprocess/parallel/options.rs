use super::jobs_refusal;
use crate::models::args::strip_literal_prefix;
use crate::word::Word;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arity {
    None,
    Required,
    OptionalString,
    OptionalNumber,
}

#[derive(Clone, Copy)]
enum Action {
    Continue,
    Exit,
    ExitGap(&'static str),
    ShellQuote,
    Shuffle,
    Plain,
    SkipEmpty,
    Jobs,
    Load,
    Joblog,
    Tag,
    Gap(&'static str),
    UnresolvedJob(&'static str),
}

use Action::{
    Continue, Exit, ExitGap, Gap, Joblog, Jobs, Load, Plain, ShellQuote, Shuffle, SkipEmpty, Tag,
    UnresolvedJob,
};
use Arity::{None as Switch, OptionalNumber, OptionalString, Required};

// GNU Parallel 20260422, src/parallel's options_completion_hash and the
// initial shebang handling in read_options. Aliases share an arity and
// effect. Single-letter aliases are case sensitive in Getopt::Long bundling.
#[rustfmt::skip]
const OPTIONS: &[(&str, Arity, Action)] = &[
    ("silent keep-order keeporder k no-keep-order nokeeporder nok no-k group ungroup u latest-line \
     latestline ll line-buffer line-buffered linebuffer linebuffered lb tag ctag color colour \
     color-failed colour-failed colorfailed colourfailed color-fail colour-fail colorfail \
     colourfail cf progress eta bar gnu session will-cite willcite nn nonotice no-notice \
     interactive p verbose t v show-limits showlimits exit x g ctrl-c ctrlc no-ctrl-c no-ctrlc \
     noctrlc T Y", Switch, Continue),
    ("noswap use-sockets-instead-of-threads usesocketsinsteadofthreads use-cores-instead-of-threads \
     usecoresinsteadofthreads use-cpus-instead-of-cores usecpusinsteadofcores", Switch, Continue),
    ("debug D delay ssh-delay sshdelay nice total-jobs totaljobs total halt-on-error \
     haltonerror halt memfree memsuspend retries timeout term-seq termseq max-chars maxchars s B W \
     H U", Required, Continue),
    ("help h version V dry-run dryrun dr \
     max-line-length-allowed maxlinelengthallowed number-of-cpus numberofcpus number-of-sockets \
     numberofsockets number-of-cores numberofcores number-of-threads numberofthreads", Switch, Exit),
    ("min-version minversion shell-completion shellcompletion", Required, Exit),
    ("shell-quote shellquote shell_quote", Switch, ShellQuote),
    ("shuf", Switch, Shuffle),
    ("bibtex citation", Switch, ExitGap("may write the will-cite preference after confirmation")),
    ("plain", Switch, Plain),
    ("no-run-if-empty norunifempty r", Switch, SkipEmpty),
    ("max-procs maxprocs P jobs j", Required, Jobs),
    ("load", Required, Load),
    ("joblog jl", Required, Joblog),
    ("tag-string tagstring ctag-string ctagstring", Required, Tag),
    ("embed", Switch, ExitGap("reads the Parallel and env_parallel program files to generate a script")),
    ("combineexec combine-exec combineexecutable combine-executable", Required, ExitGap("packages the job and input files into an executable")),
    ("recordenv record-env", Switch, ExitGap("writes the names of exported variables to the ignored-vars file")),
    ("results result res", Required, Gap("writes job output to files")),
    ("tmpdir tempdir", Required, Gap("relocates temporary files")),
    ("output-as-files outputasfiles files output-as-files0 outputasfiles0 files0", Switch, Gap("writes job output to temporary files")),
    ("compress", Switch, Gap("uses external programs to compress and decompress temporary output")),
    ("use-compress-program compress-program usecompressprogram compressprogram \
     use-decompress-program decompress-program usedecompressprogram decompressprogram", Required, Gap("selects a program to process temporary output")),
    ("limit", Required, Gap("runs a command to determine the job limit")),
    ("transfer cleanup", Switch, Gap("copies or removes files around remote jobs")),
    ("transfer-file transferfile transfer-files transferfiles tf return trc basefile bf rsync-opts \
     rsyncopts", Required, Gap("changes files transferred around remote jobs")),
    ("process-slot-var processslotvar", Required, Gap("names the environment variable that receives the job slot")),
    ("open-tty o tty", Switch, Gap("opens a terminal for the jobs")),
    ("semaphore fg bg wait", Switch, UnresolvedJob("changes job scheduling to semaphore mode")),
    ("semaphore-timeout semaphoretimeout st semaphore-name semaphorename id", Required, Gap("configures semaphore state")),
    ("sshlogin S sshloginfile slf ssh", Required, UnresolvedJob("changes how remote jobs and hosts are selected")),
    ("onall nonall filter-hosts filterhosts filter-host controlmaster M hgrp hostgrp hostgroup \
     hostgroups", Switch, UnresolvedJob("changes remote host selection or setup")),
    ("sql sql-master sqlmaster sql-worker sqlworker sql-and-worker sqlandworker", Required, UnresolvedJob("sends jobs or their data through a SQL server")),
    ("profile J", Required, UnresolvedJob("reads options from a profile")),
    ("env", Required, UnresolvedJob("copies variables or functions into the job environment")),
    ("work-dir workdir wd", Required, UnresolvedJob("changes the jobs' working directory")),
    ("tmux tmux-pane tmuxpane", Switch, UnresolvedJob("runs the jobs through tmux")),
    ("fast tollef", Switch, UnresolvedJob("changes the job's shell or command interpretation")),
    ("shebang hashbang shebang-wrap shebangwrap _pipe-means-argfiles", Switch, UnresolvedJob("reads commands or inputs from a script file")),
    ("resume resume-failed resumefailed retry-failed retryfailed", Switch, UnresolvedJob("uses a job log to select jobs")),
    ("pipe spreadstdin pipe-part pipepart round-robin roundrobin round cat fifo tee", Switch, UnresolvedJob("feeds blocks or files to each job")),
    ("recstart recend block-size blocksize block block-timeout blocktimeout bt shard bin group-by \
     groupby", Required, UnresolvedJob("changes how blocks of input are supplied to jobs")),
    ("regexp regex remove-rec-sep removerecsep rrs", Switch, UnresolvedJob("changes record splitting for pipe input")),
    ("arg-file argfile a arg-sep argsep arg-file-sep argfilesep delimiter d E col-sep colsep C \
     match header trim milestone ms linkinputsource xapplyinputsource", Required, UnresolvedJob("changes the jobs' input sources or their interpretation")),
    ("replace i", OptionalString, UnresolvedJob("changes the template replacement string")),
    ("eof e", OptionalString, UnresolvedJob("changes where the input ends")),
    ("max-lines maxlines l", OptionalNumber, UnresolvedJob("changes the number of input lines per job")),
    ("max-args maxargs n max-replace-args maxreplaceargs N L", Required, UnresolvedJob("changes how many inputs each job receives")),
    ("xargs m X link xapply null 0 csv skip-first-line skipfirstline", Switch, UnresolvedJob("changes how inputs are assigned to jobs")),
    ("quote q plus", Switch, UnresolvedJob("changes how the job template is interpreted")),
    ("parens rpl I extensionreplace er basenamereplace bnr dirnamereplace dnr \
     basenameextensionreplace bner seqreplace slotreplace template tmpl filter", Required, UnresolvedJob("changes replacement or evaluates expressions while preparing jobs")),
    ("unsafe _bug", Switch, Gap("changes internal evaluation")),
    ("_parset _test", Required, Gap("changes internal evaluation")),
];

fn option(name: &str) -> Option<(Arity, Action)> {
    OPTIONS.iter().find_map(|&(aliases, arity, action)| {
        aliases
            .split_ascii_whitespace()
            .any(|alias| alias == name || alias.len() > 1 && alias.eq_ignore_ascii_case(name))
            .then_some((arity, action))
    })
}

pub(super) fn known(name: &str) -> bool {
    option(name).is_some()
}

// compute_max_loadavg accepts CPU offsets, percentages and absolute loads.
// Any other spelling can name a file it re-reads while jobs run.
fn numeric_load(value: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if let Some(count) = value
        .strip_prefix(['+', '-'])
        .or_else(|| value.strip_suffix('%'))
    {
        digits(count)
    } else if let Some((whole, fraction)) = value.split_once('.') {
        digits(whole) && digits(fraction)
    } else {
        digits(value)
    }
}

#[derive(Default)]
pub(super) struct ParallelOptions {
    pub(super) unknown: Vec<(u32, String)>,
    pub(super) gaps: Vec<String>,
    pub(super) joblog: Option<(u32, Word)>,
    pub(super) exit: bool,
    pub(super) shell_quote: bool,
    pub(super) shuffle: bool,
    pub(super) plain: bool,
    pub(super) skip_empty: bool,
    pub(super) unresolved_job: bool,
}

impl ParallelOptions {
    fn gap(&mut self, name: &str, long: bool, detail: &str, unresolved_job: bool) {
        let prefix = if long { "--" } else { "-" };
        self.gaps.push(format!("parallel {prefix}{name} {detail}"));
        self.unresolved_job |= unresolved_job;
    }

    /// Getopt::Long uses require_order and bundling. A required string consumes
    /// its value even if it starts with '-' and an optional string or number
    /// leaves the next option in place.
    pub(super) fn read(&mut self, argv: &[Word]) -> Option<usize> {
        let mut index = 1;
        while let Some(word) = argv.get(index) {
            let text = word.literal_prefix();
            if text == "--" && word.as_literal().is_some() {
                return Some(index + 1);
            }
            if !text.starts_with('-') || text == "-" {
                return word.as_literal().map(|_| index);
            }
            let flag_index = index;
            let long = text.starts_with("--");
            let mut rest = &text[if long { 2 } else { 1 }..];
            while !rest.is_empty() {
                let (name, tail) = if long {
                    rest.split_once('=')
                        .map_or((rest, ""), |(name, _)| (name, &rest[name.len()..]))
                } else {
                    rest.split_at(rest.chars().next()?.len_utf8())
                };
                let Some((arity, action)) = option(name) else {
                    self.unknown.push((flag_index as u32, word.render_raw()));
                    break;
                };
                if long && arity == Switch && (!tail.is_empty() || word.as_literal().is_none()) {
                    self.unknown.push((flag_index as u32, word.render_raw()));
                    break;
                }
                let value = if arity == Switch {
                    rest = tail;
                    None
                } else {
                    let has_attached = !tail.is_empty() || !long && word.as_literal().is_none();
                    if long && !has_attached && word.as_literal().is_none() {
                        return None;
                    }
                    rest = "";
                    if has_attached {
                        let prefix = text.len() - tail.len() + usize::from(long);
                        Some((flag_index as u32, strip_literal_prefix(word, prefix)))
                    } else if arity == Required
                        || argv.get(index + 1).is_some_and(|value| match arity {
                            OptionalString => {
                                value.as_literal() == Some("-")
                                    || !value.literal_prefix().starts_with('-')
                            }
                            OptionalNumber => value
                                .as_literal()
                                .is_some_and(|value| value.parse::<f64>().is_ok()),
                            _ => false,
                        })
                    {
                        index += 1;
                        Some((index as u32, argv.get(index)?.clone()))
                    } else {
                        None
                    }
                };
                match action {
                    Continue => {}
                    Exit => self.exit = true,
                    ExitGap(detail) => {
                        self.gap(name, long, detail, false);
                        self.exit = true;
                    }
                    ShellQuote => self.shell_quote = true,
                    Shuffle => self.shuffle = true,
                    Plain => self.plain = true,
                    SkipEmpty => self.skip_empty = true,
                    Joblog => self.joblog = value,
                    Jobs => {
                        let count = value.as_ref().and_then(|(_, word)| word.as_literal());
                        if count.is_none() || jobs_refusal(count).is_some() {
                            self.gap(
                                name,
                                long,
                                "may read a file to determine the number of jobs",
                                false,
                            );
                        }
                    }
                    Load => {
                        if !value
                            .as_ref()
                            .and_then(|(_, word)| word.as_literal())
                            .is_some_and(numeric_load)
                        {
                            self.gap(
                                name,
                                long,
                                "may read a file to determine the load limit",
                                false,
                            );
                        }
                    }
                    Tag => {
                        if value.as_ref().is_some_and(|(_, word)| {
                            word.as_literal().is_none_or(|value| value.contains("{="))
                        }) {
                            self.gap(
                                name,
                                long,
                                "may evaluate expressions in the output tag",
                                false,
                            );
                        }
                    }
                    Gap(detail) => self.gap(name, long, detail, false),
                    UnresolvedJob(detail) => self.gap(name, long, detail, true),
                }
            }
            index += 1;
        }
        Some(index)
    }
}
