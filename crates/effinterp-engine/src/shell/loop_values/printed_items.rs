//! Loops over printed paths: a `while read` loop fed by a producer's
//! output, through a pipe or `< <(...)`, or a `for` list that is one unquoted
//! `$(...)`, binds each path the producer prints in turn. The producer
//! prints them only when it knows its reader (`PrintedPathConsumer::LoopItems`),
//! and the body is walked once under an unknown binding, so a body that
//! deletes or empties its item names nothing. Where the producer prints a
//! selection, as `find DIR -type f` prints `DIR`'s files, to the loop
//! (`producer_prints_to_loop`), each such operation a body command makes
//! on every item (`EveryIterationCommands`) is stated once more over that
//! selection
//! (`state_printed_item_deletes`), as `xargs rm` given the same names takes
//! it. A `while read` loop's producer runs as a deferred process, walked
//! after the loop (`Shell::finish_deferred`), so the loop leaves its
//! `PrintedItemLoop` under the channel that process writes
//! (`ShellEnv::channel_item_loops`). Its verdicts are the
//! `loop-values.printed-*` corpus rows.

use std::ops::Range;
use std::rc::Rc;

use effinterp_proto::{AttrValue, Effect, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::{PrintedPathConsumer, PrintedPaths};
use crate::nest::{Budget, RegionEntryFilesystem};
use crate::word::{Word, WordPart};

use super::super::eval::redirection::descriptor_read_producer;
use super::super::lex::{self, Seg, Tok};
use super::super::literal_word_text;
use super::super::parse::ShellItem;
use super::super::shell_env::ShellEnv;
use super::EveryIterationCommands;
use crate::flow::Descriptor;

/// A loop that binds each path its producer prints to `variable`, and the
/// effects its body's walk recorded.
#[derive(Clone)]
pub(in crate::shell) struct PrintedItemLoop {
    variable: String,
    /// `read -d ''`: items end at a NUL.
    nul: bool,
    /// `read -r`: each line is one item. An unquoted capture's fields, and
    /// lines `read` takes backslashes out of, are cut as xargs cuts its
    /// input.
    lines: bool,
    /// `true` for a `while read` loop; `false` for a `for` list over a capture.
    from_read: bool,
    /// The directory the loop runs in, which a relative printed path names
    /// an entry of.
    cwd: Option<ResourceExpr>,
    /// The filesystem as the loop found it, before the writes its probe
    /// noted: its producer prints the paths before or while the body runs,
    /// and an operand the body's walk could not resolve would otherwise
    /// leave every listing the producer reads unknown.
    entry: Option<Rc<RegionEntryFilesystem>>,
    /// The host mutations recorded before the body's walk, for a producer
    /// walked after the body although it runs beside it.
    writes_before_body: Option<usize>,
    /// The pipeline stage the loop runs as, whose writes its probe noted as
    /// racing the producer's reads.
    stage: Option<(usize, usize)>,
    /// The body commands that run on every item, whose deletes of the item
    /// are stated over the selection.
    commands: EveryIterationCommands,
    effects: Range<usize>,
}

impl PrintedItemLoop {
    /// A `for` list over one unquoted capture of `source`, bound to
    /// `variable`, when the capture holds only what its producer prints and
    /// some command of `body` runs on every item.
    pub(in crate::shell) fn captured_list(
        variable: &str,
        source: &str,
        body: &[ShellItem],
        builder: &PlanBuilder,
        env: &ShellEnv,
    ) -> Option<Self> {
        let commands = EveryIterationCommands::of(builder, body);
        (producer_prints_to_loop(source) && !commands.is_empty()).then(|| Self {
            variable: variable.to_owned(),
            nul: false,
            lines: false,
            from_read: false,
            cwd: env.cwd_resource.clone(),
            entry: None,
            writes_before_body: None,
            stage: None,
            commands,
            effects: 0..0,
        })
    }

    /// The `while read` loop of `items`, its condition then its body, when
    /// the condition reads one variable from a channel a deferred process
    /// writes and some command of the body runs on every item: that channel
    /// with the loop. `read` must be the builtin, take only `-r` and
    /// `-d ''`, and change no variable but `IFS` for itself.
    pub(in crate::shell) fn channel_read(
        items: &[ShellItem],
        builder: &PlanBuilder,
        env: &ShellEnv,
    ) -> Option<(u32, Self)> {
        let (ShellItem::Pipeline { cmds, .. }, body) = items.split_first()? else {
            return None;
        };
        let commands = EveryIterationCommands::of(builder, body);
        if commands.is_empty() {
            return None;
        }
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        if !cmd.redirs.is_empty()
            || cmd.assignments.iter().any(|assign| assign.name != "IFS")
            || env.may_redefine("read")
        {
            return None;
        }
        let words = cmd
            .words
            .iter()
            .map(literal_word_text)
            .collect::<Option<Vec<_>>>()?;
        let (mut raw, mut nul, mut variable) = (false, false, None);
        let mut rest = words.get(1..)?.iter();
        while let Some(word) = rest.next() {
            match word.as_str() {
                "-r" => raw = true,
                "-d" | "-rd" => {
                    raw |= word == "-rd";
                    if !rest.next()?.is_empty() {
                        return None;
                    }
                    nul = true;
                }
                name if variable.is_none()
                    && name.starts_with(lex::is_name_start)
                    && name.chars().all(lex::is_name_char) =>
                {
                    variable = Some(name.to_owned());
                }
                _ => return None,
            }
        }
        let channel =
            descriptor_read_producer(env.redirections.iter(), Descriptor::Number(0))?.stage;
        Some((
            channel,
            Self {
                variable: variable?,
                nul,
                lines: raw,
                from_read: true,
                cwd: env.cwd_resource.clone(),
                entry: None,
                writes_before_body: None,
                stage: None,
                commands,
                effects: 0..0,
            },
        ))
    }

    /// The reader the producer prints paths to.
    pub(in crate::shell) fn consumer(&self) -> PrintedPathConsumer {
        PrintedPathConsumer::LoopItems {
            nul: self.nul,
            lines: self.lines,
            from_read: self.from_read,
        }
    }

    /// The loop with the filesystem it found on entry.
    pub(in crate::shell) fn with_entry(mut self, entry: RegionEntryFilesystem) -> Self {
        self.entry = Some(Rc::new(entry));
        self
    }

    /// The loop with the effects its body's walk recorded, from the host
    /// mutation `writes_before_body` on, run as pipeline `stage`.
    pub(in crate::shell) fn with_body(
        mut self,
        effects: Range<usize>,
        writes_before_body: usize,
        stage: Option<(usize, usize)>,
    ) -> Self {
        self.effects = effects;
        self.writes_before_body = Some(writes_before_body);
        self.stage = stage;
        self
    }

    /// The loop with the effects its body's walk recorded.
    pub(in crate::shell) fn with_effects(mut self, effects: Range<usize>) -> Self {
        self.effects = effects;
        self
    }

    /// Walk the producer as the loop found the filesystem, with what it
    /// notes kept beside what the loop's probe noted, and, where the body
    /// was walked first, with the body's host mutations set aside and its
    /// pipeline stage's racing writes lifted: the producer runs beside the
    /// body, which deletes only what it printed. What the producer records
    /// lands before the body's mutations, an order neither runs in.
    pub(in crate::shell) fn walk_producer<T>(
        &self,
        builder: &mut PlanBuilder,
        budget: &Budget,
        walk: impl FnOnce(&mut PlanBuilder) -> T,
    ) -> T {
        let at_entry = |builder: &mut PlanBuilder| match &self.entry {
            Some(entry) => budget.walk_from_region_entry(entry, || walk(builder)),
            None => walk(builder),
        };
        let before_body = |builder: &mut PlanBuilder| match self.writes_before_body {
            Some(mark) => builder.with_source_writes_before(mark, at_entry),
            None => at_entry(builder),
        };
        match self.stage {
            Some(stage) => builder.with_item_loop_writes_lifted(stage, before_body),
            None => before_body(builder),
        }
    }
}

/// A loop whose body deletes, truncates or overwrites the item it bound,
/// one path at a time, does so to every path the producer printed: `find
/// DIR -type f | while read -r f; do rm -f "$f"; done` empties `DIR` as
/// `find DIR -type f -print0 | xargs -0 rm -f` does. Each such operation
/// among the loop's effects whose operand names the item and which the
/// walk could not resolve is stated once more over the printed selection,
/// with the options of the operation it stands for. The operand names the
/// item when it is the loop variable alone, or, for names printed under a
/// directory (`ls DIR`), that directory joined to it (`DIR/"$f"`), or the
/// variable alone in that directory. The walk's own effects stay. Names a
/// producer prints only where it runs state nothing.
pub(in crate::shell) fn state_printed_item_deletes(
    builder: &mut PlanBuilder,
    printed: &PrintedPaths,
    item_loop: &PrintedItemLoop,
) {
    if printed.condition.is_some() || printed.paths.is_empty() {
        return;
    }
    // The printed names, as the operand of each form names them.
    let names_in = |directory: Option<&str>| {
        let mut alternatives = printed
            .paths
            .iter()
            .map(|name| {
                // A printed glob joined under its directory stays one glob,
                // as xargs joins `DIR/{}`.
                let path = match (directory, name.parts.as_slice()) {
                    (Some(directory), [WordPart::Glob(glob)]) => {
                        Word::new(vec![WordPart::Glob(format!(
                            "{}/{glob}",
                            crate::paths::escape_fs_glob_path(directory.trim_end_matches('/'))
                        ))])
                    }
                    (Some(directory), _) => {
                        crate::paths::joined_path_word(&Word::literal(directory), name)
                    }
                    (None, _) => name.clone(),
                };
                crate::paths::resolve_fs_word_with_cwd(&path, item_loop.cwd.clone())
            })
            .collect::<Vec<_>>();
        if alternatives.len() == 1 {
            alternatives.pop().expect("one printed path")
        } else {
            ResourceExpr::Union { alternatives }
        }
    };
    let unresolved = crate::value::unresolved_resource("filesystem");
    let alone = match printed.under.as_deref() {
        None => Some(names_in(None)),
        Some(under) => matches!(&item_loop.cwd, Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) if path.trim_end_matches('/') == under.trim_end_matches('/'))
        .then(|| names_in(Some(under))),
    };
    let joined = printed.under.as_deref().map(|under| names_in(Some(under)));
    let mut stated: Vec<Effect> = Vec::new();
    for (offset, effect) in builder
        .effects_since(item_loop.effects.start)
        .get(..item_loop.effects.len())
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        if !item_loop
            .commands
            .ran(builder, item_loop.effects.start + offset)
        {
            continue;
        }
        let empties = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
        if !(effect.operation.as_str() == "filesystem.delete"
            || effect.operation.as_str() == "filesystem.write"
                && (empties("truncate") || empties("overwrite")))
        {
            continue;
        }
        let Some(spelling) = builder.effect_argument_spelling(effect) else {
            continue;
        };
        let selection = match &effect.resource {
            resource if *resource == unresolved => alone
                .as_ref()
                .filter(|_| names_variable(spelling, &item_loop.variable, false)),
            // `DIR/"$f"`, whose directory is the one the names were printed
            // under.
            ResourceExpr::Join { parts } => joined.as_ref().filter(|_| {
                matches!(parts.as_slice(), [ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                }, item] if *item == unresolved
                    && printed.under.as_deref().is_some_and(|under| {
                        path.trim_end_matches('/') == under.trim_end_matches('/')
                    }))
                    && names_variable(spelling, &item_loop.variable, true)
            }),
            _ => None,
        };
        if let Some(selection) = selection
            && !stated.iter().any(|known| {
                known.operation == effect.operation
                    && known.attributes == effect.attributes
                    && known.resource == *selection
            })
        {
            stated.push(Effect {
                id: Default::default(),
                resource: selection.clone(),
                ..effect.clone()
            });
        }
    }
    for effect in stated {
        builder.effect(effect);
    }
}

/// Whether `source`, a loop's producer, is one simple command whose
/// stdout no redirection takes away from the loop, so the paths it prints
/// are the loop's items: `ls DIR >/dev/null` prints none to it.
pub(in crate::shell) fn producer_prints_to_loop(source: &str) -> bool {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let items = super::super::parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [ShellItem::Pipeline { cmds, .. }] = items.as_slice() else {
        return false;
    };
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    cmd.redirs.iter().all(|redir| {
        // An unnumbered `>&N` duplicates stdout, as `>` and `>>` redirect it.
        let default_fd = match redir.kind {
            lex::RedirKind::Out | lex::RedirKind::Append | lex::RedirKind::Dup => 1,
            _ => 0,
        };
        redir.named_fd.is_none() && !redir.both && redir.fd.unwrap_or(default_fd) != 1
    })
}

/// Whether an operand's shell spelling ends in `variable`'s value (`$f`,
/// `"$f"`, `"${f}"`) and, unless `prefixed` (`~/Documents/"$f"`), holds
/// nothing else.
fn names_variable(spelling: &str, variable: &str, prefixed: bool) -> bool {
    let lexed = lex::lex(spelling);
    let [Tok::Word(word)] = lexed.toks.as_slice() else {
        return false;
    };
    let Some((Seg::Env { name, .. }, prefix)) = word.segs.split_last() else {
        return false;
    };
    lexed.error.is_none() && name == variable && (prefixed || prefix.is_empty())
}
