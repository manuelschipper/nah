//! Option-scope scanning and normalization for declarative command models.

use std::collections::BTreeSet;

use effinterp_model_schema::{AttributeDeclaration, NestedSourceFrom, ValueDeclaration};
use effinterp_proto::{
    BoundaryClass, BoundaryReason, OsDialect, PathKind, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::LongOptions;
use crate::models::cat_options;
use crate::models::common::{boundary, system_directory_program};
use crate::models::find::find_observe;
use crate::models::rm_options;
use crate::models::{GNU_INSTALL_LONG_OPTIONS, invoked_utility, registry, utility_name};
use crate::word::Word;

use super::super::invocation::ParsedInvocation;
use super::super::invocation::resource_evaluation::resource_declaration_values;
use super::super::literals::{attached_boolean_value, audited_short_boolean_value};
use super::super::validate::command_behaviors;
use super::DeclarativeCommandModel;
use super::behavior_selection::subcommand_abbreviates;

const APPLE_DIFF_LONG_OPTIONS: &[&str] = &[
    "--algorithm",
    "--text",
    "--ignore-space-change",
    "--context",
    "--ifdef",
    "--minimal",
    "--ed",
    "--forward-ed",
    "--show-function-line",
    "--speed-large-files",
    "--ignore-blank-lines",
    "--ignore-matching-lines",
    "--ignore-case",
    "--paginate",
    "--label",
    "--new-file",
    "--rcs",
    "--unidirectional-new-file",
    "--show-c-function",
    "--brief",
    "--recursive",
    "--report-identical-files",
    "--starting-file",
    "--expand-tabs",
    "--initial-tab",
    "--unified",
    "--ignore-all-space",
    "--width",
    "--exclude",
    "--exclude-from",
    "--side-by-side",
    "--ignore-file-name-case",
    "--help",
    "--horizon-lines",
    "--no-dereference",
    "--no-ignore-file-name-case",
    "--normal",
    "--strip-trailing-cr",
    "--tabsize",
    "--changed-group-format",
    "--suppress-common-lines",
    "--color",
    "--version",
];

const APPLE_CMP_LONG_OPTIONS: &[&str] = &[
    "--print-bytes",
    "--ignore-initial",
    "--verbose",
    "--bytes",
    "--silent",
    "--quiet",
];

const APPLE_UNIQ_LONG_OPTIONS: &[&str] = &[
    "--all-repeated",
    "--count",
    "--repeated",
    "--skip-fields",
    "--ignore-case",
    "--skip-chars",
    "--unique",
];

// Include every upstream spelling that can compete with a modeled name.
// Other names remain unknown and cannot affect a modeled prefix.
const GNU_OBJCOPY_LONG_OPTIONS: &[&str] = &[
    "--heap",
    "--help",
    "--image-base",
    "--impure",
    "--info",
    "--input-format",
    "--input-target",
    "--interleave",
    "--interleave-width",
    "--only-keep-debug",
    "--only-section",
    "--output-format",
    "--output-target",
    "--section-alignment",
    "--set-section-alignment",
    "--set-section-flags",
    "--set-start",
    "--srec-forceS3",
    "--srec-len",
    "--stack",
    "--strip-all",
    "--strip-debug",
    "--strip-dwo",
    "--strip-section-headers",
    "--strip-symbol",
    "--strip-symbols",
    "--strip-unneeded",
    "--strip-unneeded-symbol",
    "--strip-unneeded-symbols",
    "--subsystem",
    "--target",
    "--verbose",
    "--verilog-data-width",
    "--version",
];

const GNU_STRIP_LONG_OPTIONS: &[&str] = &[
    "--help",
    "--only-keep-debug",
    "--output-file",
    "--output-format",
    "--output-target",
    "--strip-all",
    "--strip-debug",
    "--strip-dwo",
    "--strip-section-headers",
    "--strip-symbol",
    "--strip-unneeded",
    "--verbose",
    "--version",
];

const GNU_BINUTILS_SYNONYMS: &[(&str, &str)] = &[
    ("--input-format", "--input-target"),
    ("--output-format", "--output-target"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::models::registry) struct OptionDialect {
    pub(super) platform: OsDialect,
    pub(super) short_only: bool,
    pub(super) options_first: bool,
}

impl DeclarativeCommandModel {
    pub(super) fn rm_or_cat(&self) -> bool {
        matches!(self.id, "coreutils/rm@v1" | "coreutils/cat@v1")
    }

    pub(super) fn apple_short_options(&self) -> bool {
        matches!(
            self.id,
            "coreutils/cat@v1"
                | "coreutils/chmod@v1"
                | "coreutils/chmod-chown@v1"
                | "coreutils/mv@v1"
                | "coreutils/rm@v1"
        )
    }

    pub(super) fn option_dialect(
        &self,
        builder: &PlanBuilder,
        ctx: &InvocationCtx,
    ) -> OptionDialect {
        let mut platform = ctx.utility_dialect(builder);
        if self.rm_or_cat()
            && builder.certified_executable.as_deref().is_some_and(|path| {
                path.rsplit_once('/').is_some_and(|(dir, program)| {
                    registry::homebrew_gnu_name(program).is_some()
                        || dir.ends_with("/libexec/gnubin")
                            && dir.split('/').any(|part| part == "coreutils")
                })
            })
        {
            platform = OsDialect::Linux;
        }
        let short_only = platform == OsDialect::Macos
            && self.apple_short_options()
            && system_directory_program(builder, &ctx.argv[0]);
        OptionDialect {
            platform,
            short_only,
            options_first: self.rm_or_cat()
                && (short_only
                    || platform == OsDialect::Linux
                        && ctx.environment_value("POSIXLY_CORRECT").is_some()),
        }
    }

    fn gnu_long_options(&self, argv: &[Word], dialect: OsDialect) -> bool {
        dialect != OsDialect::Macos
            && (self.id.starts_with("coreutils/")
                || self.recognizes_unlisted_help()
                    && self.id != "cryptsetup/erase@v1"
                    && utility_name(argv) != "shasum"
                || matches!(
                    utility_name(argv),
                    "id" | "nproc" | "printf" | "seq" | "strings" | "strip" | "unlink" | "which"
                ))
    }

    /// These upstream names only keep competing prefixes ambiguous. The
    /// declaration still reports them as unknown and assigns them no effects.
    fn unmodeled_gnu_options(&self) -> &'static [&'static str] {
        match self.id {
            "coreutils/cp@v1" => &[
                "--backup",
                "--copy-contents",
                "--debug",
                "--interactive",
                "--keep-directory-symlink",
                "--no-preserve",
                "--one-file-system",
                "--parents",
                "--path",
                "--preserve",
                "--reflink",
                "--remove-destination",
                "--sparse",
                "--strip-trailing-slashes",
                "--update",
                "--verbose",
            ],
            "coreutils/mv@v1" => &[
                "--context",
                "--debug",
                "--exchange",
                "--force",
                "--interactive",
                "--no-copy",
            ],
            "p18b/package-build-vcs/install@v1" => GNU_INSTALL_LONG_OPTIONS,
            "coreutils/ln@v1" => &[
                "--directory",
                "--interactive",
                "--logical",
                "--physical",
                "--verbose",
            ],
            _ => &[],
        }
    }

    pub(super) fn mv_rejects_long_option(&self, raw: &str, dialect: OptionDialect) -> bool {
        let name = raw.split_once('=').map_or(raw, |(name, _)| name);
        name.starts_with("--")
            && (dialect.short_only
                || !self.declaration.option_scopes()[0]
                    .scan_flags
                    .iter()
                    .flat_map(|flag| flag.names.iter().map(String::as_str))
                    .chain(self.unmodeled_gnu_options().iter().copied())
                    .chain(["--help", "--version"])
                    .any(|known| known.starts_with(name)))
    }

    fn long_options(&self, dialect: OsDialect) -> Option<LongOptions<'static>> {
        let (names, synonyms) = match (dialect, self.id) {
            (OsDialect::Macos, "p18b/devtools/read-operands/cmp@v1") => {
                (APPLE_CMP_LONG_OPTIONS, &[][..])
            }
            (OsDialect::Macos, "p18b/devtools/read-operands/diff@v1") => {
                (APPLE_DIFF_LONG_OPTIONS, &[][..])
            }
            (OsDialect::Macos, "p18b/devtools/read-operands/uniq@v1") => {
                (APPLE_UNIQ_LONG_OPTIONS, &[][..])
            }
            (OsDialect::Macos, _) => return None,
            (_, "binutils/objcopy@v1") => (GNU_OBJCOPY_LONG_OPTIONS, GNU_BINUTILS_SYNONYMS),
            // Without GNU context, the declaration also supports a long
            // output spelling that the GNU table treats as ambiguous.
            (OsDialect::Linux, "binutils/strip@v1") => {
                (GNU_STRIP_LONG_OPTIONS, GNU_BINUTILS_SYNONYMS)
            }
            _ => return None,
        };
        Some(LongOptions { names, synonyms })
    }

    pub(super) fn has_unlisted_help(&self, dialect: OsDialect) -> bool {
        dialect == OsDialect::Linux && self.recognizes_unlisted_help()
            || dialect == OsDialect::Macos && self.id == "p18b/devtools/read-operands/diff@v1"
    }

    fn recognizes_unlisted_help(&self) -> bool {
        matches!(
            self.id,
            "coreutils/chmod@v1"
                | "coreutils/chmod-chown@v1"
                | "coreutils/cp@v1"
                | "coreutils/ln@v1"
                | "coreutils/mkdir@v1"
                | "coreutils/mv@v1"
                | "coreutils/rmdir@v1"
                | "coreutils/touch@v1"
                | "coreutils/truncate@v1"
                | "cryptsetup/erase@v1"
                | "p18b/devtools/checksums@v1"
                | "p18b/devtools/comm@v2"
                | "p18b/devtools/content-readers/expand@v1"
                | "p18b/devtools/content-readers/fmt@v1"
                | "p18b/devtools/content-readers/fold@v1"
                | "p18b/devtools/content-readers/paste@v1"
                | "p18b/devtools/content-readers/shuf@v1"
                | "p18b/devtools/content-readers/tac@v1"
                | "p18b/devtools/mktemp@v1"
                | "p18b/devtools/read-operands/cmp@v1"
                | "p18b/devtools/read-operands/df@v1"
                | "p18b/devtools/read-operands/diff@v1"
                | "p18b/devtools/read-operands/du@v1"
                | "p18b/devtools/read-operands/nl@v1"
                | "p18b/devtools/read-operands/od@v1"
                | "p18b/devtools/read-operands/realpath@v1"
                | "p18b/devtools/read-operands/uniq@v1"
                | "p18b/package-build-vcs/install@v1"
                | "p18b/transfer-archive-process/readlink@v1"
        )
    }

    /// A boolean flag takes Go's `strconv.ParseBool` values, so a model that
    /// declares one describes a Go flag parser, whose other syntax applies too.
    fn go_flag_syntax(&self) -> bool {
        command_behaviors(&self.declaration)
            .into_iter()
            .flat_map(|behavior| &behavior.flags)
            .any(|flag| flag.boolean)
    }

    /// The single-valued options: those the model reads as one value, and
    /// those an effective exclusivity test compares by their final setting,
    /// less the repeatable array options, which keep every value. A condition
    /// on any other option tests every value it is given: Go validates each
    /// occurrence of a typed option as it is set.
    fn single_valued_flags(&self) -> BTreeSet<String> {
        let behaviors = command_behaviors(&self.declaration);
        let repeatable = behaviors
            .iter()
            .flat_map(|behavior| &behavior.flags)
            .filter(|flag| flag.repeatable)
            .flat_map(|flag| &flag.names)
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let read = behaviors
            .iter()
            .flat_map(|behavior| &behavior.effects)
            .flat_map(|rule| &rule.emit)
            .flat_map(|effect| {
                resource_declaration_values(&effect.resource)
                    .into_iter()
                    .chain(
                        effect
                            .attributes
                            .values()
                            .filter_map(|attribute| match attribute {
                                AttributeDeclaration::Value { value } => Some(value),
                                _ => None,
                            }),
                    )
            })
            .flat_map(value_flag_names);
        let conditions = behaviors.iter().flat_map(|behavior| {
            behavior
                .effects
                .iter()
                .map(|rule| &rule.when)
                .chain(behavior.boundaries.iter().map(|boundary| &boundary.when))
                .chain(
                    behavior
                        .invocations
                        .iter()
                        .map(|invocation| &invocation.when),
                )
        });
        let exclusive = conditions
            .chain(self.declaration.modes.iter().map(|mode| &mode.when))
            .flat_map(|condition| &condition.effective_mutually_exclusive)
            .flat_map(|exclusive| exclusive.options.iter().flatten())
            .map(String::as_str);
        read.chain(exclusive)
            .filter(|name| !repeatable.contains(name))
            .map(str::to_owned)
            .collect()
    }

    /// Symfony Console's `VALUE_OPTIONAL` option takes the next word only when
    /// it does not start with `-`; otherwise the option is given without a
    /// value, spelled here as an empty attached value so the scanner leaves
    /// the next word alone. Laravel and Symfony read an empty value as absent.
    fn optional_value_argv(
        &self,
        argv: &[Word],
        flags: &[effinterp_model_schema::FlagDeclaration],
    ) -> Option<Vec<Word>> {
        let optional = flags
            .iter()
            .filter(|flag| flag.optional_value)
            .flat_map(|flag| &flag.names)
            .collect::<BTreeSet<_>>();
        if optional.is_empty() {
            return None;
        }
        let mut rewritten = argv.to_vec();
        for index in 1..argv.len() {
            let Some(word) = argv[index].as_literal() else {
                continue;
            };
            if word == "--" {
                break;
            }
            let bare = argv.get(index + 1).is_none_or(|next| {
                next.as_literal()
                    .is_some_and(|next| next.starts_with('-') && !next.is_empty())
            });
            if bare && optional.iter().any(|name| name.as_str() == word) {
                rewritten[index] = Word::literal(format!("{word}="));
            }
        }
        Some(rewritten)
    }

    /// Option scopes try descendants first. The cache holds one argv before environment binding.
    pub(in crate::models::registry) fn parsed(
        &self,
        argv: &[Word],
        value_indices: bool,
    ) -> ParsedInvocation {
        let dialect = if registry::homebrew_gnu_name(invoked_utility(argv)).is_some() {
            OsDialect::Linux
        } else {
            OsDialect::Unknown
        };
        self.parsed_for_dialect(
            argv,
            value_indices,
            OptionDialect {
                platform: dialect,
                short_only: false,
                options_first: false,
            },
        )
    }

    pub(super) fn parsed_for_dialect(
        &self,
        argv: &[Word],
        value_indices: bool,
        dialect: OptionDialect,
    ) -> ParsedInvocation {
        let mut cached = self.parsed_cache.lock().expect("model parse cache");
        if cached.as_ref().is_none_or(|(cached_dialect, parsed)| {
            *cached_dialect != dialect || parsed.argv != argv
        }) {
            *cached = Some((dialect, self.parse_option_scopes(argv, dialect)));
        }
        let mut parsed = cached.as_ref().expect("cached parse").1.clone();
        parsed.value_indices = value_indices;
        parsed
    }

    fn parse_option_scopes(&self, argv: &[Word], dialect: OptionDialect) -> ParsedInvocation {
        if self.id == "p18b/package-build-vcs/npx@v1" {
            return ParsedInvocation::npx(argv);
        }
        let scopes = self.declaration.option_scopes();
        // Scopes are in declaration order, descendants before their parent.
        // A path absent from literal argv cannot be selected by any option arity.
        for scope in scopes.iter().skip(1) {
            if !self.scope_words_present(scope, argv) {
                continue;
            }
            let parsed = self.scan_scope(argv, scope, dialect);
            if self.scope_matches(scope, &parsed) {
                return self.normalize_scope(argv, scope, parsed, dialect);
            }
        }
        let root = &scopes[0];
        self.normalize_scope(argv, root, self.scan_scope(argv, root, dialect), dialect)
    }

    fn scope_words_present(
        &self,
        scope: &effinterp_model_schema::CommandOptionScope,
        argv: &[Word],
    ) -> bool {
        let mut subcommands = &self.declaration.subcommands;
        for (depth, index) in scope.path.iter().enumerate() {
            let subcommand = &subcommands[*index];
            if !argv.iter().filter_map(Word::as_literal).any(|word| {
                subcommand.names.iter().any(|name| {
                    name == word
                        || depth == 0
                            && self.declaration.command_segment_abbreviation
                            && subcommand_abbreviates(word, name)
                })
            }) || subcommand.behavior.positionals.iter().any(|positional| {
                !positional.allowed_literals.is_empty()
                    && positional.unless_value_flags.is_empty()
                    && !argv.iter().filter_map(Word::as_literal).any(|word| {
                        positional
                            .allowed_literals
                            .iter()
                            .any(|literal| literal == word)
                    })
            }) {
                return false;
            }
            subcommands = &subcommand.subcommands;
        }
        true
    }

    fn scope_matches(
        &self,
        scope: &effinterp_model_schema::CommandOptionScope,
        parsed: &ParsedInvocation,
    ) -> bool {
        let chain = self.subcommand_chain(parsed);
        if !chain.is_empty() {
            return chain
                .iter()
                .map(|(index, _, _)| *index)
                .eq(scope.path.iter().copied());
        }
        scope.path.len() == 1
            && self
                .abbreviated_subcommands(parsed)
                .into_iter()
                .find(|subcommand| {
                    let mut next = parsed.clone();
                    next.operands.remove(subcommand.index);
                    next.matches_allowed_literals(&subcommand.behavior)
                })
                .is_some_and(|subcommand| {
                    std::ptr::eq(subcommand, &self.declaration.subcommands[scope.path[0]])
                })
    }

    fn scan_scope(
        &self,
        argv: &[Word],
        scope: &effinterp_model_schema::CommandOptionScope,
        dialect: OptionDialect,
    ) -> ParsedInvocation {
        let flags = &scope.scan_flags;
        let accepts = |name: &&str| {
            if dialect.short_only {
                return !name.starts_with("--")
                    && match self.id {
                        "coreutils/cat@v1" => !cat_options::APPLE_EXCLUSIONS.contains(name),
                        "coreutils/mv@v1" => matches!(*name, "-f" | "-i" | "-n" | "-v"),
                        _ => true,
                    };
            }
            if dialect.platform != OsDialect::Linux {
                return true;
            }
            match self.id {
                "coreutils/rm@v1" => !rm_options::LINUX_EXCLUSIONS.contains(name),
                "coreutils/cat@v1" => !cat_options::LINUX_EXCLUSIONS.contains(name),
                _ => true,
            }
        };
        let value_flags = flags
            .iter()
            .filter(|flag| flag.takes_value)
            .flat_map(|flag| flag.names.iter().map(String::as_str))
            .filter(accepts)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut known_flags = flags
            .iter()
            .filter(|flag| !flag.takes_value)
            .flat_map(|flag| flag.names.iter().map(String::as_str))
            .filter(accepts)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let gnu_long_options = self.gnu_long_options(argv, dialect.platform);
        let deferred = if gnu_long_options {
            self.unmodeled_gnu_options()
        } else {
            &[]
        };
        let implicit_informational = ["--help", "--version"]
            .into_iter()
            .filter(|name| {
                self.has_unlisted_help(dialect.platform)
                    && !known_flags.contains(name)
                    && !value_flags.contains(name)
            })
            .collect::<Vec<_>>();
        let deferred = deferred
            .iter()
            .copied()
            .filter(|name| {
                !known_flags.contains(name)
                    && !value_flags.contains(name)
                    && !implicit_informational.contains(name)
            })
            .collect::<Vec<_>>();
        known_flags.extend(&implicit_informational);
        known_flags.extend(&deferred);
        let allow_abbreviation =
            !dialect.short_only && (gnu_long_options || self.declaration.long_option_abbreviation);
        let named_value_flags = flags
            .iter()
            .filter(|flag| flag.named_value)
            .flat_map(|flag| flag.names.clone())
            .collect::<Vec<_>>();
        let rewritten = self.optional_value_argv(argv, flags);
        let argv = rewritten.as_deref().unwrap_or(argv);
        let case_insensitive_flags =
            self.case_insensitive_flags || self.id == "p18b/devtools/js-toolchain/tsc@v2";
        if self.strict_flags {
            let powershell = ["pwsh", "powershell"]
                .iter()
                .any(|name| self.command_names.contains(name));
            let (scan_argv, punctuation_help) = if powershell {
                let (end, help) =
                    super::super::launcher::powershell_option_scope(argv, &value_flags);
                (&argv[..end], help)
            } else {
                (argv, None)
            };
            let help_argv = punctuation_help.map(|index| {
                let mut words = scan_argv.to_vec();
                words[index] = Word::literal("-Help");
                words
            });
            let mut scanned = ParsedInvocation::strict(
                help_argv.as_deref().unwrap_or(scan_argv),
                &value_flags,
                &known_flags,
                case_insensitive_flags,
                false,
                &named_value_flags,
                allow_abbreviation,
                self.go_flag_syntax(),
                self.long_options(dialect.platform),
            );
            if powershell {
                scanned.argv = argv.to_vec();
            }
            let options_before_operand = if dialect.options_first {
                Some(0)
            } else {
                self.declaration.options_before_operand
            };
            let mut parsed = if let Some(operand) = options_before_operand
                && let Some((start, _)) = scanned.operands.get(operand)
            {
                let start = *start as usize;
                let mut prefix = ParsedInvocation::strict(
                    &argv[..start],
                    &value_flags,
                    &known_flags,
                    case_insensitive_flags,
                    false,
                    &named_value_flags,
                    allow_abbreviation,
                    self.go_flag_syntax(),
                    self.long_options(dialect.platform),
                );
                prefix.argv = argv.to_vec();
                prefix.operands.extend(
                    argv.iter()
                        .enumerate()
                        .skip(start)
                        .map(|(index, word)| (index as u32, word.clone())),
                );
                prefix
            } else {
                scanned
            };
            // Keep the existing reporting for standard informational options
            // that the tool supports and the declaration leaves unlisted.
            parsed.flags.retain(|flag| {
                let informational = implicit_informational.contains(&flag.name.as_str());
                if !informational && !deferred.contains(&flag.name.as_str()) {
                    return true;
                }
                let raw = argv[flag.index as usize].render_raw();
                let name = if informational && !raw.contains('=') {
                    flag.name.clone()
                } else {
                    raw
                };
                parsed.unknown_flags.push((flag.index, name));
                false
            });
            parsed
        } else {
            ParsedInvocation::permissive(argv, false)
        }
    }

    fn effective_rm_flags(argv: &[Word], parsed: &mut ParsedInvocation, dialect: OptionDialect) {
        let mut force = false;
        let mut each = false;
        let mut once = false;
        let mut preserve_root = true;
        let recursive = parsed
            .flags
            .iter()
            .any(|flag| rm_options::RECURSIVE_FLAGS.contains(&flag.name.as_str()));
        for flag in &parsed.flags {
            match flag.name.as_str() {
                "-f" | "--force" => {
                    force = true;
                    each = false;
                    once &= dialect.short_only;
                }
                "-i" => {
                    force = false;
                    each = true;
                    once &= dialect.short_only;
                }
                "-I" => {
                    if !dialect.short_only {
                        force = false;
                        each = false;
                    }
                    once = true;
                }
                "--interactive" => {
                    let value = argv[flag.index as usize]
                        .as_literal()
                        .and_then(|word| word.split_once('='))
                        .map(|(_, value)| value.as_bytes()[0]);
                    each = matches!(value, None | Some(b'a' | b'y'));
                    once = value == Some(b'o');
                    if each || once {
                        force = false;
                    }
                }
                "--preserve-root" => preserve_root = true,
                "--no-preserve-root" => preserve_root = false,
                _ => {}
            }
        }
        let interactive = each
            || once
                && (recursive
                    || parsed.operands.len() > 3
                    || parsed
                        .operands
                        .iter()
                        .any(|(_, word)| word.as_literal().is_none()));
        for flag in &mut parsed.flags {
            flag.enabled &= match flag.name.as_str() {
                "-f" | "--force" => force,
                "-i" if dialect.short_only => each,
                "-I" if dialect.short_only => once,
                "-i" | "-I" | "--interactive" => interactive,
                "--no-preserve-root" => !preserve_root,
                _ => true,
            };
        }
    }

    pub(super) fn refine_apple_rm_prompt(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        parsed: &mut ParsedInvocation,
    ) {
        let enabled = |name| {
            parsed
                .flags
                .iter()
                .any(|flag| flag.enabled && flag.name == name)
        };
        if !enabled("-I") || enabled("-i") {
            return;
        }
        let recursive = enabled("-r") || enabled("-R");
        let mut existing = 0;
        let mut unknown = 0;
        for (_, operand) in &parsed.operands {
            let Some(spelled) = operand.as_literal() else {
                // A symbolic operand can stand for several argv words.
                unknown += 4;
                continue;
            };
            let name = spelled.trim_end_matches('/').rsplit('/').next();
            if matches!(spelled, "" | "/") || matches!(name, Some("." | "..")) {
                continue;
            }
            let kind = match ctx.resolve_fs_word(operand) {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if !spelled.split('/').any(|component| component == "..") => {
                    find_observe(builder, &path, model_node).and_then(|fact| {
                        if !spelled.ends_with('/') {
                            return Some(fact.kind);
                        }
                        let kind = if fact.kind == PathKind::Symlink {
                            *fact.followed.known()?.kind.known()?
                        } else {
                            fact.kind
                        };
                        Some(if kind == PathKind::Directory {
                            kind
                        } else {
                            PathKind::Missing
                        })
                    })
                }
                _ => None,
            };
            match kind {
                Some(PathKind::Missing) => {}
                Some(kind) => {
                    existing += 1;
                    if recursive && kind == PathKind::Directory || existing > 3 {
                        return;
                    }
                }
                None => unknown += 1,
            }
        }
        let may_ask = recursive && unknown != 0 || existing + unknown > 3;
        if may_ask {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unresolved,
                &["filesystem"],
                "rm -I asks once for more than three existing operands or for a recursive directory, and the operand types or count are unknown",
            );
        }
        for flag in parsed.flags.iter_mut().filter(|flag| flag.name == "-I") {
            flag.enabled &= may_ask;
        }
    }

    fn normalize_scope(
        &self,
        argv: &[Word],
        scope: &effinterp_model_schema::CommandOptionScope,
        mut parsed: ParsedInvocation,
        dialect: OptionDialect,
    ) -> ParsedInvocation {
        let flags = &scope.scan_flags;
        let known_flags = flags
            .iter()
            .filter(|flag| !flag.takes_value)
            .flat_map(|flag| flag.names.iter().map(String::as_str))
            .collect::<Vec<_>>();
        // A command whose options are whole single-dash words never reads a
        // short-option cluster: the scanner's split of one such word into
        // several flags, or into flags and an unknown remainder, is an
        // unknown word, not those flags.
        if self.declaration.single_dash_long_flags {
            let unknown = parsed
                .unknown_flags
                .iter()
                .map(|(index, _)| *index)
                .collect::<BTreeSet<_>>();
            parsed.flags.retain(|flag| !unknown.contains(&flag.index));
            let clusters = parsed
                .flags
                .iter()
                .map(|flag| flag.index)
                .filter(|index| {
                    argv[*index as usize]
                        .as_literal()
                        .is_some_and(|word| word.starts_with('-') && !word.starts_with("--"))
                        && parsed
                            .flags
                            .iter()
                            .filter(|flag| flag.index == *index)
                            .count()
                            > 1
                })
                .collect::<BTreeSet<_>>();
            parsed.flags.retain(|flag| !clusters.contains(&flag.index));
            parsed.unknown_flags.extend(
                clusters
                    .into_iter()
                    .map(|index| (index, argv[index as usize].render_raw())),
            );
        }
        let attached_no_value_flags = parsed
            .flags
            .iter()
            .filter_map(|parsed_flag| {
                let raw = argv[parsed_flag.index as usize].as_literal()?;
                let value = raw.split_once('=').map(|(_, value)| value);
                (known_flags.contains(&parsed_flag.name.as_str())
                    && raw.starts_with("--")
                    && value.is_some()
                    && !flags.iter().any(|flag| {
                        flag.names.contains(&parsed_flag.name)
                            && (flag.boolean
                                || value.is_some_and(|value| {
                                    flag.attached_values.iter().any(|allowed| allowed == value)
                                }))
                    }))
                .then(|| (parsed_flag.index, raw.to_string()))
            })
            .collect::<Vec<_>>();
        if self.declaration.protected_control || self.rm_or_cat() {
            // A rejected attachment cannot enable a control such as help.
            parsed.flags.retain(|flag| {
                !attached_no_value_flags
                    .iter()
                    .any(|(index, _)| *index == flag.index)
            });
        }
        parsed.unknown_flags.extend(attached_no_value_flags);
        // An option the command refuses to abbreviate is unknown unless its
        // full name is spelled out.
        let abbreviated_exact_flags = parsed.flags.iter().filter_map(|parsed_flag| {
            let raw = argv[parsed_flag.index as usize].as_literal()?;
            let name = raw.split_once('=').map_or(raw, |(name, _)| name);
            (name != parsed_flag.name
                && flags
                    .iter()
                    .any(|flag| flag.no_abbreviation && flag.names.contains(&parsed_flag.name)))
            .then(|| (parsed_flag.index, raw.to_string()))
        });
        parsed.unknown_flags.extend(abbreviated_exact_flags);
        if self.rm_or_cat() {
            parsed.flags.retain(|flag| {
                flag.name != "--no-preserve-root"
                    || argv[flag.index as usize].as_literal() == Some("--no-preserve-root")
            });
            let is_cat = self.id == "coreutils/cat@v1";
            let information_flags = if is_cat {
                cat_options::INFORMATION_FLAGS
            } else {
                rm_options::INFORMATION_FLAGS
            };
            if is_cat && dialect.platform != OsDialect::Linux {
                // The spelling can name a GNU option without proving that
                // this executable implements the GNU informational exit.
                parsed
                    .flags
                    .retain(|flag| !information_flags.contains(&flag.name.as_str()));
            }
            if let Some(end) = parsed.flags.iter().find_map(|flag| {
                information_flags
                    .contains(&flag.name.as_str())
                    .then_some(flag.index)
            }) {
                // These getopt handlers exit before inspecting later words.
                parsed.flags.retain(|flag| flag.index <= end);
                parsed.unknown_flags.retain(|(index, _)| *index < end);
            }
            if self.id == "coreutils/rm@v1" {
                Self::effective_rm_flags(argv, &mut parsed, dialect);
            }
        }
        if self.declaration.argparse_values {
            let refused = parsed
                .flags
                .iter()
                .filter(|flag| flag.value_index == Some(flag.index + 1))
                .filter(|flag| {
                    flag.value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(|value| {
                            value.len() > 1
                                && value.starts_with('-')
                                && !argparse_negative_number(value)
                        })
                })
                .map(|flag| (flag.index, argv[flag.index as usize].render_raw()))
                .collect::<Vec<_>>();
            parsed.unknown_flags.extend(refused);
        }
        if self.id == "p18b/devtools/js-toolchain/tsc@v2" {
            // Project initialization runs before help. Keep its current
            // conservative reading while --init remains unmodeled.
            let initializes_project = parsed
                .unknown_flags
                .iter()
                .filter(|(index, _)| {
                    argv[*index as usize].as_literal().is_some_and(|raw| {
                        raw.eq_ignore_ascii_case("--init") || raw.eq_ignore_ascii_case("-init")
                    })
                })
                .map(|(index, _)| *index as usize)
                .max()
                .is_some_and(|index| {
                    !matches!(
                        argv.get(index + 1).and_then(Word::as_literal),
                        Some("false" | "null")
                    )
                });
            // tsc reads detached boolean settings and retains the last value.
            // An attached value is an unknown option, even for a boolean.
            for flag in parsed.flags.iter_mut().filter(|flag| flag.name == "-all") {
                flag.name = "--all".into();
            }
            for name in ["--showConfig", "--listFilesOnly", "--noEmit", "--all"] {
                parsed.flags.retain(|flag| {
                    flag.name != name
                        || argv[flag.index as usize].as_literal().is_some_and(|raw| {
                            raw.eq_ignore_ascii_case(name)
                                || name == "--all" && raw.eq_ignore_ascii_case("-all")
                        })
                });
                let mut enabled = true;
                for flag in parsed.flags.iter().filter(|flag| flag.name == name) {
                    let index = flag.index + 1;
                    let value = argv.get(index as usize).and_then(Word::as_literal);
                    enabled = !matches!(value, Some("false" | "null"));
                    if matches!(value, Some("true" | "false" | "null")) {
                        parsed.operands.retain(|(operand, _)| *operand != index);
                    }
                }
                for flag in parsed.flags.iter_mut().filter(|flag| flag.name == name) {
                    flag.enabled = enabled && (name != "--all" || !initializes_project);
                }
            }
        }
        // Boolean options accept an attached value and use the last alias occurrence.
        // Keep disabled flags in the parse so unsupported-option checks still see them.
        for flag in scope.flags.iter().filter(|flag| flag.boolean) {
            let mut enabled = true;
            for parsed_flag in &mut parsed.flags {
                if !flag.names.contains(&parsed_flag.name) {
                    continue;
                }
                let raw = &argv[parsed_flag.index as usize];
                let value = raw
                    .as_literal()
                    .and_then(|raw| attached_boolean_value(raw, &parsed_flag.name));
                enabled = match value {
                    None | Some("1" | "t" | "T" | "TRUE" | "true" | "True") => true,
                    Some("0" | "f" | "F" | "FALSE" | "false" | "False") => false,
                    _ => {
                        parsed
                            .unknown_flags
                            .push((parsed_flag.index, raw.render_raw()));
                        false
                    }
                };
                parsed_flag.value = Some(Word::literal(if enabled { "true" } else { "false" }));
                parsed_flag.value_index = Some(parsed_flag.index);
            }
            for parsed_flag in &mut parsed.flags {
                if flag.names.contains(&parsed_flag.name) {
                    parsed_flag.enabled = enabled;
                }
            }
        }
        parsed.unknown_flags.retain(|(_, raw)| {
            !scope
                .flags
                .iter()
                .filter(|flag| flag.boolean)
                .flat_map(|flag| &flag.names)
                .filter(|name| name.len() == 2 && name.starts_with('-'))
                .any(|name| {
                    audited_short_boolean_value(raw, name, &known_flags).is_some_and(|value| {
                        matches!(
                            value,
                            "1" | "t"
                                | "T"
                                | "TRUE"
                                | "true"
                                | "True"
                                | "0"
                                | "f"
                                | "F"
                                | "FALSE"
                                | "false"
                                | "False"
                        )
                    })
                })
        });
        let source_start = command_behaviors(&self.declaration)
            .into_iter()
            .flat_map(|behavior| &behavior.nested_source)
            .filter_map(|source| match &source.from {
                NestedSourceFrom::FlagTail { flags } => parsed
                    .flags
                    .iter()
                    .find(|flag| flags.contains(&flag.name))
                    .and_then(|flag| flag.value_index.map(|index| index + 1)),
                _ => None,
            })
            .min();
        if let Some(start) = source_start {
            parsed.trim_tail(start);
        }
        // Only a repeated option can have an earlier value to discard.
        let mut names = BTreeSet::new();
        if self.go_flag_syntax()
            && parsed
                .flags
                .iter()
                .any(|flag| !names.insert(flag.name.as_str()))
        {
            parsed.last_value_flags = self.single_valued_flags();
        }
        parsed.argv = argv.to_vec();
        parsed
    }
}

/// argparse's `^-\d+$|^-\d*\.\d+$`: a negative number stays a value.
fn argparse_negative_number(value: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match value[1..].split_once('.') {
        Some((whole, fraction)) => (whole.is_empty() || digits(whole)) && digits(fraction),
        None => digits(&value[1..]),
    }
}

/// The options a value expression reads as one effective value.
fn value_flag_names(value: &ValueDeclaration) -> Vec<&str> {
    match value {
        ValueDeclaration::FlagValue { flags } => flags.iter().map(String::as_str).collect(),
        ValueDeclaration::Basename { value }
        | ValueDeclaration::Dirname { value }
        | ValueDeclaration::TemporaryName { value }
        | ValueDeclaration::FileStem { value }
        | ValueDeclaration::BeforeDelimiter { value, .. }
        | ValueDeclaration::GlobParent { value }
        | ValueDeclaration::Stem { value }
        | ValueDeclaration::UrlComponent { value, .. }
        | ValueDeclaration::Property { base: value, .. } => value_flag_names(value),
        ValueDeclaration::Join { parts, .. } => parts.iter().flat_map(value_flag_names).collect(),
        ValueDeclaration::RepositoryHost { value, default } => value_flag_names(value)
            .into_iter()
            .chain(value_flag_names(default))
            .collect(),
        ValueDeclaration::EnvironmentOr { default, .. } => value_flag_names(default),
        _ => vec![],
    }
}
