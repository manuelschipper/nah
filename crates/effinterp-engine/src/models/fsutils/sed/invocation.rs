use crate::models::args::resolve_long_option;
use crate::word::Word;

/// One dialect's reading of sed options, scripts and file operands.
/// A terminal reading exits before opening files.
pub(super) struct SedInvocation<'a> {
    pub(super) in_place: bool,
    /// The copy an in-place edit keeps of each file's original bytes.
    pub(super) backup: Option<SedBackup>,
    pub(super) files: Vec<(u32, &'a Word)>,
    pub(super) script_files: Vec<(u32, Word)>,
    /// The program in order: each script word's argv index and text, or None
    /// for a script word that is not literal or names a program file.
    pub(super) scripts: Vec<(u32, Option<String>)>,
    pub(super) unknown: Vec<(u32, String)>,
    pub(super) rejects_option: bool,
    /// A form which exits without editing, such as GNU `--help`.
    pub(super) terminal: bool,
    /// `-z`: input records end at NUL rather than newline.
    pub(super) null_data: bool,
    pub(super) quiet: bool,
    pub(super) debug: bool,
    pub(super) gnu: bool,
    pub(super) posix: bool,
    /// A word at an option position has an unstated value.
    pub(super) dynamic_options: bool,
    /// GNU getopt would have read different operands without permutation.
    pub(super) permuted: bool,
    /// None when GNU sed saw scripts on both sides of a change of regex mode.
    pub(super) extended: Option<bool>,
}

/// The name an in-place edit gives the copy of each file's original bytes:
/// the pieces between which the file operand, as spelled, is put.
#[derive(PartialEq)]
pub(super) struct SedBackup(Vec<Word>);

impl SedBackup {
    /// GNU sed's `-iSUFFIX` and `--in-place=SUFFIX` (sed.c): a suffix
    /// without `*` is appended to the file's name, and each `*` in one
    /// that has any stands for the name, so `-i'bak/*'` keeps `bak/FILE`.
    /// A suffix that leaves the name itself (`*`, or an empty one) keeps no
    /// copy (execute.c, `closedown`).
    fn gnu(suffix: &str) -> Option<Self> {
        let pattern = if suffix.contains('*') {
            suffix.to_string()
        } else {
            format!("*{suffix}")
        };
        (pattern != "*").then(|| Self(pattern.split('*').map(Word::literal).collect()))
    }

    /// BSD sed's `-i SUFFIX` and `-I SUFFIX` (main.c, `mf_fgets`): the
    /// suffix is appended to the file's name as spelled, and an empty one
    /// keeps no copy. A suffix the shell expands names a copy the plan
    /// cannot spell.
    fn bsd(suffix: &Word) -> Option<Self> {
        (suffix.as_literal() != Some("")).then(|| Self(vec![Word::literal(""), suffix.clone()]))
    }

    /// Whether the copy's name is the file's name with a suffix after it.
    pub(super) fn appends_only(&self) -> bool {
        matches!(self.0.as_slice(), [prefix, _] if prefix.as_literal() == Some(""))
    }

    pub(super) fn name(&self, file: &Word) -> Word {
        let mut parts = Vec::new();
        for (position, piece) in self.0.iter().enumerate() {
            if position > 0 {
                parts.extend(file.parts.iter().cloned());
            }
            parts.extend(piece.parts.iter().cloned());
        }
        Word::new(parts)
    }
}

fn gnu_long_option(name: &str) -> Option<&'static str> {
    // Even unmodeled names constrain which prefixes getopt_long accepts.
    resolve_long_option(
        name,
        [
            "--binary",
            "--debug",
            "--expression",
            "--file",
            "--follow-symlinks",
            "--help",
            "--in-place",
            "--line-length",
            "--null-data",
            "--posix",
            "--quiet",
            "--regexp-extended",
            "--sandbox",
            "--separate",
            "--silent",
            "--unbuffered",
            "--version",
            "--zero-terminated",
        ],
    )
}

/// GNU sed normally reads options anywhere before `--`. POSIXLY_CORRECT
/// ends the scan at the first operand. The `-i` suffix must be attached.
/// `dialect` reads the program's name (`invoked_utility`).
pub(super) fn gnu_sed_invocation(
    argv: &[Word],
    posix_option_order: bool,
    dialect: effinterp_proto::OsDialect,
) -> SedInvocation<'_> {
    let accepts_bsd_suffix = crate::models::invoked_utility(argv, dialect) == "sed";
    let mut in_place = false;
    let mut backup = None;
    let mut have_script = false;
    let mut files = Vec::new();
    let mut script_files: Vec<(u32, Word)> = Vec::new();
    let mut scripts: Vec<(u32, Option<String>)> = Vec::new();
    let mut unknown: Vec<(u32, String)> = Vec::new();
    let mut rejects_option = false;
    let mut flags_done = false;
    let mut terminal = false;
    let mut null_data = false;
    let mut quiet = false;
    let mut debug = false;
    let mut posix = false;
    let mut extended_after = None;
    let mut dynamic_options = false;
    let mut permuted = false;

    let mut i = 1;
    while i < argv.len() {
        let word = &argv[i];
        let index = i as u32;
        let text = word.as_literal();
        match text {
            Some("--") if !flags_done => {
                flags_done = true;
                permuted |= !files.is_empty();
            }
            Some(t) if !flags_done && t.starts_with("--") => {
                permuted |= !files.is_empty();
                let (name, attached) = t.split_once('=').map_or((t, None), |(n, v)| (n, Some(v)));
                let option = gnu_long_option(name);
                match (option, attached) {
                    (Some("--expression" | "--file"), attached) => {
                        let (value_index, value) = if let Some(value) = attached {
                            (index, Some(Word::literal(value)))
                        } else {
                            i += 1;
                            (index + 1, argv.get(i).cloned())
                        };
                        have_script = true;
                        if option == Some("--file") {
                            if let Some(value) = value {
                                script_files.push((index, value));
                            }
                            scripts.push((index, None));
                        } else {
                            scripts.push((
                                value_index,
                                value
                                    .as_ref()
                                    .and_then(Word::as_literal)
                                    .map(str::to_string),
                            ));
                        }
                    }
                    (Some("--in-place"), suffix) => {
                        in_place = true;
                        backup = suffix.and_then(SedBackup::gnu);
                    }
                    (Some("--line-length"), value) => {
                        i += usize::from(value.is_none());
                        unknown.push((index, t.to_string()));
                    }
                    (Some("--null-data"), None) => null_data = true,
                    (Some("--quiet" | "--silent"), None) => quiet = true,
                    (Some("--debug"), None) => debug = true,
                    (Some("--posix"), None) => posix = true,
                    (Some("--regexp-extended"), None) => {
                        extended_after.get_or_insert(scripts.len());
                    }
                    (Some("--separate" | "--unbuffered"), None) => {}
                    (Some("--help" | "--version"), None) => terminal = true,
                    (None, _) => rejects_option = true,
                    _ => unknown.push((index, t.to_string())),
                }
            }
            Some(t) if !flags_done && t.starts_with('-') && t.len() > 1 => {
                permuted |= !files.is_empty();
                // A short-option cluster: `-Ei`, `-ne SCRIPT`, `-ni.bak`.
                // `-e` and `-f` take the rest of the word or the next
                // word as their value, and whatever follows `-i` in the
                // word is its backup suffix.
                for (at, flag) in t.char_indices().skip(1) {
                    let rest = &t[at + flag.len_utf8()..];
                    match flag {
                        'n' => {
                            quiet = true;
                            continue;
                        }
                        'r' | 'E' => {
                            extended_after.get_or_insert(scripts.len());
                            continue;
                        }
                        's' | 'u' => continue,
                        'z' => {
                            null_data = true;
                            continue;
                        }
                        'e' => {
                            have_script = true;
                            if rest.is_empty() {
                                scripts.push((
                                    index + 1,
                                    argv.get(i + 1)
                                        .and_then(Word::as_literal)
                                        .map(str::to_string),
                                ));
                                i += 1;
                            } else {
                                scripts.push((index, Some(rest.to_string())));
                            }
                        }
                        'f' => {
                            have_script = true;
                            scripts.push((index, None));
                            if !rest.is_empty() {
                                script_files.push((index, Word::literal(rest)));
                            } else {
                                if i + 1 < argv.len() {
                                    script_files.push((index, argv[i + 1].clone()));
                                }
                                i += 1;
                            }
                        }
                        'i' => {
                            in_place = true;
                            backup = SedBackup::gnu(rest);
                            // BSD's empty backup suffix follows a bare `-i`.
                            if accepts_bsd_suffix
                                && rest.is_empty()
                                && argv.get(i + 1).and_then(Word::as_literal) == Some("")
                            {
                                i += 1;
                            }
                        }
                        'l' => {
                            i += usize::from(rest.is_empty());
                            unknown.push((index, t.to_string()));
                        }
                        _ => unknown.push((index, t.to_string())),
                    }
                    break;
                }
            }
            _ => {
                dynamic_options |= text.is_none() && !flags_done;
                files.push((index, word));
                flags_done |= posix_option_order;
            }
        }
        i += 1;
    }
    // Without `-e` or `-f` anywhere, the first operand is the script; with
    // one, every operand is an input file.
    if !have_script && !files.is_empty() {
        let (index, word) = files.remove(0);
        scripts.push((index, word.as_literal().map(str::to_string)));
    }
    // GNU compiles -e and -f as it meets them, before any later -E.
    let extended = match extended_after {
        Some(0) => Some(true),
        Some(before) if before < scripts.len() => None,
        _ => Some(false),
    };
    SedInvocation {
        in_place,
        backup,
        files,
        script_files,
        scripts,
        unknown,
        rejects_option,
        terminal,
        null_data,
        quiet,
        debug,
        gnu: true,
        posix,
        dynamic_options,
        permuted,
        extended,
    }
}

/// sed's argv as macOS sed reads it (text_cmds' main.c): getopt(3) with
/// `EHI:ae:f:i:lnru`, which stops at `--` or the first word that is not an
/// option. `-i` and `-I` edit in place and always take a backup suffix, the
/// rest of the word or else the next word, so in `sed -i -e SCRIPT FILE` the
/// suffix is `-e`, the script is SCRIPT and FILE keeps a copy as `FILE-e`.
/// Without `-e` or `-f` the first operand is the script. A letter outside
/// that set is a usage error. In option position a long option records
/// rejection and leaves the requested BSD reading in the plan.
pub(super) fn bsd_sed_invocation<'a>(argv: &'a [Word]) -> SedInvocation<'a> {
    let mut invocation = SedInvocation {
        in_place: false,
        backup: None,
        files: Vec::new(),
        script_files: Vec::new(),
        scripts: Vec::new(),
        unknown: Vec::new(),
        rejects_option: false,
        terminal: false,
        null_data: false,
        quiet: false,
        debug: false,
        gnu: false,
        posix: false,
        dynamic_options: false,
        permuted: false,
        extended: Some(false),
    };
    let mut have_script = false;
    let mut i = 1;
    while let Some(word) = argv.get(i) {
        let Some(text) = word.as_literal() else {
            invocation.dynamic_options = true;
            break;
        };
        if text == "--" {
            i += 1;
            break;
        }
        if text.starts_with("--") {
            invocation.rejects_option = true;
            i += 1;
            continue;
        }
        let Some(letters) = text.strip_prefix('-').filter(|letters| !letters.is_empty()) else {
            break;
        };
        let index = i as u32;
        for (at, flag) in letters.char_indices() {
            let rest = &letters[at + flag.len_utf8()..];
            match flag {
                'E' | 'r' => {
                    invocation.extended = Some(true);
                    continue;
                }
                'H' | 'a' | 'l' | 'u' => continue,
                'n' => {
                    invocation.quiet = true;
                    continue;
                }
                'e' | 'f' | 'i' | 'I' => {}
                _ => {
                    invocation.terminal = true;
                    break;
                }
            }
            // The option's value: the rest of the word, or the next word.
            let (value_index, value) = if rest.is_empty() {
                i += 1;
                (i as u32, argv.get(i))
            } else {
                (index, None)
            };
            let literal = if rest.is_empty() {
                value.and_then(Word::as_literal)
            } else {
                Some(rest)
            };
            match flag {
                'e' => {
                    have_script = true;
                    invocation
                        .scripts
                        .push((value_index, literal.map(str::to_string)));
                }
                'f' => {
                    have_script = true;
                    invocation.scripts.push((index, None));
                    match value {
                        Some(word) => invocation.script_files.push((index, word.clone())),
                        None if !rest.is_empty() => {
                            invocation.script_files.push((index, Word::literal(rest)));
                        }
                        None => {}
                    }
                }
                _ => {
                    invocation.in_place = true;
                    match (value, literal) {
                        (Some(suffix), _) => invocation.backup = SedBackup::bsd(suffix),
                        (None, Some(suffix)) => {
                            invocation.backup = SedBackup::bsd(&Word::literal(suffix));
                        }
                        // getopt finds no suffix and exits.
                        (None, None) => invocation.terminal = true,
                    }
                }
            }
            break;
        }
        i += 1;
    }
    let mut operands = argv.iter().enumerate().skip(i);
    if !have_script && let Some((index, word)) = operands.next() {
        invocation
            .scripts
            .push((index as u32, word.as_literal().map(str::to_string)));
    }
    invocation
        .files
        .extend(operands.map(|(index, word)| (index as u32, word)));
    invocation
}
