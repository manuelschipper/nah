use effinterp_proto::OsDialect;

use crate::word::{Word, WordPart};

use super::{FindTraversal, find_regex::RegexDialect};

#[derive(Clone, Copy)]
pub(super) enum FindGrammar {
    Bsd,
    Gnu,
}

use FindGrammar::{Bsd, Gnu};

#[derive(Clone, Copy)]
enum Primary {
    Open,
    Close,
    Not,
    Binary,
    Ignored,
    NoOperand,
    Value,
    ReferenceFile,
    Permission,
    Regex,
    RegexType,
    StartPointsFile,
    Number(NumericOperand),
    Type,
    OptionalDepth,
    Exec { confirm: bool, local: bool },
    Delete,
    OutputFile { format: bool },
    Stop,
}

#[derive(Clone, Copy)]
enum NumericOperand {
    Integer,
    Depth,
    Time,
    Size,
}

enum Leading {
    ExtendedRegex,
    StartPaths,
    Logical,
    Physical,
    DepthFirst,
    StayOnDevice,
    XargsDelimiters,
    Sorted,
    Debug,
    Optimization,
}

/// The operators the expression evaluator reads without selecting an executable dialect.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FindOperator {
    Open,
    Close,
    Not,
    And,
    Or,
    Comma,
}

struct FindPrimary {
    bsd: Option<Primary>,
    gnu: Option<Primary>,
    operator: Option<FindOperator>,
    always_true: bool,
    prints_entry: bool,
}

include!(concat!(env!("OUT_DIR"), "/find_options.rs"));

impl Primary {
    fn takes_expression_value(self) -> bool {
        matches!(
            self,
            Self::Value
                | Self::ReferenceFile
                | Self::Permission
                | Self::Regex
                | Self::RegexType
                | Self::Number(_)
                | Self::Type
        )
    }
}

#[derive(PartialEq, Eq)]
enum ParseStop {
    Rejected,
    Uncertain,
}

use ParseStop::{Rejected, Uncertain};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Inspection {
    Layout,
    Full,
}

pub(super) struct FindRejection {
    /// The prefix that establishes rejection, including argv[0].
    pub(super) checked: usize,
    pub(super) output_files: Vec<usize>,
}

pub(super) struct FindLeading {
    pub(super) next: usize,
    pub(super) roots: Vec<(u32, Word)>,
    pub(super) rejected: Vec<usize>,
    pub(super) traversal: FindTraversal,
    pub(super) stay_on_device: bool,
    pub(super) depth_first: bool,
    pub(super) ending: bool,
    pub(super) named_boundaries: Vec<(&'static str, &'static str)>,
    stop: Option<(usize, ParseStop)>,
    regex: RegexDialect,
}

impl FindGrammar {
    pub(super) fn for_platform(platform: OsDialect) -> Option<Self> {
        match platform {
            OsDialect::Macos => Some(Bsd),
            OsDialect::Linux => Some(Gnu),
            _ => None,
        }
    }

    /// Argument errors stop traversal. GNU output actions can already have
    /// opened their destination during parsing, so keep those operand indices.
    pub(super) fn rejected(&self, argv: &[Word]) -> Option<FindRejection> {
        let mut checked = 1;
        let mut output_files = Vec::new();
        let mut glob_roots = Vec::new();
        if self.check(
            argv,
            &mut checked,
            &mut output_files,
            &mut glob_roots,
            Inspection::Full,
        ) != Err(Rejected)
        {
            return None;
        }
        if !glob_roots.is_empty() {
            // Each glob can supply zero or more roots. Any retained root
            // leaves the expression boundary where it was. Also check the
            // command with every glob root removed, since an option can
            // become a leading option when the last root disappears.
            let (positions, without_globs): (Vec<_>, Vec<_>) = argv
                .iter()
                .enumerate()
                .filter(|(i, _)| glob_roots.binary_search(i).is_err())
                .map(|(i, word)| (i, word.clone()))
                .unzip();
            let mut absent_output_files = Vec::new();
            let mut absent_checked = 1;
            if self.check(
                &without_globs,
                &mut absent_checked,
                &mut absent_output_files,
                &mut Vec::new(),
                Inspection::Full,
            ) != Err(Rejected)
            {
                return None;
            }
            checked = checked.max(positions[absent_checked - 1] + 1);
            output_files.extend(absent_output_files.into_iter().map(|i| positions[i]));
            output_files.sort_unstable();
            output_files.dedup();
        }
        Some(FindRejection {
            checked,
            output_files,
        })
    }

    /// An incompatible Apple argument layout can mean this bare command is a
    /// different tool. Keep its executable lookup independent of the extra
    /// proof about predicate values or expression structure.
    pub(super) fn needs_path_lookup(&self, argv: &[Word]) -> bool {
        if !matches!(self, Bsd) {
            return false;
        }
        let globs;
        let argv = if argv.iter().any(find_root_glob) {
            globs = argv
                .iter()
                .map(|word| {
                    if find_root_glob(word) {
                        Word::literal("./")
                    } else {
                        word.clone()
                    }
                })
                .collect::<Vec<_>>();
            &globs
        } else {
            argv
        };
        let mut at = 1;
        self.check(
            argv,
            &mut at,
            &mut Vec::new(),
            &mut Vec::new(),
            Inspection::Layout,
        ) == Err(Rejected)
    }

    fn check(
        &self,
        argv: &[Word],
        at: &mut usize,
        output_files: &mut Vec<usize>,
        glob_roots: &mut Vec<usize>,
        inspection: Inspection,
    ) -> Result<(), ParseStop> {
        let prefix = self.leading_options(argv, false);
        if let Some((checked, stop)) = prefix.stop {
            *at = checked;
            return Err(stop);
        }
        *at = prefix.next;
        if prefix.ending {
            return Err(Uncertain);
        }
        let mut regex = prefix.regex;
        let mut has_root = !prefix.roots.is_empty();
        while let Some(root) = argv.get(*at) {
            if find_root_glob(root) {
                has_root = true;
                glob_roots.push(*at);
                *at += 1;
                continue;
            }
            let root = root.as_literal().ok_or(Uncertain)?;
            if self.expression_start(root) {
                break;
            }
            has_root = true;
            *at += 1;
        }
        if !has_root && matches!(self, Bsd) {
            // A delimiter that precludes a root is part of the proof too.
            *at += usize::from(*at < argv.len());
            return Err(Rejected);
        }

        let mut groups = 0usize;
        let mut expecting_term = true;
        let mut saw_expression = false;
        let mut invalid_expression = false;
        let mut files_from = None;
        let mut confirms = false;
        while *at < argv.len() {
            let token = operand(argv, at)?;
            let primary = self.primary(token).ok_or(Rejected)?;
            match primary {
                Primary::Open => {
                    groups += 1;
                    expecting_term = true;
                }
                Primary::Close => {
                    invalid_expression |= groups == 0 || expecting_term;
                    groups = groups.saturating_sub(1);
                    expecting_term = false;
                }
                Primary::Not => expecting_term = true,
                Primary::Binary => {
                    invalid_expression |= expecting_term;
                    expecting_term = true;
                }
                Primary::Ignored => continue,
                Primary::StartPointsFile => {
                    files_from = Some(operand(argv, at)?);
                    continue;
                }
                Primary::RegexType => {
                    let value = value_operand(argv, at, inspection)?;
                    regex = RegexDialect::gnu(value).ok_or(Rejected)?;
                    expecting_term = false;
                }
                Primary::Regex => {
                    let pattern = value_operand(argv, at, inspection)?;
                    if inspection == Inspection::Full && regex.proves_invalid(pattern) {
                        return Err(Rejected);
                    }
                    expecting_term = false;
                }
                Primary::Exec { confirm, .. } => {
                    self.exec(argv, at, confirm)?;
                    confirms |= confirm;
                    expecting_term = false;
                }
                // GNU reads all primaries before building the expression. A
                // help or version request can exit before a structural error.
                Primary::Stop => return Err(Uncertain),
                _ => {
                    self.check_operand(primary, argv, at, output_files, inspection)?;
                    expecting_term = false;
                }
            }
            saw_expression = true;
        }
        // GNU checks its final start-point source after parsing all actions.
        if inspection == Inspection::Full
            && (invalid_expression
                || groups != 0
                || saw_expression && expecting_term
                || files_from.is_some() && (has_root || files_from == Some("-") && confirms))
        {
            return Err(Rejected);
        }
        Ok(())
    }

    pub(super) fn expression_start(self, word: &str) -> bool {
        matches!(word, "!" | "(") || word.starts_with('-') && (word != "-" || matches!(self, Bsd))
    }

    pub(super) fn leading_options(self, argv: &[Word], recover: bool) -> FindLeading {
        let mut parsed = FindLeading {
            next: 1,
            roots: Vec::new(),
            rejected: Vec::new(),
            traversal: FindTraversal::Physical,
            stay_on_device: false,
            depth_first: false,
            ending: false,
            named_boundaries: Vec::new(),
            stop: None,
            regex: match self {
                Bsd => RegexDialect::BSD_BASIC,
                Gnu => RegexDialect::GNU_DEFAULT,
            },
        };
        while let Some(option) = argv.get(parsed.next) {
            if find_root_glob(option) {
                break;
            }
            let Some(option) = option.as_literal() else {
                parsed.stop.get_or_insert((parsed.next + 1, Uncertain));
                break;
            };
            if option == FIND_DELIMITER {
                parsed.next += 1;
                break;
            }
            let index = parsed.next;
            match self {
                Bsd => {
                    let Some(letters) = option.strip_prefix('-').filter(|s| !s.is_empty()) else {
                        break;
                    };
                    let (options, root) = letters
                        .split_once(BSD_ROOT_OPTION)
                        .map_or((letters, None), |(options, root)| (options, Some(root)));
                    if !options
                        .bytes()
                        .all(|letter| find_bsd_leading(letter).is_some())
                    {
                        parsed.stop.get_or_insert((index + 1, Rejected));
                        if recover && find_information(option) {
                            parsed.rejected.push(index);
                            parsed.next += 1;
                            continue;
                        }
                        if recover && matches!(find_gnu_leading(option), Some(Leading::Debug)) {
                            parsed.next = (index + 2).min(argv.len());
                            continue;
                        }
                        if recover
                            && matches!(find_gnu_leading(option), Some(Leading::Optimization))
                        {
                            parsed.next += 1;
                            continue;
                        }
                        break;
                    }
                    parsed.next += 1;
                    for option in options.bytes().filter_map(find_bsd_leading) {
                        match option {
                            Leading::ExtendedRegex => parsed.regex = RegexDialect::BSD_EXTENDED,
                            Leading::StartPaths => parsed.traversal = FindTraversal::StartPaths,
                            Leading::Logical => parsed.traversal = FindTraversal::Logical,
                            Leading::Physical => parsed.traversal = FindTraversal::Physical,
                            Leading::DepthFirst => parsed.depth_first = true,
                            Leading::StayOnDevice => parsed.stay_on_device = true,
                            Leading::XargsDelimiters => parsed
                                .named_boundaries
                                .push(("-X", "skips paths with xargs delimiter characters")),
                            Leading::Sorted => parsed
                                .named_boundaries
                                .push(("-s", "changes the order in which actions visit paths")),
                            _ => unreachable!("validated Apple find option"),
                        }
                    }
                    if let Some(path) = root {
                        let root = if path.is_empty() {
                            let root = argv.get(parsed.next);
                            parsed.next += usize::from(root.is_some());
                            root.cloned().map(|root| ((index + 1) as u32, root))
                        } else {
                            Some((index as u32, Word::literal(path)))
                        };
                        let Some(root) = root else {
                            parsed.stop.get_or_insert((parsed.next, Rejected));
                            break;
                        };
                        parsed.roots.push(root);
                    }
                }
                Gnu => {
                    parsed.next += 1;
                    match find_gnu_leading(option) {
                        Some(Leading::StartPaths) => parsed.traversal = FindTraversal::StartPaths,
                        Some(Leading::Logical) => parsed.traversal = FindTraversal::Logical,
                        Some(Leading::Physical) => parsed.traversal = FindTraversal::Physical,
                        Some(Leading::Debug) => {
                            let Some(value) = argv.get(parsed.next) else {
                                parsed.stop.get_or_insert((parsed.next, Rejected));
                                break;
                            };
                            parsed.next += 1;
                            if let Some(value) = value.as_literal() {
                                let flags = value.split(',').filter(|flag| !flag.is_empty());
                                if flags.clone().next().is_none() {
                                    parsed.stop.get_or_insert((parsed.next, Rejected));
                                } else if flags.clone().any(|flag| flag == "help") {
                                    parsed.ending = true;
                                    break;
                                }
                            } else {
                                parsed.stop.get_or_insert((parsed.next, Uncertain));
                            }
                        }
                        Some(Leading::Optimization) => {
                            let level = &option[GNU_OPTIMIZATION_OPTION.len()..];
                            if !level.starts_with(|c: char| c.is_ascii_digit())
                                || level.parse::<u16>().is_err()
                            {
                                parsed.stop.get_or_insert((parsed.next, Rejected));
                            }
                        }
                        _ => {
                            parsed.next = index;
                            break;
                        }
                    }
                    if !recover && parsed.stop.is_some() {
                        break;
                    }
                }
            }
        }
        parsed
    }

    fn primary(&self, token: &str) -> Option<Primary> {
        // GNU strips one dash even on punctuation.
        match self {
            Bsd => find_primary(token)?.bsd,
            Gnu => find_primary(find_punctuation(token))?.gnu,
        }
    }

    fn check_operand(
        &self,
        primary: Primary,
        argv: &[Word],
        at: &mut usize,
        output_files: &mut Vec<usize>,
        inspection: Inspection,
    ) -> Result<(), ParseStop> {
        match primary {
            Primary::Value | Primary::ReferenceFile => {
                value_operand(argv, at, inspection)?;
            }
            primary @ (Primary::Type | Primary::Number(_) | Primary::Permission) => {
                let value = value_operand(argv, at, inspection)?;
                if inspection == Inspection::Full && !self.accepts_value(primary, value) {
                    return Err(Rejected);
                }
            }
            Primary::OptionalDepth => {
                if let Some(next) = argv.get(*at) {
                    let next = next.as_literal().ok_or(Uncertain)?;
                    let number = match inspection {
                        Inspection::Layout => next.trim_start_matches(['+', '-']),
                        Inspection::Full => without_sign(without_sign(next)),
                    };
                    if number.starts_with(|c: char| c.is_ascii_digit()) {
                        let value = operand(argv, at)?;
                        if inspection == Inspection::Full
                            && !self.number(NumericOperand::Integer, value)
                        {
                            return Err(Rejected);
                        }
                    }
                }
            }
            Primary::OutputFile { format } => {
                let index = *at;
                operand(argv, at)?;
                if format {
                    operand(argv, at)?;
                }
                output_files.push(index);
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn primary_takes_value(&self, primary: &str) -> bool {
        self.primary(primary).is_some_and(|kind| {
            kind.takes_expression_value() || matches!(kind, Primary::StartPointsFile)
        })
    }

    /// How many operands to skip for a primary known in the other dialect.
    pub(super) fn recovery_arity(self, primary: &str) -> usize {
        if let Some(Primary::OutputFile { format }) = self.primary(primary) {
            1 + usize::from(format)
        } else {
            usize::from(self.primary_takes_value(primary))
        }
    }

    pub(super) fn knows_primary(&self, primary: &str) -> bool {
        self.primary(primary).is_some()
    }

    pub(super) fn reference_file(primary: &str) -> bool {
        find_primary(primary)
            .is_some_and(|row| matches!(row.bsd.or(row.gnu), Some(Primary::ReferenceFile)))
    }

    pub(super) fn depth_test(&self, primary: &str, value: &str) -> bool {
        matches!(self.primary(primary), Some(Primary::OptionalDepth))
            && without_sign(without_sign(value)).starts_with(|c: char| c.is_ascii_digit())
    }

    pub(super) fn accepts_primary_value(&self, primary: &str, value: &str) -> Option<bool> {
        self.primary(primary)
            .map(|primary| self.accepts_value(primary, value))
    }

    fn accepts_value(&self, primary: Primary, value: &str) -> bool {
        match primary {
            Primary::Number(kind) => self.number(kind, value),
            Primary::Permission => self.permission(value),
            Primary::RegexType => RegexDialect::gnu(value).is_some(),
            Primary::Type => match self {
                // Apple's parser reads only the first byte. Keep whiteouts
                // too, since support depends on the platform headers.
                Bsd => value.starts_with(['b', 'c', 'd', 'f', 'l', 'p', 's', 'w']),
                Gnu => {
                    let mut types = 0u32;
                    value.split(',').all(|kind| {
                        "bcdflpsD"
                            .find(kind)
                            .filter(|_| kind.len() == 1)
                            .is_some_and(|bit| {
                                let first = types & (1 << bit) == 0;
                                types |= 1 << bit;
                                first
                            })
                    })
                }
            },
            _ => true,
        }
    }

    fn number(&self, kind: NumericOperand, value: &str) -> bool {
        let compared = without_sign(value);
        match (self, kind) {
            (Gnu, NumericOperand::Depth) => {
                !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
            }
            (Bsd, NumericOperand::Depth) => {
                !value.starts_with('-') && decimal_tail(compared) == Some("")
            }
            (Gnu, NumericOperand::Time) => {
                let value = compared.trim_start_matches(char::is_whitespace);
                // GNU uses strtod, including fractional and hexadecimal
                // numbers and a locale-dependent radix character.
                value.parse::<f64>().is_ok()
                    || (value.contains(',') && value.replace(',', ".").parse::<f64>().is_ok())
                    || without_sign(value).starts_with("0x")
                    || without_sign(value).starts_with("0X")
                    || !value.is_ascii()
            }
            (Gnu, NumericOperand::Size) => {
                let number = compared
                    .strip_suffix(['b', 'c', 'w', 'k', 'M', 'G'])
                    .unwrap_or(compared);
                decimal_tail(number) == Some("")
            }
            (Bsd, NumericOperand::Size) => decimal_tail(compared).is_some_and(|tail| {
                tail.is_empty() || tail.starts_with(['c', 'k', 'M', 'G', 'T', 'P'])
            }),
            (Bsd, NumericOperand::Time) => {
                let Some(mut tail) = decimal_tail(compared) else {
                    return false;
                };
                if tail.is_empty() {
                    return true;
                }
                loop {
                    let Some(rest) = tail.strip_prefix(['s', 'm', 'h', 'd', 'w']) else {
                        return false;
                    };
                    if rest.is_empty() {
                        return true;
                    }
                    let Some(next) = decimal_tail(rest) else {
                        return false;
                    };
                    tail = next;
                }
            }
            (_, NumericOperand::Integer) => decimal_tail(compared) == Some(""),
        }
    }

    /// A terminator selects either one invocation per match or a batch.
    pub(super) fn action_terminator(
        &self,
        previous: Option<&str>,
        argument: &str,
        confirm: bool,
    ) -> Option<bool> {
        let semicolon = match self {
            Bsd => argument.starts_with(';'),
            Gnu => argument == ";",
        };
        let batch = match self {
            Bsd => argument.starts_with('+') && previous == Some("{}"),
            Gnu => !confirm && argument == "+" && previous.is_some_and(|word| word.contains("{}")),
        };
        (semicolon || batch).then_some(batch)
    }

    fn exec(&self, argv: &[Word], at: &mut usize, confirm: bool) -> Result<(), ParseStop> {
        let start = *at;
        let mut previous = None;
        let mut replacements = 0;
        loop {
            let argument = operand(argv, at)?;
            if let Some(batch) = self.action_terminator(previous, argument, confirm) {
                if *at == start + 1
                    || matches!(self, Gnu) && batch && (replacements != 1 || previous != Some("{}"))
                {
                    return Err(Rejected);
                }
                return Ok(());
            }
            replacements += usize::from(argument.contains("{}"));
            previous = Some(argument);
        }
    }

    fn permission(&self, value: &str) -> bool {
        let valid = |mode| self.permission_mode(mode);
        if let Some(mode) = value.strip_prefix('-') {
            return valid(mode);
        }
        if matches!(self, Gnu)
            && let Some(mode) = value.strip_prefix('/')
        {
            return valid(mode);
        }
        // Apple accepts +MODE, as did older GNU find. '+' can also start
        // a symbolic clause in either implementation.
        valid(value) || value.strip_prefix('+').is_some_and(valid)
    }

    fn permission_mode(&self, mode: &str) -> bool {
        if mode.starts_with(|c: char| c.is_ascii_digit()) {
            return octal_mode(mode);
        }
        mode.split(',').all(|clause| match self {
            Bsd => {
                // setmode allows copy letters mixed with permission letters.
                let operations = clause.trim_start_matches(['u', 'g', 'o', 'a']);
                operations.starts_with(['+', '-', '='])
                    && operations
                        .bytes()
                        .all(|byte| b"+-=rwxXstugo".contains(&byte))
            }
            Gnu => {
                use crate::permission_mode::{Dialect, Mode, apply_symbolic};
                let symbolic = |spec| apply_symbolic(&mut Mode::unchanged(), spec, Dialect::Chmod);
                symbolic(clause)
                    || clause.rfind(['+', '-', '=']).is_some_and(|last_op| {
                        // GNU may end a symbolic clause with an octal
                        // operation when the clause has no 'who' letters.
                        let prior = &clause[..last_op];
                        octal_mode(&clause[last_op + 1..])
                            && (prior.is_empty()
                                || prior.starts_with(['+', '-', '=']) && symbolic(prior))
                    })
            }
        })
    }
}

/// The informational spellings also recognized by the conservative recovery walk.
pub(super) fn find_information(word: &str) -> bool {
    matches!(
        find_primary(word).and_then(|row| row.gnu),
        Some(Primary::Stop)
    )
}

/// Look up an operator in an expression after any punctuation normalization.
pub(super) fn find_operator(word: &str) -> Option<FindOperator> {
    find_primary(word)?.operator
}

/// Whether this primary leaves the expression true regardless of the current entry.
pub(super) fn find_always_true(word: &str) -> bool {
    find_primary(word).is_some_and(|row| row.always_true)
}

/// Whether this action writes the current entry's path to standard output, or
/// hands the path to a command that may.
pub(super) fn find_may_print_entry(word: &str) -> bool {
    word == "-exec-batch"
        || find_exec_primary(word).is_some()
        || find_primary(word).is_some_and(|row| row.prints_entry)
}

/// Only fixed spellings belong to the list of value-taking tests accepted
/// by the printed-path consumer.
pub(super) fn find_fixed_value_test(word: &str) -> bool {
    word == "-depth-test"
        || !find_newer_family(word)
            && find_primary(word).is_some_and(|row| {
                row.bsd
                    .or(row.gnu)
                    .is_some_and(Primary::takes_expression_value)
            })
}

/// Recognize the shape of a newer selector in a recovered expression.
pub(super) fn find_newer_family(word: &str) -> bool {
    word.strip_prefix(FIND_NEWER_STEM)
        .is_some_and(|suffix| suffix.len() == 2)
}

/// The number of operands an output action reads while parsing.
pub(super) fn find_output_arity(word: &str) -> Option<usize> {
    let Primary::OutputFile { format } = find_primary(word)?.gnu? else {
        return None;
    };
    Some(1 + usize::from(format))
}

/// The confirmation and directory-local roles of an exec action.
pub(super) fn find_exec_primary(word: &str) -> Option<(bool, bool)> {
    let Primary::Exec { confirm, local } = find_primary(word)?.gnu? else {
        return None;
    };
    Some((confirm, local))
}

/// Whether this spelling may execute a command or modify the filesystem.
pub(super) fn find_side_effecting_primary(word: &str) -> bool {
    matches!(
        find_primary(word).and_then(|row| row.gnu),
        Some(Primary::Delete | Primary::Exec { .. } | Primary::OutputFile { .. })
    )
}

fn octal_mode(mode: &str) -> bool {
    mode.bytes().all(|b| matches!(b, b'0'..=b'7'))
        && u16::from_str_radix(mode, 8).is_ok_and(|bits| bits <= 0o7777)
}

/// A glob with a fixed first character can only produce start paths here.
pub(super) fn find_root_glob(word: &Word) -> bool {
    matches!(word.parts.as_slice(), [WordPart::Glob(pattern)] if pattern
        .chars()
        .next()
        .is_some_and(|first| !"-!()*?[\\".contains(first)))
}

fn operand<'a>(argv: &'a [Word], at: &mut usize) -> Result<&'a str, ParseStop> {
    let word = argv.get(*at).ok_or(Rejected)?;
    *at += 1;
    word.as_literal().ok_or(Uncertain)
}

fn value_operand<'a>(
    argv: &'a [Word],
    at: &mut usize,
    inspection: Inspection,
) -> Result<&'a str, ParseStop> {
    match (inspection, operand(argv, at)) {
        (Inspection::Layout, Err(Uncertain)) => Ok(""),
        (_, result) => result,
    }
}

fn without_sign(value: &str) -> &str {
    value.strip_prefix(['+', '-']).unwrap_or(value)
}

fn decimal_tail(value: &str) -> Option<&str> {
    // BSD's strtoq accepts a sign and leading whitespace after the optional
    // comparison sign, even though the manual illustrates a single sign.
    let number = without_sign(value.trim_start_matches(char::is_whitespace));
    let tail = number.trim_start_matches(|byte: char| byte.is_ascii_digit());
    (tail.len() != number.len()).then_some(tail)
}
