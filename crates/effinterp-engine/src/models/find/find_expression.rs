use super::find_arguments::{
    FindOperator::{self, And, Close, Comma, Not, Open, Or},
    find_always_true, find_fixed_value_test, find_newer_family, find_operator,
};
use super::find_patterns::{find_entry_name, find_fnmatch, find_path_selects_every_entry};
use super::{FindDepths, FindTraversal};
use crate::word::Word;

/// The conjunction of tests before an action; an entry reaches the action
/// only when every one holds.
#[derive(Default)]
pub(super) struct FindConjunction {
    /// `-name` and `-iname` patterns, each with whether it ignores case.
    pub(super) names: Vec<(String, bool)>,
    /// `-path` and `-wholename` patterns and their case-insensitive forms.
    pub(super) paths: Vec<(String, bool)>,
    /// `-type` values, each a comma-separated list of type letters.
    pub(super) types: Vec<String>,
    /// Whether another test, such as `-size` or `-newer`, may be false.
    pub(super) filtered: bool,
}

impl FindConjunction {
    /// Whether the tests hold for an entry find spells `path`, whose type
    /// letter is `kind` when known; `None` when a test is not decided.
    pub(super) fn matches_find_entry(&self, path: &str, kind: Option<char>) -> Option<bool> {
        let name = find_entry_name(path);
        let mut decided = !self.filtered;
        let patterns = self
            .names
            .iter()
            .map(|(pattern, fold)| (pattern, name, *fold))
            .chain(
                self.paths
                    .iter()
                    .map(|(pattern, fold)| (pattern, path, *fold)),
            );
        for (pattern, text, fold) in patterns {
            match find_fnmatch(pattern, text, fold) {
                Some(false) => return Some(false),
                Some(true) => {}
                None => decided = false,
            }
        }
        for types in &self.types {
            match kind {
                Some(kind) if !types.split(',').any(|letter| letter == kind.to_string()) => {
                    return Some(false);
                }
                Some(_) => {}
                None => decided = false,
            }
        }
        decided.then_some(true)
    }

    /// The name patterns an entry must match at any depth: each `-name`, and
    /// the final component of a `-path` when no wildcard can span its `/`.
    pub(super) fn required_find_name_patterns(&self) -> Vec<(String, bool)> {
        let mut patterns = self.names.clone();
        patterns.extend(self.paths.iter().filter_map(|(pattern, fold)| {
            let (_, name) = pattern.rsplit_once('/')?;
            (!name.is_empty() && !name.contains(['*', '?', '[', '\\']))
                .then(|| (name.to_owned(), *fold))
        }));
        patterns
    }
}

/// The tests before an action as one conjunction. Negation, disjunction and
/// the comma operator can run the action when a test fails, so those
/// expressions, and words that are not literal, have none.
pub(super) fn find_conjunction(tests: &[Word]) -> Option<FindConjunction> {
    let mut conjunction = FindConjunction::default();
    let mut k = 0;
    while k < tests.len() {
        let test = tests[k].as_literal()?;
        let value = || {
            tests
                .get(k + 1)
                .and_then(Word::as_literal)
                .map(str::to_owned)
        };
        match test {
            "-name" => conjunction.names.push((value()?, false)),
            "-iname" => conjunction.names.push((value()?, true)),
            "-path" | "-wholename" => conjunction.paths.push((value()?, false)),
            "-ipath" | "-iwholename" => conjunction.paths.push((value()?, true)),
            "-type" => conjunction.types.push(value()?),
            _ if find_always_true(test) => {}
            _ if find_value_test(test) => conjunction.filtered = true,
            "-prune" => {}
            _ => match find_operator(test) {
                Some(Not | Or | Comma) => return None,
                Some(Open | Close | And) => {}
                None => conjunction.filtered = true,
            },
        }
        k += if find_value_test(test) { 2 } else { 1 };
    }
    Some(conjunction)
}

fn find_value_test(test: &str) -> bool {
    find_fixed_value_test(test) || find_newer_family(test)
}

/// Whether the tests leave every regular file below a start path selected:
/// only `-type` tests that admit regular files (`-type f`, `! -type d`), with
/// no other filter, and depth bounds that reach below the first level. A name
/// or path test that every entry below the start path spelled `root` passes
/// (`-name '*'`, `-path './*'`) is no filter.
pub(super) fn find_selects_every_file(
    tests: &[Word],
    depths: FindDepths,
    root: Option<&str>,
) -> bool {
    depths.min <= 1
        && depths.max.is_none_or(|max| max >= 2)
        && find_expression(tests)
            .and_then(|expression| find_narrowing(&expression, FindTraversal::Physical, root))
            .is_some_and(|(narrowing, exact)| {
                exact
                    && narrowing.excluded_names.is_empty()
                    && narrowing
                        .kinds
                        .contains(&effinterp_proto::FsEntryKind::File)
            })
}

/// What an expression's top-level conjunction says of every entry its action
/// runs for: the entry kinds a `-type` or its negation admits and the names a
/// negated `-name` leaves out. The second value is whether that is everything
/// the expression tests, so the narrowed selection is exactly what the action
/// receives. `None` when its `-type` tests admit no kind in common
/// (`-type f ! -type f`), so the action runs for nothing.
///
/// Under `-L` a `-type` test reads what a link points at, so a link may pass
/// any of them. A name pattern is carried only where the selection's glob
/// grammar reads it as find does.
///
/// With `below`, the spelling of a start path, the narrowing is read for the
/// entries below that path only: a name or path test each of them passes
/// (`-name '*'`, `-path './*'`, `! -name .`) then tests nothing, although
/// the start path itself may fail it.
pub(super) fn find_narrowing(
    expression: &FindExpression,
    traversal: FindTraversal,
    below: Option<&str>,
) -> Option<(effinterp_proto::FsNarrowing, bool)> {
    use effinterp_proto::FsEntryKind;
    /// The kinds the type letters admit, or with `negated` the kinds they
    /// leave. A letter for a FIFO, socket or device is only part of `Other`,
    /// so it is admitted whole and never left out.
    fn kinds(types: &str, negated: bool, follows: bool, exact: &mut bool) -> Vec<FsEntryKind> {
        let mut named = Vec::new();
        for letter in types.split(',') {
            named.push(match letter {
                "f" => FsEntryKind::File,
                "d" => FsEntryKind::Directory,
                "l" => FsEntryKind::Symlink,
                _ => {
                    *exact = false;
                    if negated {
                        continue;
                    }
                    FsEntryKind::Other
                }
            });
        }
        let mut kinds: Vec<FsEntryKind> = [
            FsEntryKind::File,
            FsEntryKind::Directory,
            FsEntryKind::Symlink,
            FsEntryKind::Other,
        ]
        .into_iter()
        .filter(|kind| named.contains(kind) != negated)
        .collect();
        if follows {
            *exact = false;
            if !kinds.contains(&FsEntryKind::Symlink) {
                kinds.push(FsEntryKind::Symlink);
            }
        }
        kinds
    }
    fn collect(
        expression: &FindExpression,
        follows: bool,
        below: Option<&str>,
        narrowing: &mut effinterp_proto::FsNarrowing,
        typed: &mut bool,
        exact: &mut bool,
    ) {
        // Every `-type` test of the conjunction must hold, so an entry's
        // kind is one that all of them admit.
        let mut admit = |kinds: Vec<FsEntryKind>| {
            if *typed {
                narrowing.kinds.retain(|kind| kinds.contains(kind));
            } else {
                narrowing.kinds = kinds;
                *typed = true;
            }
        };
        match expression {
            FindExpression::Always | FindExpression::Action => {}
            FindExpression::Never => admit(Vec::new()),
            FindExpression::Name(pattern, _)
                if below.is_some()
                    && !pattern.is_empty()
                    && pattern.chars().all(|character| character == '*') => {}
            FindExpression::Path(pattern, _)
                if below.is_some_and(|root| find_path_selects_every_entry(pattern, root)) => {}
            FindExpression::Type(types) => admit(kinds(types, false, follows, exact)),
            FindExpression::Not(inner) => match &**inner {
                FindExpression::Always => admit(Vec::new()),
                FindExpression::Never => {}
                // No entry below a start path is named `.` or has the start
                // path's own spelling.
                FindExpression::Name(pattern, _) if below.is_some() && pattern == "." => {}
                FindExpression::Path(pattern, _) if below == Some(pattern.as_str()) => {}
                FindExpression::Type(types) => admit(kinds(types, true, follows, exact)),
                FindExpression::Name(pattern, false)
                    if !pattern.contains(['{', '}', '(', ')', '[', ']', '\\'])
                        && effinterp_proto::validate_glob(pattern).is_ok() =>
                {
                    narrowing.excluded_names.push(pattern.clone());
                }
                _ => *exact = false,
            },
            FindExpression::And(terms) => {
                for term in terms {
                    collect(term, follows, below, narrowing, typed, exact);
                }
            }
            FindExpression::Or(alternatives) if alternatives.len() == 1 => {
                collect(&alternatives[0], follows, below, narrowing, typed, exact);
            }
            FindExpression::Comma(terms) => {
                if let Some(last) = terms.last() {
                    collect(last, follows, below, narrowing, typed, exact);
                }
            }
            _ => *exact = false,
        }
    }
    let mut narrowing = effinterp_proto::FsNarrowing::default();
    let (mut typed, mut exact) = (false, true);
    collect(
        expression,
        traversal == FindTraversal::Logical,
        below,
        &mut narrowing,
        &mut typed,
        &mut exact,
    );
    (!(typed && narrowing.kinds.is_empty())).then_some((narrowing, exact))
}

/// A find expression up to one action, read for whether that action runs for
/// an entry.
pub(super) enum FindExpression {
    /// An option, or an action that always succeeds.
    Always,
    Never,
    /// A test the model does not apply.
    Undecided,
    /// `-name` or `-iname`, with whether it ignores case.
    Name(String, bool),
    /// `-path` or `-wholename`, with whether it ignores case.
    Path(String, bool),
    /// `-type`, a comma-separated list of type letters.
    Type(String),
    Prune,
    Quit,
    /// The action the expression is read for.
    Action,
    Not(Box<FindExpression>),
    And(Vec<FindExpression>),
    Or(Vec<FindExpression>),
    Comma(Vec<FindExpression>),
}

/// Whether evaluating an expression for one entry gets to a primary: not at
/// all, only if an undecided test goes one way, or always.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum FindPrimaryReach {
    No,
    Maybe,
    Yes,
}

impl FindExpression {
    /// The expression with each `-prune` read as the true it evaluates to.
    pub(super) fn find_expression_without_prune(&self) -> FindExpression {
        let all = |terms: &[FindExpression]| {
            terms
                .iter()
                .map(FindExpression::find_expression_without_prune)
                .collect()
        };
        match self {
            Self::Always | Self::Prune => Self::Always,
            Self::Never => Self::Never,
            Self::Quit => Self::Quit,
            Self::Undecided => Self::Undecided,
            Self::Name(pattern, fold) => Self::Name(pattern.clone(), *fold),
            Self::Path(pattern, fold) => Self::Path(pattern.clone(), *fold),
            Self::Type(types) => Self::Type(types.clone()),
            Self::Action => Self::Action,
            Self::Not(inner) => Self::Not(Box::new(inner.find_expression_without_prune())),
            Self::And(terms) => Self::And(all(terms)),
            Self::Or(terms) => Self::Or(all(terms)),
            Self::Comma(terms) => Self::Comma(all(terms)),
        }
    }

    const TRUE: u8 = 1;
    const FALSE: u8 = 2;
    const QUIT: u8 = 4;
    const RETURNS: u8 = Self::TRUE | Self::FALSE;

    pub(super) fn always_quits(&self, entry: Option<(&str, Option<char>)>) -> bool {
        self.outcomes(
            entry,
            true,
            &mut FindPrimaryReach::No,
            &mut FindPrimaryReach::No,
        ) == Self::QUIT
    }

    pub(super) fn reaches_action(&self) -> bool {
        let mut action = FindPrimaryReach::No;
        self.outcomes(None, true, &mut action, &mut FindPrimaryReach::No);
        action != FindPrimaryReach::No
    }

    pub(super) fn evaluate_find_expression(
        &self,
        path: &str,
        kind: Option<char>,
        certain: bool,
        action: &mut FindPrimaryReach,
        prune: &mut FindPrimaryReach,
    ) {
        self.outcomes(Some((path, kind)), certain, action, prune);
    }

    // A test can return true, return false, or exit the entire traversal.
    // Only the returned outcomes can reach another primary.
    fn outcomes(
        &self,
        entry: Option<(&str, Option<char>)>,
        certain: bool,
        action: &mut FindPrimaryReach,
        prune: &mut FindPrimaryReach,
    ) -> u8 {
        let predicate = |value| match value {
            Some(true) => Self::TRUE,
            Some(false) => Self::FALSE,
            None => Self::RETURNS,
        };
        let reached = if certain {
            FindPrimaryReach::Yes
        } else {
            FindPrimaryReach::Maybe
        };
        match self {
            Self::Always => Self::TRUE,
            Self::Never => Self::FALSE,
            Self::Quit => Self::QUIT,
            Self::Undecided => Self::RETURNS,
            Self::Name(pattern, fold) => predicate(
                entry.and_then(|(path, _)| find_fnmatch(pattern, find_entry_name(path), *fold)),
            ),
            Self::Path(pattern, fold) => {
                predicate(entry.and_then(|(path, _)| find_fnmatch(pattern, path, *fold)))
            }
            Self::Type(types) => predicate(
                entry
                    .and_then(|(_, kind)| kind)
                    .map(|kind| types.split(',').any(|letter| letter == kind.to_string())),
            ),
            Self::Prune => {
                *prune = (*prune).max(reached);
                Self::TRUE
            }
            Self::Action => {
                *action = (*action).max(reached);
                Self::TRUE
            }
            Self::Not(inner) => {
                let outcomes = inner.outcomes(entry, certain, action, prune);
                (outcomes & Self::TRUE) << 1
                    | (outcomes & Self::FALSE) >> 1
                    | (outcomes & Self::QUIT)
            }
            Self::And(terms) | Self::Or(terms) | Self::Comma(terms) => {
                let (initial, continues) = match self {
                    Self::Or(_) => (Self::FALSE, Self::FALSE),
                    Self::Comma(_) => (Self::TRUE, Self::RETURNS),
                    _ => (Self::TRUE, Self::TRUE),
                };
                let mut outcomes = initial;
                for term in terms {
                    if outcomes & continues == 0 {
                        break;
                    }
                    let finished = outcomes & !continues;
                    outcomes =
                        finished | term.outcomes(entry, certain && finished == 0, action, prune);
                }
                outcomes
            }
        }
    }
}

/// The tests before an action as an expression that ends in the action, so
/// evaluating it says whether the action runs. Words after the action cannot
/// change that, so a group the action sits in need not be closed. `None` for
/// a primary with unknown syntax or a malformed expression.
pub(super) fn find_expression(tests: &[Word]) -> Option<FindExpression> {
    fn operator_at(words: &[Word], at: usize) -> Option<FindOperator> {
        words.get(at)?.as_literal().and_then(find_operator)
    }
    fn comma(words: &[Word], at: &mut usize, placed: &mut bool) -> Option<FindExpression> {
        let first = or(words, at, placed)?;
        if operator_at(words, *at) != Some(Comma) {
            return Some(first);
        }
        let mut terms = vec![first];
        while operator_at(words, *at) == Some(Comma) {
            *at += 1;
            terms.push(or(words, at, placed)?);
        }
        Some(FindExpression::Comma(terms))
    }
    fn or(words: &[Word], at: &mut usize, placed: &mut bool) -> Option<FindExpression> {
        let mut alternatives = vec![and(words, at, placed)?];
        while operator_at(words, *at) == Some(Or) {
            *at += 1;
            alternatives.push(and(words, at, placed)?);
        }
        Some(FindExpression::Or(alternatives))
    }
    fn and(words: &[Word], at: &mut usize, placed: &mut bool) -> Option<FindExpression> {
        let mut terms = Vec::new();
        loop {
            match words.get(*at).map(Word::as_literal) {
                None => {
                    if !*placed {
                        *placed = true;
                        terms.push(FindExpression::Action);
                    }
                    break;
                }
                Some(word) => match word.and_then(find_operator) {
                    Some(Or | Close | Comma) => break,
                    Some(And) => *at += 1,
                    _ => terms.push(primary(words, at, placed)?),
                },
            }
        }
        (!terms.is_empty()).then_some(FindExpression::And(terms))
    }
    fn primary(words: &[Word], at: &mut usize, placed: &mut bool) -> Option<FindExpression> {
        let Some(word) = words.get(*at) else {
            if *placed {
                return None;
            }
            *placed = true;
            return Some(FindExpression::Action);
        };
        *at += 1;
        let mut value = || {
            let value = words.get(*at)?.as_literal().map(str::to_owned);
            *at += 1;
            Some(value)
        };
        let word = word.as_literal()?;
        match find_operator(word) {
            Some(Not) => return Some(FindExpression::Not(Box::new(primary(words, at, placed)?))),
            Some(Open) => {
                let group = comma(words, at, placed)?;
                match words.get(*at) {
                    Some(word) if word.as_literal().and_then(find_operator) == Some(Close) => {
                        *at += 1;
                    }
                    None => {}
                    Some(_) => return None,
                }
                return Some(group);
            }
            Some(Comma) => return None,
            _ => {}
        }
        Some(match word {
            "-name" => value()?.map_or(FindExpression::Undecided, |value| {
                FindExpression::Name(value, false)
            }),
            "-iname" => value()?.map_or(FindExpression::Undecided, |value| {
                FindExpression::Name(value, true)
            }),
            "-path" | "-wholename" => value()?.map_or(FindExpression::Undecided, |value| {
                FindExpression::Path(value, false)
            }),
            "-ipath" | "-iwholename" => value()?.map_or(FindExpression::Undecided, |value| {
                FindExpression::Path(value, true)
            }),
            "-type" => value()?.map_or(FindExpression::Undecided, FindExpression::Type),
            _ if find_always_true(word) => {
                if find_fixed_value_test(word) {
                    value()?;
                }
                FindExpression::Always
            }
            _ if find_value_test(word) => {
                value()?;
                FindExpression::Undecided
            }
            "-prune" => FindExpression::Prune,
            "-quit" => FindExpression::Quit,
            "-false" => FindExpression::Never,
            "-exec-batch" => FindExpression::Always,
            _ => FindExpression::Undecided,
        })
    }
    let (mut at, mut placed) = (0, false);
    let expression = comma(tests, &mut at, &mut placed)?;
    (at == tests.len() && placed).then_some(expression)
}
