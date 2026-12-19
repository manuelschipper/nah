//! The stack a recursive-descent parser needs for one source, in units of
//! the nesting budget, read from the source's tokens before the parser runs.
//!
//! `syn` (Rust) and `gosyn` (Go) descend once per nesting level and drop the
//! AST they build the same way, so a source nested deep enough overflows the
//! analysis stack and aborts nah: a runtime reads that as "nah did not
//! block". `Frontend::parse_nesting` hands these estimates to
//! `lang::frontend`, which admits the parse to the shared
//! [`crate::nesting_budget::NestingBudget`] as one frame of that many units
//! (less the share of the uncounted stack reserve a parse may use), or
//! refuses the source with the nesting-limit refusal.
//!
//! The estimate counts one unit (`NESTING_UNIT_STACK_BYTES`, 32 KB) for every
//! token that may start one more level of the tree: each open bracket, and
//! along one expression spine each operator, each keyword that heads a nested
//! expression or type, and each `(...)` or `[...]` closed in a postfix chain
//! (`f(1)(1)...`). A Rust `<` costs two, and opens a generic list unless it
//! follows an operand outside a type, where it compares. A spine ends where
//! the parser has nothing left open on it: at `;`, at a match arm's `=>`, at
//! `,` outside an open generic list or closure parameter list (`|a, b|`),
//! and after a `{...}` that no operator, `else` or `as` continues. A Go
//! spine ends at each semicolon the scanner inserts at a line break, and at
//! a written `;` or `,` outside an `if`, `for` or `switch` header; a
//! statement's labels (`L:`), which `gosyn` parses one inside another, stay
//! on it past a `,`. An `else` returns a spine to where its `if` began, so
//! an `else if` chain takes one level per arm whatever its headers hold.
//! Measured on a debug build (the largest frames),
//! no construct needs more stack per level than these units allow: in `syn`,
//! 50 KB per generic `<`, 35 KB per `->`, 29 KB per `async {` and per
//! nested module, 30 KB per `&` or `*` type, 28 KB per slice or tuple type,
//! 22 KB per block, 14 to 16 KB per paren, call, array or `||`, 16 KB per
//! two-parameter closure, and 2.5 to 12 KB per unary operator, `@` binding,
//! `return`, `break` or `=`; in `gosyn`, 58 KB per `if func() bool {`
//! header, 34 KB per function literal, 14 to 24 KB per bracket, type or
//! block, 11 KB per label, 6 to 8 KB per `else if`. A left-associative chain
//! (`a.b().c()`, `1 + 1`) is parsed in a loop but builds a tree as deep as
//! it is long, which the drop and the uncounted AST visitors then recurse
//! through at about 0.5 to 1.5 KB per level, so its links cost a unit too:
//! an admitted source is about one budget deep at most, which those visitors
//! cross within the stack reserve.
//!
//! What a parser reads as a flat list adds no level: in Rust, attributes
//! (each doc comment is one), a match arm's or-pattern and range patterns
//! before its `if` guard, and the `A + B` bounds of a `trait` or `where`
//! header; in Go, the clauses of a `switch` or `select`.
//! Everything else only ever over-counts. Across the Rust files of this
//! repository and its dependencies, and the Go standard library, the
//! deepest needs 307 units in Rust and 943 in Go (a generated string
//! concatenation as deep as that); most need tens. A source nested past what
//! the budget has left is refused, not parsed.

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

/// The parse depth estimate along the token stream: the runs of every open
/// bracket frame, plus one for each open bracket.
struct SpineDepth {
    /// The units of the spine run directly inside each open frame, innermost
    /// last; the first is the source itself.
    runs: Vec<u32>,
    /// Units held by every frame but the innermost, and their brackets.
    enclosing: u32,
    deepest: u32,
}

impl SpineDepth {
    fn new() -> Self {
        Self {
            runs: vec![0],
            enclosing: 0,
            deepest: 0,
        }
    }

    fn top(&mut self) -> &mut u32 {
        self.runs.last_mut().expect("the source frame stays open")
    }

    fn observe(&mut self) {
        let here = self.enclosing.saturating_add(*self.top());
        self.deepest = self.deepest.max(here);
    }

    /// One more level along the innermost spine.
    fn link(&mut self, units: u32) {
        let top = self.top();
        *top = top.saturating_add(units);
        self.observe();
    }

    fn end_run(&mut self) {
        *self.top() = 0;
    }

    /// Restart the innermost spine at `units` the next part of it still
    /// holds.
    fn restart_run(&mut self, units: u32) {
        *self.top() = units;
    }

    /// The units of the innermost spine so far.
    fn run(&mut self) -> u32 {
        *self.top()
    }

    /// Continue an `if` chain at `else`: the arm nests one level below the
    /// `if` it follows, beside that `if`'s condition and block, whose links
    /// are no part of the chain's spine.
    fn continue_if_chain(&mut self, run_at_if: u32) {
        *self.top() = run_at_if.saturating_add(1);
        self.observe();
    }

    fn open(&mut self) {
        let held = self.top().saturating_add(1);
        self.enclosing = self.enclosing.saturating_add(held);
        self.runs.push(0);
        self.observe();
    }

    /// Close the innermost bracket. With `chained`, the closed group may be
    /// the next link of a postfix chain (`f(1)(1)`). An unmatched closer
    /// closes nothing.
    fn close(&mut self, chained: bool) {
        if self.runs.len() == 1 {
            return;
        }
        self.runs.pop();
        let held = self.top().saturating_add(1);
        self.enclosing = self.enclosing.saturating_sub(held);
        if chained {
            self.link(1);
        }
    }
}

/// What a Rust keyword tells the scan.
#[derive(Clone, Copy, PartialEq)]
enum RustKeywordRole {
    /// Heads a nested expression, type or item body: one level.
    Nests,
    /// A type, or an item's generic parameters, follows it.
    TypeFollows,
    /// Both.
    NestsBeforeType,
}

/// The Rust keywords the scan reads, and what each tells it.
const RUST_KEYWORDS: &[(&str, RustKeywordRole)] = {
    use RustKeywordRole::{Nests, NestsBeforeType, TypeFollows};
    &[
        ("as", NestsBeforeType),
        ("async", Nests),
        ("box", Nests),
        ("break", Nests),
        ("dyn", NestsBeforeType),
        ("enum", TypeFollows),
        ("fn", NestsBeforeType),
        ("for", Nests),
        ("if", Nests),
        ("impl", NestsBeforeType),
        ("in", Nests),
        ("let", Nests),
        ("loop", Nests),
        ("match", Nests),
        ("mod", Nests),
        ("move", Nests),
        ("return", Nests),
        ("static", Nests),
        ("struct", TypeFollows),
        ("trait", TypeFollows),
        ("type", TypeFollows),
        ("union", TypeFollows),
        ("unsafe", Nests),
        ("where", TypeFollows),
        ("while", Nests),
        ("yield", Nests),
    ]
};

/// Nesting-budget units `syn::parse_file` and the drop of its AST need for
/// `source`. A source the lexer rejects needs none: `syn` lexes the whole
/// file before it parses any of it.
pub(crate) fn rust_parse_units(source: &str) -> u32 {
    // `syn::parse_file` drops a byte-order mark and reads a first line that
    // starts `#!` as a shebang unless an inner attribute follows; both
    // readings are measured, so the one `syn` takes is too.
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let whole = rust_token_units(source);
    if !source.starts_with("#!") {
        return whole;
    }
    let after_first_line = source.find('\n').map_or("", |line_end| &source[line_end..]);
    whole.max(rust_token_units(after_first_line))
}

/// Which part of a match arm the scan is in, in a match's `{...}`.
#[derive(Clone, Copy, PartialEq)]
enum ArmPart {
    /// Before the `if` guard or the `=>`. `syn` reads or-patterns and range
    /// patterns as flat lists, so their `|`, `.` and `=` add no level.
    Pattern,
    /// The `if` guard: an expression.
    Guard,
    /// After the `=>`, up to the `,` or the block that ends the arm.
    Body,
}

/// What the last `|` of a list was.
#[derive(Clone, Copy, PartialEq)]
enum PipeRole {
    /// Opened a closure's parameter list.
    OpenedParams,
    /// Closed a closure's parameter list: a closure body starts.
    ClosedParams,
    /// A binary or, or the first half of `||` read as one.
    Binary,
}

/// One Rust token list (the file or one group) as the scan walks it.
struct RustTokenList {
    tokens: Vec<TokenTree>,
    next: usize,
    /// Open generic lists, inside which a `,` separates nested arguments
    /// rather than ending the spine. `syn` recurses into a generic list
    /// before it meets its `>` (or finds none), so every `<` that may open
    /// one counts as open: only a `<` that surely compares does not.
    open_generics: u32,
    /// A type is being read: after a single `:`, `->`, `as`, `impl`, `dyn`
    /// or an item keyword, up to an `=`, a `{` or the spine's end. A `<`
    /// here opens a generic list.
    type_context: bool,
    /// A `type` item, whose `=` is followed by a type too.
    type_item: bool,
    /// The previous `<` compared, so a `<` joined to it shifts.
    previous_lt_compared: bool,
    /// A closure's `|...|` parameter list is open: its `,` separates
    /// parameters, and every enclosing closure still has its body to parse.
    closure_params_open: bool,
    /// The previous token ends an operand, so a `|` after it is a binary or
    /// rather than a closure's parameter list.
    after_operand: bool,
    previous_pipe: Option<PipeRole>,
    /// The list is a match's arms, and where in the current arm the scan is.
    arms: Option<ArmPart>,
    /// Tokens since a `match` keyword, while its scrutinee is read: the
    /// first `{...}` after at least one of them holds the arms.
    match_scrutinee: Option<u32>,
    /// The spine's units where its last `if` began, which an `else` after
    /// that `if`'s block returns to.
    run_at_if: Option<u32>,
    /// A `trait` or `where` header runs up to its `{` or `;`. Outside a
    /// group it holds no expression, and `syn` reads its `A + B` bounds as
    /// a flat list.
    in_bounds_header: bool,
    /// The previous token closed a `{...}` group.
    after_block: bool,
    /// The previous tokens were `#` or `#!`, so a `[...]` is an attribute.
    attribute_pending: bool,
    previous_punct: Option<(char, Spacing)>,
    braced: bool,
    /// The list is an attribute's `[...]`, which no postfix chain continues.
    attribute: bool,
}

impl RustTokenList {
    fn new(stream: TokenStream, braced: bool, attribute: bool, arms: bool) -> Self {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        Self {
            tokens,
            next: 0,
            open_generics: 0,
            type_context: false,
            type_item: false,
            previous_lt_compared: false,
            closure_params_open: false,
            after_operand: false,
            previous_pipe: None,
            arms: arms.then_some(ArmPart::Pattern),
            match_scrutinee: None,
            run_at_if: None,
            in_bounds_header: false,
            after_block: false,
            attribute_pending: false,
            previous_punct: None,
            braced,
            attribute,
        }
    }

    /// End the spine at a `;`, a `,` or a block no token continues: a new
    /// statement, item, argument or match arm starts.
    fn end_spine(&mut self, depth: &mut SpineDepth) {
        depth.end_run();
        self.run_at_if = None;
        self.match_scrutinee = None;
        self.type_context = false;
        if self.arms.is_some() {
            self.arms = Some(ArmPart::Pattern);
        }
    }
}

/// Whether `tree`, right after a `{...}` group, continues that group's
/// expression (`} else`, `}.await`, `} as T`, `}(x)`) rather than starting
/// the next statement or item.
fn continues_after_block(tree: &TokenTree) -> bool {
    match tree {
        TokenTree::Punct(punct) => !matches!(punct.as_char(), ';' | ',' | '#' | '\''),
        TokenTree::Ident(ident) => ident == "else" || ident == "as",
        TokenTree::Group(group) => group.delimiter() != Delimiter::Brace,
        TokenTree::Literal(_) => false,
    }
}

fn rust_token_units(source: &str) -> u32 {
    let Ok(stream) = source.parse::<TokenStream>() else {
        return 0;
    };
    let mut depth = SpineDepth::new();
    // Groups nest as deep as the source, so the scan keeps its own stack.
    let mut lists = vec![RustTokenList::new(stream, false, false, false)];
    loop {
        let list = lists
            .last_mut()
            .expect("the file's list stays until the scan ends");
        let Some(tree) = list.tokens.get(list.next).cloned() else {
            let closed = lists.pop().expect("a list is open");
            let Some(parent) = lists.last_mut() else {
                break;
            };
            depth.close(!closed.attribute && !closed.braced);
            parent.after_block = closed.braced;
            continue;
        };
        let index = list.next;
        list.next += 1;
        if std::mem::take(&mut list.after_block) && !continues_after_block(&tree) {
            list.end_spine(&mut depth);
        }
        let previous_punct = list.previous_punct.take();
        let previous_pipe = list.previous_pipe.take();
        let after_operand = std::mem::replace(&mut list.after_operand, false);
        let attribute = std::mem::take(&mut list.attribute_pending);
        let in_pattern = list.arms == Some(ArmPart::Pattern);
        let next_is = |ch: char| matches!(list.tokens.get(index + 1), Some(TokenTree::Punct(next)) if next.as_char() == ch);
        if let Some(count) = list.match_scrutinee.as_mut() {
            *count += 1;
        }
        match tree {
            TokenTree::Group(group) => {
                depth.open();
                let braced = group.delimiter() == Delimiter::Brace;
                let arms = braced && list.match_scrutinee.is_some_and(|count| count > 1);
                if braced {
                    list.match_scrutinee = None;
                    list.in_bounds_header = false;
                    list.type_context = false;
                }
                list.after_operand = !braced;
                let attribute = attribute && group.delimiter() == Delimiter::Bracket;
                lists.push(RustTokenList::new(group.stream(), braced, attribute, arms));
            }
            TokenTree::Punct(punct) => {
                list.previous_punct = Some((punct.as_char(), punct.spacing()));
                match punct.as_char() {
                    ';' => {
                        list.end_spine(&mut depth);
                        list.open_generics = 0;
                        list.in_bounds_header = false;
                        list.closure_params_open = false;
                        list.type_item = false;
                    }
                    '+' if list.in_bounds_header && list.open_generics == 0 => depth.end_run(),
                    ',' if list.open_generics == 0 && !list.closure_params_open => {
                        list.end_spine(&mut depth);
                    }
                    '#' => list.attribute_pending = true,
                    // `#!` opens an inner attribute, not a negation.
                    '!' if attribute => list.attribute_pending = true,
                    // A single `:` (not `::`) is followed by a type.
                    ':' => {
                        let path = matches!(previous_punct, Some((':', Spacing::Joint)))
                            || punct.spacing() == Spacing::Joint && next_is(':');
                        list.type_context |= !path;
                    }
                    ',' | '\'' | '$' => {}
                    '|' | '.' | '=' if in_pattern => {}
                    '|' => {
                        let role = if list.closure_params_open {
                            list.closure_params_open = false;
                            PipeRole::ClosedParams
                        } else if previous_pipe == Some(PipeRole::Binary)
                            && matches!(previous_punct, Some(('|', Spacing::Joint)))
                            || after_operand
                        {
                            PipeRole::Binary
                        } else {
                            list.closure_params_open = true;
                            PipeRole::OpenedParams
                        };
                        list.previous_pipe = Some(role);
                        depth.link(1);
                    }
                    '<' => {
                        let compares_or_shifts = punct.spacing() == Spacing::Joint && next_is('=')
                            || list.previous_lt_compared
                                && matches!(previous_punct, Some(('<', Spacing::Joint)));
                        let compares = compares_or_shifts
                            || after_operand && list.open_generics == 0 && !list.type_context;
                        list.previous_lt_compared = compares;
                        if !compares {
                            list.open_generics += 1;
                        }
                        depth.link(2);
                    }
                    // A match arm's body is no deeper than its pattern.
                    '>' if matches!(previous_punct, Some(('=', Spacing::Joint))) => {
                        depth.end_run();
                        if list.arms.is_some() {
                            list.arms = Some(ArmPart::Body);
                        }
                    }
                    // `->` is followed by a type.
                    '>' if matches!(previous_punct, Some(('-', Spacing::Joint))) => {
                        list.type_context = true;
                        depth.link(1);
                    }
                    '>' => {
                        if !(punct.spacing() == Spacing::Joint && next_is('=')) {
                            list.open_generics = list.open_generics.saturating_sub(1);
                        }
                        depth.link(1);
                    }
                    '=' => {
                        if list.open_generics == 0 && !list.type_item {
                            list.type_context = false;
                        }
                        depth.link(1);
                    }
                    _ => depth.link(1),
                }
            }
            TokenTree::Ident(ident) => {
                let role = RUST_KEYWORDS
                    .iter()
                    .find(|(keyword, _)| ident == keyword)
                    .map(|(_, role)| *role);
                let nests = matches!(
                    role,
                    Some(RustKeywordRole::Nests | RustKeywordRole::NestsBeforeType)
                );
                list.after_operand = !nests;
                if in_pattern && ident == "if" {
                    list.arms = Some(ArmPart::Guard);
                }
                if ident == "trait" || ident == "where" {
                    list.in_bounds_header = true;
                }
                if ident == "match" {
                    list.match_scrutinee = Some(0);
                }
                if matches!(
                    role,
                    Some(RustKeywordRole::TypeFollows | RustKeywordRole::NestsBeforeType)
                ) {
                    list.type_context = true;
                    list.type_item |= ident == "type";
                }
                if ident == "if" {
                    list.run_at_if = Some(depth.run());
                }
                if ident == "else"
                    && let Some(run_at_if) = list.run_at_if
                {
                    depth.continue_if_chain(run_at_if);
                }
                if nests {
                    depth.link(1);
                }
            }
            TokenTree::Literal(_) => list.after_operand = true,
        }
    }
    depth.deepest
}

/// The scan's state in one Go bracket frame.
#[derive(Default)]
struct GoFrame {
    /// The spine's units where this frame's last `if` began, which an
    /// `else` returns to. Only the `if` whose block just closed can have
    /// been the last one at this frame's level.
    run_at_if: Option<u32>,
    /// Inside an `if`, `for` or `switch` header, up to the semicolon the
    /// scanner inserts at the end of its line: its written `;` and `,`
    /// separate the init statement and condition, not statements.
    in_header: bool,
    /// A statement may start here, so `L:` is a label.
    statement_start: bool,
    /// Units of the labels on the current statement, which `gosyn` parses
    /// one inside another and which a `,` does not end.
    statement_prefix: u32,
    /// After `case` or `default`, up to the `:` that starts its clause.
    case_head: bool,
}

/// Nesting-budget units `gosyn::parse_source` and the drop of its AST need
/// for `source`, read from the token stream the parser itself reads, so a
/// spine ends at each semicolon the scanner inserts at a line break, and the
/// tokens before a lexical error, which the lazy parser descends through
/// before it meets the error, are counted.
pub(crate) fn go_parse_units(source: &str) -> u32 {
    use gosyn::token::{Keyword, LitKind, Operator, Token};
    let tokens: Vec<_> = gosyn::tokens_as_parsed(source)
        .into_iter()
        .filter(|token| !matches!(token.token, Token::Comment(_)))
        .collect();
    let mut depth = SpineDepth::new();
    let mut frames = vec![GoFrame {
        statement_start: true,
        ..GoFrame::default()
    }];
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        index += 1;
        let frame = frames.last_mut().expect("the source frame stays open");
        let statement_start = std::mem::take(&mut frame.statement_start);
        match &token.token {
            Token::Comment(_) => {}
            Token::Operator(Operator::ParenLeft | Operator::BarackLeft) => {
                depth.open();
                frames.push(GoFrame::default());
            }
            Token::Operator(Operator::BraceLeft) => {
                depth.open();
                frames.push(GoFrame {
                    statement_start: true,
                    ..GoFrame::default()
                });
            }
            Token::Operator(
                close @ (Operator::ParenRight | Operator::BarackRight | Operator::BraceRight),
            ) => {
                if frames.len() > 1 {
                    frames.pop();
                }
                depth.close(*close != Operator::BraceRight);
            }
            Token::Operator(Operator::SemiColon) => {
                let inserted = token.start == token.end;
                if inserted || !frame.in_header {
                    frame.in_header = false;
                    frame.statement_prefix = 0;
                    frame.statement_start = true;
                    depth.end_run();
                }
            }
            Token::Operator(Operator::Comma) => {
                if !frame.in_header {
                    depth.restart_run(frame.statement_prefix);
                }
            }
            Token::Operator(Operator::Colon) => {
                if std::mem::take(&mut frame.case_head) {
                    frame.statement_start = true;
                    depth.end_run();
                }
            }
            // `L:` at a statement's start labels the statement after it,
            // which `gosyn` parses inside the label.
            Token::Literal(LitKind::Ident, _)
                if statement_start
                    && matches!(
                        tokens.get(index).map(|next| &next.token),
                        Some(Token::Operator(Operator::Colon))
                    ) =>
            {
                index += 1;
                depth.link(1);
                frame.statement_prefix = depth.run();
                frame.statement_start = true;
            }
            Token::Literal(..) => {}
            Token::Keyword(Keyword::If) => {
                frame.run_at_if = Some(depth.run());
                frame.in_header = true;
                depth.link(1);
            }
            Token::Keyword(Keyword::For | Keyword::Switch) => {
                frame.in_header = true;
                depth.link(1);
            }
            Token::Keyword(Keyword::Else) => {
                if let Some(run_at_if) = frame.run_at_if {
                    depth.continue_if_chain(run_at_if);
                }
            }
            // A switch or select clause list is flat.
            Token::Keyword(Keyword::Case | Keyword::Default) => {
                frame.case_head = true;
                frame.statement_prefix = 0;
                depth.end_run();
            }
            Token::Operator(_) => depth.link(1),
            Token::Keyword(
                Keyword::Chan
                | Keyword::Defer
                | Keyword::Func
                | Keyword::Go
                | Keyword::Interface
                | Keyword::Map
                | Keyword::Range
                | Keyword::Return
                | Keyword::Select
                | Keyword::Struct,
            ) => depth.link(1),
            Token::Keyword(_) => {}
        }
    }
    depth.deepest
}
