use std::collections::HashMap;
use std::ffi::OsStr;

mod error;
mod parser;
mod scanner;

pub mod ast;
pub mod token;

pub use error::Error;
pub use parser::Parser;
use token::Token;

/// A lexical token and its range in the source text.
///
/// `start..end` is a half-open range whose offsets are measured in Unicode
/// scalar values, the same coordinate system used by positions in [`ast`].
/// [`tokenize_source`] omits scanner-inserted semicolons, which have no
/// source range; [`tokens_as_parsed`] keeps them with `start == end`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalToken {
    pub start: usize,
    pub end: usize,
    pub token: Token,
}

/// Tokenize Go source and return each token with its source range.
///
/// Whitespace and scanner-inserted semicolons are not returned.
pub fn tokenize_source<S: AsRef<str>>(source: S) -> anyhow::Result<Vec<LexicalToken>> {
    scanner::Scanner::from(source).tokenize()
}

/// The tokens the parser reads from Go source, in order, up to the first
/// lexical error: comments included, and each semicolon the scanner inserts
/// at a line break as a token with an empty range (`start == end`).
///
/// Local addition to the vendored crate. The parser scans lazily, so it reads
/// (and may recurse through) every one of these before it meets the error;
/// a caller sizing the parser's recursion reads this stream, not
/// [`tokenize_source`], which drops inserted semicolons and fails whole.
pub fn tokens_as_parsed<S: AsRef<str>>(source: S) -> Vec<LexicalToken> {
    let mut scanner = scanner::Scanner::from(source);
    let mut tokens = Vec::new();
    while let Ok(Some((start, token))) = scanner.next_token() {
        let end = scanner.position();
        tokens.push(LexicalToken { start, end, token });
    }
    tokens
}

/// parse source code to `ast::File`
pub fn parse_source<S: AsRef<str>>(source: S) -> anyhow::Result<ast::File> {
    parser::Parser::from(source).parse_file()
}

/// parse source code from given path to  `ast::File`
pub fn parse_file<P: AsRef<std::path::Path>>(path: P) -> anyhow::Result<ast::File> {
    parser::Parser::from_file(path)?.parse_file()
}

/// parse a directory to packages
pub fn parse_dir<P: AsRef<std::path::Path>>(
    dir_path: P,
) -> anyhow::Result<HashMap<String, ast::Package>> {
    let go = &OsStr::new("go");
    let mut result = HashMap::new();
    for file in std::fs::read_dir(&dir_path)? {
        let path = file?.path();
        if path.extension() == Some(go) {
            let file = parse_file(&path)?;
            result
                .entry(String::from(&file.pkg_name.name))
                .or_insert(ast::Package {
                    // FIXME: here will be executed in every loop
                    path: dir_path.as_ref().into(),
                    files: vec![],
                })
                .files
                .push(file);
        }
    }

    Ok(result)
}
