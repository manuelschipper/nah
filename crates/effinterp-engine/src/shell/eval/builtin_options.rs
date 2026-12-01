//! The options of the builtins whose output or code the walk follows. bash's
//! `eval`, `source` and `.` take none, `printf` takes `-v NAME` and
//! `export` takes `-f`, `-n` and `-p`; `--` ends them and `--help` prints
//! the builtin's help instead of running it. Any other leading option word
//! is one the builtin rejects, and the walk reads the command without it, as
//! `exec::rejected_words` reads a model's argv: the builtin passes on and
//! runs what it does without that word. The walk models bash's builtins
//! themselves, so no gap is stated for the word. `echo` takes no options it
//! rejects: it prints them.

use crate::shell::Converted;

/// The argv positions of the option words builtin `name` rejects, or none
/// when `--help` ends the invocation first.
pub(super) fn rejected_builtin_options(name: &str, argv: &[Converted]) -> Vec<usize> {
    let accepted = match name {
        "eval" | "source" | "." => "",
        "printf" => "v",
        "export" => "fnp",
        _ => return Vec::new(),
    };
    let mut rejected = Vec::new();
    for (index, word) in argv.iter().enumerate().skip(1) {
        let Some(text) = word.word.as_literal() else {
            break;
        };
        if text == "--help" {
            return Vec::new();
        }
        if text == "--" || text.len() < 2 || !text.starts_with('-') {
            break;
        }
        // `printf -v NAME`: the option takes its value, then the format.
        if name == "printf" && text.starts_with("-v") {
            break;
        }
        if text.starts_with("--") || !text[1..].chars().all(|flag| accepted.contains(flag)) {
            rejected.push(index);
        }
    }
    rejected
}
