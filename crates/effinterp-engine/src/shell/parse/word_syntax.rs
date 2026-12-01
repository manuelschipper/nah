use crate::shell::lex::{Seg, WordTok};

use super::ShellAssignment;

/// The word's full text when it is a single unquoted literal segment.
pub(crate) fn unquoted_literal_text(w: &WordTok) -> Option<String> {
    match w.segs.as_slice() {
        [
            Seg::Literal {
                text,
                quoted: false,
            },
        ] => Some(text.clone()),
        _ => None,
    }
}

/// The command name a head word spelled only from literal text looks up after
/// quote removal: `'exec'`, `\exec`, and `e"xec"` all run the `exec` builtin.
/// Quoting such a word suppresses only alias expansion.
pub(crate) fn command_name_text(w: &WordTok) -> Option<String> {
    let mut name = String::new();
    for seg in &w.segs {
        let Seg::Literal { text, .. } = seg else {
            return None;
        };
        name.push_str(text);
    }
    (!name.is_empty()).then_some(name)
}

/// Split NAME=rest or NAME[index]=rest (also with +=) after an unquoted
/// identifier. The subscript retains its expansions separately from the value.
pub(crate) fn split_shell_assignment(w: &WordTok) -> Option<ShellAssignment> {
    let Some(Seg::Literal {
        text,
        quoted: false,
    }) = w.segs.first()
    else {
        return None;
    };
    if let Some(eq) = text.find('=') {
        let (name, append) = match text[..eq].strip_suffix('+') {
            Some(name) => (name, true),
            None => (&text[..eq], false),
        };
        if is_identifier(name) {
            return Some(ShellAssignment {
                name: name.to_string(),
                subscript: None,
                value: assignment_value(w, &text[eq + 1..], 1),
                append,
                span: w.span,
            });
        }
    } else if w.segs.len() == 1 {
        return None;
    }
    let (name, first) = text.split_once('[')?;
    is_identifier(name).then(|| split_indexed_assignment(w, name, first))?
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(crate::shell::lex::is_name_start)
        && name.chars().all(crate::shell::lex::is_name_char)
}

fn split_indexed_assignment(w: &WordTok, name: &str, first: &str) -> Option<ShellAssignment> {
    let mut index = Vec::new();
    for (position, seg) in w.segs.iter().enumerate() {
        let text = match seg {
            Seg::Literal {
                text,
                quoted: false,
            } => {
                if position == 0 {
                    first
                } else {
                    text
                }
            }
            _ => {
                index.push(seg.clone());
                continue;
            }
        };
        if let Some((close, append, value)) = text.match_indices(']').find_map(|(close, _)| {
            let rest = &text[close + 1..];
            rest.strip_prefix('=')
                .map(|value| (close, false, value))
                .or_else(|| rest.strip_prefix("+=").map(|value| (close, true, value)))
        }) {
            push_literal(&mut index, &text[..close]);
            return Some(ShellAssignment {
                name: name.to_string(),
                subscript: Some(WordTok {
                    segs: index,
                    span: w.span,
                }),
                value: assignment_value(w, value, position + 1),
                append,
                span: w.span,
            });
        }
        push_literal(&mut index, text);
    }
    None
}

fn assignment_value(w: &WordTok, text: &str, rest: usize) -> WordTok {
    let mut segs = Vec::new();
    push_literal(&mut segs, text);
    segs.extend(w.segs[rest..].iter().cloned());
    WordTok { segs, span: w.span }
}

fn push_literal(segs: &mut Vec<Seg>, text: &str) {
    if !text.is_empty() {
        segs.push(Seg::Literal {
            text: text.to_string(),
            quoted: false,
        });
    }
}
