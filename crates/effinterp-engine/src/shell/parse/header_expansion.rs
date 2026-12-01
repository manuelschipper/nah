use crate::shell::lex::{Seg, Tok};

use super::ShellItem;

/// Record command-capable header expansions that bypass regular word evaluation.
pub(super) fn retain_header_expansion(tok: &Tok, items: &mut Vec<ShellItem>) {
    if let Tok::Word(word) = tok
        && word
            .segs
            .iter()
            .any(|seg| matches!(seg, Seg::CommandSub { .. }) || unwalked_header_seg(seg))
    {
        items.push(ShellItem::UnwalkedExpansion { span: word.span });
    }
}

/// A command-capable expansion no header evaluates.
pub(super) fn unwalked_header_seg(seg: &Seg) -> bool {
    matches!(
        seg,
        Seg::Param {
            unwalked_substitution: true,
            ..
        } | Seg::UnwalkedParamSub
            | Seg::Arith { .. }
            | Seg::ProcSub { .. }
            | Seg::ArrayLit { .. }
    )
}
