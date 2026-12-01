use crate::shell::lex::{RedirKind, Seg, WordTok};

use super::{ShellItem, parse_source};

fn word_text(word: &WordTok) -> String {
    word.segs
        .iter()
        .map(|seg| match seg {
            Seg::Literal { text, .. } => text.as_str(),
            _ => panic!("expected literal word"),
        })
        .collect()
}

#[test]
fn heredoc_and_same_line_file_redirect_are_ordered() {
    let items = parse_source("cat <<EOF > /etc/motd\nhi\nEOF");
    let ShellItem::Pipeline { cmds, .. } = &items[0] else {
        panic!("expected pipeline");
    };
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].redirs.len(), 2);
    assert_eq!(cmds[0].redirs[0].kind, RedirKind::HereDoc);
    let heredoc = cmds[0].redirs[0].heredoc.as_ref().unwrap();
    assert_eq!(heredoc.body, "hi\n");
    assert!(!heredoc.quoted);
    assert_eq!(cmds[0].redirs[1].kind, RedirKind::Out);
    assert_eq!(
        word_text(cmds[0].redirs[1].target.as_ref().unwrap()),
        "/etc/motd"
    );
}

#[test]
fn heredoc_before_pipe_keeps_both_stages() {
    let items = parse_source("cat <<EOF | sh\nx\nEOF");
    let ShellItem::Pipeline { cmds, .. } = &items[0] else {
        panic!("expected pipeline");
    };
    assert_eq!(cmds.len(), 2);
    assert_eq!(word_text(&cmds[0].words[0]), "cat");
    assert_eq!(word_text(&cmds[1].words[0]), "sh");
    assert_eq!(cmds[0].redirs[0].kind, RedirKind::HereDoc);
}

#[test]
fn heredoc_body_does_not_change_function_structure() {
    let items = parse_source("f(){ cat <<EOF\n'\nEOF\n}; f");
    assert_eq!(items.len(), 2);
    let ShellItem::Function { body, .. } = &items[0] else {
        panic!("expected function");
    };
    assert!(matches!(body.as_slice(), [ShellItem::Pipeline { .. }]));
    assert!(
        matches!(&items[1], ShellItem::Pipeline { cmds, .. } if word_text(&cmds[0].words[0]) == "f")
    );
}
