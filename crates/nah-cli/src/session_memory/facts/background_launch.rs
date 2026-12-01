//! Background launches inferred from the call's shell text.

use nah_effinterp::{ProgramCapability, wrapper_has_capability};

/// Whether a shell command can leave something it launches running after
/// the call returns: a background `&`, `nohup`, `setsid`, `disown`, or a
/// detached multiplexer.
pub(super) fn leaves_running(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut quote = None;
    for (index, byte) in bytes.iter().enumerate() {
        match (quote, byte) {
            (Some(open), _) if *byte == open => quote = None,
            (Some(_), _) => {}
            (None, b'\'' | b'"') => quote = Some(*byte),
            (None, b'&') => {
                let before = index.checked_sub(1).map(|at| bytes[at]);
                let after = bytes.get(index + 1);
                if !matches!(before, Some(b'&' | b'>' | b'<'))
                    && !matches!(after, Some(b'&' | b'>'))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    command
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .any(|word| {
            word == "disown" || wrapper_has_capability(word, ProgramCapability::BackgroundLaunch)
        })
        || command.contains("tmux new") && command.contains("-d")
        || command.contains("screen -d")
}

#[cfg(test)]
mod tests {
    use super::leaves_running;

    #[test]
    fn a_launch_left_running_is_told_apart_from_sequencing_and_redirection() {
        assert!(leaves_running("(sleep 30; sh later.sh) &"));
        assert!(leaves_running("nohup ./serve.sh > log 2>&1"));
        assert!(!leaves_running("make test && make lint"));
        assert!(!leaves_running("sh run.sh > out.log 2>&1"));
        assert!(!leaves_running("echo 'a & b'"));
    }
}
