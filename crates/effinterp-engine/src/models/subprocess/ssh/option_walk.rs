use crate::word::{Word, WordPart};

#[derive(Default)]
pub(super) struct SshOptions {
    pub(super) port: Option<u16>,
    pub(super) user: Option<SshOptionOperand>,
    pub(super) jumps: Vec<SshOptionOperand>,
    pub(super) config: Vec<SshOptionOperand>,
    pub(super) stdio_forward: Option<SshOptionOperand>,
    pub(super) config_file: bool,
    pub(super) no_command: bool,
    pub(super) no_stdin: bool,
    background: bool,
    pub(super) no_connect: bool,
    pub(super) subsystem: bool,
    pub(super) unresolved_options: bool,
}

pub(super) struct SshOptionOperand {
    pub(super) index: u32,
    pub(super) value: Word,
}

/// Walk client options before the destination, retaining argv indices for effect provenance.
pub(super) fn ssh_option_walk(argv: &[Word]) -> (usize, SshOptions, Vec<(u32, String)>) {
    const BOOLEAN: &str = "1246AaCfGghKkMNnqstTVvXxYyZ";
    const VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";

    let mut i = 1;
    let mut options = SshOptions::default();
    let mut unknown = Vec::new();
    while i < argv.len() {
        if argv[i].as_literal() == Some("--") {
            i += 1;
            break;
        }
        let prefix = argv[i].literal_prefix();
        if !prefix.starts_with('-') {
            break;
        }
        if argv[i].as_literal() == Some("-") {
            unknown.push((i as u32, "-".to_string()));
            options.unresolved_options = true;
            i += 1;
            continue;
        }
        if let Some(word) = argv[i].as_literal().filter(|word| word.starts_with("--")) {
            // OpenSSH has no long client options. Keep its usage exits
            // separate from other rejected spellings.
            options.unresolved_options |= matches!(word, "--help" | "--version");
            unknown.push((i as u32, word.to_string()));
            i += 1;
            continue;
        }
        let mut consumed_value = false;
        let mut invalid = false;
        for (offset, option) in prefix[1..].char_indices() {
            if BOOLEAN.contains(option) {
                options.no_command |= option == 'N';
                options.no_stdin |= matches!(option, 'n' | 'f');
                options.background |= option == 'f';
                options.no_connect |= matches!(option, 'G' | 'V' | 'Z' | '1' | 'h');
                options.subsystem |= option == 's';
                continue;
            }
            if !VALUE.contains(option) {
                invalid = true;
                break;
            }
            let suffix_at = 1 + offset + option.len_utf8();
            let suffix = word_suffix(&argv[i], suffix_at);
            let (index, value) = if suffix.as_literal() == Some("") {
                let Some(value) = argv.get(i + 1) else {
                    unknown.push((i as u32, argv[i].render_raw()));
                    options.unresolved_options = true;
                    i = argv.len();
                    consumed_value = true;
                    break;
                };
                (i + 1, value.clone())
            } else {
                (i, suffix)
            };
            if option == 'p'
                && value
                    .as_literal()
                    .and_then(|value| value.parse::<u16>().ok())
                    .is_none_or(|port| port == 0)
            {
                unknown.push((index as u32, value.render_raw()));
                options.unresolved_options = true;
            }
            if option == 'W'
                && (options.stdio_forward.is_some()
                    || !value.as_literal().is_some_and(|text| {
                        text.rsplit_once(':').is_some_and(|(host, port)| {
                            !host.is_empty()
                                && !host.contains(['[', ']', ':'])
                                && port.parse::<u16>().is_ok_and(|port| port != 0)
                        })
                    }))
            {
                unknown.push((index as u32, value.render_raw()));
                options.unresolved_options = true;
            }
            record_ssh_option(&mut options, option, index as u32, value);
            i += usize::from(index > i) + 1;
            consumed_value = true;
            break;
        }
        if consumed_value {
            continue;
        }
        if !invalid && word_suffix(&argv[i], prefix.len()).as_literal() != Some("") {
            invalid = true;
        }
        if invalid || prefix.len() == 1 {
            unknown.push((i as u32, argv[i].render_raw()));
            // A single rejected short option cannot hide the suffix of a
            // cluster or a computed option name.
            options.unresolved_options |= !argv[i]
                .as_literal()
                .is_some_and(|word| word.len() == 2 && word.as_bytes()[1].is_ascii_alphanumeric());
        }
        i += 1;
    }
    let mut configured = std::collections::BTreeSet::new();
    let option_errors = unknown.len();
    for option in &options.config {
        let Some((key, value)) = ssh_config_option(&option.value) else {
            continue;
        };
        if !configured.insert(key.clone()) {
            continue;
        }
        match (key.as_str(), value.as_literal()) {
            ("stdinnull", Some("yes")) => options.no_stdin = true,
            ("forkafterauthentication", Some("yes")) => {
                options.no_stdin = true;
                options.background = true;
            }
            ("stdinnull" | "forkafterauthentication", Some("no")) => {}
            ("sessiontype", Some("none")) => options.no_command = true,
            ("sessiontype", Some("default" | "subsystem")) if options.stdio_forward.is_some() => {
                unknown.push((option.index, option.value.render_raw()))
            }
            ("sessiontype", Some("subsystem")) => options.subsystem = true,
            ("sessiontype", Some("default")) => {}
            ("stdinnull" | "forkafterauthentication" | "sessiontype", _) => {
                unknown.push((option.index, option.value.render_raw()))
            }
            _ => {}
        }
    }
    if options.background
        && !options.no_command
        && options.stdio_forward.is_none()
        && i + 1 >= argv.len()
    {
        unknown.push((0, "ssh background session requires a remote command".into()));
    }
    options.unresolved_options |= unknown.len() != option_errors;
    (i.min(argv.len()), options, unknown)
}

fn record_ssh_option(options: &mut SshOptions, option: char, index: u32, value: Word) {
    let indexed = SshOptionOperand { index, value };
    match option {
        'Q' | 'O' => options.no_connect = true,
        'F' => options.config_file = true,
        'J' => options.jumps.push(indexed),
        'W' => options.stdio_forward = Some(indexed),
        'l' => options.user = Some(indexed),
        'o' => options.config.push(indexed),
        'p' => {
            options.port = indexed
                .value
                .as_literal()
                .and_then(|port| port.parse().ok())
        }
        _ => {}
    }
}

fn word_suffix(word: &Word, offset: usize) -> Word {
    let mut parts = word.parts.clone();
    let Some(WordPart::Literal(first)) = parts.first_mut() else {
        return word.clone();
    };
    if offset >= first.len() {
        parts.remove(0);
    } else {
        *first = first[offset..].to_string();
    }
    Word::new(parts)
}

/// Lowercase the literal SSH config key and preserve word parts in its value.
pub(super) fn ssh_config_option(word: &Word) -> Option<(String, Word)> {
    let WordPart::Literal(first) = word.parts.first()? else {
        return None;
    };
    let separator = first.find(|ch: char| ch == '=' || ch.is_whitespace())?;
    let key = first[..separator].to_ascii_lowercase();
    let mut value_start = separator + first[separator..].chars().next()?.len_utf8();
    while first[value_start..]
        .chars()
        .next()
        .is_some_and(char::is_whitespace)
    {
        value_start += first[value_start..].chars().next()?.len_utf8();
    }
    Some((key, word_suffix(word, value_start)))
}
