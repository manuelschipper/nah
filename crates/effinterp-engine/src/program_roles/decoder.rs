use super::{ProgramMode, ProgramRoleKind, program_role};

/// Whether an unmodeled decoder may print transformed request bytes. Unknown
/// argument words can select a mode unless the program's grammar excludes it.
pub(crate) fn decodes(program: &str, arguments: impl Iterator<Item = Option<String>>) -> bool {
    let Some(role) = program_role(program, ProgramRoleKind::Decoder) else {
        return false;
    };
    let Some(mode) = role.mode else {
        return true;
    };
    let words = arguments.collect::<Vec<_>>();
    // The options before `--`: an unknown word could be `--` itself, so it
    // ends nothing.
    let options = words
        .iter()
        .take_while(|word| word.as_deref() != Some("--"))
        .collect::<Vec<_>>();
    let unknown = options.iter().any(|word| word.is_none());
    let known = || options.iter().filter_map(|word| word.as_deref());
    // The short options a word clusters (`-dc`), up to the first that takes a
    // value, which is the rest of the word.
    let letters = |valued: &'static str| {
        known()
            .filter(|word| word.len() > 1 && word.starts_with('-') && !word.starts_with("--"))
            .flat_map(move |word| {
                let mut ended = false;
                word[1..].chars().take_while(move |letter| {
                    let take = !ended;
                    ended |= valued.contains(*letter);
                    take
                })
            })
    };
    let long = |names: &[&str]| {
        known().any(|word| {
            let name = word.split_once('=').map_or(word, |(name, _)| name);
            names.contains(&name)
        })
    };
    match mode {
        ProgramMode::Gpg => {
            // With no command, gpg may infer decryption from its input.
            // Verification copies the signed data only with an output option.
            let decrypting = letters("oruzfNR").any(|letter| letter == 'd')
                || long(&["--decrypt", "--decrypt-files", "--dearmor", "--dearmour"]);
            let other_command = letters("oruzfNR").any(|letter| "esbckKh".contains(letter))
                || long(GPG_OTHER_COMMANDS);
            let verify_output = long(&["--verify"])
                && (long(&["--output"]) || letters("oruzfNR").any(|l| l == 'o'));
            decrypting || verify_output || !other_command
        }
        ProgramMode::Age => {
            letters("oirRj").any(|letter| letter == 'd')
                || long(&["--decrypt"])
                || unknown
                    && !letters("oirRj").any(|letter| "erRpa".contains(letter))
                    && !long(&[
                        "--encrypt",
                        "--recipient",
                        "--recipients-file",
                        "--passphrase",
                        "--armor",
                    ])
        }
        ProgramMode::Ccrypt => {
            unknown || {
                // The last mode option wins.
                let mode = known()
                    .flat_map(|word| {
                        let letters: Vec<char> = if let Some(name) = word.strip_prefix("--") {
                            match name {
                                "encrypt" => vec!['e'],
                                "decrypt" => vec!['d'],
                                "cat" => vec!['c'],
                                "unixcrypt" => vec!['u'],
                                "keychange" => vec!['x'],
                                _ => vec![],
                            }
                        } else if word.len() > 1 && word.starts_with('-') {
                            let mut ended = false;
                            word[1..]
                                .chars()
                                .take_while(|letter| {
                                    let take = !ended;
                                    ended |= "KkEHSP".contains(*letter);
                                    take
                                })
                                .collect()
                        } else {
                            vec![]
                        };
                        letters
                    })
                    .filter(|letter| "edcux".contains(*letter))
                    .next_back();
                matches!(mode, Some('d' | 'c' | 'u'))
            }
        }
        ProgramMode::FirstOperand => words.first().is_some_and(|command| {
            command
                .as_deref()
                .is_none_or(|command| role.arguments.contains(&[command].as_slice()))
        }),
        ProgramMode::FirstNonOption => words
            .iter()
            .find(|word| word.as_deref().is_none_or(|word| !word.starts_with('-')))
            .is_some_and(|command| {
                command
                    .as_deref()
                    .is_none_or(|command| role.arguments.contains(&[command].as_slice()))
            }),
        ProgramMode::Decompress | ProgramMode::ExtractOrDecompress => {
            unknown
                || letters("oqwSbmsp").any(|letter| {
                    letter == 'd' || mode == ProgramMode::ExtractOrDecompress && letter == 'x'
                })
                || long(&["--decompress"])
                || mode == ProgramMode::ExtractOrDecompress && long(&["--uncompress", "--extract"])
        }
        _ => unreachable!("unexpected decoder mode: {mode:?}"),
    }
}

/// gpg's commands other than decryption, of which it runs one per call.
const GPG_OTHER_COMMANDS: &[&str] = &[
    "--verify",
    "--verify-files",
    "--version",
    "--help",
    "--warranty",
    "--dump-options",
    "--list-keys",
    "--list-public-keys",
    "--list-secret-keys",
    "--list-signatures",
    "--list-sigs",
    "--check-signatures",
    "--check-sigs",
    "--fingerprint",
    "--list-packets",
    "--list-config",
    "--sign",
    "--clear-sign",
    "--clearsign",
    "--detach-sign",
    "--encrypt",
    "--encrypt-files",
    "--symmetric",
    "--store",
    "--enarmor",
    "--enarmour",
    "--export",
    "--export-secret-keys",
    "--export-secret-subkeys",
    "--export-ssh-key",
    "--export-ownertrust",
    "--import",
    "--import-ownertrust",
    "--recv-keys",
    "--send-keys",
    "--search-keys",
    "--refresh-keys",
    "--fetch-keys",
    "--locate-keys",
    "--locate-external-keys",
    "--show-keys",
    "--gen-key",
    "--generate-key",
    "--full-gen-key",
    "--full-generate-key",
    "--quick-gen-key",
    "--quick-generate-key",
    "--quick-add-key",
    "--quick-add-uid",
    "--quick-revoke-uid",
    "--quick-set-expire",
    "--quick-sign-key",
    "--edit-key",
    "--sign-key",
    "--lsign-key",
    "--delete-keys",
    "--delete-secret-keys",
    "--delete-secret-and-public-key",
    "--gen-revoke",
    "--generate-revocation",
    "--passwd",
    "--print-md",
    "--print-mds",
    "--gen-random",
    "--gen-prime",
    "--card-status",
    "--card-edit",
    "--change-pin",
    "--update-trustdb",
    "--check-trustdb",
    "--tofu-policy",
    "--list-gcrypt-config",
];
