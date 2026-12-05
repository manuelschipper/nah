//! `mixes_scripts` over generated hosts: the properties its documentation
//! states, rather than the individual lookalikes in `labels.rs`.

use nah_proto::labels::host_script::mixes_scripts;

/// Sample characters per script, each stable under UTS #46 mapping (lowercase,
/// no compatibility forms) so a label of one script's samples stays in it.
const SCRIPTS: [(&str, &[char]); 10] = [
    ("Latin", &['a', 'b', 'z', '\u{e9}', '\u{fc}']),
    ("Cyrillic", &['\u{430}', '\u{431}', '\u{43f}', '\u{44f}']),
    ("Greek", &['\u{3b1}', '\u{3b2}', '\u{3c9}']),
    ("Arabic", &['\u{627}', '\u{628}', '\u{645}']),
    ("Hebrew", &['\u{5d0}', '\u{5d1}', '\u{5ea}']),
    ("Han", &['\u{6f22}', '\u{5b57}', '\u{65e5}']),
    ("Hiragana", &['\u{3042}', '\u{306e}', '\u{3072}']),
    ("Katakana", &['\u{30a2}', '\u{30c9}', '\u{30e1}']),
    ("Hangul", &['\u{d55c}', '\u{ae00}', '\u{ac00}']),
    ("Bopomofo", &['\u{3105}', '\u{3106}', '\u{3107}']),
];

/// Unordered script pairs UTS #39 joins into one writing system, so a label of
/// both does not mix.
const JOINED: [(&str, &str, &str); 6] = [
    ("Han", "Bopomofo", "Han with Bopomofo"),
    ("Han", "Hiragana", "Japanese"),
    ("Han", "Katakana", "Japanese"),
    ("Han", "Hangul", "Korean"),
    ("Han", "Latin", "Han with Latin"),
    ("Hiragana", "Katakana", "Japanese"),
];

/// Known limitation, from the documented U+FFFD rule in `host_script.rs`: a
/// label of Arabic or Hebrew beside a left-to-right script fails the UTS #46
/// Bidi rule, and `Uts46::to_unicode` replaces whichever characters break it
/// with U+FFFD, depending on the first character's direction (`aا` becomes
/// `a\u{fffd}`, `اa` becomes `ا\u{fffd}`). U+FFFD counts as every script, so what
/// is left reads as single-script and the pair is not reported as mixed. The
/// exposure is low: `idna::domain_to_ascii` rejects these hosts. These pairs
/// are pinned as not mixed, apart from the writing-system joins above.
fn is_bidi_masked(a: &str, b: &str) -> bool {
    let rtl = |script: &str| script == "Arabic" || script == "Hebrew";
    rtl(a) != rtl(b)
}

fn is_joined(a: &str, b: &str) -> bool {
    JOINED
        .iter()
        .any(|(x, y, _)| (*x == a && *y == b) || (*x == b && *y == a))
}

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Print how far a generator reached, so a reviewer can see it with
/// `--nocapture`.
#[allow(clippy::disallowed_macros)]
fn note(line: &str) {
    eprintln!("{line}");
}

#[derive(Default)]
struct Reach {
    mixed: usize,
    not_mixed: usize,
}

impl Reach {
    fn record(&mut self, mixed: bool) {
        if mixed {
            self.mixed += 1;
        } else {
            self.not_mixed += 1;
        }
    }

    fn report(&self, name: &str) {
        note(&format!(
            "{name}: checked {} hosts, {} mixed, {} not mixed",
            self.mixed + self.not_mixed,
            self.mixed,
            self.not_mixed
        ));
    }
}

fn percent_escaped(host: &str, upper: bool) -> String {
    let mut out = String::new();
    for byte in host.bytes() {
        if byte.is_ascii() {
            out.push(byte as char);
        } else if upper {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

fn random_label(rng: &mut Xorshift, pool: &[char]) -> String {
    let length = 1 + rng.below(4);
    (0..length).map(|_| pool[rng.below(pool.len())]).collect()
}

/// Every script's samples plus digits and hyphen.
fn mixed_pool() -> Vec<char> {
    let mut pool: Vec<char> = SCRIPTS
        .iter()
        .flat_map(|(_, chars)| chars.iter().copied())
        .collect();
    pool.extend(['0', '7', '-']);
    pool
}

#[test]
fn ascii_hosts_never_mix() {
    let alphabet = ['a', 'B', '0', '-', '.'];
    let mut reach = Reach::default();
    for length in 1..=6 {
        let mut digits = vec![0usize; length];
        loop {
            let host: String = digits.iter().map(|&i| alphabet[i]).collect();
            let mixed = mixes_scripts(&host);
            reach.record(mixed);
            assert!(!mixed, "{host}");
            let mut position = 0;
            while position < length && digits[position] == alphabet.len() - 1 {
                digits[position] = 0;
                position += 1;
            }
            if position == length {
                break;
            }
            digits[position] += 1;
        }
    }
    // Random printable ASCII without '%', which would escape non-ASCII bytes.
    // Labels starting with `xn--` are skipped: they decode as punycode.
    let printable: Vec<char> = (0x20u8..0x7f)
        .filter(|b| *b != b'%')
        .map(char::from)
        .collect();
    let mut rng = Xorshift(0x5eed_5eed_5eed_5eed);
    let exhaustive = reach.not_mixed;
    let mut random_checked = 0;
    for _ in 0..100_000 {
        let length = rng.below(20);
        let host: String = (0..length)
            .map(|_| printable[rng.below(printable.len())])
            .collect();
        if host
            .split('.')
            .any(|label| label.to_ascii_lowercase().starts_with("xn--"))
        {
            continue;
        }
        random_checked += 1;
        let mixed = mixes_scripts(&host);
        reach.record(mixed);
        assert!(!mixed, "{host:?}");
    }
    reach.report("ascii");
    assert_eq!(reach.mixed, 0);
    assert!(exhaustive > 19_000 && random_checked > 90_000);
}

#[test]
fn a_label_of_one_script_never_mixes() {
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let mut reach = Reach::default();
    for (name, chars) in SCRIPTS {
        let mut pool = chars.to_vec();
        pool.extend(['0', '9', '-']);
        for _ in 0..300 {
            let label = random_label(&mut rng, &pool);
            let mixed = mixes_scripts(&label);
            reach.record(mixed);
            assert!(!mixed, "{name}: {label:?}");
        }
        for character in chars {
            assert!(
                !mixes_scripts(&character.to_string()),
                "{name}: {character}"
            );
        }
        assert!(!mixes_scripts(&chars.iter().collect::<String>()), "{name}");
    }
    reach.report("single script");
    assert_eq!(reach.mixed, 0);
}

#[test]
fn a_label_of_two_scripts_mixes_unless_they_are_one_writing_system() {
    let mut reach = Reach::default();
    let mut joined_pairs = 0;
    for (a, a_chars) in SCRIPTS {
        for (b, b_chars) in SCRIPTS {
            if a == b {
                continue;
            }
            if is_bidi_masked(a, b) {
                continue;
            }
            let joined = is_joined(a, b);
            if joined {
                joined_pairs += 1;
            }
            for x in a_chars {
                for y in b_chars {
                    // Both orders, and with a digit and hyphen between.
                    for label in [format!("{x}{y}"), format!("{x}-1{y}"), format!("{y}{x}")] {
                        let mixed = mixes_scripts(&label);
                        reach.record(mixed);
                        assert_eq!(mixed, !joined, "{a}+{b}: {label:?}");
                    }
                }
            }
        }
    }
    reach.report("script pairs");
    assert_eq!(joined_pairs, JOINED.len() * 2);
    assert!(reach.mixed > 0 && reach.not_mixed > 0);
}

#[test]
fn equivalent_spellings_give_the_same_answer() {
    let mut rng = Xorshift(0x1234_5678_9abc_def1);
    let pool = mixed_pool();
    let mut reach = Reach::default();
    let mut punycoded = 0;
    let mut direct = 0;
    for _ in 0..4000 {
        let host = random_label(&mut rng, &pool);
        let expected = mixes_scripts(&host);
        reach.record(expected);
        for upper in [true, false] {
            assert_eq!(
                mixes_scripts(&percent_escaped(&host, upper)),
                expected,
                "percent {host:?}"
            );
        }
        // Not every label has a punycode form; only the ones that do.
        if let Ok(ascii) = idna::domain_to_ascii(&host)
            && ascii != host
        {
            punycoded += 1;
            assert!(ascii.contains("xn--"), "{host:?} -> {ascii}");
            assert_eq!(mixes_scripts(&ascii), expected, "punycode {host:?} {ascii}");
        }
        // Single-label punycode by direct encoding, which also covers the
        // labels `domain_to_ascii` rejects.
        if !host.is_ascii()
            && let Some(encoded) = idna::punycode::encode_str(&host.to_lowercase())
        {
            direct += 1;
            assert_eq!(
                mixes_scripts(&format!("xn--{encoded}")),
                expected,
                "direct punycode {host:?}"
            );
        }
        let two = format!("{host}.{}", random_label(&mut rng, &pool));
        assert_eq!(
            mixes_scripts(&two.replace('.', "\u{3002}")),
            mixes_scripts(&two),
            "ideographic stop {two:?}"
        );
    }
    reach.report("equivalent spellings");
    note(&format!(
        "equivalent spellings: {punycoded} idna punycode forms and {direct} direct punycode forms compared"
    ));
    assert!(reach.mixed > 500 && reach.not_mixed > 500 && punycoded > 500 && direct > 3000);
}

#[test]
fn labels_combine_by_any() {
    let mut rng = Xorshift(0x0bad_cafe_dead_beef);
    let pool = mixed_pool();
    let mut reach = Reach::default();
    for _ in 0..20_000 {
        let a = random_label(&mut rng, &pool);
        let b = random_label(&mut rng, &pool);
        let combined = mixes_scripts(&format!("{a}.{b}"));
        reach.record(combined);
        assert_eq!(
            combined,
            mixes_scripts(&a) || mixes_scripts(&b),
            "{a:?}.{b:?}"
        );
    }
    reach.report("any");
    assert!(reach.mixed > 1000 && reach.not_mixed > 1000);
}

#[test]
fn arbitrary_strings_never_panic() {
    const PIECES: [&str; 40] = [
        "%",
        "%4",
        "%f",
        "%zz",
        "%e0",
        "%80",
        "%C3%A9",
        "%d0%b0",
        "%",
        "xn--",
        "xn--a",
        "xn--zz-",
        "XN--",
        "\u{fffd}",
        "\u{301}",
        "\u{200d}",
        ".",
        ".",
        "\u{3002}",
        "-",
        "a",
        "Z",
        "7",
        "\u{456}",
        "\u{430}",
        "\u{3b1}",
        "\u{627}",
        "\u{5d0}",
        "\u{6f22}",
        "\u{3042}",
        "\u{30a2}",
        "\u{d55c}",
        "\u{3105}",
        "\u{ff21}",
        "\u{1d41a}",
        "\u{10ffff}",
        "\u{e0001}",
        "\u{df}",
        "\u{3c2}",
        "\u{ff0e}",
    ];
    let mut rng = Xorshift(0xdead_beef_0123_4567);
    let mut reach = Reach::default();
    for _ in 0..100_000 {
        let length = rng.below(25);
        let host: String = (0..length)
            .map(|_| PIECES[rng.below(PIECES.len())])
            .collect();
        reach.record(mixes_scripts(&host));
    }
    reach.report("arbitrary");
    assert!(reach.mixed > 1000 && reach.not_mixed > 1000);
}

#[test]
fn right_to_left_beside_another_script_is_masked_by_the_bidi_replacement() {
    let mut reach = Reach::default();
    for (a, a_chars) in SCRIPTS {
        for (b, b_chars) in SCRIPTS {
            if !is_bidi_masked(a, b) {
                continue;
            }
            for x in a_chars {
                for y in b_chars {
                    for label in [format!("{x}{y}"), format!("{x}-1{y}"), format!("{x}{x}{y}")] {
                        let mixed = mixes_scripts(&label);
                        reach.record(mixed);
                        assert!(!mixed, "{a}+{b}: {label:?}");
                    }
                }
            }
        }
    }
    reach.report("bidi masked");
    assert_eq!(reach.mixed, 0);
    assert!(reach.not_mixed > 500);
    // The mask is per label: an Arabic label elsewhere does not hide a
    // Latin and Cyrillic one.
    assert!(mixes_scripts("1g\u{456}thub.\u{627}\u{628}.com"));
    assert!(mixes_scripts("\u{627}\u{628}.g\u{456}thub.com"));
}
