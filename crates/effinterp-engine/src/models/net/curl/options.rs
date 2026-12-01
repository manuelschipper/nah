//! Curl's command-line grammar and one classification for each upstream option.

use std::sync::LazyLock;

use crate::models::args::strip_literal_prefix;
use crate::word::{Word, WordPart};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    None,
    Read,
    Write,
    Route,
    Auth,
    Request,
    Check,
    Exit,
}

impl Class {
    pub(super) fn domains(self) -> &'static [&'static str] {
        match self {
            Self::Read | Self::Write => &["filesystem"],
            Self::Route | Self::Request | Self::Check => &["network"],
            Self::Auth => &["credential", "network"],
            Self::Exit | Self::None => &["filesystem", "network"],
        }
    }

    pub(super) fn gap(self) -> &'static str {
        match self {
            Self::Read => "the local input it selects is not established",
            Self::Write => "its effect on local output is not established",
            Self::Route => "the connection or recipient it selects is not established",
            Self::Auth => "the authentication it selects is not established",
            Self::Request => "its effect on the remote operation is not established",
            Self::Check => "its effect on connection verification is not established",
            Self::Exit | Self::None => "its argument could not be interpreted",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Handling {
    Silent,
    Handled,
    File,
    Cache,
    Peer,
    Gap,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arity {
    None,
    Bool,
    Off,
    Value,
}

pub(super) struct OptionSpec {
    pub(super) name: &'static str,
    short: Option<u8>,
    arity: Arity,
    deprecated: bool,
    pub(super) class: Class,
    pub(super) handling: Handling,
}

static OPTIONS: LazyLock<Vec<OptionSpec>> = LazyLock::new(|| {
    include_str!("../curl_options.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let &[name, short, arity, class, handling] = fields.as_slice() else {
                panic!("invalid curl option row: {line}");
            };
            let deprecated = arity.ends_with("-deprecated");
            OptionSpec {
                name,
                short: (short != "-").then(|| short.as_bytes()[0]),
                arity: match arity.trim_end_matches("-deprecated") {
                    "none" => Arity::None,
                    "bool" => Arity::Bool,
                    "off" => Arity::Off,
                    "value" => Arity::Value,
                    _ => panic!("invalid curl arity: {arity}"),
                },
                deprecated,
                class: match class {
                    "none" => Class::None,
                    "read" => Class::Read,
                    "write" => Class::Write,
                    "route" => Class::Route,
                    "auth" => Class::Auth,
                    "request" => Class::Request,
                    "check" => Class::Check,
                    "exit" => Class::Exit,
                    _ => panic!("invalid curl effect class: {class}"),
                },
                handling: match handling {
                    "silent" => Handling::Silent,
                    "handled" => Handling::Handled,
                    "file" => Handling::File,
                    "cache" => Handling::Cache,
                    "peer" => Handling::Peer,
                    "gap" => Handling::Gap,
                    _ => panic!("invalid curl option handling: {handling}"),
                },
            }
        })
        .collect()
});

static SHORT_OPTIONS: LazyLock<[Option<&'static OptionSpec>; 128]> = LazyLock::new(|| {
    let mut options = [None; 128];
    for option in OPTIONS.iter() {
        if let Some(short) = option.short {
            options[short as usize] = Some(option);
        }
    }
    options
});

fn long_option(name: &str) -> Option<&'static OptionSpec> {
    OPTIONS
        .binary_search_by(|option| option.name[2..].cmp(name))
        .ok()
        .map(|index| &OPTIONS[index])
}

pub(super) fn url_option() -> &'static OptionSpec {
    long_option("url").unwrap()
}

impl OptionSpec {
    pub(super) fn global_file(&self) -> bool {
        matches!(self.name, "--libcurl" | "--ssl-sessions")
    }
}

pub(super) struct CurlFlag {
    pub(super) option: &'static OptionSpec,
    pub(super) index: u32,
    pub(super) value: Option<Word>,
    pub(super) value_index: Option<u32>,
    pub(super) enabled: bool,
}

pub(super) struct CurlInvocation<'a> {
    flags: Vec<CurlFlag>,
    operands: Vec<(u32, &'a Word)>,
    pub(super) unknown_flags: Vec<(u32, String)>,
    pub(super) issues: Vec<(u32, &'static OptionSpec, &'static str)>,
    pub(super) display: bool,
    pub(super) default_config_disabled: bool,
}

#[derive(Clone, Copy)]
pub(super) struct CurlArgs<'a> {
    pub(super) flags: &'a [CurlFlag],
    pub(super) operands: &'a [(u32, &'a Word)],
    value_indices: bool,
}

impl<'a> CurlArgs<'a> {
    pub(super) fn with_value_indices(self, value_indices: bool) -> Self {
        Self {
            value_indices,
            ..self
        }
    }

    pub(super) fn has(self, names: &[&str]) -> bool {
        names
            .iter()
            .any(|name| self.last(name).is_some_and(|f| f.enabled))
    }

    pub(super) fn last(self, name: &str) -> Option<&'a CurlFlag> {
        self.flags.iter().rfind(|flag| flag.option.name == name)
    }

    pub(super) fn value_of(self, names: &[&str]) -> Option<&'a Word> {
        self.flags.iter().rev().find_map(|flag| {
            names
                .contains(&flag.option.name)
                .then_some(flag.value.as_ref())
                .flatten()
        })
    }

    pub(super) fn value_argument(self, flag: &CurlFlag) -> u32 {
        if self.value_indices {
            flag.value_index.unwrap_or(flag.index)
        } else {
            flag.index
        }
    }

    pub(super) fn values_of(self, names: &[&str]) -> Vec<(u32, &'a Word)> {
        self.flags
            .iter()
            .filter_map(|flag| {
                if !names.contains(&flag.option.name) {
                    return None;
                }
                Some((self.value_argument(flag), flag.value.as_ref()?))
            })
            .collect()
    }
}

impl<'a> CurlInvocation<'a> {
    pub(super) fn all(&self) -> CurlArgs<'_> {
        CurlArgs {
            flags: &self.flags,
            operands: &self.operands,
            value_indices: false,
        }
    }

    pub(super) fn transfers(&self) -> Vec<CurlArgs<'_>> {
        let mut transfer = self.all();
        let mut transfers = Vec::new();
        while let Some(next) = transfer
            .flags
            .iter()
            .position(|flag| flag.option.name == "--next")
        {
            let index = transfer.flags[next].index;
            let (operands, rest) = transfer
                .operands
                .split_at(transfer.operands.partition_point(|(arg, _)| *arg < index));
            transfers.push(CurlArgs {
                flags: &transfer.flags[..next],
                operands,
                ..transfer
            });
            transfer = CurlArgs {
                flags: &transfer.flags[next + 1..],
                operands: rest,
                ..transfer
            };
        }
        transfers.push(transfer);
        transfers
    }
}

pub(super) fn scan(argv: &[Word]) -> CurlInvocation<'_> {
    let mut parsed = CurlInvocation {
        flags: Vec::new(),
        operands: Vec::new(),
        unknown_flags: Vec::new(),
        issues: Vec::new(),
        display: false,
        default_config_disabled: argv.get(1).is_some_and(|word| {
            word.as_literal() == Some("--disable") || word.literal_prefix().starts_with("-q")
        }),
    };
    let mut computed_option = false;
    let mut group_has_url = false;
    let mut after_separator = false;
    let mut possible_value = false;
    let mut i = 1;
    'arguments: while let Some(word) = argv.get(i) {
        let index = i as u32;
        i += 1;
        let head = word.literal_prefix();
        let complete = word.as_literal().is_some();
        let maybe_consumed = std::mem::take(&mut possible_value);

        if after_separator || !head.starts_with('-') {
            computed_option |= !after_separator && head.is_empty() && !complete;
            parsed.operands.push((index, word));
            group_has_url = true;
            continue;
        }
        if complete && head == "--" {
            after_separator = true;
            continue;
        }

        let long = head.strip_prefix("--");
        let mut cluster = 1;
        loop {
            let (option, enabled, attached, expand) = if let Some(long) = long {
                let (name, equals) = long
                    .split_once('=')
                    .map_or((long, false), |(n, _)| (n, true));
                let (name, enabled, expand) = if let Some(name) = name.strip_prefix("no-") {
                    (name, false, false)
                } else if let Some(name) = name.strip_prefix("expand-") {
                    (name, true, true)
                } else {
                    (name, true, false)
                };
                let option = long_option(name).filter(|_| complete || equals);
                (
                    option,
                    enabled,
                    equals.then_some(long.find('=').unwrap_or(long.len()) + 3),
                    expand,
                )
            } else {
                let option = head
                    .as_bytes()
                    .get(cluster)
                    .and_then(|short| SHORT_OPTIONS.get(*short as usize).copied().flatten());
                cluster += 1;
                (
                    option,
                    option.is_none_or(|spec| spec.arity != Arity::Off),
                    (cluster < head.len() || !complete).then_some(cluster),
                    false,
                )
            };

            let Some(option) = option else {
                let name = head.split('=').next().unwrap_or(head);
                parsed.unknown_flags.push((index, name.to_string()));
                computed_option |= !complete;
                possible_value = complete
                    && (long.is_some() && !head.contains('=')
                        || matches!(head.as_bytes(), [b'-', byte] if byte.is_ascii_alphanumeric()));
                continue 'arguments;
            };
            if !enabled && !matches!(option.arity, Arity::Bool | Arity::Off) {
                parsed
                    .issues
                    .push((index, option, "only boolean options accept --no-"));
                continue 'arguments;
            }
            if expand && option.arity != Arity::Value {
                parsed
                    .issues
                    .push((index, option, "only value options accept --expand-"));
                continue 'arguments;
            }
            // A short -h with an attached suffix takes the opt_string branch.
            // Only the separate short form or a long --help requests help.
            let help = option.name == "--help" && (long.is_some() || attached.is_none());
            let (mut value, value_index) = if option.arity != Arity::Value || help {
                (None, None)
            } else if let Some(offset) = attached {
                (Some(strip_literal_prefix(word, offset)), Some(index))
            } else if let Some(value) = argv.get(i) {
                i += 1;
                (Some(value.clone()), Some(i as u32 - 1))
            } else {
                parsed
                    .issues
                    .push((index, option, "the required value is missing"));
                continue 'arguments;
            };
            if expand
                && value
                    .as_ref()
                    .is_some_and(|v| v.as_literal().is_none_or(|text| text.contains("{{")))
            {
                parsed
                    .issues
                    .push((index, option, "curl variable expansion supplies the value"));
                value = Some(Word::new(vec![WordPart::Unknown]));
            }
            let display = enabled
                && (help
                    || matches!(option.name, "--version" | "--manual" | "--dump-ca-embed")
                    || option.name == "--engine"
                        && value.as_ref().and_then(Word::as_literal) == Some("list"));
            if display {
                if !maybe_consumed && !computed_option {
                    parsed.display = true;
                    break 'arguments;
                }
                continue 'arguments;
            }
            if option.name == "--next" && !std::mem::take(&mut group_has_url) {
                parsed
                    .issues
                    .push((index, option, "the previous transfer has no URL"));
            } else if option.name == "--url" {
                group_has_url = true;
            }
            if !option.deprecated {
                parsed.flags.push(CurlFlag {
                    option,
                    index,
                    value,
                    value_index,
                    enabled,
                });
            }
            if long.is_some()
                || option.arity == Arity::Value
                || option.deprecated
                || option.name == "--next"
                || cluster >= head.len() && complete
            {
                continue 'arguments;
            }
        }
    }
    parsed
}
