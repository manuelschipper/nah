//! NetworkManager's `nmcli` keeps Wi-Fi, VPN and 802.1X secrets and prints them only when a command asks to.

use super::credential_effects::{
    emit_printed_local_secret_read, report_unlisted_store_options, state_local_store_metadata_read,
    unmodeled_local_store_command,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{credential_resource, selected_item_or_store};
use crate::builder::PlanBuilder;
use crate::models::args::strip_literal_prefix;
use crate::models::common::fs_full_no_spawn;
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::ProvenanceRef;

// The options before the object, in the order nmcli tries them, each with
// whether it takes a value. A unique or ambiguous prefix names the first match.
const NMCLI_LEADING_OPTIONS: &[(&str, bool)] = &[
    ("overview", false),
    ("offline", false),
    ("terse", false),
    ("pretty", false),
    ("mode", true),
    ("colors", true),
    ("escape", true),
    ("fields", true),
    ("get-values", true),
    ("nocheck", false),
    ("wait", true),
    ("version", false),
    ("help", false),
];

// The profile settings that hold secrets, with the properties nmcli masks
// until `--show-secrets`. An 802.1X private key is masked when it is stored
// in the profile instead of named by path.
const NMCLI_SECRET_PROPERTIES: &[(&str, &[&str])] = &[
    (
        "802-11-wireless-security",
        &[
            "psk",
            "leap-password",
            "wep-key0",
            "wep-key1",
            "wep-key2",
            "wep-key3",
        ],
    ),
    (
        "802-1x",
        &[
            "password",
            "password-raw",
            "pin",
            "private-key",
            "private-key-password",
            "phase2-private-key",
            "phase2-private-key-password",
            "ca-cert-password",
            "client-cert-password",
            "phase2-ca-cert-password",
            "phase2-client-cert-password",
        ],
    ),
    ("adsl", &["password"]),
    ("cdma", &["password"]),
    ("gsm", &["password", "pin", "initial-eps-bearer-password"]),
    ("macsec", &["mka-cak"]),
    ("pppoe", &["password"]),
    ("vpn", &["secrets"]),
    ("wifi-p2p", &["wps-pin"]),
    ("wireguard", &["private-key"]),
];

/// Whether a `--fields` or `--get-values` list selects a secret property: one
/// by its name, its whole setting, or every setting of the profile.
fn nmcli_fields_select_secret(fields: &Word) -> bool {
    let Some(fields) = fields.as_literal() else {
        return true;
    };
    fields.split(',').map(str::trim).any(|field| {
        let field = field.to_ascii_lowercase();
        match field.split_once('.') {
            Some((setting, property)) => NMCLI_SECRET_PROPERTIES
                .iter()
                .any(|(name, secrets)| *name == setting && secrets.contains(&property)),
            None => {
                matches!(field.as_str(), "all" | "common" | "profile")
                    || NMCLI_SECRET_PROPERTIES
                        .iter()
                        .any(|(name, _)| *name == field)
            }
        }
    })
}

/// nmcli's word matching: a nonempty prefix names the command.
fn names_nmcli_word(text: &str, name: &str) -> bool {
    !text.is_empty() && name.starts_with(text)
}

/// The name an option spells, after one dash or two.
fn nmcli_option_name(text: &str) -> Option<&str> {
    let name = text.strip_prefix('-')?;
    Some(name.strip_prefix('-').unwrap_or(name)).filter(|name| !name.is_empty())
}

fn names_nmcli_option(word: &Word, name: &str) -> bool {
    word.as_literal()
        .and_then(nmcli_option_name)
        .is_some_and(|text| names_nmcli_word(text, name))
}

/// nmcli's walk over its words. `--ask` and `--show-secrets` are accepted
/// between any two words, so every step skips and records them.
struct NmcliWords<'a> {
    argv: &'a [Word],
    index: usize,
    show_secrets: bool,
    fields: Option<Word>,
    unknown: Vec<(u32, String)>,
}

impl<'a> NmcliWords<'a> {
    fn current(&self) -> Option<&'a Word> {
        self.argv.get(self.index)
    }
    fn skip_anywhere_options(&mut self) {
        while let Some(word) = self.current() {
            if names_nmcli_option(word, "show-secrets") {
                self.show_secrets = true;
            } else if !names_nmcli_option(word, "ask") {
                return;
            }
            self.index += 1;
        }
    }
    fn advance(&mut self) {
        self.index += 1;
        self.skip_anywhere_options();
    }
    fn at_help(&self) -> bool {
        self.current()
            .and_then(Word::as_literal)
            .is_some_and(|text| names_nmcli_word(nmcli_option_name(text).unwrap_or(text), "help"))
    }
    /// Consumes the current word when it abbreviates `name`.
    fn take(&mut self, name: &str) -> bool {
        let taken = self
            .current()
            .and_then(Word::as_literal)
            .is_some_and(|text| names_nmcli_word(text, name));
        if taken {
            self.index += 1;
        }
        taken
    }
    /// Reads the options before the object, and returns the name of one that
    /// makes nmcli print something else or refuse.
    fn read_leading_options(&mut self) -> Option<&'static str> {
        self.skip_anywhere_options();
        while let Some(word) = self.current() {
            let text = word.literal_prefix();
            if !text.starts_with('-') {
                return None;
            }
            if text == "--" {
                self.advance();
                return None;
            }
            let (spelled, attached) = text
                .split_once('=')
                .map_or((text, false), |(spelled, _)| (spelled, true));
            let option = nmcli_option_name(spelled)
                .filter(|_| attached || word.as_literal().is_some())
                .and_then(|text| {
                    NMCLI_LEADING_OPTIONS
                        .iter()
                        .find(|(name, value)| names_nmcli_word(text, name) && (*value || !attached))
                });
            match option {
                Some((name @ ("version" | "help" | "offline"), _)) => return Some(name),
                Some((name, true)) => {
                    let value = if attached {
                        Some(strip_literal_prefix(word, spelled.len() + 1))
                    } else {
                        self.index += 1;
                        self.current().cloned()
                    };
                    if matches!(*name, "fields" | "get-values") {
                        self.fields = value;
                    }
                }
                Some(_) => {}
                None => self.unknown.push((self.index as u32, spelled.to_string())),
            }
            self.advance();
        }
        None
    }
}

/// What an invocation prints of the stored profiles.
enum NmcliPrint<'a> {
    Help,
    /// Names, state or masked properties.
    Metadata,
    /// The secrets of the profiles named.
    ProfileSecrets(Vec<&'a Word>),
    /// The password of each active Wi-Fi network.
    WifiPassword,
    Unmodeled,
}

fn read_nmcli_print<'a>(words: &mut NmcliWords<'a>) -> NmcliPrint<'a> {
    match words.read_leading_options() {
        Some("offline") => return NmcliPrint::Unmodeled,
        Some(_) => return NmcliPrint::Help,
        None => {}
    }
    if words.take("connection") {
        words.skip_anywhere_options();
        if words.current().is_none() {
            return NmcliPrint::Metadata;
        }
        if words.take("show") {
            return read_connection_show(words);
        }
    } else if words.take("device") {
        words.skip_anywhere_options();
        if words.take("wifi") {
            words.skip_anywhere_options();
            if words.take("show-password") {
                return read_wifi_show_password(words);
            }
        }
    }
    NmcliPrint::Unmodeled
}

fn read_connection_show<'a>(words: &mut NmcliWords<'a>) -> NmcliPrint<'a> {
    if words.at_help() {
        return NmcliPrint::Help;
    }
    // `--active` and `--order` precede the profiles, where `-a` is `--active`.
    while let Some(word) = words.current() {
        if names_nmcli_option(word, "order") {
            words.index += 2;
        } else if names_nmcli_option(word, "active") || names_nmcli_option(word, "ask") {
            words.index += 1;
        } else if names_nmcli_option(word, "show-secrets") {
            words.show_secrets = true;
            words.index += 1;
        } else {
            break;
        }
    }
    // Every other word names a profile, even one that starts with a dash: a
    // profile takes its Wi-Fi network's name.
    let mut profiles = Vec::new();
    while let Some(word) = words.current() {
        if matches!(
            word.as_literal(),
            Some("id" | "uuid" | "path" | "filename" | "apath")
        ) {
            words.index += 1;
        }
        if let Some(profile) = words.current() {
            profiles.push(profile);
        }
        words.advance();
    }
    // Without a profile, `show` is a table of names, types and devices.
    if profiles.is_empty() {
        return NmcliPrint::Metadata;
    }
    if words.show_secrets && words.fields.as_ref().is_none_or(nmcli_fields_select_secret) {
        return NmcliPrint::ProfileSecrets(profiles);
    }
    // A symbolic word may itself be `--show-secrets`.
    if !words.show_secrets && profiles.iter().any(|word| word.as_literal().is_none()) {
        return NmcliPrint::Unmodeled;
    }
    NmcliPrint::Metadata
}

/// `device wifi show-password [ifname IFNAME]` needs no `--show-secrets`.
fn read_wifi_show_password<'a>(words: &mut NmcliWords<'a>) -> NmcliPrint<'a> {
    words.skip_anywhere_options();
    while let Some(word) = words.current() {
        if word.as_literal() == Some("ifname") {
            words.index += 1;
            if words.current().is_none() {
                return NmcliPrint::Unmodeled;
            }
        } else if words.at_help() {
            // `show-password` has no help and refuses the word.
            return NmcliPrint::Help;
        } else if word.literal_prefix().starts_with('-') {
            words
                .unknown
                .push((words.index as u32, word.literal_prefix().to_string()));
        } else if word.as_literal().is_some() {
            return NmcliPrint::Unmodeled;
        }
        words.advance();
    }
    NmcliPrint::WifiPassword
}

pub(super) struct Nmcli;
impl CommandModel for Nmcli {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/nmcli@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["nmcli"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        let mut words = NmcliWords {
            argv: ctx.argv,
            index: 1,
            show_secrets: false,
            fields: None,
            unknown: Vec::new(),
        };
        let print = read_nmcli_print(&mut words);
        let targets = match &print {
            // Other commands change connections, devices or files.
            NmcliPrint::Unmodeled => {
                unmodeled_local_store_command(builder, node);
                return;
            }
            NmcliPrint::Help | NmcliPrint::Metadata => Vec::new(),
            NmcliPrint::ProfileSecrets(profiles) => profiles
                .iter()
                .map(|profile| selected_item_or_store("networkmanager", None, profile))
                .collect(),
            NmcliPrint::WifiPassword => vec![credential_resource("networkmanager", None, None)],
        };
        fs_full_no_spawn(builder);
        report_unlisted_store_options(builder, node, self.domains(), &words.unknown);
        if targets.is_empty() {
            state_local_store_metadata_read(builder);
        } else {
            emit_printed_local_secret_read(builder, ctx, node, targets);
        }
    }
}
