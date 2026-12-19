//! Characters that make a command's displayed text differ from the text that
//! runs: control bytes a terminal acts on, bidirectional overrides that reorder
//! what follows them, and invisible format and filler characters.

/// The black flag that begins an emoji tag sequence such as a subdivision flag.
const TAG_BASE: char = '\u{1F3F4}';
/// The tags after the black flag, through the cancel tag, of the only
/// recommended (RGI) subdivision flags: England `gbeng`, Scotland `gbsct` and
/// Wales `gbwls`. Any other tag sequence, valid flag or not, is hidden text.
const RGI_FLAG_TAGS: [&str; 3] = [
    "\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];

/// Each character of `text` that makes its display differ from what runs,
/// with its byte offset, in text order:
/// - C0 controls other than tab and line feed, DEL, and C1 controls
///   (U+0080–U+009F);
/// - a carriage return followed by text other than a line feed, which
///   returns the cursor so that text overwrites the line; a Windows CRLF line
///   ending, and a final carriage return that overwrites nothing, are ordinary;
/// - bidi embeddings, overrides and isolates (U+202A–U+202E, U+2066–U+2069);
/// - the invisible format characters U+200B, U+2060, U+FEFF, U+180E and the
///   soft hyphen U+00AD;
/// - the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, which render as
///   blank space and which composed or decomposed Korean text never uses;
/// - Unicode tag characters (U+E0000–U+E007F) outside the flags of England,
///   Scotland and Wales.
///
/// Joiners (U+200C, U+200D), variation selectors, the directional marks LRM,
/// RLM and ALM, and escapes spelled as text (`\e[31m`) are ordinary text.
pub fn hidden_characters(text: &str) -> Vec<(usize, char)> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        let offset = text.len() - rest.len();
        rest = &rest[character.len_utf8()..];
        if character == TAG_BASE
            && let Some(after) = RGI_FLAG_TAGS
                .iter()
                .find_map(|tags| rest.strip_prefix(tags))
        {
            rest = after;
        } else if hidden(character)
            || (character == '\r' && rest.chars().next().is_some_and(|next| next != '\n'))
        {
            found.push((offset, character));
        }
    }
    found
}

/// Whether `text` holds a hidden character (`hidden_characters`).
pub fn has_hidden_characters(text: &str) -> bool {
    !hidden_characters(text).is_empty()
}

/// One distinct hidden character a command's text holds: how many times,
/// and each place it appears, in text order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HiddenCharacterFinding {
    pub character: char,
    /// The character's Unicode name, or the formal alias of a control
    /// character, which has no name; None for an unassigned code point. The
    /// caller of `hidden_character_findings` supplies it, because Unicode
    /// name data needs a build script no pure crate may link.
    pub name: Option<String>,
    pub count: usize,
    pub places: Vec<HiddenCharacterPlace>,
}

impl HiddenCharacterFinding {
    /// The character in visible form: its code point and name
    /// (`U+200B ZERO WIDTH SPACE`, `U+000D CARRIAGE RETURN`), or its code
    /// point alone when it has no name.
    pub fn label(&self) -> String {
        let code = self.character as u32;
        match &self.name {
            Some(name) => format!("U+{code:04X} {name}"),
            None => format!("U+{code:04X}"),
        }
    }
}

/// One part of a command's text that holds a hidden character: its kind, how
/// many times the character appears in it, and where the first of them is.
/// `line` counts line feeds from 1 and `column` counts characters from 1, so
/// the reader can find it in the command's text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HiddenCharacterPlace {
    pub kind: HiddenCharacterPlaceKind,
    pub count: usize,
    pub line: usize,
    pub column: usize,
}

/// What part of a command's text a hidden character lies in, as a reader of
/// the command names it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HiddenCharacterPlaceKind {
    /// The name of a command.
    CommandName,
    /// Argument `position`, counted from 1, of a command. `command` is the
    /// command's name as written, when it holds no hidden character and
    /// can be shown in a sentence.
    Argument {
        command: Option<String>,
        position: usize,
    },
    /// A `NAME=value` variable assignment.
    Assignment,
    /// The file name a redirection opens.
    RedirectedFile,
    /// A `<<<` here-string.
    HereString,
    /// A here-document's body or delimiter.
    HereDocument,
    /// A `#` comment.
    Comment,
    /// A part of the text no syntax names here, such as a loop's word list
    /// or any part of a PowerShell command; each character there is a
    /// place of its own.
    CommandText,
}

/// One hidden character of `text` at byte `offset`, in the part of `text`
/// of kind `kind` that starts at byte `part_start`.
pub struct PlacedHiddenCharacter {
    pub offset: usize,
    pub character: char,
    pub kind: HiddenCharacterPlaceKind,
    pub part_start: usize,
}

/// Groups the hidden characters of `text` into one finding per distinct
/// character, in order of first appearance, and each finding's characters
/// into one place per part of the text. `character_name` gives each
/// finding's `name`.
pub fn hidden_character_findings(
    text: &str,
    found: impl IntoIterator<Item = PlacedHiddenCharacter>,
    character_name: fn(char) -> Option<String>,
) -> Vec<HiddenCharacterFinding> {
    let mut findings: Vec<(HiddenCharacterFinding, Vec<usize>)> = Vec::new();
    for placed in found {
        let index = findings
            .iter()
            .position(|(finding, _)| finding.character == placed.character)
            .unwrap_or_else(|| {
                findings.push((
                    HiddenCharacterFinding {
                        character: placed.character,
                        name: character_name(placed.character),
                        count: 0,
                        places: Vec::new(),
                    },
                    Vec::new(),
                ));
                findings.len() - 1
            });
        let (finding, part_starts) = &mut findings[index];
        finding.count += 1;
        match part_starts
            .iter()
            .zip(&finding.places)
            .position(|(&start, place)| start == placed.part_start && place.kind == placed.kind)
        {
            Some(place) => finding.places[place].count += 1,
            None => {
                let before = &text[..placed.offset];
                part_starts.push(placed.part_start);
                finding.places.push(HiddenCharacterPlace {
                    kind: placed.kind,
                    count: 1,
                    line: before.matches('\n').count() + 1,
                    column: before
                        .rsplit_once('\n')
                        .map_or(before, |(_, line)| line)
                        .chars()
                        .count()
                        + 1,
                });
            }
        }
    }
    findings.into_iter().map(|(finding, _)| finding).collect()
}

fn hidden(character: char) -> bool {
    matches!(
        character,
        '\u{0}'..='\u{8}'
            | '\u{B}'
            | '\u{C}'
            | '\u{E}'..='\u{1F}'
            | '\u{7F}'..='\u{9F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'
            | '\u{2060}'
            | '\u{FEFF}'
            | '\u{180E}'
            | '\u{AD}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{3164}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}
