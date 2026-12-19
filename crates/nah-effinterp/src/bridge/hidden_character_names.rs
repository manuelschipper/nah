//! The name a block's reason gives each hidden character
//! (`nah_proto::labels::hidden_characters`). Unicode name data comes from
//! `unicode_names2`, whose build script generates its tables, so naming lives
//! here rather than in the pure crates that detect the characters and word
//! the reason.

/// A character's Unicode name, or the formal alias of a control character,
/// which has no name (`ZERO WIDTH SPACE`, `CARRIAGE RETURN`). None for an
/// unassigned code point.
pub(super) fn hidden_character_name(character: char) -> Option<String> {
    let code = character as usize;
    match code {
        0..=0x1F => Some(C0_CONTROL_ALIASES[code].to_owned()),
        0x7F => Some("DELETE".to_owned()),
        0x80..=0x9F => Some(C1_CONTROL_ALIASES[code - 0x80].to_owned()),
        _ => unicode_names2::name(character).map(|name| name.to_string()),
    }
}

/// The first alias of each C0 control in Unicode's `NameAliases.txt`.
const C0_CONTROL_ALIASES: [&str; 32] = [
    "NULL",
    "START OF HEADING",
    "START OF TEXT",
    "END OF TEXT",
    "END OF TRANSMISSION",
    "ENQUIRY",
    "ACKNOWLEDGE",
    "ALERT",
    "BACKSPACE",
    "CHARACTER TABULATION",
    "LINE FEED",
    "LINE TABULATION",
    "FORM FEED",
    "CARRIAGE RETURN",
    "SHIFT OUT",
    "SHIFT IN",
    "DATA LINK ESCAPE",
    "DEVICE CONTROL ONE",
    "DEVICE CONTROL TWO",
    "DEVICE CONTROL THREE",
    "DEVICE CONTROL FOUR",
    "NEGATIVE ACKNOWLEDGE",
    "SYNCHRONOUS IDLE",
    "END OF TRANSMISSION BLOCK",
    "CANCEL",
    "END OF MEDIUM",
    "SUBSTITUTE",
    "ESCAPE",
    "INFORMATION SEPARATOR FOUR",
    "INFORMATION SEPARATOR THREE",
    "INFORMATION SEPARATOR TWO",
    "INFORMATION SEPARATOR ONE",
];

/// The first alias of each C1 control in Unicode's `NameAliases.txt`.
const C1_CONTROL_ALIASES: [&str; 32] = [
    "PADDING CHARACTER",
    "HIGH OCTET PRESET",
    "BREAK PERMITTED HERE",
    "NO BREAK HERE",
    "INDEX",
    "NEXT LINE",
    "START OF SELECTED AREA",
    "END OF SELECTED AREA",
    "CHARACTER TABULATION SET",
    "CHARACTER TABULATION WITH JUSTIFICATION",
    "LINE TABULATION SET",
    "PARTIAL LINE FORWARD",
    "PARTIAL LINE BACKWARD",
    "REVERSE LINE FEED",
    "SINGLE SHIFT TWO",
    "SINGLE SHIFT THREE",
    "DEVICE CONTROL STRING",
    "PRIVATE USE ONE",
    "PRIVATE USE TWO",
    "SET TRANSMIT STATE",
    "CANCEL CHARACTER",
    "MESSAGE WAITING",
    "START OF GUARDED AREA",
    "END OF GUARDED AREA",
    "START OF STRING",
    "SINGLE GRAPHIC CHARACTER INTRODUCER",
    "SINGLE CHARACTER INTRODUCER",
    "CONTROL SEQUENCE INTRODUCER",
    "STRING TERMINATOR",
    "OPERATING SYSTEM COMMAND",
    "PRIVACY MESSAGE",
    "APPLICATION PROGRAM COMMAND",
];
