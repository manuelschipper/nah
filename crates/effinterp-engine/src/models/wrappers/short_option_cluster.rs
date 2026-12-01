/// One getopt short-option cluster such as `-qec`: the boolean option
/// characters it starts with, and the value option that ends it with the rest
/// of the word as its attached value. None when the word is not a cluster of
/// the given characters.
pub(super) fn parse_short_option_cluster<'a>(
    text: &'a str,
    booleans: &str,
    values: &str,
) -> Option<(&'a str, Option<(char, &'a str)>)> {
    let body = text
        .strip_prefix('-')
        .filter(|body| !body.is_empty() && !body.starts_with('-'))?;
    for (offset, character) in body.char_indices() {
        if values.contains(character) {
            let attached = &body[offset + character.len_utf8()..];
            return Some((&body[..offset], Some((character, attached))));
        }
        if !booleans.contains(character) {
            return None;
        }
    }
    Some((body, None))
}
