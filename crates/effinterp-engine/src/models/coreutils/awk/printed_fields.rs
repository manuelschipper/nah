use std::collections::BTreeMap;

use super::awk_filter_variable;
use super::constant_integer::constant_integer;
use super::tokens::{
    AwkToken, awk_after_closing_delimiter, awk_escaped_character, awk_operand_end,
};
use AwkToken::{Name, Newline, Number, Punct, Text};

#[derive(PartialEq, Eq)]
pub(super) struct FieldInputOptions<'a> {
    pub separator: Option<FieldSeparator>,
    pub indices: BTreeMap<&'a str, Option<u32>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FieldSeparator {
    Whitespace,
    Character(char),
}

impl FieldSeparator {
    pub(super) fn command_line(value: &str) -> Option<Self> {
        let mut chars = value.chars();
        let mut decoded = String::new();
        while let Some(c) = chars.next() {
            decoded.push(if c == '\\' {
                awk_escaped_character(chars.next()?)?
            } else {
                c
            });
        }
        Self::literal(&decoded)
    }

    fn literal(value: &str) -> Option<Self> {
        if value == " " {
            return Some(Self::Whitespace);
        }
        let mut chars = value.chars();
        if let (Some(character), None) = (chars.next(), chars.next()) {
            return Some(Self::Character(character));
        }
        // These ERE forms match one literal character. In particular, `[ ]`
        // splits individual spaces, while the string `" "` splits whitespace.
        let mut regex = value.as_bytes();
        while let [b'(', inner @ .., b')'] = regex {
            regex = inner;
        }
        let byte = match regex {
            [byte] if !b".[](){}*+?|^$\\".contains(byte) => *byte,
            [b'[', byte, b']'] if !b"^\\".contains(byte) => *byte,
            [b'\\', byte] if b".[](){}*+?|^$\\".contains(byte) => *byte,
            _ => return None,
        };
        byte.is_ascii().then_some(Self::Character(char::from(byte)))
    }

    pub(super) fn split(self, line: &str) -> impl Iterator<Item = &str> {
        let (delimiters, skip_empty) = match self {
            Self::Whitespace => ([' ', '\t'], true),
            Self::Character(c) => ([c; 2], false),
        };
        line.split(delimiters)
            .filter(move |field| !skip_empty || !field.is_empty())
    }
}

#[derive(Clone, Copy)]
enum ScalarValue<'a> {
    Integer(u32),
    Field(FieldSelector<'a>),
}

#[derive(Clone, Copy)]
enum FieldSelector<'a> {
    Number(u32),
    Last,
    Scalar(&'a str),
}

#[derive(Clone, Copy)]
struct ScalarBinding<'a> {
    value: ScalarValue<'a>,
    /// A record-local initializer only reaches the later statements in its action.
    action: Option<(usize, usize)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PrintedField {
    Number(u32),
    Last,
}

/// Only plain scalar initializers may establish a field index. Anything that
/// can change the records, their splitting or the input route defeats pairing.
pub(super) fn printed_fields(
    tokens: &[AwkToken],
    options: &FieldInputOptions<'_>,
) -> Option<(FieldSeparator, Vec<PrintedField>)> {
    let mut bindings: BTreeMap<_, _> = options
        .indices
        .iter()
        .map(|(&name, &number)| {
            (
                name,
                number.map(|number| ScalarBinding {
                    value: ScalarValue::Integer(number),
                    action: None,
                }),
            )
        })
        .collect();
    let mut separator = options.separator;
    let mut set_fs = false;
    let mut depth = 0usize;
    let mut action = 0;
    let mut begin = false;
    let mut statement_start = false;
    let mut plain_output = false;
    let mut delimiters = 0usize;
    let mut outputs = Vec::new();
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        match token {
            Name(name) if name == "BEGIN" && depth == 0 => {
                let next = tokens[at + 1..].iter().find(|token| **token != Newline);
                if next != Some(&Punct("{")) {
                    return None;
                }
                begin = true;
            }
            Punct("{") => {
                if depth == 0 {
                    action = at;
                    statement_start = true;
                    plain_output = false;
                } else if begin {
                    return None;
                }
                depth += 1;
            }
            Punct("}") => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    begin = false;
                }
                statement_start = false;
                plain_output = false;
            }
            Punct(";") if depth == 1 && delimiters == 0 => {
                statement_start = true;
                plain_output = false;
            }
            Newline => {
                if plain_output
                    && delimiters == 0
                    && (awk_operand_end(tokens.get(at - 1))
                        || matches!(tokens.get(at - 1), Some(Name(name)) if name == "print"))
                {
                    statement_start = true;
                    plain_output = false;
                }
            }
            Name(name)
                if depth == 1 && statement_start && tokens.get(at + 1) == Some(&Punct("=")) =>
            {
                let value = &tokens[at + 2..];
                let end = value
                    .iter()
                    .position(|token| matches!(token, Newline | Punct(";" | "}")))?;
                let value = unparenthesized(&value[..end]);
                match (name.as_str(), value) {
                    ("FS", [Text(Some(value))]) if begin && !set_fs => {
                        separator = FieldSeparator::literal(value);
                        set_fs = true;
                    }
                    (name, value) if awk_filter_variable(name) => {
                        let value = match value {
                            [Text(_) | Number(None)] => None,
                            [Punct("$"), index @ ..] if !begin => {
                                Some(ScalarValue::Field(field_selector(index)?))
                            }
                            _ => Some(ScalarValue::Integer(constant_integer(value)?)),
                        };
                        bindings
                            .entry(name)
                            .and_modify(|index| *index = None)
                            .or_insert_with(|| {
                                value.map(|value| ScalarBinding {
                                    value,
                                    action: (!begin).then_some((action, at)),
                                })
                            });
                    }
                    _ => return None,
                }
                at += 2 + end;
                continue;
            }
            Name(name)
                if begin && statement_start && matches!(name.as_str(), "print" | "printf") =>
            {
                // BEGIN runs before reading the records. Literal headings
                // can print there without rewriting those records or fields.
                let args = &tokens[at + 1..];
                let end = args
                    .iter()
                    .position(|token| matches!(token, Newline | Punct(";" | "}")))?;
                if !args[..end]
                    .iter()
                    .all(|token| matches!(token, Text(_) | Number(_) | Punct("(" | ")" | ",")))
                    || name == "printf"
                        && output_conversions(&mut output_arguments(&args[..end])).is_none()
                {
                    return None;
                }
                at += 1 + end;
                continue;
            }
            _ if begin => return None,
            Name(name)
                if matches!(
                    name.as_str(),
                    "FS" | "RS"
                        | "FPAT"
                        | "FIELDWIDTHS"
                        | "FILENAME"
                        | "ARGIND"
                        | "ARGV"
                        | "ARGC"
                        | "SYMTAB"
                        | "getline"
                        | "next"
                        | "nextfile"
                        | "exit"
                        | "sub"
                        | "gsub"
                        | "function"
                        | "func"
                        | "BEGIN"
                        | "END"
                        | "BEGINFILE"
                        | "ENDFILE"
                ) =>
            {
                return None;
            }
            Punct("@" | "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "^=" | "++" | "--") => {
                return None;
            }
            token => {
                match token {
                    Punct("(" | "[") => delimiters += 1,
                    Punct(")" | "]") => delimiters = delimiters.checked_sub(1)?,
                    Name(name) if matches!(name.as_str(), "print" | "printf") && depth > 0 => {
                        plain_output = depth == 1 && statement_start;
                        outputs.push((at, action, name == "printf"));
                    }
                    Name(name) if name == "for" => {
                        let mut header = tokens[at + 1..].iter().filter(|token| **token != Newline);
                        if let (Some(Punct("(")), Some(Name(index)), Some(Name(operator))) =
                            (header.next(), header.next(), header.next())
                            && operator == "in"
                        {
                            if !awk_filter_variable(index) {
                                return None;
                            }
                            bindings.insert(index, None);
                        }
                    }
                    _ => {}
                }
                statement_start = false;
            }
        }
        at += 1;
    }
    if depth != 0 || delimiters != 0 || begin {
        return None;
    }

    let separator = separator?;
    let mut fields = Vec::new();
    for (at, action, formatted) in outputs {
        let mut arguments = output_arguments(&tokens[at + 1..]);
        let conversions = if formatted {
            let Some(conversions) = output_conversions(&mut arguments) else {
                continue;
            };
            Some(conversions)
        } else {
            None
        };
        for (index, argument) in arguments.enumerate() {
            if conversions
                .as_ref()
                .is_some_and(|args| args.binary_search(&index).is_err())
            {
                continue;
            }
            let field = match unparenthesized(argument) {
                [Punct("$"), index @ ..] => field_selector(index)
                    .and_then(|selector| selected_field(selector, action, at, &bindings)),
                [Name(name)] => match scalar_binding(&bindings, name, action, at) {
                    Some(ScalarBinding {
                        value: ScalarValue::Field(index),
                        action: Some((_, write)),
                    }) => selected_field(index, action, write, &bindings),
                    _ => None,
                },
                _ => None,
            };
            if let Some(field) = field
                && !fields.contains(&field)
            {
                fields.push(field);
                if fields.len() == 16 {
                    return Some((separator, fields));
                }
            }
        }
    }
    Some((separator, fields))
}

fn scalar_binding<'a>(
    bindings: &BTreeMap<&str, Option<ScalarBinding<'a>>>,
    name: &str,
    action: usize,
    at: usize,
) -> Option<ScalarBinding<'a>> {
    if matches!(name, "RSTART" | "RLENGTH" | "ERRNO" | "RT") {
        return None;
    }
    let binding = (*bindings.get(name)?)?;
    binding
        .action
        .is_none_or(|(owner, write)| owner == action && write < at)
        .then_some(binding)
}

fn field_selector(index: &[AwkToken]) -> Option<FieldSelector<'_>> {
    match unparenthesized(index) {
        [Name(name)] if name == "NF" => Some(FieldSelector::Last),
        [Name(name)] => Some(FieldSelector::Scalar(name)),
        [Number(Some(number))] => Some(FieldSelector::Number(*number)),
        _ if matches!(index, [Punct("("), .., Punct(")")]) => {
            constant_integer(index).map(FieldSelector::Number)
        }
        _ => None,
    }
}

fn selected_field(
    selector: FieldSelector<'_>,
    action: usize,
    at: usize,
    bindings: &BTreeMap<&str, Option<ScalarBinding<'_>>>,
) -> Option<PrintedField> {
    let number = match selector {
        FieldSelector::Last => return Some(PrintedField::Last),
        FieldSelector::Scalar(name) => match scalar_binding(bindings, name, action, at)?.value {
            ScalarValue::Integer(number) => number,
            ScalarValue::Field(_) => return None,
        },
        FieldSelector::Number(number) => number,
    };
    (number > 0).then_some(PrintedField::Number(number))
}

fn unparenthesized(mut tokens: &[AwkToken]) -> &[AwkToken] {
    while let [Punct("("), inner @ .., Punct(")")] = tokens {
        tokens = inner;
    }
    tokens
}

fn output_end(token: &AwkToken) -> bool {
    matches!(token, Newline | Punct(";" | "}" | ">" | ">>" | "|" | "|&"))
}

fn output_arguments(mut tokens: &[AwkToken]) -> impl Iterator<Item = &[AwkToken]> + Clone {
    let mut parenthesized = false;
    if tokens.first() == Some(&Punct("(")) {
        let end = awk_after_closing_delimiter(tokens, 0);
        if tokens.get(end - 1) == Some(&Punct(")")) && tokens.get(end).is_none_or(output_end) {
            tokens = &tokens[1..end - 1];
            parenthesized = true;
        }
    }
    let mut remaining = Some(tokens);
    std::iter::from_fn(move || {
        let tokens = remaining.take()?;
        let mut depth = 0usize;
        for (at, token) in tokens.iter().enumerate() {
            match token {
                Punct("(" | "[") => depth += 1,
                Punct(")" | "]") if depth > 0 => depth -= 1,
                Punct(",") if depth == 0 => {
                    let next = &tokens[at + 1..];
                    let start = next.iter().take_while(|token| **token == Newline).count();
                    remaining = Some(&next[start..]);
                    return Some(&tokens[..at]);
                }
                token if depth == 0 && !parenthesized && output_end(token) => {
                    return Some(&tokens[..at]);
                }
                _ => {}
            }
        }
        Some(tokens)
    })
}

fn output_conversions<'a>(
    arguments: &mut (impl Iterator<Item = &'a [AwkToken]> + Clone),
) -> Option<Vec<usize>> {
    let [Text(Some(format))] = unparenthesized(arguments.next()?) else {
        return None;
    };
    let conversions = format_arguments(format)?;
    if let Some(&last) = conversions.last()
        && arguments
            .clone()
            .nth(last)
            .is_none_or(|argument| argument.is_empty())
    {
        return None;
    }
    Some(conversions)
}

/// Which arguments the literal format converts. `%%` consumes none, `*`
/// consumes a width or precision, and excess arguments do not print.
fn format_arguments(format: &str) -> Option<Vec<usize>> {
    let mut chars = format.bytes().peekable();
    let mut next = 0;
    let mut values = Vec::new();
    while let Some(c) = chars.next() {
        if c != b'%' || chars.next_if_eq(&b'%').is_some() {
            continue;
        }
        while chars.next_if(|c| b"-+ #0".contains(c)).is_some() {}
        if chars.next_if_eq(&b'*').is_some() {
            next += 1;
        } else {
            while chars.next_if(u8::is_ascii_digit).is_some() {}
        }
        if chars.next_if_eq(&b'.').is_some() {
            if chars.next_if_eq(&b'*').is_some() {
                next += 1;
            } else {
                while chars.next_if(u8::is_ascii_digit).is_some() {}
            }
        }
        if !b"cdiouxXeEfFgGs".contains(&chars.next()?) {
            return None;
        }
        values.push(next);
        next += 1;
    }
    Some(values)
}
