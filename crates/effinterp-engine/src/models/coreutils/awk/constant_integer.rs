use super::tokens::AwkToken::{self, Number, Punct};

/// Fold only arithmetic whose intermediates are exact integers in awk's
/// usual double precision. Runtime names and fractional arithmetic stay unknown.
pub(super) fn constant_integer(tokens: &[AwkToken]) -> Option<u32> {
    let mut tokens = tokens.iter().peekable();
    let value = expression(&mut tokens, 1, 0)?;
    if tokens.peek().is_some() {
        return None;
    }
    u32::try_from(value).ok()
}

fn expression<'a>(
    tokens: &mut std::iter::Peekable<impl Iterator<Item = &'a AwkToken>>,
    minimum: u8,
    depth: u8,
) -> Option<i64> {
    const MAX_EXACT_INTEGER: u64 = (1 << 53) - 1;
    if depth == 32 {
        return None;
    }
    let mut left = match tokens.next()? {
        Number(Some(number)) => i64::from(*number),
        Punct("+") => expression(tokens, 3, depth + 1)?,
        Punct("-") => -expression(tokens, 3, depth + 1)?,
        Punct("(") => {
            let value = expression(tokens, 1, depth + 1)?;
            if tokens.next() != Some(&Punct(")")) {
                return None;
            }
            value
        }
        _ => return None,
    };
    while let Some(Punct(operator)) = tokens.peek().copied() {
        let precedence = match *operator {
            "+" | "-" => 1,
            "*" | "/" | "%" => 2,
            _ => break,
        };
        if precedence < minimum {
            break;
        }
        tokens.next();
        let right = expression(tokens, precedence + 1, depth + 1)?;
        left = match *operator {
            "+" => left.checked_add(right),
            "-" => left.checked_sub(right),
            "*" => left.checked_mul(right),
            "/" if left.checked_rem(right) == Some(0) => left.checked_div(right),
            "%" => left.checked_rem(right),
            _ => None,
        }?;
        if left.unsigned_abs() > MAX_EXACT_INTEGER {
            return None;
        }
    }
    Some(left)
}
