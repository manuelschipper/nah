//! `nah status`: the nap this account's hooks enforce, read the way the
//! decision path reads it, for an operator or a tool that wraps nah's hook.

use serde_json::json;

use crate::live_state;
use crate::nap::{self, ActiveNap, NapError};

/// The status text, or with `json` one `nah/status/v1` object, each ending
/// in a newline. Reading never writes: an expired nap reads as none, and
/// state that does not verify reads as awake, as the hooks read it.
pub(crate) fn status(json: bool) -> String {
    let platform = live_state::host_platform();
    let loaded = live_state::account_home(platform)
        .map_err(|_| None)
        .and_then(|home| nap::load(&home, platform).map_err(Some));
    render(&loaded, json)
}

fn render(loaded: &Result<Option<ActiveNap>, Option<NapError>>, json: bool) -> String {
    if json {
        let (nap, error) = match loaded {
            Ok(Some(active)) => (
                json!({
                    "mode": active.mode(),
                    "expires_at": active.expires_at(),
                    "remaining": active.remaining(),
                }),
                None,
            ),
            Ok(None) => (serde_json::Value::Null, None),
            Err(error) => (serde_json::Value::Null, Some(error_code(*error))),
        };
        return format!(
            "{}\n",
            json!({"schema": "nah/status/v1", "nap": nap, "nap_error": error})
        );
    }
    match loaded {
        Ok(Some(active)) => format!(
            "nah {} is napping, {} left\nrun `nah wake` to resume sooner\n",
            active.mode().scope(),
            remaining_text(active.remaining())
        ),
        Ok(None) => "nah is awake\n".to_owned(),
        Err(error) => format!("nah is awake; nap state ignored: {}\n", error_code(*error)),
    }
}

fn error_code(error: Option<NapError>) -> String {
    error.map_or_else(|| "home-unavailable".to_owned(), |error| error.to_string())
}

fn remaining_text(seconds: u64) -> String {
    match seconds / 60 {
        0 => format!("{seconds}s"),
        minutes => format!("{minutes}m {:02}s", seconds % 60),
    }
}
