//! Network command models and the HTTPie and SFTP extensions to registered models.

mod axel;
mod curl;
mod dns_lookup;
mod http_transfer;
mod httpie;
mod mail;
mod netcat;
mod network_endpoint;
mod sftp;
mod socat;
mod socket_handler;
mod wget;

use super::CommandModel;
use crate::word::Word;
pub(super) use axel::with_axel_downloads;
use curl::Curl;
pub(crate) use curl::{CurlFlowInfo, CurlFlowOutput, CurlTrace, CurlTraceOutput, curl_flow_info};
use dns_lookup::DnsLookup;
pub(crate) use http_transfer::{SentArguments, authentication_header_kind, certifiable_https_url};
use httpie::httpie_sent_arguments;
pub(super) use httpie::with_httpie_request_item_files;
use mail::Mail;
use netcat::Netcat;
pub(super) use network_endpoint::parse_network_endpoint_operand;
pub(super) use sftp::with_sftp_transfers;
use socat::Socat;
use wget::Wget;
pub(crate) use wget::{WgetOptionOrder, wget_flow_info};

/// The words whose own text an HTTP client invocation sends (curl,
/// wget, HTTPie and xh), or `None` for another program. `words[0]` names the
/// program, read as Windows names it too (`curl.exe`, any case). A frontend
/// that expands a value into one of these marks its read `sent_in_request`.
pub(crate) fn http_client_sent_arguments(
    words: &[Word],
    dialect: effinterp_proto::OsDialect,
) -> Option<SentArguments> {
    let program = words.first()?.as_literal()?;
    let name = program.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    match crate::flow::http_request_client(name) {
        Some("curl") => Some(curl_flow_info(words).sent_arguments),
        Some("wget") => Some(wget_flow_info(words, None, dialect)?.sent_arguments),
        Some("httpie") => Some(httpie_sent_arguments(words)),
        _ => None,
    }
}

/// Register the network command models in resolution order.
pub(super) fn network_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Curl),
        Box::new(Wget),
        Box::new(Netcat),
        Box::new(Socat),
        Box::new(Mail),
        Box::new(DnsLookup),
    ]
}
