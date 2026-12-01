//! BigQuery command model: argv selection, dataset and table removal, and SQL input.

use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, CoverageLevel, Domain, ProvenanceRef, ResourceExpr, ResourceIdentity, SqlConnection,
    SqlDialect,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::models::common::{Attrs, arg_node, unrecognized_arguments_boundary};
use crate::models::datastore::datastore_effects::{
    cloud_database_coverage, datastore_effect, datastore_table_resource, datastore_text_attrs,
    unmodeled_datastore_subcommand,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;
use crate::word::Word;

use super::sql_client_run::{SqlClientInput, SqlClientRun};
use super::sql_client_spec::{BASE_CLIENT_SPEC, ClientSpec};
use super::{CLIENT_DOMAINS, database_effect};

/// Resolve `bq rm` dataset and table targets and dispatch `bq query` after global flags.
pub(in crate::models) struct BigQuery;

impl CommandModel for BigQuery {
    fn domains(&self) -> &'static [&'static str] {
        &KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "gcp/bq@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["bq"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let args = bq_arguments(ctx.argv);
        if args.help {
            return;
        }
        let command = match args
            .command
            .and_then(|(index, word)| Some((index, word.as_literal()?)))
        {
            Some((index, "rm")) => index,
            Some((_, "query")) => return bq_query(builder, ctx, model_node, args),
            Some((_, "help" | "version")) => return,
            _ => {
                unmodeled_datastore_subcommand(builder, model_node, "bq subcommand");
                return;
            }
        };
        unrecognized_arguments_boundary(builder, model_node, &["cloud", "database"], &args.unknown);
        let dataset = args.switch(&["--dataset", "-d"]);
        let table = args.switch(&["--table", "-t"]);
        let other_kind = [
            &["--job", "-j"][..],
            &["--model", "-m"],
            &["--capacity_commitment"],
            &["--connection"],
            &["--reservation"],
            &["--reservation_assignment"],
            &["--routine"],
            &["--transfer_config"],
        ]
        .iter()
        .any(|names| args.switch(names));
        let [(index, identifier)] = args.operands[..] else {
            unmodeled_datastore_subcommand(builder, model_node, "bq rm operands");
            return;
        };
        let parsed = identifier.as_literal().map(parse_bq_identifier);
        let is_table = match (dataset, table, &parsed) {
            _ if other_kind || (dataset && table) => {
                unmodeled_datastore_subcommand(
                    builder,
                    model_node,
                    "bq rm of a non-data object or conflicting kinds",
                );
                return;
            }
            (true, false, _) => false,
            (false, true, _) => true,
            (_, _, Some(Some(parsed))) => parsed.table.is_some(),
            _ => {
                unmodeled_datastore_subcommand(
                    builder,
                    model_node,
                    "bq rm identifier is not literal",
                );
                return;
            }
        };
        let mut provenance = vec![arg_node(builder, ctx, index as u32), model_node];
        provenance.push(arg_node(builder, ctx, command as u32));
        cloud_database_coverage(builder, vec![model_node]);
        let project =
            |parsed: &BqIdentifier| parsed.project.clone().or(args.project.map(str::to_string));
        let (resource, object_kind) = match (&parsed, is_table) {
            (Some(Some(parsed)), true) => match &parsed.table {
                Some(table) => (
                    datastore_table_resource(
                        None,
                        project(parsed),
                        Some(parsed.dataset.clone()),
                        table.clone(),
                    ),
                    "table",
                ),
                None => (unresolved_resource("db"), "table"),
            },
            (Some(Some(parsed)), false) if parsed.table.is_none() => (
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::DatabaseSchema {
                        server: None,
                        database: project(parsed),
                        schema: Some(parsed.dataset.clone()),
                    },
                },
                "schema",
            ),
            (_, true) => (unresolved_resource("db"), "table"),
            (_, false) => (unresolved_resource("db"), "schema"),
        };
        datastore_effect(
            builder,
            provenance,
            "database.schema_drop",
            resource,
            datastore_text_attrs(&[("object_kind", object_kind)]),
        );
    }
}

struct BqIdentifier {
    project: Option<String>,
    dataset: String,
    table: Option<String>,
}

/// `[PROJECT:]DATASET[.TABLE]` or `PROJECT.DATASET.TABLE`. None when the
/// text fits neither shape.
fn parse_bq_identifier(text: &str) -> Option<BqIdentifier> {
    let (project, rest) = match text.rsplit_once(':') {
        Some((project, rest)) => (Some(project.to_string()), rest),
        None => (None, text),
    };
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    match (project, parts.as_slice()) {
        (project, [dataset]) => Some(BqIdentifier {
            project,
            dataset: dataset.to_string(),
            table: None,
        }),
        (project, [dataset, table]) => Some(BqIdentifier {
            project,
            dataset: dataset.to_string(),
            table: Some(table.to_string()),
        }),
        (None, [project, dataset, table]) => Some(BqIdentifier {
            project: Some(project.to_string()),
            dataset: dataset.to_string(),
            table: Some(table.to_string()),
        }),
        _ => None,
    }
}

/// `bq` global options that take a value.
const BQ_VALUES: &[&str] = &[
    "--project_id",
    "--dataset_id",
    "--location",
    "--api",
    "--api_version",
    "--alpha",
    "--bigquery_discovery_api_key",
    "--format",
    "--apilog",
    "--bigqueryrc",
    "--credential_file",
    "--service_account",
    "--service_account_credential_file",
    "--service_account_private_key_file",
    "--service_account_private_key_password",
    "--discovery_file",
    "--job_property",
    "--max_rows_per_request",
    "--trace",
    "--httplib2_debuglevel",
    "--ca_certificates_file",
    "--proxy_address",
    "--proxy_port",
    "--proxy_username",
    "--proxy_password",
    "--universe_domain",
    "--job_id",
    "--quota_project_id",
    "--flagfile",
];

/// `bq query` options that take a value.
const BQ_QUERY_VALUES: &[&str] = &[
    "--destination_table",
    "--parameter",
    "--max_rows",
    "-n",
    "--maximum_bytes_billed",
    "--max_statement_results",
    "--label",
    "--job_timeout_ms",
    "--destination_kms_key",
    "--time_partitioning_field",
    "--time_partitioning_type",
    "--time_partitioning_expiration",
    "--clustering_fields",
    "--range_partitioning",
    "--schema_update_option",
    "--external_table_definition",
    "--udf_resource",
    "--connection_property",
    "--session_id",
    "--reservation_id",
    "--schedule",
    "--target_dataset",
    "--script_statement_timeout_ms",
    "--script_statement_byte_budget",
    "--min_completion_ratio",
    "--start_row",
    "-s",
    "--destination_schema",
    "--default_kms_key",
];

/// `bq` boolean options, each also spelled `--noNAME` and `--NAME=BOOL`.
const BQ_QUERY_BOOLS: &[&str] = &[
    "--use_legacy_sql",
    "--dry_run",
    "--replace",
    "--append_table",
    "--batch",
    "--use_cache",
    "--allow_large_results",
    "--flatten_results",
    "--require_cache",
    "--require_partition_filter",
    "--rpc",
    "--sync",
    "--continuous",
    "--create_session",
];

const BQ_GLOBAL_BOOLS: &[&str] = &[
    "--headless",
    "--quiet",
    "-q",
    "--enable_gdrive",
    "--fingerprint_job_id",
    "--synchronous_mode",
    "--debug_mode",
    "--use_gce_service_account",
    "--disable_ssl_validation",
    "--mtls",
    "--use_regional_endpoints",
];

/// One parsed `bq` option.
enum BqOption<'w> {
    Value(&'static str, &'w Word, usize),
    Bool(&'static str, bool),
    Unknown(String),
}

/// Parse a `bq` option at `i`, and how many argv words it used. bq accepts
/// `--name value`, `--name=value`, `--flag`, `--noflag` and `--flag=false`.
fn bq_option<'w>(
    argv: &'w [Word],
    i: usize,
    values: &[&'static str],
    bools: &[&'static str],
) -> (BqOption<'w>, usize) {
    let text = argv[i].literal_prefix();
    let (name, attached) = match text.split_once('=') {
        Some((name, _)) => (name, true),
        None => (text, false),
    };
    if !attached && argv[i].as_literal().is_none() {
        return (BqOption::Unknown(name.to_string()), 1);
    }
    if let Some(flag) = values.iter().chain(BQ_VALUES).find(|flag| **flag == name) {
        // An attached value stays in its word; callers strip `--name=`.
        return if attached {
            (BqOption::Value(flag, &argv[i], i), 1)
        } else if i + 1 < argv.len() {
            (BqOption::Value(flag, &argv[i + 1], i + 1), 2)
        } else {
            (BqOption::Unknown(name.to_string()), 1)
        };
    }
    let negated = name.strip_prefix("--no");
    for flag in bools.iter().chain(BQ_GLOBAL_BOOLS) {
        if name == *flag {
            let on = if attached {
                let value = argv[i]
                    .as_literal()
                    .and_then(|word| word.split_once('=').map(|(_, value)| value));
                match value.map(str::to_ascii_lowercase).as_deref() {
                    Some("true" | "t" | "1") => true,
                    Some("false" | "f" | "0") => false,
                    _ => return (BqOption::Unknown(name.to_string()), 1),
                }
            } else {
                true
            };
            return (BqOption::Bool(flag, on), 1);
        }
        if !attached && negated.is_some() && negated == flag.strip_prefix("--") {
            return (BqOption::Bool(flag, false), 1);
        }
    }
    (BqOption::Unknown(name.to_string()), 1)
}

const BQ_RM_BOOLS: &[&str] = &[
    "--force",
    "-f",
    "--recursive",
    "-r",
    "--dataset",
    "-d",
    "--table",
    "-t",
    "--capacity_commitment",
    "--connection",
    "--job",
    "-j",
    "--model",
    "-m",
    "--reservation",
    "--reservation_assignment",
    "--routine",
    "--transfer_config",
];

#[derive(Default)]
pub(in crate::models) struct BqArguments<'a> {
    pub command: Option<(usize, &'a Word)>,
    pub operands: Vec<(usize, &'a Word)>,
    pub project: Option<&'a str>,
    pub unknown: Vec<(u32, String)>,
    pub help: bool,
    switches: Vec<(&'static str, bool)>,
    destination: Option<(&'a Word, usize, bool)>,
}

impl BqArguments<'_> {
    pub(in crate::models) fn switch(&self, names: &[&str]) -> bool {
        self.switches
            .iter()
            .rev()
            .find(|(name, _)| names.contains(name))
            .is_some_and(|(_, on)| *on)
    }
}

/// Read global options until the command word, then admit that command's
/// own options. An unrecognized option leaves the next word available.
pub(in crate::models) fn bq_arguments(argv: &[Word]) -> BqArguments<'_> {
    let mut args = BqArguments::default();
    let (mut values, mut bools): (&[&str], &[&str]) = (&[], &[]);
    let mut options = true;
    let mut i = 1;
    while let Some(word) = argv.get(i) {
        if !options || !word.literal_prefix().starts_with('-') || word.as_literal() == Some("-") {
            if args.command.is_none() {
                args.command = Some((i, word));
                match word.as_literal() {
                    Some("query") => (values, bools) = (BQ_QUERY_VALUES, BQ_QUERY_BOOLS),
                    Some("rm") => bools = BQ_RM_BOOLS,
                    _ => break,
                }
            } else {
                args.operands.push((i, word));
            }
            i += 1;
            continue;
        }
        if matches!(
            word.as_literal(),
            Some("--help" | "--helpshort" | "--helpfull" | "--helpxml" | "-?")
        ) {
            args.help = true;
            break;
        }
        if word.as_literal() == Some("--") {
            options = false;
            i += 1;
            continue;
        }
        let (option, used) = bq_option(argv, i, values, bools);
        match option {
            BqOption::Value("--project_id", value, index) => {
                args.project = bq_value(value, i == index)
            }
            BqOption::Value("--destination_table", value, index) => {
                args.destination = Some((value, index, i == index));
            }
            BqOption::Bool(name, on) => args.switches.push((name, on)),
            BqOption::Unknown(name) => {
                if name == "--dry_run" && argv[i].as_literal().is_none() {
                    args.switches.push(("--dry_run", false));
                }
                args.unknown.push((i as u32, name));
            }
            _ => {}
        }
        i += used;
    }
    args
}

fn bq_value(word: &Word, attached: bool) -> Option<&str> {
    let text = word.as_literal()?;
    if attached {
        text.split_once('=').map(|(_, value)| value)
    } else {
        Some(text)
    }
}

const BQ: ClientSpec = ClientSpec {
    dialect: SqlDialect::BigQuery,
    ..BASE_CLIENT_SPEC
};

/// `bq query`: the `bq` command model dispatches its `query` subcommand here
/// with the whole argv, global options included.
pub(in crate::models) fn bq_query(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    args: BqArguments<'_>,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    if !args.unknown.is_empty() {
        for domain in CLIENT_DOMAINS {
            builder.declare_coverage(Domain::new(*domain), CoverageLevel::Partial);
        }
        unrecognized_arguments_boundary(builder, model_node, CLIENT_DOMAINS, &args.unknown);
    }
    // A dry run validates the query and runs nothing.
    builder.declare_coverage(Domain::new("database"), CoverageLevel::Full);
    if args.switch(&["--dry_run"]) {
        return;
    }
    if let Some((word, index, attached)) = args.destination {
        let text = bq_value(word, attached);
        let arg = arg_node(builder, ctx, index as u32);
        let resource = match text.and_then(|text| bq_table(text, args.project)) {
            Some(identity) => ResourceExpr::Concrete { identity },
            None => unresolved_resource("db"),
        };
        let action = if args.switch(&["--replace"]) {
            "overwrite"
        } else {
            "insert"
        };
        database_effect(
            builder,
            "database.write",
            resource,
            Attrs::from([("action".to_string(), AttrValue::String(action.into()))]),
            vec![model_node, arg],
        );
    }
    let mut run = SqlClientRun {
        ctx,
        model_node,
        spec: &BQ,
        meta: BQ.meta,
        conn: SqlConnection {
            server: None,
            database: args.project.map(str::to_string),
        },
        context: Vec::new(),
        substitute: false,
        variables: BTreeMap::new(),
        variables_unknown: false,
        conditionals: 0,
        delimiter: ";".to_string(),
        includes: Vec::new(),
        stopped: false,
        routines: Vec::new(),
        routines_connection: SqlConnection::default(),
        printed_rows: None,
        client_output: None,
        last_query_output: None,
    };
    match args.operands.as_slice() {
        [] => run.run_stdin_input(builder),
        [(index, word)] => {
            run.run_client_input(builder, SqlClientInput::Sql((*word).clone(), *index))
        }
        operands => {
            // bq joins its query operands with spaces.
            let words = operands
                .iter()
                .map(|(_, word)| word.as_literal())
                .collect::<Option<Vec<_>>>();
            let query = words.map_or_else(
                || Word::new(vec![crate::word::WordPart::Unknown]),
                |words| Word::literal(words.join(" ")),
            );
            run.run_client_input(builder, SqlClientInput::Sql(query, operands[0].0));
        }
    }
}

/// A BigQuery table id, `[project:]dataset.table` or `project.dataset.table`.
fn bq_table(text: &str, project: Option<&str>) -> Option<ResourceIdentity> {
    let (project, rest) = match text.split_once(':') {
        Some((project, rest)) => (Some(project), rest),
        None => (project, text),
    };
    let parts = rest.split('.').collect::<Vec<_>>();
    let (project, dataset, table) = match parts.as_slice() {
        [dataset, table] => (project, *dataset, *table),
        [project, dataset, table] => (Some(*project), *dataset, *table),
        _ => return None,
    };
    Some(ResourceIdentity::DatabaseTable {
        server: None,
        database: project.map(str::to_string),
        schema: Some(dataset.to_string()),
        table: table.to_string(),
    })
}
