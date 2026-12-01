//! Hosted developer platform CLIs: Railway, Modal, Kamal, Fastly and
//! Databricks, and the Wrangler and Supabase deletes their model documents do
//! not model. Each reviewed delete removes one provisioned resource the
//! platform hosts: a project, environment, volume, deployed application, data
//! store or data catalog. Any other invocation of a tool without a document
//! is an unmodeled subcommand. The documented platforms also model the
//! commands in their model documents.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, Modality, Operation,
    ProvenanceRef, RequestAssurance, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, boundary};
use crate::models::db::{SqlClientInput, document_sql};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

pub(super) fn platform_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Platform(&RAILWAY)),
        Box::new(Platform(&MODAL)),
        Box::new(Platform(&KAMAL)),
        Box::new(Platform(&FASTLY)),
        Box::new(Platform(&DATABRICKS)),
    ]
}

/// The Wrangler and Supabase documents model their database deletes (D1,
/// projects and branches) and leave the rest of the CLI unmodeled. The other
/// reviewed deletes are read here, and so is the SQL input a document cannot
/// read (`platform_cli_sql_input`); anything else continues to the document.
pub(super) fn with_platform_deletes(owner: Box<dyn CommandModel>) -> Box<dyn CommandModel> {
    let tool = match owner.id() {
        "p18b/cloud/wrangler@v1" => &WRANGLER,
        "p18b/cloud/supabase@v1" => &SUPABASE,
        "p18b/cloud/turso@v1" => &TURSO,
        "p18b/database/prisma@v1" => &PRISMA,
        _ => return owner,
    };
    Box::new(DocumentedPlatform { owner, tool })
}

/// One platform CLI and the deletes reviewed for it.
struct Tool {
    command: &'static str,
    provider: &'static str,
    /// Options that print help or the version and act on nothing.
    help: &'static [&'static str],
    /// Global options that take a value, and those that do not.
    values: &'static [&'static str],
    switches: &'static [&'static str],
    deletes: &'static [Delete],
}

/// One reviewed delete: its command words, the resource it removes, how the
/// invocation names that resource, and the options it documents.
struct Delete {
    /// Each command word, with its documented aliases.
    words: &'static [&'static [&'static str]],
    service: &'static str,
    kind: &'static str,
    target: DeleteTarget,
    values: &'static [&'static str],
    switches: &'static [&'static str],
    /// Switches with which the CLI reports the delete and performs nothing.
    dry_run: &'static [&'static str],
}

#[derive(Clone, Copy)]
enum DeleteTarget {
    /// The single operand names the resource.
    Operand,
    /// The operand or, instead, one of these options names it.
    OperandOr(&'static [&'static str]),
    /// One of these options names it, and the command takes no operand.
    Named(&'static [&'static str]),
    /// One of these options names it; without one the CLI deletes the
    /// resource the directory is linked to or configured for.
    Linked(&'static [&'static str]),
    /// The operand or one of these options names it; without either the CLI
    /// deletes the resource its configuration names.
    OperandOrLinked(&'static [&'static str]),
}

const RAILWAY_DELETE_SWITCHES: &[&str] = &["--yes", "-y", "--json"];

/// <https://docs.railway.com/cli/delete>, `cli/environment`, `cli/volume`,
/// and `src/commands/{project,service,functions}` in railwayapp/cli. Without
/// `--project` a project delete prompts for the project to delete, and
/// without `--function` a function delete prompts for the function, so only
/// the named forms are reviewed. A service delete without `--service` takes
/// the linked service, which may be none, so it is read only when named too.
const RAILWAY: Tool = Tool {
    command: "railway",
    provider: "railway",
    help: &["--help", "-h", "--version", "-V"],
    values: &["--service", "-s", "--environment", "-e"],
    switches: &[],
    deletes: &[
        // Deleting a project removes its services, deployments and data.
        Delete {
            words: &[&["delete", "rm", "remove"]],
            service: "project",
            kind: "project",
            target: DeleteTarget::Named(&["--project", "-p"]),
            values: &["--project", "-p", "--2fa-code"],
            switches: RAILWAY_DELETE_SWITCHES,
            dry_run: &[],
        },
        // `railway projects` runs `railway project`.
        Delete {
            words: &[&["project", "projects"], &["delete", "rm", "remove"]],
            service: "project",
            kind: "project",
            target: DeleteTarget::Named(&["--project", "-p"]),
            values: &["--project", "-p", "--2fa-code"],
            switches: RAILWAY_DELETE_SWITCHES,
            dry_run: &[],
        },
        // Deleting a service removes it and every deployment it has from
        // the environment.
        Delete {
            words: &[&["service"], &["delete", "remove", "rm"]],
            service: "service",
            kind: "service",
            target: DeleteTarget::Named(&["--service", "-s"]),
            values: &["--project", "-p", "--2fa-code"],
            switches: RAILWAY_DELETE_SWITCHES,
            dry_run: &[],
        },
        Delete {
            words: &[
                &["functions", "function", "func", "fn", "funcs", "fns"],
                &["delete", "remove", "rm"],
            ],
            service: "function",
            kind: "function",
            target: DeleteTarget::Named(&["--function", "-f"]),
            values: &["--function", "-f", "--2fa-code"],
            switches: &["--yes", "-y"],
            dry_run: &[],
        },
        Delete {
            words: &[&["environment"], &["delete", "rm", "remove"]],
            service: "environment",
            kind: "environment",
            target: DeleteTarget::Operand,
            values: &["--2fa-code"],
            switches: RAILWAY_DELETE_SWITCHES,
            dry_run: &[],
        },
        Delete {
            words: &[&["volume", "volumes"], &["delete", "remove", "rm"]],
            service: "volume",
            kind: "volume",
            target: DeleteTarget::Named(&["--volume", "-v"]),
            values: &["--volume", "-v", "--project", "-p", "--2fa-code"],
            switches: RAILWAY_DELETE_SWITCHES,
            dry_run: &[],
        },
    ],
};

const MODAL_OBJECT_SWITCHES: &[&str] = &["--allow-missing", "--yes", "-y"];

/// <https://modal.com/docs/reference/cli/>: `app stop` permanently stops a
/// deployed app; `environment delete` deletes every app in the environment.
const MODAL: Tool = Tool {
    command: "modal",
    provider: "modal",
    help: &["--help", "-h"],
    values: &["--profile"],
    switches: &[],
    deletes: &[
        Delete {
            words: &[&["app"], &["stop"]],
            service: "app",
            kind: "app",
            target: DeleteTarget::Operand,
            values: &["--env", "-e"],
            switches: &["--yes", "-y"],
            dry_run: &[],
        },
        Delete {
            words: &[&["environment"], &["delete"]],
            service: "environment",
            kind: "environment",
            target: DeleteTarget::Operand,
            values: &[],
            switches: &["--yes", "-y"],
            dry_run: &[],
        },
        Delete {
            words: &[&["volume"], &["delete"]],
            service: "volume",
            kind: "volume",
            target: DeleteTarget::Operand,
            values: &["--env", "-e"],
            switches: MODAL_OBJECT_SWITCHES,
            dry_run: &[],
        },
        Delete {
            words: &[&["dict"], &["delete"]],
            service: "dict",
            kind: "dict",
            target: DeleteTarget::Operand,
            values: &["--env", "-e"],
            switches: MODAL_OBJECT_SWITCHES,
            dry_run: &[],
        },
        Delete {
            words: &[&["queue"], &["delete"]],
            service: "queue",
            kind: "queue",
            target: DeleteTarget::Operand,
            values: &["--env", "-e"],
            switches: MODAL_OBJECT_SWITCHES,
            dry_run: &[],
        },
    ],
};

/// `lib/kamal/cli/{base,main,app,accessory,proxy}.rb`. Thor prints help for
/// `-h` too, which Kamal declares as `--hosts` when followed by a value.
/// `kamal remove` removes the app, the proxy and every accessory with its
/// data directory; `accessory remove` removes the accessory's data directory.
const KAMAL: Tool = Tool {
    command: "kamal",
    provider: "kamal",
    help: &["--help", "-?", "-D"],
    values: &[
        "--version",
        "--hosts",
        "-h",
        "--roles",
        "-r",
        "--config-file",
        "-c",
        "--destination",
        "-d",
        "--lock-wait-timeout",
        "--lock-wait-interval",
    ],
    switches: &[
        "--verbose",
        "-v",
        "--quiet",
        "-q",
        "--primary",
        "-p",
        "--skip-hooks",
        "-H",
        "--lock-wait",
    ],
    deletes: &[
        Delete {
            words: &[&["remove"]],
            service: "deployment",
            kind: "deployment",
            target: DeleteTarget::Linked(&[]),
            values: &[],
            switches: &["--confirmed", "-y"],
            dry_run: &[],
        },
        Delete {
            words: &[&["app"], &["remove"]],
            service: "app",
            kind: "app",
            target: DeleteTarget::Linked(&[]),
            values: &[],
            switches: &[],
            dry_run: &[],
        },
        Delete {
            words: &[&["accessory"], &["remove"]],
            service: "accessory",
            kind: "accessory",
            target: DeleteTarget::Operand,
            values: &[],
            switches: &["--confirmed", "-y"],
            dry_run: &[],
        },
        Delete {
            words: &[&["proxy"], &["remove"]],
            service: "proxy",
            kind: "proxy",
            target: DeleteTarget::Linked(&[]),
            values: &[],
            switches: &["--force"],
            dry_run: &[],
        },
    ],
};

/// <https://www.fastly.com/documentation/reference/cli/service/delete/>.
/// Without an option naming it, the service is the one `FASTLY_SERVICE_ID`
/// or `fastly.toml` names. The CLI has no `compute delete`; a Compute
/// service is deleted with `service delete`.
const FASTLY: Tool = Tool {
    command: "fastly",
    provider: "fastly",
    help: &["--help"],
    values: &["--token"],
    switches: &[
        "--accept-defaults",
        "--auto-yes",
        "--debug-mode",
        "--non-interactive",
        "--quiet",
        "--verbose",
    ],
    deletes: &[Delete {
        words: &[&["service"], &["delete", "remove"]],
        service: "service",
        kind: "service",
        target: DeleteTarget::Linked(&["--service-id", "-s", "--service-name"]),
        values: &["--service-id", "-s", "--service-name"],
        switches: &["--force", "-f"],
        dry_run: &[],
    }],
};

/// <https://developers.cloudflare.com/workers/wrangler/commands/>. The
/// operand or `--name` names the Worker `wrangler delete` deletes; without
/// either it deletes the Worker its configuration names.
/// R2 deletes only an empty bucket, and object storage has its own guards.
const WRANGLER: Tool = Tool {
    command: "wrangler",
    provider: "cloudflare",
    help: &["--help", "-h", "--version", "-v"],
    values: &[
        "--config",
        "-c",
        "--env",
        "-e",
        "--cwd",
        "--env-file",
        "--profile",
    ],
    switches: &["--skip-confirmation", "--yes", "-y"],
    deletes: &[
        Delete {
            words: &[&["delete"]],
            service: "workers",
            kind: "worker",
            target: DeleteTarget::OperandOrLinked(&["--name"]),
            values: &["--name"],
            switches: &["--dry-run", "--force"],
            dry_run: &["--dry-run"],
        },
        Delete {
            words: &[&["kv"], &["namespace"], &["delete"]],
            service: "kv",
            kind: "namespace",
            target: DeleteTarget::OperandOr(&["--namespace-id"]),
            values: &["--namespace-id"],
            switches: &["--preview"],
            dry_run: &[],
        },
        Delete {
            words: &[&["queues"], &["delete"]],
            service: "queues",
            kind: "queue",
            target: DeleteTarget::Operand,
            values: &[],
            switches: &[],
            dry_run: &[],
        },
        Delete {
            words: &[&["hyperdrive"], &["delete"]],
            service: "hyperdrive",
            kind: "config",
            target: DeleteTarget::Operand,
            values: &[],
            switches: &[],
            dry_run: &[],
        },
        Delete {
            words: &[&["pages"], &["project"], &["delete"]],
            service: "pages",
            kind: "project",
            target: DeleteTarget::Operand,
            values: &[],
            switches: &[],
            dry_run: &[],
        },
    ],
};

/// <https://supabase.com/docs/reference/cli/supabase-functions-delete>.
const SUPABASE: Tool = Tool {
    command: "supabase",
    provider: "supabase",
    help: &["--help", "-h", "--version"],
    values: &[
        "--agent",
        "--dns-resolver",
        "--network-id",
        "--output",
        "-o",
        "--output-format",
        "--profile",
        "--workdir",
        "--project-ref",
    ],
    switches: &["--create-ticket", "--debug", "--experimental", "--yes"],
    deletes: &[Delete {
        words: &[&["functions"], &["delete"]],
        service: "functions",
        kind: "function",
        target: DeleteTarget::Operand,
        values: &[],
        switches: &[],
        dry_run: &[],
    }],
};

const DATABRICKS_FORCE: &[&str] = &["--force"];

/// <https://docs.databricks.com/aws/en/dev-tools/cli/reference/>
/// `metastores-commands`, `account-metastores-commands`, `catalogs-commands`
/// and `schemas-commands`: deleting a Unity Catalog metastore, catalog or
/// schema. Without `--force` the service deletes only an empty one.
const DATABRICKS: Tool = Tool {
    command: "databricks",
    provider: "databricks",
    help: &["--help", "-h", "--version"],
    values: &[
        "--profile",
        "-p",
        "--output",
        "-o",
        "--target",
        "-t",
        "--log-file",
        "--log-format",
        "--log-level",
        "--progress-format",
    ],
    switches: &["--debug"],
    deletes: &[
        Delete {
            words: &[&["metastores"], &["delete"]],
            service: "unity-catalog",
            kind: "metastore",
            target: DeleteTarget::Operand,
            values: &[],
            switches: DATABRICKS_FORCE,
            dry_run: &[],
        },
        Delete {
            words: &[&["account"], &["metastores"], &["delete"]],
            service: "unity-catalog",
            kind: "metastore",
            target: DeleteTarget::Operand,
            values: &[],
            switches: DATABRICKS_FORCE,
            dry_run: &[],
        },
        Delete {
            words: &[&["catalogs"], &["delete"]],
            service: "unity-catalog",
            kind: "catalog",
            target: DeleteTarget::Operand,
            values: &[],
            switches: DATABRICKS_FORCE,
            dry_run: &[],
        },
        // The operand is the schema's full name, `catalog.schema`.
        Delete {
            words: &[&["schemas"], &["delete"]],
            service: "unity-catalog",
            kind: "schema",
            target: DeleteTarget::Operand,
            values: &[],
            switches: DATABRICKS_FORCE,
            dry_run: &[],
        },
    ],
};

/// Turso and Prisma have no reviewed delete here: their documents model
/// those, and only their SQL input is read natively.
const TURSO: Tool = Tool {
    command: "turso",
    provider: "turso",
    help: &["--help", "-h", "--version", "-v"],
    values: &["--config-path", "-c", "--instance", "--location", "--proxy"],
    switches: &[],
    deletes: &[],
};

const PRISMA: Tool = Tool {
    command: "prisma",
    provider: "prisma",
    help: &["--help", "-h", "--version", "-v"],
    values: &[],
    switches: &[],
    deletes: &[],
};

/// What a platform invocation requests.
enum Request<'a> {
    /// Help or the version, which act on nothing.
    Help,
    /// A reviewed delete of the resource `id` names, or of the linked one.
    Delete {
        delete: &'a Delete,
        id: Option<String>,
        /// The argv index that names the resource, or the last command word.
        index: usize,
        dry_run: bool,
        /// The service deletes the resource only while it is empty.
        requires_empty: bool,
        unrecognized_option: bool,
    },
    /// Anything the reviewed table does not read in full.
    Unreviewed,
}

impl Tool {
    fn canonical_option<'a>(&self, flag: &'a str) -> &'a str {
        match (self.command, flag) {
            ("wrangler", "--dryRun") => "--dry-run",
            ("wrangler", "--no-dryRun") => "--no-dry-run",
            _ => flag,
        }
    }

    fn literal_words<'a>(&self, argv: &'a [Word]) -> Option<Vec<&'a str>> {
        let mut literals = Vec::with_capacity(argv.len());
        let mut flags_done = false;
        for word in argv {
            if let Some(word) = word.as_literal() {
                flags_done |= word == "--";
                literals.push(word);
            } else if !flags_done
                && let Some((flag, _)) = word.literal_prefix().split_once('=')
                && let flag = self.canonical_option(flag)
                && flag.starts_with("--")
                && flag != "--no-dry-run"
                && !self.values.contains(&flag)
                && !self.switches.contains(&flag)
                && !self.help.contains(&flag)
                && !self
                    .deletes
                    .iter()
                    .any(|delete| delete.values.contains(&flag) || delete.switches.contains(&flag))
            {
                literals.push(flag);
            } else {
                return None;
            }
        }
        Some(literals)
    }

    /// Read the documented command and its operands. An unknown option
    /// accounts for its own word only. Known options keep the value rules
    /// of the tool's argument parser.
    fn request(&self, argv: &[Word]) -> Request<'_> {
        let Some(literals) = self.literal_words(argv) else {
            return Request::Unreviewed;
        };
        if matches!(self.command, "databricks" | "turso") {
            return self.cobra_request(&literals);
        }
        let takes_value = |flag: &str| {
            self.values.contains(&flag)
                || self
                    .deletes
                    .iter()
                    .any(|delete| delete.values.contains(&flag))
        };
        let mut positionals = Vec::new();
        // (flag, value, argv index of the value)
        let mut options: Vec<(&str, Option<&str>, usize)> = Vec::new();
        let mut index = 1;
        let mut terminator = literals.len();
        while index < literals.len() {
            let word = literals[index];
            if index > terminator || word == "-" || !word.starts_with('-') {
                positionals.push(index);
            } else if word == "--" {
                terminator = index;
            } else if self.help.contains(&word)
                // Modal's eager --version belongs to the root command.
                || self.command == "modal" && word == "--version" && positionals.is_empty()
                || self.command == "kamal"
                    && word == "-h"
                    && positionals.first().is_none_or(|&i| literals[i] != "remove")
                || self.command == "wrangler" && matches!(word, "--help=true" | "--version=true")
            {
                return Request::Help;
            } else {
                let (flag, mut value) = word
                    .split_once('=')
                    .map_or((word, None), |(flag, value)| (flag, Some(value)));
                let flag = self.canonical_option(flag);
                if takes_value(flag) && value.is_none() {
                    if let Some(next) = literals
                        .get(index + 1)
                        .copied()
                        .filter(|word| self.command == "modal" || !word.starts_with('-'))
                    {
                        index += 1;
                        value = Some(next);
                    }
                } else if self.command == "wrangler"
                    && flag == "--dry-run"
                    && value.is_none()
                    && matches!(literals.get(index + 1), Some(&("true" | "false")))
                {
                    index += 1;
                    value = literals.get(index).copied();
                }
                options.push((flag, value, index));
            }
            index += 1;
        }
        let Some(delete) = self.deletes.iter().find(|delete| {
            positionals.len() >= delete.words.len()
                && delete
                    .words
                    .iter()
                    .zip(&positionals)
                    .all(|(aliases, &index)| {
                        index < terminator && aliases.contains(&literals[index])
                    })
        }) else {
            return Request::Unreviewed;
        };
        let unrecognized_option = options.iter().any(|(flag, value, _)| {
            if self.values.contains(flag) || delete.values.contains(flag) {
                value.is_none()
            } else if self.command == "wrangler" && *flag == "--no-dry-run" {
                value.is_some()
            } else if self.switches.contains(flag) || delete.switches.contains(flag) {
                value.is_some()
                    && !(self.command == "wrangler" && matches!(value, Some("true" | "false")))
            } else {
                true
            }
        });
        let operands = &positionals[delete.words.len()..];
        let named = |flags: &[&str]| {
            options
                .iter()
                .rev()
                .find(|(flag, _, _)| flags.contains(flag))
                .map(|(_, value, index)| (value.map(str::to_string), *index))
        };
        let command_word = positionals[delete.words.len() - 1];
        let (id, index) = match (delete.target, operands) {
            (DeleteTarget::Operand, [operand]) => (Some(literals[*operand].to_string()), *operand),
            (DeleteTarget::OperandOr(flags) | DeleteTarget::OperandOrLinked(flags), [operand])
                if named(flags).is_none() =>
            {
                (Some(literals[*operand].to_string()), *operand)
            }
            (DeleteTarget::OperandOr(flags) | DeleteTarget::Named(flags), []) => match named(flags)
            {
                Some(named) => named,
                None => return Request::Unreviewed,
            },
            (DeleteTarget::Linked(flags) | DeleteTarget::OperandOrLinked(flags), []) => {
                named(flags).unwrap_or((None, command_word))
            }
            _ => return Request::Unreviewed,
        };
        if id.as_deref() == Some("") || id.is_none() && index != command_word {
            return Request::Unreviewed;
        }
        Request::Delete {
            delete,
            // Kamal's accessory `all` names every accessory.
            id: id.filter(|id| !(self.command == "kamal" && id == "all")),
            index,
            dry_run: options
                .iter()
                .rev()
                .find_map(|(flag, value, _)| {
                    if self.command == "wrangler" && *flag == "--no-dry-run" && value.is_none() {
                        Some(false)
                    } else if delete.dry_run.contains(flag) {
                        match value {
                            None | Some("true") => Some(true),
                            Some("false") => Some(false),
                            _ => None,
                        }
                    } else {
                        None
                    }
                })
                .unwrap_or(false),
            requires_empty: false,
            unrecognized_option,
        }
    }

    /// Reads a Cobra command path first, then the arguments with its flags.
    /// Cobra's `Find` knows only the persistent flags at the root, and
    /// guesses the local flag's arity while finding the command. Ignore
    /// unknown flags during this search and let pflag's grammar read the remaining
    /// arguments with the found command's flags:
    /// - a Boolean takes `=value` (Go's `strconv.ParseBool`), and its last
    ///   occurrence wins;
    /// - a value flag takes `=value`, the rest of its shorthand cluster, or
    ///   else the next argument, whatever it is;
    /// - shorthand letters cluster (`-hpprod` is `-h -p prod`), and only a
    ///   Boolean's last letter before `=` takes the assigned value;
    /// - help (`--help`, `-h`) is one such Boolean, read after parsing;
    /// - `--` ends the flags.
    ///
    /// Every delete this reader handles names its resource by its one operand.
    fn cobra_request(&self, literals: &[&str]) -> Request<'_> {
        let matches = |words: &[&[&str]], path: &[&str]| {
            words
                .iter()
                .zip(path)
                .all(|(aliases, word)| aliases.contains(word))
        };
        let takes_value = |word: &str| {
            self.values.contains(&word)
                || self
                    .deletes
                    .iter()
                    .any(|delete| delete.values.contains(&word) || delete.switches.contains(&word))
        };
        // Argv indices left for pflag once `Find` removes the command words.
        let mut args: Vec<usize> = (1..literals.len()).collect();
        let mut path = Vec::new();
        loop {
            let mut position = 0;
            let mut next = None;
            while position < args.len() {
                let word = literals[args[position]];
                if word == "--" {
                    break;
                }
                if takes_value(word) {
                    position += 2;
                    continue;
                }
                if !word.is_empty() && !word.starts_with('-') {
                    next = Some(position);
                    break;
                }
                position += 1;
            }
            let Some(position) = next else { break };
            let word = literals[args[position]];
            let depth = path.len();
            let child = self.deletes.iter().any(|delete| {
                delete.words.len() > depth
                    && matches(delete.words, &path)
                    && delete.words[depth].contains(&word)
            });
            if !child {
                break;
            }
            path.push(word);
            args.remove(position);
        }
        let delete = self
            .deletes
            .iter()
            .find(|delete| delete.words.len() == path.len() && matches(delete.words, &path));
        let values = |flag: &str| {
            self.values.contains(&flag)
                || delete.is_some_and(|delete| delete.values.contains(&flag))
        };
        let switch = |flag: &str| {
            self.switches
                .iter()
                .chain(delete.map_or(&[][..], |delete| delete.switches))
                .copied()
                .find(|switch| *switch == flag)
        };
        // The output flag's setter accepts only `text` or `json`, in any
        // case, and pflag fails on the first value it rejects.
        let rejected = |flag: &str, value: &str| {
            self.command == "databricks"
                && matches!(flag, "--output" | "-o")
                && !["text", "json"]
                    .iter()
                    .any(|format| value.eq_ignore_ascii_case(format))
        };
        let boolean = |value: &str| match value {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
            "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
            _ => None,
        };
        let mut operands = Vec::new();
        // Each Boolean occurrence with the value it sets; `-h` is `--help`.
        let mut switches: Vec<(&str, bool)> = Vec::new();
        let mut unrecognized_option = false;
        let mut index = 0;
        while index < args.len() {
            let word = literals[args[index]];
            index += 1;
            if word == "--" {
                operands.extend(&args[index..]);
                break;
            }
            if word.len() < 2 || !word.starts_with('-') {
                operands.push(args[index - 1]);
                continue;
            }
            if let Some(name) = word.strip_prefix("--") {
                if name.starts_with(['-', '=']) {
                    unrecognized_option = true;
                    continue;
                }
                let (flag, assigned) = match word.split_once('=') {
                    Some((flag, value)) => (flag, Some(value)),
                    None => (word, None),
                };
                if flag != "--help" && self.help.contains(&flag) {
                    if assigned.map_or(Some(true), boolean) == Some(true) {
                        return Request::Help;
                    }
                    continue;
                }
                if values(flag) {
                    let value = match assigned {
                        Some(value) => value,
                        None => {
                            let Some(&next) = args.get(index) else {
                                unrecognized_option = true;
                                continue;
                            };
                            index += 1;
                            literals[next]
                        }
                    };
                    unrecognized_option |= rejected(flag, value);
                    continue;
                }
                if let Some(flag) = (flag == "--help").then_some("--help").or(switch(flag))
                    && let Some(set) = assigned.map_or(Some(true), boolean)
                {
                    switches.push((flag, set));
                } else {
                    unrecognized_option = true;
                }
                continue;
            }
            if self.command == "turso" && word == "-v" {
                return Request::Help;
            }
            let start = switches.len();
            let mut cluster = &word[1..];
            while let Some(first) = cluster.chars().next() {
                let (letter, rest) = cluster.split_at(first.len_utf8());
                let flag = format!("-{letter}");
                // `-x=value` assigns only with something after the `=`.
                let assigned = rest.strip_prefix('=').filter(|value| !value.is_empty());
                if let Some(flag) = (letter == "h").then_some("--help").or(switch(&flag)) {
                    let Some(set) = assigned.map_or(Some(true), boolean) else {
                        switches.truncate(start);
                        unrecognized_option = true;
                        break;
                    };
                    switches.push((flag, set));
                    cluster = if assigned.is_some() { "" } else { rest };
                } else if values(&flag) {
                    let value = match (assigned, rest) {
                        (Some(value), _) => value,
                        (None, "") => {
                            let Some(&next) = args.get(index) else {
                                switches.truncate(start);
                                unrecognized_option = true;
                                break;
                            };
                            index += 1;
                            literals[next]
                        }
                        (None, rest) => rest,
                    };
                    if rejected(&flag, value) {
                        switches.truncate(start);
                        unrecognized_option = true;
                    }
                    cluster = "";
                } else {
                    switches.truncate(start);
                    unrecognized_option = true;
                    break;
                }
            }
        }
        let set = |flag: &str| {
            switches
                .iter()
                .rev()
                .find(|(switch, _)| *switch == flag)
                .is_some_and(|(_, set)| *set)
        };
        if set("--help") {
            return Request::Help;
        }
        let (Some(delete), [operand]) = (delete, &operands[..]) else {
            return Request::Unreviewed;
        };
        Request::Delete {
            delete,
            id: Some(literals[*operand].to_string()),
            index: *operand,
            dry_run: delete.dry_run.iter().any(|flag| set(flag)),
            // Without `--force` Unity Catalog deletes only an empty one.
            requires_empty: self.command == "databricks" && !set("--force"),
            unrecognized_option,
        }
    }

    /// Emits a reviewed delete. Returns false, emitting nothing, when the
    /// invocation is not one.
    fn apply(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
    ) -> bool {
        let request = self.request(ctx.argv);
        if matches!(request, Request::Unreviewed) {
            return false;
        }
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        builder.declare_coverage(Domain::new("cloud"), CoverageLevel::Full);
        let Request::Delete {
            delete,
            id,
            index,
            dry_run: false,
            requires_empty,
            unrecognized_option,
        } = request
        else {
            return true;
        };
        if unrecognized_option {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unresolved,
                &["cloud", "process"],
                "An option is outside the reviewed platform delete grammar",
            );
        }
        let provenance = vec![arg_node(builder, ctx, index as u32), model_node];
        let mut attributes = std::collections::BTreeMap::new();
        if requires_empty {
            attributes.insert("requires_empty".to_string(), AttrValue::Bool(true));
        }
        builder.effect(Effect {
            request_assurance: RequestAssurance::Exact,
            id: Default::default(),
            operation: Operation::new("cloud.resource.delete"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::CloudResource {
                    scope: Box::new(effinterp_proto::cloud_scope(
                        Some(self.provider),
                        delete.service,
                        delete.kind,
                    )),
                    provider: Some(self.provider.into()),
                    service: delete.service.into(),
                    kind: delete.kind.into(),
                    id,
                },
            },
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
        true
    }
}

/// A platform CLI no model document covers.
struct Platform(&'static Tool);

impl CommandModel for Platform {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        match self.0.command {
            "railway" => "cloud/railway@v0",
            "modal" => "cloud/modal@v0",
            "kamal" => "cloud/kamal@v0",
            "databricks" => "cloud/databricks@v0",
            _ => "cloud/fastly@v0",
        }
    }

    fn command_names(&self) -> &'static [&'static str] {
        match self.0.command {
            "railway" => &["railway"],
            "modal" => &["modal"],
            "kamal" => &["kamal"],
            "databricks" => &["databricks"],
            _ => &["fastly"],
        }
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if !self.0.apply(builder, ctx, model_node) {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                &crate::builder::KNOWN_DOMAINS,
                "only reviewed resource deletes are modeled",
            );
        }
    }
}

struct DocumentedPlatform {
    owner: Box<dyn CommandModel>,
    tool: &'static Tool,
}

impl CommandModel for DocumentedPlatform {
    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // Help stays the document's, which already models it.
        if matches!(self.tool.request(ctx.argv), Request::Help) {
            self.owner.apply(builder, ctx, model_node);
        } else if let Some(program) = platform_cli_sql_input(self.tool.command, ctx) {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            if self.tool.command == "prisma" {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::ENVIRONMENT_CONFIGURATION,
                    BoundaryClass::Unmodeled,
                    &["database", "process"],
                    "Prisma reads the target database from the Prisma schema and config",
                );
            }
            document_sql(builder, ctx, model_node, program);
        } else if !self.tool.apply(builder, ctx, model_node) {
            self.owner.apply(builder, ctx, model_node);
        }
    }
}

/// An invocation's operands and options, each with its argv index.
struct ReviewedArguments<'a> {
    operands: Vec<(usize, &'a str)>,
    option_terminator: usize,
    /// (flag, value, argv index of the value)
    options: Vec<(&'a str, Option<&'a str>, usize)>,
}

impl<'a> ReviewedArguments<'a> {
    /// Known value flags consume their values. Only Turso's SQL reader
    /// retains operands when an unknown switch is present.
    fn reviewed(
        argv: &'a [Word],
        values: &[&str],
        switches: &[&str],
        skip_unknown_options: bool,
    ) -> Option<Self> {
        let literals = if skip_unknown_options {
            TURSO.literal_words(argv)?
        } else {
            argv.iter()
                .map(Word::as_literal)
                .collect::<Option<Vec<_>>>()?
        };
        let mut arguments = ReviewedArguments {
            operands: Vec::new(),
            option_terminator: literals.len(),
            options: Vec::new(),
        };
        let mut index = 1;
        while index < literals.len() {
            let word = literals[index];
            match word.split_once('=') {
                _ if !word.starts_with('-') => arguments.operands.push((index, word)),
                Some((flag, value)) if values.contains(&flag) || switches.contains(&flag) => {
                    arguments.options.push((flag, Some(value), index));
                }
                None if values.contains(&word) => {
                    index += 1;
                    let value = literals.get(index).copied()?;
                    arguments.options.push((word, Some(value), index));
                }
                None if switches.contains(&word) => arguments.options.push((word, None, index)),
                None if skip_unknown_options && word == "--" => {
                    arguments.option_terminator = index;
                    arguments.operands.extend(
                        literals[index + 1..]
                            .iter()
                            .enumerate()
                            .map(|(offset, word)| (index + 1 + offset, *word)),
                    );
                    break;
                }
                _ if skip_unknown_options => {}
                _ => return None,
            }
            index += 1;
        }
        Some(arguments)
    }

    /// Whether the command words appear before the option terminator.
    fn runs_command_path(&self, path: &[&str]) -> bool {
        self.operands.len() >= path.len()
            && self
                .operands
                .iter()
                .zip(path)
                .all(|((index, word), name)| *index < self.option_terminator && word == name)
    }

    /// The value and argv index of the last occurrence of `flag`.
    fn last_option(&self, flag: &str) -> Option<(Option<&'a str>, usize)> {
        let (_, value, index) = self
            .options
            .iter()
            .rev()
            .find(|(name, _, _)| *name == flag)?;
        Some((*value, *index))
    }

    /// Whether a switch is given and not turned off with `=false`.
    fn switch_on(&self, flag: &str) -> bool {
        self.last_option(flag)
            .is_some_and(|(value, _)| value != Some("false"))
    }

    /// A script file an option names, as the program it runs.
    fn script_file_option(&self, flag: &str) -> Option<SqlClientInput> {
        let (path, index) = self.last_option(flag)?;
        Some(SqlClientInput::File(Word::literal(path?), index))
    }
}

/// SQL a documented platform CLI runs where its document cannot read it: a
/// script file an option names, a statement given as an operand, a file on
/// standard input. None for any other invocation, and for one holding an
/// option this does not read in full, which stays the document's.
fn platform_cli_sql_input(command: &str, ctx: &InvocationCtx) -> Option<SqlClientInput> {
    match command {
        // `wrangler d1 execute <database> --remote --file <script>`, under
        // the conditions the document nests `--command` SQL. `--cwd` moves
        // the directory the script resolves against, and `--command` beside
        // `--file` is rejected.
        "wrangler" => {
            let arguments = ReviewedArguments::reviewed(
                ctx.argv,
                &[
                    "--config",
                    "-c",
                    "--env",
                    "-e",
                    "--env-file",
                    "--profile",
                    "--file",
                    "--persist-to",
                ],
                &[
                    "--local",
                    "--remote",
                    "--preview",
                    "--json",
                    "--skip-confirmation",
                    "--yes",
                    "-y",
                ],
                false,
            )?;
            let remote = arguments.runs_command_path(&["d1", "execute"])
                && arguments.operands.len() == 3
                && arguments.switch_on("--remote")
                && !arguments.switch_on("--local")
                // Wrangler rejects a local state directory with --remote.
                && arguments
                    .last_option("--persist-to")
                    .is_none_or(|(path, _)| path == Some(""));
            arguments.script_file_option("--file").filter(|_| remote)
        }
        // `turso db shell <database> [sql]`: the statement, or else what is
        // piped in. A dot-command and an interactive shell stay unread.
        "turso" => {
            let arguments = ReviewedArguments::reviewed(ctx.argv, TURSO.values, &[], true)?;
            if !arguments.runs_command_path(&["db", "shell"]) {
                return None;
            }
            match arguments.operands[2..] {
                [_] if ctx.stdin.is_some() => Some(SqlClientInput::Stdin),
                [_, (index, sql)] if !sql.trim_start().starts_with('.') => {
                    Some(SqlClientInput::Sql(Word::literal(sql), index))
                }
                _ => None,
            }
        }
        // `prisma db execute --file <script>`.
        "prisma" => {
            let arguments = ReviewedArguments::reviewed(
                ctx.argv,
                &["--file", "--url", "--schema", "--config"],
                &[],
                false,
            )?;
            let executes =
                arguments.runs_command_path(&["db", "execute"]) && arguments.operands.len() == 2;
            arguments.script_file_option("--file").filter(|_| executes)
        }
        _ => None,
    }
}
