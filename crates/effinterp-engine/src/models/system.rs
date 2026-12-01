//! Host service, scheduling, power, and clock effects.

mod at_jobs;
mod clock;
mod crontab;
mod launchd_programs;
mod launchd_property_list;
mod powershell_power;
mod shutdown;
mod systemctl;
mod sysv_service;
mod visudo;

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, fs_full_no_spawn, system_full};
use crate::models::{CommandModel, InvocationCtx, PrintedShape};
use crate::value::unresolved_resource;
use crate::word::Word;
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, ResourceExpr, ResourceIdentity,
};

pub(super) use launchd_programs::with_launchd_programs;
pub(crate) use powershell_power::powershell_power;
use visudo::Visudo;

pub(crate) const SERVICE_START: &str = "system.service_start";
pub(crate) const SERVICE_STOP: &str = "system.service_stop";
pub(crate) const SERVICE_RESTART: &str = "system.service_restart";
pub(crate) const SERVICE_ENABLE: &str = "system.service_enable";
pub(crate) const SERVICE_DISABLE: &str = "system.service_disable";
pub(crate) const SCHEDULED_JOB_WRITE: &str = "system.scheduled_job_write";
pub(crate) const SCHEDULED_JOB_DELETE: &str = "system.scheduled_job_delete";
pub(crate) const STORAGE_DESTROY: &str = "system.storage_destroy";
pub(crate) const POWER: &str = "system.power";
pub(crate) const CLOCK_SET: &str = "system.clock_set";
pub(crate) const KERNEL_TRIGGER: &str = "system.kernel_trigger";

pub(crate) fn system_models() -> Vec<Box<dyn CommandModel>> {
    vec![Box::new(SystemControl), Box::new(Visudo)]
}

struct SystemControl;

impl CommandModel for SystemControl {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process", "system"]
    }

    fn id(&self) -> &'static str {
        "system/control@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &[
            "systemctl",
            "service",
            "shutdown",
            "reboot",
            "halt",
            "poweroff",
            "init",
            "telinit",
            "crontab",
            "at",
            "atrm",
            "date",
            "timedatectl",
            "hwclock",
        ]
    }
    fn printed_shape(&self, argv: &[Word]) -> Option<PrintedShape> {
        (crate::models::utility_name(argv) == "date")
            .then(|| clock::date_printed_shape(argv))
            .flatten()
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        system_full(builder);
        let command = crate::models::utility_name(ctx.argv);
        match command {
            "systemctl" => systemctl::model_systemctl(builder, ctx, node),
            "service" => sysv_service::model_sysv_service(builder, ctx, node),
            "init" | "telinit" => sysv_service::model_sysv_runlevel(builder, ctx, node),
            "shutdown" | "reboot" | "halt" | "poweroff" => {
                shutdown::model_shutdown(command, builder, ctx, node)
            }
            "crontab" => crontab::model_crontab(builder, ctx, node),
            "at" | "atrm" => at_jobs::model_at_job(command, builder, ctx, node),
            "date" => clock::model_date(builder, ctx, node),
            "timedatectl" => clock::model_timedatectl(builder, ctx, node),
            "hwclock" => clock::model_hwclock(builder, ctx, node),
            _ => unreachable!(),
        }
    }
}

/// Find a literal flag anywhere after argv[0], including after `--`.
fn has_system_flag(ctx: &InvocationCtx, flag: &str) -> bool {
    ctx.argv
        .iter()
        .skip(1)
        .any(|w| w.as_literal() == Some(flag))
}

fn flag_attr(attributes: &mut Attrs, name: &str) {
    attributes.insert(name.into(), AttrValue::Bool(true));
}
fn text_attr(attributes: &mut Attrs, name: &str, value: &str) {
    attributes.insert(name.into(), AttrValue::String(value.into()));
}
fn set_system_change_attrs(
    attributes: &mut Attrs,
    active: bool,
    cancel: bool,
    help: bool,
    runtime_only: bool,
    persistent: bool,
) {
    attributes.insert("active".into(), AttrValue::Bool(active));
    attributes.insert("cancel".into(), AttrValue::Bool(cancel));
    attributes.insert("help".into(), AttrValue::Bool(help));
    attributes.insert("runtime_only".into(), AttrValue::Bool(runtime_only));
    attributes.insert("persistent".into(), AttrValue::Bool(persistent));
}

fn host_system() -> ResourceExpr {
    ResourceExpr::Concrete {
        identity: ResourceIdentity::HostSystem {},
    }
}
fn all_service_units() -> ResourceExpr {
    ResourceExpr::Pattern {
        pattern: effinterp_proto::ResourcePattern::ServiceUnit {
            manager: effinterp_proto::Field::Any,
            name_glob: "*".into(),
        },
    }
}
fn service_unit(manager: &str, word: &Word) -> ResourceExpr {
    word.as_literal()
        .map(|name| ResourceExpr::Concrete {
            identity: ResourceIdentity::ServiceUnit {
                manager: manager.into(),
                name: name.into(),
            },
        })
        .unwrap_or_else(|| unresolved_resource("system"))
}
fn system_unmodeled_subcommand(builder: &mut PlanBuilder, node: ProvenanceRef) {
    fs_full_no_spawn(builder);
    builder.boundary(Boundary {
        reason: BoundaryReason::UNMODELED_SUBCOMMAND,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("system")],
        provenance: vec![node],
        limit: None,
        detail: None,
    });
    builder.declare_coverage(Domain::new("system"), CoverageLevel::Partial);
}

/// A scheduled job's file as a source input, so what the job launches traces
/// to the file's bytes rather than to the request's text.
fn scheduled_job_source(
    builder: &mut PlanBuilder,
    antecedent: ProvenanceRef,
    path: &str,
    bytes: &[u8],
) -> ProvenanceRef {
    builder.node(
        effinterp_proto::ProvenanceKind::SourceInput {
            path: path.to_string(),
            digest: effinterp_proto::content_digest(bytes),
        },
        &[antecedent],
    )
}
