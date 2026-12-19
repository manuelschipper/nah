//! Models for wrappers that hide a command behind privilege, terminal,
//! scheduling, or namespace setup.

mod direct_argv;
mod flock;
mod identity_switch;
mod multicall_applets;
mod namespace_roots;
mod rtk;
mod sandbox_launchers;
mod script_terminal_recording;
mod short_option_cluster;
mod sshpass;
mod systemd_run;
mod terminal_multiplexers;
mod watch;
mod wsl;

use direct_argv::{Ltrace, PosixCommand, Prlimit};
use flock::Flock;
use identity_switch::{Pkexec, RUNUSER_MODEL, SU_MODEL, Sg};
use multicall_applets::BusyboxToybox;
use namespace_roots::{Nsenter, Unshare};
use rtk::Rtk;
use sandbox_launchers::{FIREJAIL_MODEL, PROOT_MODEL};
use script_terminal_recording::ScriptTerminalRecorder;
use sshpass::Sshpass;
use systemd_run::SystemdRun;
pub use systemd_run::{SystemdTimerService, systemd_private_tmp_value, systemd_timer_service};
use terminal_multiplexers::{Screen, Tmux};
use watch::WatchCommand;
use wsl::Wsl;

use crate::models::CommandModel;
use crate::models::subprocess::parallel::Parallel;
use crate::models::subprocess::prefix_wrapper::{PrefixWrapper, PrefixWrapperLeadingOperands};

pub(crate) fn wrapper_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(SU_MODEL),
        Box::new(RUNUSER_MODEL),
        Box::new(PosixCommand),
        Box::new(Ltrace),
        Box::new(Sshpass),
        Box::new(WatchCommand),
        Box::new(ScriptTerminalRecorder),
        Box::new(super::expect::Expect),
        Box::new(Flock),
        Box::new(SystemdRun),
        Box::new(Nsenter),
        Box::new(Unshare),
        Box::new(BusyboxToybox),
        Box::new(Rtk),
        Box::new(Tmux),
        Box::new(Parallel),
        Box::new(PrefixWrapper {
            id: "dbus/dbus-run-session@v0",
            names: &["dbus-run-session"],
            value_flags: &["--config-file", "--dbus-daemon"],
            boolean_flags: &["--help", "--version"],
            allow_assignments: false,
            leading_operands: PrefixWrapperLeadingOperands::Count(0),
        }),
        Box::new(PrefixWrapper {
            id: "libeatmydata/eatmydata@v0",
            names: &["eatmydata"],
            value_flags: &[],
            boolean_flags: &[],
            allow_assignments: false,
            leading_operands: PrefixWrapperLeadingOperands::Count(0),
        }),
        Box::new(Prlimit),
        Box::new(Pkexec),
        Box::new(FIREJAIL_MODEL),
        Box::new(PROOT_MODEL),
        Box::new(Sg),
        Box::new(Screen),
        Box::new(super::slurm::SRUN_MODEL),
        Box::new(super::slurm::SBATCH_MODEL),
        Box::new(super::slurm::SALLOC_MODEL),
        Box::new(Wsl),
    ]
}
