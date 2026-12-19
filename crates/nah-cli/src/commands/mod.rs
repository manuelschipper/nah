//! Human mutation commands invoked by the CLI dispatcher.

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod agent_account_hook;
mod antigravity_installation;
mod claude_installation;
mod codex_installation;
mod engine_plan_rendering;
mod grok_installation;
mod guard_config;
#[cfg(target_os = "macos")]
mod hardened_runtime;
mod hermes_installation;
mod hook_config;
mod hook_paths;
mod interactive_nap;
mod javascript_bridge;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod managed_installation;
mod openclaw_installation;
mod opencode_installation;
mod pi_installation;
pub(crate) mod retired_runtime;
mod rule_advice_setting;
mod runtime;
mod shell_word;
mod shipped_guard;
mod shipped_rules_json;
mod status;
mod tamper_evidence_setting;
mod test;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use agent_account_hook::become_agent_account;
pub(crate) use antigravity_installation::{
    antigravity_hook_status, antigravity_self_protection_paths, mutate_antigravity_hook,
};
pub(crate) use claude_installation::{
    claude_hook_status, claude_self_protection_paths, mutate_claude_hook,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use claude_installation::{
    claude_managed_hooks_only_source, claude_managed_status, install_claude_managed_hook,
    uninstall_claude_managed_hook,
};
pub(crate) use codex_installation::{
    codex_hook_status, codex_self_protection_paths, mutate_codex_hook,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use codex_installation::{
    codex_managed_hooks_only_source, codex_managed_status, install_codex_managed_hook,
    uninstall_codex_managed_hook,
};
pub(crate) use grok_installation::{
    grok_hook_status, grok_self_protection_paths, mutate_grok_hook,
};
pub(crate) use guard_config::{
    GuardChange, GuardEntry, GuardTarget, apply_guard_changes, apply_guard_preset, entry_settings,
    guard_entries, reset_rule_defaults, set_guard_switch, set_rule_switch, set_strict_preset,
};
pub(crate) use hermes_installation::{
    hermes_hook_status, hermes_self_protection_paths, mutate_hermes_hook,
};
pub(crate) use interactive_nap::run_interactive_nap;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use managed_installation::{ManagedInstallRequest, managed_runtime_unsupported};
pub(crate) use openclaw_installation::{
    mutate_openclaw_hook, openclaw_hook_installed, openclaw_hook_status,
    openclaw_self_protection_paths,
};
pub(crate) use opencode_installation::{
    mutate_opencode_hook, opencode_hook_status, opencode_self_protection_paths,
};
pub(crate) use pi_installation::{mutate_pi_hook, pi_hook_status, pi_self_protection_paths};
pub(crate) use rule_advice_setting::{clear_rule_advice, list_rule_advice, set_rule_advice};
pub(crate) use runtime::{
    LAST_MANAGED_DECISION_CAVEAT, RuntimeEntry, RuntimeHookInspection, RuntimeHookStatus,
    RuntimeMutation, check_runtime_hook_platform, runtime_entries, runtime_entry,
    runtime_self_protection, set_runtime_configured,
};
#[cfg(test)]
pub(crate) use runtime::{LastManagedDecision, ManagedRuntimeStatus, ManagedWiringStatus};
pub(crate) use shell_word::quote_posix_shell_word;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use shipped_guard::off_rules_install_line_at;
pub(crate) use shipped_guard::{
    apply_shipped_preset, default_name, list_guard_presets, list_shipped_guards,
    off_rules_install_line, reset_shipped_rules, set_shipped_rules, shipped_guard_entries,
};
pub(crate) use shipped_rules_json::shipped_rules_json;
pub(crate) use status::status;
pub(crate) use tamper_evidence_setting::{
    rotate_tamper_evidence_records, set_tamper_evidence, show_tamper_evidence,
};
pub(crate) use test::{TestError, runtime_tool_call, test_command};
