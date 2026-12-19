//! Kani proofs for `nah-cli`'s managed-mode, hook-wiring, command
//! authorization, and nap timing invariants.

use crate::args::{
    Command, DecideArgs, DocsArgs, GuardAction, GuardNameArgs, GuardPresetArgs, GuardsAction,
    HookAction, HookArgs, HookInstallArgs, HookRunArgs, HookUninstallArgs, IdArgs, LogArgs,
    NapArgs, RuleAction, RuleAdviceAction, RuleAdviceNameArgs, RuleAdviceSetArgs, RuleNameArgs,
    SessionArgs, StatusArgs, TamperEvidenceAction, TamperEvidenceArgs, TestArgs, TestPlatform,
};
use crate::dispatch::{
    AuthorizationGate, MachinePosture, command_authorization_gate, context_failure_forces_block,
    managed_authority_action, managed_wiring_missing_marker, operator_action,
    post_call_settle_allowed, user_wiring_steps_aside_core,
};
use crate::nap::{DURATION_SECONDS, NapError, NapMode, timed};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::nap::{NANOS_PER_SECOND, managed_nap_applies, managed_nap_expires_at};
use crate::runtime::{HookRuntime, HookWiring, Runtime};

fn any_posture() -> MachinePosture {
    match kani::any::<u8>() % 3 {
        0 => MachinePosture::User,
        1 => MachinePosture::Managed,
        _ => MachinePosture::Broken,
    }
}

fn any_wiring() -> HookWiring {
    if kani::any() {
        HookWiring::User
    } else {
        HookWiring::Managed
    }
}

fn any_nap_mode_tag() -> u8 {
    kani::any::<u8>() % 3
}

fn mk_nap_mode(tag: u8) -> NapMode {
    match tag {
        0 => NapMode::SelfProtection,
        1 => NapMode::All,
        _ => NapMode::Guards(Vec::new()),
    }
}

fn any_test_platform() -> Option<TestPlatform> {
    match kani::any::<u8>() % 4 {
        0 => None,
        1 => Some(TestPlatform::Macos),
        2 => Some(TestPlatform::Linux),
        _ => Some(TestPlatform::Windows),
    }
}

/// Exhaustively covers every `Command` variant and every authorization-relevant
/// flag without heap allocations.
fn any_command() -> Command {
    match kani::any::<u8>() % 15 {
        0 => Command::Tui,
        1 => Command::Decide(DecideArgs {}),
        2 => Command::Nap(NapArgs {
            guards: Vec::new(),
            users: Vec::new(),
        }),
        3 => Command::Wake,
        4 => Command::Test(TestArgs {
            json: kani::any(),
            platform: any_test_platform(),
            command: None,
            runtime: None,
            tool: None,
            args_json: None,
            args_file: None,
            source: None,
            code: None,
            file: None,
            session: None,
        }),
        5 => Command::Guards {
            json: kani::any(),
            action: match kani::any::<u8>() % 5 {
                0 => None,
                1 => Some(GuardsAction::Preset(GuardPresetArgs { name: None })),
                2 => Some(GuardsAction::Preset(GuardPresetArgs {
                    name: Some(String::new()),
                })),
                3 => Some(GuardsAction::Strict),
                _ => Some(GuardsAction::Reset),
            },
        },
        6 => Command::Guard {
            action: if kani::any() {
                GuardAction::On(GuardNameArgs {
                    guard: String::new(),
                })
            } else {
                GuardAction::Off(GuardNameArgs {
                    guard: String::new(),
                })
            },
        },
        7 => Command::Rule {
            action: match kani::any::<u8>() % 5 {
                0 => RuleAction::On(RuleNameArgs {
                    name: String::new(),
                }),
                1 => RuleAction::Off(RuleNameArgs {
                    name: String::new(),
                }),
                2 => RuleAction::Advice {
                    action: RuleAdviceAction::Set(RuleAdviceSetArgs {
                        rule: RuleAdviceNameArgs {
                            name: String::new(),
                        },
                        advice: String::new(),
                    }),
                },
                3 => RuleAction::Advice {
                    action: RuleAdviceAction::Clear(RuleAdviceNameArgs {
                        name: String::new(),
                    }),
                },
                _ => RuleAction::Advice {
                    action: RuleAdviceAction::List,
                },
            },
        },
        8 => Command::Hook(HookArgs {
            runtime: HookRuntime::Supported(Runtime::Claude),
            action: match kani::any::<u8>() % 4 {
                0 => HookAction::Install(HookInstallArgs {
                    fail_closed: kani::any(),
                    fail_open: kani::any(),
                    managed: kani::any(),
                    users: Vec::new(),
                    exclusive: kani::any(),
                    no_exclusive: kani::any(),
                }),
                1 => HookAction::Uninstall(HookUninstallArgs {
                    managed: kani::any(),
                    user: None,
                }),
                2 => HookAction::Status,
                _ => HookAction::Run(HookRunArgs {
                    fail_closed: kani::any(),
                    settle: kani::any(),
                    managed: kani::any(),
                }),
            },
        }),
        9 => Command::Why(IdArgs { id: String::new() }),
        10 => Command::Log(LogArgs {
            count: 20,
            blocked: kani::any(),
            json: kani::any(),
            effinterp_gap: kani::any(),
        }),
        11 => Command::Docs(DocsArgs {
            topic: None,
            guard: None,
        }),
        12 => Command::Session(SessionArgs { session_id: None }),
        13 => Command::Status(StatusArgs { json: kani::any() }),
        _ => Command::TamperEvidence(TamperEvidenceArgs {
            action: match kani::any::<u8>() % 4 {
                0 => None,
                1 => Some(TamperEvidenceAction::On),
                2 => Some(TamperEvidenceAction::Off),
                _ => Some(TamperEvidenceAction::Rotate),
            },
        }),
    }
}

/// Every user-install command that requires an operator terminal is also a
/// managed-authority command: no weakening operation can ever slip past root
/// on a managed machine.
#[kani::proof]
#[kani::unwind(2)]
fn operator_actions_are_subset_of_managed_authority_actions() {
    let command = any_command();
    if operator_action(&command).is_some() {
        assert!(managed_authority_action(&command));
    }
}

/// Command authorization across all machine postures and commands:
/// - `nah test --platform ...` always allows (synthetic dry-run, no state).
/// - In `Managed` mode, every authority command requires `ManagedRoot` and
///   never falls back to an operator terminal check.
/// - In `Broken` mode, every authority command is rejected (`BrokenMachine`).
/// - In `User` mode, `ManagedRoot` and `BrokenMachine` are never returned.
#[kani::proof]
#[kani::unwind(2)]
fn command_authorization_gate_enforces_posture_invariants() {
    let posture = any_posture();
    let command = any_command();
    let gate = command_authorization_gate(posture, &command);
    let is_synthetic_test = matches!(&command, Command::Test(args) if args.platform.is_some());

    if is_synthetic_test {
        assert_eq!(gate, AuthorizationGate::Allow);
        assert!(!managed_authority_action(&command));
        assert!(operator_action(&command).is_none());
        return;
    }

    match posture {
        MachinePosture::User => {
            assert_ne!(gate, AuthorizationGate::ManagedRoot);
            assert_ne!(gate, AuthorizationGate::BrokenMachine);
            assert_eq!(
                matches!(gate, AuthorizationGate::OperatorTerminal(_)),
                operator_action(&command).is_some()
            );
        }
        MachinePosture::Managed => {
            assert!(!matches!(gate, AuthorizationGate::OperatorTerminal(_)));
            assert_ne!(gate, AuthorizationGate::BrokenMachine);
            assert_eq!(
                gate == AuthorizationGate::ManagedRoot,
                managed_authority_action(&command)
            );
        }
        MachinePosture::Broken => {
            assert!(!matches!(gate, AuthorizationGate::OperatorTerminal(_)));
            assert_ne!(gate, AuthorizationGate::ManagedRoot);
            assert_eq!(
                gate == AuthorizationGate::BrokenMachine,
                managed_authority_action(&command)
            );
        }
    }
}

/// Hook wiring and managed-mode routing invariants across all postures:
/// - User wiring steps aside ONLY on a valid `Managed` machine that manages
///   that runtime (never on `User` or `Broken`, never for unmanaged runtimes).
/// - Managed wiring never steps aside, reports a missing marker on `User`,
///   and cannot settle session memory unless the machine is `Managed`.
/// - On a `Broken` machine or under `Managed` wiring, context failure always
///   forces `FailurePolicy::Block`.
#[kani::proof]
fn hook_wiring_and_managed_posture_invariants() {
    let posture = any_posture();
    let wiring = any_wiring();
    let runtime_managed: bool = kani::any();

    let steps_aside = user_wiring_steps_aside_core(posture, runtime_managed, wiring);
    let missing_marker = managed_wiring_missing_marker(posture, wiring);
    let forces_block = context_failure_forces_block(posture, wiring);
    let settle_ok = post_call_settle_allowed(posture, wiring);

    // Step-aside never leaves a runtime without a valid managed hook.
    if steps_aside {
        assert_eq!(wiring, HookWiring::User);
        assert_eq!(posture, MachinePosture::Managed);
        assert!(runtime_managed);
    }

    // Broken machine never steps aside, always blocks on context failure, and
    // never lets managed wiring mutate session memory.
    if posture == MachinePosture::Broken {
        assert!(!steps_aside);
        assert!(forces_block);
        if wiring == HookWiring::Managed {
            assert!(!settle_ok);
        }
    }

    // Managed wiring never steps aside, always blocks on context failure,
    // fails with missing marker in User mode, and only settles in Managed mode.
    if wiring == HookWiring::Managed {
        assert!(!steps_aside);
        assert!(forces_block);
        assert_eq!(missing_marker, posture == MachinePosture::User);
        assert_eq!(settle_ok, posture == MachinePosture::Managed);
    } else {
        assert!(!missing_marker);
        assert!(settle_ok);
    }
}

/// `nap::timed` invariants across all `u64` timestamps:
/// - Future start times and any duration other than `DURATION_SECONDS` (600s)
///   always fail awake with `NapError::InvalidState` (no wraparound extension).
/// - An active nap always satisfies `started_at <= now < expires_at` and has
///   at most `DURATION_SECONDS` remaining.
/// - At or past `expires_at`, a validly timed nap is expired (`Ok(None)`).
#[kani::proof]
#[kani::unwind(2)]
fn nap_timed_enforces_exact_duration_without_overflow() {
    let mode_tag = any_nap_mode_tag();
    let started_at: u64 = kani::any();
    let expires_at: u64 = kani::any();
    let now: u64 = kani::any();

    let valid_window =
        started_at <= now && expires_at.checked_sub(started_at) == Some(DURATION_SECONDS);
    match timed(mk_nap_mode(mode_tag), started_at, expires_at, now) {
        Err(NapError::InvalidState) => {
            assert!(!valid_window);
        }
        Err(_) => unreachable!("timed only returns InvalidState"),
        Ok(None) => {
            assert!(valid_window);
            assert!(now >= expires_at);
        }
        Ok(Some(active)) => {
            assert!(valid_window);
            assert!(now < expires_at);
            assert_eq!(active.expires_at(), expires_at);
            assert!(active.expires_at() - now <= DURATION_SECONDS);
            match mode_tag {
                0 => {
                    assert!(matches!(active.mode(), NapMode::SelfProtection));
                }
                1 => {
                    assert!(matches!(active.mode(), NapMode::All));
                }
                _ => {
                    assert!(matches!(active.mode(), NapMode::Guards(_)));
                }
            }
        }
    }
}

/// Representative base seconds spanning Unix epoch 0, modern time, and the
/// upper end of `u64` nanoseconds (year 2554), paired with a full 32-bit
/// nanosecond offset (>4 seconds crossing multiple second boundaries).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn any_managed_start_ns() -> u64 {
    let base_sec: u64 = match kani::any::<u8>() % 3 {
        0 => 0,
        1 => 1_700_000_000,
        _ => u64::MAX / NANOS_PER_SECOND - 5,
    };
    let offset_ns: u32 = kani::any();
    base_sec * NANOS_PER_SECOND + u64::from(offset_ns)
}

/// Managed nap invariants across epoch 0, modern timestamps, and near-`u64::MAX`
/// nanosecond boundaries:
/// - Unlisted accounts are never paused.
/// - A wake marker at or after `started_at_ns` always ends the nap, and a
///   wake marker can never activate an otherwise inactive/invalid nap.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[kani::proof]
#[kani::unwind(2)]
fn managed_nap_account_and_wake_invariants() {
    let mode_tag = any_nap_mode_tag();
    let started_at_ns = any_managed_start_ns();
    let expires_at: u64 = kani::any();
    let account_named: bool = kani::any();
    let has_wake: bool = kani::any();
    let wake_ns: u64 = kani::any();
    let woke_at_ns = has_wake.then_some(wake_ns);
    let now: u64 = kani::any();

    let without_wake = managed_nap_applies(
        mk_nap_mode(mode_tag),
        started_at_ns,
        expires_at,
        account_named,
        None,
        now,
    );
    let with_wake = managed_nap_applies(
        mk_nap_mode(mode_tag),
        started_at_ns,
        expires_at,
        account_named,
        woke_at_ns,
        now,
    );

    // Unlisted account is never paused.
    if !account_named {
        assert!(!matches!(with_wake, Ok(Some(_))));
    }
    // A wake marker at or after start always ends the nap.
    if has_wake && started_at_ns <= wake_ns {
        assert!(!matches!(with_wake, Ok(Some(_))));
    }
    // A wake marker can only turn an active nap off, never turn one on.
    if matches!(with_wake, Ok(Some(_))) {
        assert!(matches!(without_wake, Ok(Some(_))));
    }
}

/// Start-to-load round-trip for managed naps, including same-second re-nap
/// after a wake marker (1 ns later in the same Unix second).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[kani::proof]
#[kani::unwind(2)]
fn managed_nap_start_load_and_same_second_renap() {
    let mode_tag = any_nap_mode_tag();
    let started_at_ns = any_managed_start_ns();
    let has_wake: bool = kani::any();
    let wake_ns: u64 = kani::any();
    let woke_at_ns = has_wake.then_some(wake_ns);

    let Some(expires_at) = managed_nap_expires_at(started_at_ns) else {
        unreachable!("u64 ns / 1e9 + 600 never overflows u64");
    };
    let start_sec = started_at_ns / NANOS_PER_SECOND;
    let at_start = managed_nap_applies(
        mk_nap_mode(mode_tag),
        started_at_ns,
        expires_at,
        true,
        woke_at_ns,
        start_sec,
    );
    let expected_active = !has_wake || wake_ns < started_at_ns;
    assert_eq!(matches!(at_start, Ok(Some(_))), expected_active);

    // At expiry, the nap is over.
    let at_expiry = managed_nap_applies(
        mk_nap_mode(mode_tag),
        started_at_ns,
        expires_at,
        true,
        woke_at_ns,
        expires_at,
    );
    assert!(matches!(at_expiry, Ok(None)));
}
