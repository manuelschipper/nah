//! The lookalike-package rule: a dependency one typing slip from a package
//! the project already has. Queries cannot state it, since the plan holds
//! neither the project's packages nor how far apart two names are; the
//! bridge answers it for the call (`call_adds_lookalike_dependency`).

use effinterp_matcher::{Assertion, Query, SubjectKind};
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;

use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};

/// The default rule requires the exact version of the package it imitates.
pub(crate) fn lookalike_package() -> GuardDefinition {
    lookalike_package_part(true)
}

/// The any-version rule does not require a version match.
pub(crate) fn lookalike_package_any_version() -> GuardDefinition {
    lookalike_package_part(false)
}

fn lookalike_package_part(same_version: bool) -> GuardDefinition {
    // Every call: the bridge decides what a call adds. A subject either is
    // or is not one of these kinds, and naming no native tool keeps an
    // unknown tool's answer conclusive.
    let kinds = Assertion::SubjectKind {
        kinds: vec![
            SubjectKind::Exec,
            SubjectKind::ShellCommand,
            SubjectKind::Sql,
            SubjectKind::Source,
        ],
    };
    GuardDefinition {
        rule: if same_version {
            "untrusted-code/lookalike-package"
        } else {
            "untrusted-code/lookalike-package-any-version"
        },
        guard: Guard::UntrustedCode,
        replaces: None,
        reason: if same_version {
            "this would add a dependency whose name is one typing slip from a package this project already has, pinned at that package's very version. A lookalike name is how impostor packages catch a slip, and installing one runs its code"
        } else {
            "this would add a dependency whose name is one typing slip from a package this project already has. A lookalike name is how impostor packages catch a slip, and installing one runs its code"
        },
        domain: Domain::Package,
        gap_code: None,
        clauses: vec![GuardClause {
            query: Query::new(Assertion::Any {
                assertions: vec![
                    kinds.clone(),
                    Assertion::Not {
                        assertion: Box::new(kinds),
                    },
                ],
            }),
            host: None,
            qualifiers: vec![QueryQualifier::LookalikePackage { same_version }],
        }],
    }
}
