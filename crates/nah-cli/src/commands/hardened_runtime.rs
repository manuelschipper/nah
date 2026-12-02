//! The macOS hardened runtime of the managed program: the code-signing flag
//! that makes dyld ignore `DYLD_INSERT_LIBRARIES` and the other loader
//! variables. A managed hook runs in the agent's environment, so without it
//! whatever sets that environment could load its own code into Nah and
//! decide every call.
//!
//! This module owns the rule, both halves: how a program is signed with the
//! hardened runtime ([`sign_with_hardened_runtime`]: ad hoc, `--options
//! runtime`, no entitlements) and whether a program carries it
//! ([`inspect_program_hardening`]). `sudo nah hook <runtime> install
//! --managed` reads the program in `check_managed_install`, refuses one
//! signed by an identity without the hardened runtime
//! (`managed-program-not-hardened`), and in `commit_managed_install` signs a
//! local build (unsigned, or signed ad hoc as `cargo build` leaves it), so a
//! program built from source installs. `release.yml` signs the macOS release
//! binaries the same way.
//!
//! Only a single-architecture 64-bit Mach-O program is accepted:
//! `codesign --display` reports one architecture of a universal binary, so
//! the hardened runtime of its other architectures would go unchecked.
//! Unsupported: universal binaries and programs that are not Mach-O, such
//! as a script; install the thin binary built for the Mac instead.
//!
//! macOS enforces the hardened runtime only while System Integrity
//! Protection is enabled: with it disabled, dyld loads the libraries
//! `DYLD_INSERT_LIBRARIES` names into a hardened program too.
//! [`system_integrity_protection`] reads which, and the install warns when
//! it is disabled (`managed-system-integrity-protection-disabled`) or when
//! `csrutil` does not confirm it enabled, as for a custom configuration that
//! may or may not keep the hardened runtime enforced
//! (`managed-system-integrity-protection-unconfirmed`).
//!
//! This is an install-time property of the root-owned program: the hook
//! never checks it.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Output};

/// Apple's code-signing tool, by absolute path so `PATH` never chooses it.
const CODESIGN: &str = "/usr/bin/codesign";

/// Apple's System Integrity Protection tool, by absolute path.
const CSRUTIL: &str = "/usr/bin/csrutil";

/// What `csrutil status` prints, whole, when System Integrity Protection is
/// enabled with no part of it turned off.
const SYSTEM_INTEGRITY_PROTECTION_ENABLED: &str = "System Integrity Protection status: enabled.";

/// What `csrutil status` prints, whole, when System Integrity Protection is
/// disabled.
const SYSTEM_INTEGRITY_PROTECTION_DISABLED: &str = "System Integrity Protection status: disabled.";

/// The hardened runtime's code-signing flag (`CS_RUNTIME` in xnu's
/// `cs_blobs.h`), which `codesign --display` prints as `runtime`.
const CS_RUNTIME: u32 = 0x1_0000;

/// The flag of an ad hoc signature (`CS_ADHOC`), one with no signing
/// identity, which `codesign --display` prints as `adhoc`.
const CS_ADHOC: u32 = 0x2;

/// The first four bytes of a single-architecture 64-bit Mach-O file
/// (`MH_MAGIC_64` in `mach-o/loader.h`, little-endian as both Mac
/// architectures write it).
const MACH_O_64_MAGIC: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];

/// The entitlement that lets dyld read loader variables again under the
/// hardened runtime.
const ALLOW_DYLD_ENVIRONMENT_VARIABLES: &str =
    "com.apple.security.cs.allow-dyld-environment-variables";

/// What a managed install does about its program's hardened runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProgramHardening {
    /// A valid signature with the hardened runtime and no entitlement
    /// re-allowing loader variables: installed as it is.
    Hardened,
    /// A local build, unsigned or signed ad hoc without the hardened
    /// runtime: the install signs it ([`sign_with_hardened_runtime`]).
    SignLocalBuild,
}

/// Reads whether `program` carries the hardened runtime, without changing
/// it. The error is a refusal's detail: a program that is not a
/// single-architecture Mach-O, a program signed by an identity without the
/// hardened runtime, which signing ad hoc would strip of that identity, or a
/// signature `codesign` cannot read.
pub(crate) fn inspect_program_hardening(program: &Path) -> Result<ProgramHardening, String> {
    require_single_architecture(program)?;
    let displayed = display_signature(program)?;
    let description = String::from_utf8_lossy(&displayed.stderr);
    if !displayed.status.success() {
        if description.contains("code object is not signed at all") {
            return Ok(ProgramHardening::SignLocalBuild);
        }
        return Err(format!(
            "the code signature of {} could not be read ({})",
            program.display(),
            description.trim()
        ));
    }
    let adhoc = code_directory_flags(&description).is_some_and(|flags| flags & CS_ADHOC != 0);
    match check_hardened_runtime(program) {
        Ok(()) => Ok(ProgramHardening::Hardened),
        Err(_) if adhoc => Ok(ProgramHardening::SignLocalBuild),
        Err(detail) => Err(format!(
            "{detail}; sign it again with `codesign --force --options runtime --sign IDENTITY {}` and no entitlement {ALLOW_DYLD_ENVIRONMENT_VARIABLES}",
            program.display()
        )),
    }
}

/// What `csrutil status` says of System Integrity Protection, which decides
/// whether macOS enforces the hardened runtime against loader variables.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SystemIntegrityProtection {
    /// Enabled in full: the hardened runtime is enforced.
    Enabled,
    /// Disabled: the hardened runtime is not enforced.
    Disabled,
    /// Neither confirmed: a custom configuration, which turns some
    /// protections off and may or may not leave the hardened runtime
    /// enforced, an unknown status, or a `csrutil` that did not answer. Holds
    /// what `csrutil` printed or why it failed, for the warning.
    Unconfirmed(String),
}

/// Reads System Integrity Protection with `csrutil status`. Only its exact
/// enabled and disabled lines count as confirmed.
pub(crate) fn system_integrity_protection() -> SystemIntegrityProtection {
    let output = match Command::new(CSRUTIL).arg("status").output() {
        Ok(output) => output,
        Err(error) => {
            return SystemIntegrityProtection::Unconfirmed(format!(
                "could not run {CSRUTIL}: {error}"
            ));
        }
    };
    let status = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    match status.as_str() {
        SYSTEM_INTEGRITY_PROTECTION_ENABLED if output.status.success() => {
            SystemIntegrityProtection::Enabled
        }
        SYSTEM_INTEGRITY_PROTECTION_DISABLED if output.status.success() => {
            SystemIntegrityProtection::Disabled
        }
        _ if output.status.success() => SystemIntegrityProtection::Unconfirmed(status),
        _ => SystemIntegrityProtection::Unconfirmed(format!(
            "{CSRUTIL} status failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
    }
}

/// Signs `program` ad hoc with the hardened runtime and no entitlements,
/// replacing any signature it had, and checks the result carries it.
/// `codesign` writes the signed program as a new file in its place, with the
/// same mode.
pub(crate) fn sign_with_hardened_runtime(program: &Path) -> Result<(), String> {
    let signed = run_codesign(&["--force", "--sign", "-", "--options", "runtime"], program)?;
    if !signed.status.success() {
        return Err(format!(
            "{CODESIGN} could not sign {} ({})",
            program.display(),
            String::from_utf8_lossy(&signed.stderr).trim()
        ));
    }
    check_hardened_runtime(program)
}

/// Checks that `program` has a valid code signature that carries the
/// hardened runtime and no entitlement re-allowing loader variables.
fn check_hardened_runtime(program: &Path) -> Result<(), String> {
    require_single_architecture(program)?;
    let shown = program.display();
    let verified = run_codesign(&["--verify", "--strict"], program)?;
    if !verified.status.success() {
        return Err(format!(
            "the code signature of {shown} does not verify ({})",
            String::from_utf8_lossy(&verified.stderr).trim()
        ));
    }
    let displayed = display_signature(program)?;
    let flags = code_directory_flags(&String::from_utf8_lossy(&displayed.stderr));
    if !displayed.status.success() || flags.is_none_or(|flags| flags & CS_RUNTIME == 0) {
        return Err(format!(
            "{shown} is not signed with the hardened runtime, so it would load libraries named by DYLD_INSERT_LIBRARIES"
        ));
    }
    if String::from_utf8_lossy(&displayed.stdout).contains(ALLOW_DYLD_ENVIRONMENT_VARIABLES) {
        return Err(format!(
            "{shown} has the entitlement {ALLOW_DYLD_ENVIRONMENT_VARIABLES}, which lets it load libraries named by DYLD_INSERT_LIBRARIES"
        ));
    }
    Ok(())
}

/// Refuses a program that is not a single-architecture 64-bit Mach-O,
/// whose one code directory `codesign --display` describes whole.
fn require_single_architecture(program: &Path) -> Result<(), String> {
    let mut magic = [0_u8; 4];
    std::fs::File::open(program)
        .and_then(|mut file| file.read_exact(&mut magic))
        .map_err(|error| format!("{} could not be read: {error}", program.display()))?;
    if magic != MACH_O_64_MAGIC {
        return Err(format!(
            "{} is not a single-architecture Mach-O program, such as a universal binary or a script, so its hardened runtime cannot be checked whole; install the nah binary built for this Mac's architecture",
            program.display()
        ));
    }
    Ok(())
}

/// `codesign --display`, which writes the signature's description to stderr
/// and the entitlements to stdout.
fn display_signature(program: &Path) -> Result<Output, String> {
    run_codesign(
        &["--display", "--verbose=1", "--entitlements", "-"],
        program,
    )
}

fn run_codesign(arguments: &[&str], program: &Path) -> Result<Output, String> {
    Command::new(CODESIGN)
        .args(arguments)
        .arg(program)
        .output()
        .map_err(|error| format!("could not run {CODESIGN} on {}: {error}", program.display()))
}

/// The code directory's flags from `codesign --display --verbose=1`, whose
/// line reads `CodeDirectory v=20500 size=366 flags=0x10002(adhoc,runtime) ...`.
fn code_directory_flags(description: &str) -> Option<u32> {
    let line = description
        .lines()
        .find(|line| line.starts_with("CodeDirectory "))?;
    let hex = line.split_once(" flags=0x")?.1;
    let end = hex
        .find(|character: char| !character.is_ascii_hexdigit())
        .unwrap_or(hex.len());
    u32::from_str_radix(&hex[..end], 16).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const MARKER_LIBRARY_SOURCE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor)) static void write_marker(void) {
  FILE *marker = fopen(getenv("NAH_TEST_INJECTION_MARKER"), "w");
  if (marker) fclose(marker);
}
"#;

    /// Builds `source` with the system C compiler into `output`, which the
    /// linker signs ad hoc as it signs a `cargo build` of Nah.
    pub(crate) fn compile_c(source: &str, output: &Path, extra: &[&str]) {
        let source_path = output.with_extension("c");
        std::fs::write(&source_path, source).unwrap();
        let status = Command::new("/usr/bin/cc")
            .args(extra)
            .arg("-o")
            .arg(output)
            .arg(&source_path)
            .status()
            .unwrap();
        assert!(status.success(), "cc failed for {}", output.display());
        std::fs::remove_file(source_path).unwrap();
    }

    /// Runs `program` with `DYLD_INSERT_LIBRARIES` naming the marker
    /// library and says whether the library loaded.
    fn injected_library_loads(program: &Path, library: &Path, marker: &Path) -> bool {
        let _ = std::fs::remove_file(marker);
        let status = Command::new(program)
            .env("DYLD_INSERT_LIBRARIES", library)
            .env("NAH_TEST_INJECTION_MARKER", marker)
            .status()
            .unwrap();
        assert!(status.success());
        marker.exists()
    }

    /// A locally built program, signed the way the managed install signs
    /// it, carries the hardened runtime, and while System Integrity
    /// Protection is enabled dyld then ignores `DYLD_INSERT_LIBRARIES`: a
    /// library that writes a marker file when it loads reaches the program
    /// before signing and not after. With System Integrity Protection
    /// disabled, as on GitHub's macOS runners, the library reaches the
    /// signed program too, which is why the install warns there. An
    /// unconfirmed status establishes neither, so the test asserts no
    /// outcome for it and prints what it saw. A local
    /// build whose entitlement re-allows loader variables is signed again;
    /// a universal binary, and a program an identity signed without the
    /// hardened runtime, are refused.
    #[test]
    fn a_program_signed_for_managed_install_ignores_injected_libraries() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let program = directory.join("program");
        compile_c("int main(void) { return 0; }\n", &program, &[]);
        let library = directory.join("marker.dylib");
        compile_c(MARKER_LIBRARY_SOURCE, &library, &["-dynamiclib"]);
        let marker = directory.join("marker");

        assert_eq!(
            inspect_program_hardening(&program),
            Ok(ProgramHardening::SignLocalBuild)
        );
        assert!(injected_library_loads(&program, &library, &marker));

        sign_with_hardened_runtime(&program).unwrap();
        let displayed = display_signature(&program).unwrap();
        let flags = code_directory_flags(&String::from_utf8_lossy(&displayed.stderr)).unwrap();
        assert_ne!(flags & CS_RUNTIME, 0);
        assert_eq!(
            inspect_program_hardening(&program),
            Ok(ProgramHardening::Hardened)
        );
        let loads = injected_library_loads(&program, &library, &marker);
        match system_integrity_protection() {
            SystemIntegrityProtection::Enabled => assert!(
                !loads,
                "the library loaded with System Integrity Protection enabled"
            ),
            SystemIntegrityProtection::Disabled => assert!(
                loads,
                "the library did not load with System Integrity Protection disabled"
            ),
            SystemIntegrityProtection::Unconfirmed(status) => eprintln!(
                "System Integrity Protection unconfirmed ({status}); the injected library loaded: {loads}"
            ),
        }

        let entitlements = directory.join("entitlements.plist");
        std::fs::write(
            &entitlements,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>{ALLOW_DYLD_ENVIRONMENT_VARIABLES}</key><true/></dict></plist>
"#
            ),
        )
        .unwrap();
        let entitled = Command::new(CODESIGN)
            .args([
                "--force",
                "--sign",
                "-",
                "--options",
                "runtime",
                "--entitlements",
            ])
            .arg(&entitlements)
            .arg(&program)
            .output()
            .unwrap();
        assert!(entitled.status.success(), "{entitled:?}");
        assert_eq!(
            inspect_program_hardening(&program),
            Ok(ProgramHardening::SignLocalBuild)
        );
        sign_with_hardened_runtime(&program).unwrap();
        assert_eq!(
            inspect_program_hardening(&program),
            Ok(ProgramHardening::Hardened)
        );

        // A universal build signed with the hardened runtime on every
        // architecture is still refused: `codesign --display` would describe
        // only one of them.
        let universal = directory.join("universal");
        compile_c(
            "int main(void) { return 0; }\n",
            &universal,
            &["-arch", "arm64", "-arch", "x86_64"],
        );
        let signed = run_codesign(
            &["--force", "--sign", "-", "--options", "runtime"],
            &universal,
        )
        .unwrap();
        assert!(signed.status.success(), "{signed:?}");
        assert!(inspect_program_hardening(&universal).is_err());

        // Apple signs its own programs with an identity and, for `true`,
        // without the hardened runtime: one architecture of it is refused.
        let identity_signed = directory.join("true-x86_64");
        let thinned = Command::new("/usr/bin/lipo")
            .arg("/usr/bin/true")
            .args(["-thin", "x86_64", "-output"])
            .arg(&identity_signed)
            .output()
            .unwrap();
        assert!(thinned.status.success(), "{thinned:?}");
        assert!(
            run_codesign(&["--verify", "--strict"], &identity_signed)
                .unwrap()
                .status
                .success()
        );
        assert!(inspect_program_hardening(&identity_signed).is_err());
    }
}
