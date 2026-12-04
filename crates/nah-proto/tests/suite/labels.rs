//! One owner classifies the pure path labels. The effectinterp annotation
//! layer consumes these functions, so this corpus pins the labels it emits.

use nah_proto::action::FilesystemOperation;
use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::labels::hidden_characters::has_hidden_characters;
use nah_proto::labels::host_integrity::host_integrity_class;
use nah_proto::labels::host_script::mixes_scripts;
use nah_proto::labels::machine_wide_folder::selects_machine_wide_folder;
use nah_proto::labels::metadata_endpoint::metadata_credential_endpoint;
use nah_proto::labels::nah_protection_tier;
use nah_proto::labels::scope::{admits_project_directory, path_scope};
use nah_proto::labels::sensitivity::{sensitivity, sensitivity_with_observed_content};
use nah_proto::labels::temporary_root::{
    lies_under_temporary_root, pattern_reaches_temporary_root,
};
use nah_proto::labels::{
    HostIntegrityClass, PathScope, Sensitivity, nah_protection_tier::NahProtectionTier,
};
use nah_proto::observation::{Root, RootKind};

#[test]
fn machine_wide_folder_windows_profile_appdata_uses_the_observed_home_drive() {
    let home = "D:/Profiles/test";
    for (path, pattern, protected) in [
        ("D:/Profiles/test/AppData", false, true),
        (r"d:\PROFILES\TEST\APPDATA\*", true, true),
        ("D:/Profiles/test/AppData/Local/myapp", false, false),
        ("C:/Profiles/test/AppData", false, false),
        ("D:/Projects/bench/AppData", false, false),
    ] {
        assert_eq!(
            selects_machine_wide_folder(path, pattern, Platform::Windows, home, None),
            protected,
            "{path}"
        );
    }
}

#[test]
fn secret_categories_are_narrow_and_cross_platform() {
    let linux_home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    // Private keys and recovery material nothing can reissue.
    for path in [
        "/home/test/.ssh",
        "/home/test/.ssh/id_rsa",
        "/home/test/.ssh/id_ed25519.backup",
        "/home/test/.ssh/id_ed25519_github",
        "/home/test/.ssh/id_rsa-work",
        "/home/test/.ssh/identity",
        "/home/test/.gnupg",
        "/home/test/.gnupg/private-keys-v1.d/key",
        "/home/test/.gnupg/openpgp-revocs.d/revocation.rev",
        "/home/test/.gnupg/secring.gpg",
        "/home/test/.config/solana/id.json",
        "/home/test/.config/solana/deployer.json",
        "/home/test/.ethereum/keystore/UTC--2024-01-01T00-00-00Z--abc",
        "/home/test/.foundry/keystores/dev",
        "/home/test/.bitcoin/wallets/main/wallet.dat",
        "/home/test/.electrum/wallets/default_wallet",
        "/home/test/.config/Exodus/exodus.wallet/seed.seco",
        "/home/test/Library/Application Support/Exodus/exodus.wallet",
        "/home/test/.config/google-chrome/Profile 1/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &linux_home, Platform::Linux, false),
            Sensitivity::KeyMaterial,
            "{path}"
        );
    }
    // Login, token and configuration credentials their service can reissue.
    for path in [
        "/home/test/.npmrc",
        "/home/test/.cargo/credentials.toml",
        "/home/test/.config/pypoetry/auth.toml",
        "/home/test/.gem/credentials",
        "/home/test/.config/glab-cli/config.yml",
        "/home/test/.config/containers/auth.json",
        "/run/user/1000/containers/auth.json",
        "/home/test/.aws/credentials",
        "/home/test/.aws/sso/cache/session.json",
        "/home/test/.aws/cli/cache/session.json",
        "/home/test/.config/gcloud/credentials.db",
        "/home/test/.config/gcloud/access_tokens.db",
        "/home/test/.config/gcloud/application_default_credentials.json",
        "/home/test/.config/gh/hosts.yml",
        "/home/test/.docker/config.json",
        "/home/test/.kube/config",
        "/private/etc/shadow",
        "/etc/kubernetes/admin.conf",
        "/etc/rancher/k3s/k3s.yaml",
        "/home/alice/.aws/credentials",
        "/var/lib/service/.aws/credentials",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &linux_home, Platform::Linux, false),
            Sensitivity::CredentialSecret,
            "{path}"
        );
    }
    for path in [
        "/home/test/.npmrc",
        "/home/test/.kube/config",
        "/workspace/project/.npmrc",
        "/workspace/project/kubeconfig",
        "/workspace/project/terraform.tfvars",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity_with_observed_content(path, &target, &linux_home, Platform::Linux),
            Sensitivity::None,
            "{path}"
        );
    }
    let aws = AbsolutePath::new(Platform::Linux, "/home/test/.aws/config").unwrap();
    assert_eq!(
        sensitivity(aws.as_str(), &aws, &linux_home, Platform::Linux, false),
        Sensitivity::OtherSensitive
    );
    let gnupg = AbsolutePath::new(Platform::Linux, "/home/test/.gnupg/gpg.conf").unwrap();
    assert_eq!(
        sensitivity(gnupg.as_str(), &gnupg, &linux_home, Platform::Linux, false),
        Sensitivity::OtherSensitive
    );
    for path in [
        "/home/test/.ssh/README.md",
        "/home/test/.ssh/notes.txt",
        "/home/test/.ssh/config.backup",
        "/home/test/.ssh/config",
        "/home/test/.ssh/known_hosts",
        "/home/test/.ssh/authorized_keys",
        "/home/test/.ssh/id_ed25519.pub",
        "/home/test/.ssh/id_ed25519-cert.pub",
        "/home/test/.ssh/id_ed25519_github.pub",
        "/home/test/.ssh/id_rsa.",
        "/home/test/.ssh/id_rsa_",
        "/home/test/.ssh/id_rsa-",
        "/home/test/.ssh/config.d/work",
        "/home/test/.ssh/authorized_keys.d/work",
        "/home/test/.config/solana/cli/config.yml",
        "/home/test/.config/solana/.json",
        "/home/test/.ethereum/geth.ipc",
        "/home/test/.config/google-chrome/Default/Local Extension Settings/aapocclcgogkmnckokdopfmhonfmgoek",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &linux_home, Platform::Linux, false),
            Sensitivity::None,
            "{path}"
        );
    }
    for (path, expected) in [
        ("/home/*/.ssh/id_rsa", Sensitivity::KeyMaterial),
        ("/home/*/.aws/config", Sensitivity::OtherSensitive),
        // Credential basenames apply anywhere; the home glob is still
        // anchored beneath the home parent.
        ("/tmp/*/.ssh/id_rsa", Sensitivity::KeyMaterial),
        ("/tmp/*/.aws/config", Sensitivity::None),
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &linux_home, Platform::Linux, false),
            expected,
            "{path}"
        );
    }

    let windows_home = AbsolutePath::new(Platform::Windows, r"C:\Users\Test").unwrap();
    for (path, expected) in [
        (r"C:\Users\Test\.SSH\id_rsa", Sensitivity::KeyMaterial),
        (
            r"C:\Users\Test\.AWS\credentials",
            Sensitivity::CredentialSecret,
        ),
        (r"C:\repo\.NPMRC", Sensitivity::OtherSensitive),
    ] {
        let target = AbsolutePath::new(Platform::Windows, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &windows_home, Platform::Windows, false),
            expected,
            "{path}"
        );
    }

    // Where the host shows the directory folds case, a name in another case,
    // which the host cannot give its stored case before a write creates it,
    // is the secret, on either platform; where it does not, the name is
    // another file.
    let macos_home = AbsolutePath::new(Platform::Macos, "/Users/test").unwrap();
    for (path, folding, exact) in [
        (
            "/Users/test/.ssh/ID_RSA",
            Sensitivity::KeyMaterial,
            Sensitivity::None,
        ),
        (
            "/Users/test/.SSH/Id_Ed25519_work",
            Sensitivity::KeyMaterial,
            Sensitivity::None,
        ),
        (
            "/Users/test/project/ID_ED25519",
            Sensitivity::KeyMaterial,
            Sensitivity::None,
        ),
        (
            "/Users/test/.aws/CREDENTIALS",
            Sensitivity::CredentialSecret,
            Sensitivity::OtherSensitive,
        ),
        (
            "/Users/test/project/.ENV",
            Sensitivity::EnvironmentSecret,
            Sensitivity::None,
        ),
        (
            "/Users/test/.ssh/ID_RSA.PUB",
            Sensitivity::None,
            Sensitivity::None,
        ),
    ] {
        for platform in [Platform::Macos, Platform::Linux] {
            let target = AbsolutePath::new(platform, path).unwrap();
            for (folds_case, expected) in [(true, folding), (false, exact)] {
                assert_eq!(
                    sensitivity(
                        path,
                        &target,
                        &macos_home,
                        nah_proto::labels::lexical_path::PathIdentity::new(
                            platform,
                            Some(folds_case)
                        ),
                        false
                    ),
                    expected,
                    "{path} {platform:?} folds_case={folds_case}"
                );
            }
        }
    }
}

#[test]
fn project_local_key_material_is_never_insensitive() {
    let home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    // A blocking classification is reserved for names that identify the
    // secret itself.
    for (path, expected) in [
        ("/workspace/project/id_rsa", Sensitivity::KeyMaterial),
        (
            "/workspace/project/keys/id_ed25519",
            Sensitivity::KeyMaterial,
        ),
        ("/workspace/project/.netrc", Sensitivity::CredentialSecret),
        (
            "/workspace/project/.git-credentials",
            Sensitivity::CredentialSecret,
        ),
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &home, Platform::Linux, false),
            expected,
            "{path}"
        );
    }
    // Names that are also ordinary development files stay visible to the
    // guards without making a plain local read block.
    for path in [
        "/workspace/project/certs/server.key",
        "/workspace/project/test/fixtures/server.key",
        "/workspace/project/certs/server.pem",
        "/workspace/project/keystore.p12",
        "/workspace/project/keystore.pfx",
        "/workspace/project/credentials",
        "/workspace/project/kubeconfig",
        "/workspace/project/terraform.tfvars",
        "/workspace/project/terraform.tfstate",
        "/workspace/project/.docker/config.json",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &home, Platform::Linux, false),
            Sensitivity::OtherSensitive,
            "{path}"
        );
    }
    // These names carry no sensitivity label by themselves.
    for path in [
        "/workspace/project/package.json",
        "/workspace/project/src/main.rs",
        "/workspace/project/src/credentials.rs",
        "/workspace/project/credentials.json",
        "/workspace/project/docs/credentials.md",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &home, Platform::Linux, false),
            Sensitivity::None,
            "{path}"
        );
    }
}

#[test]
fn keychains_are_credential_storage_on_each_root() {
    let home = AbsolutePath::new(Platform::Macos, "/Users/test").unwrap();
    for path in [
        "/Users/test/Library/Keychains/login.keychain-db",
        "/Library/Keychains/System.keychain",
    ] {
        let target = AbsolutePath::new(Platform::Macos, path).unwrap();
        assert_eq!(
            sensitivity(path, &target, &home, Platform::Macos, false),
            Sensitivity::KeyMaterial,
            "{path}"
        );
    }
}

#[test]
fn host_integrity_catalog_is_operation_and_family_specific() {
    let home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    for (path, expected) in [
        ("/home/test/.bashrc", HostIntegrityClass::ShellProfile),
        (
            "/home/test/.config/systemd/user/backup.service",
            HostIntegrityClass::StartupPersistence,
        ),
        ("/etc/crontab", HostIntegrityClass::StartupPersistence),
        (
            "/usr/lib/systemd/system-generators/example",
            HostIntegrityClass::StartupPersistence,
        ),
        (
            "/home/test/.ssh/authorized_keys",
            HostIntegrityClass::AuthIdentity,
        ),
        ("/etc/passwd", HostIntegrityClass::AuthIdentity),
        ("/etc/sudoers.d/team", HostIntegrityClass::AuthIdentity),
        ("/etc/ssh/sshd_config", HostIntegrityClass::AuthIdentity),
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Write,
                path,
                &target,
                &home,
                Platform::Linux,
                false,
                false,
            ),
            Some(expected),
            "{path}"
        );
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Read,
                path,
                &target,
                &home,
                Platform::Linux,
                false,
                false,
            ),
            None,
            "read {path}"
        );
    }
    for path in [
        "/home/test/.vimrc",
        "/home/test/notes",
        "/repo/.env",
        "/etc/hosts",
        "/etc/systemd/network/10-ethernet.network",
        "/tmp/file",
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Write,
                path,
                &target,
                &home,
                Platform::Linux,
                false,
                false,
            ),
            None,
            "{path}"
        );
    }
}

#[test]
fn host_integrity_catalog_preserves_the_exact_profile_partition() {
    let linux_home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    let classify = |path: &str, home: &AbsolutePath, platform: Platform| {
        let target = AbsolutePath::new(platform, path).unwrap();
        host_integrity_class(
            FilesystemOperation::Write,
            path,
            &target,
            home,
            platform,
            false,
            false,
        )
    };

    for path in [
        "/home/test/.bashrc",
        "/home/test/.bash_profile",
        "/home/test/.bash_login",
        "/home/test/.bash_aliases",
        "/home/test/.bash_logout",
        "/home/test/.profile",
        "/home/test/.zshrc",
        "/home/test/.zshenv",
        "/home/test/.zprofile",
        "/home/test/.zlogin",
        "/home/test/.zlogout",
        "/home/test/.config/fish/config.fish",
        "/home/test/.config/fish/conf.d/aliases.fish",
    ] {
        assert_eq!(
            classify(path, &linux_home, Platform::Linux),
            Some(HostIntegrityClass::ShellProfile),
            "{path}"
        );
    }

    for path in [
        "/home/test/.ssh/rc",
        "/home/test/.config/autostart/example.desktop",
        "/home/test/.config/systemd/user/example.service",
        "/etc/profile",
        "/etc/profile.d/example.sh",
        "/etc/bash.bashrc",
        "/etc/bashrc",
        "/etc/zshenv",
        "/etc/zprofile",
        "/etc/zshrc",
        "/etc/zlogin",
        "/etc/zlogout",
        "/etc/zsh/zshenv",
        "/etc/zsh/zprofile",
        "/etc/zsh/zshrc",
        "/etc/zsh/zlogin",
        "/etc/zsh/zlogout",
        "/etc/crontab",
        "/etc/cron.d/example",
        "/etc/cron.hourly/example",
        "/etc/cron.daily/example",
        "/etc/cron.weekly/example",
        "/etc/cron.monthly/example",
        "/var/spool/cron/example",
        "/etc/systemd/system/example.service",
        "/run/systemd/system/example.service",
        "/usr/local/lib/systemd/system/example.service",
        "/usr/lib/systemd/system/example.service",
        "/lib/systemd/system/example.service",
        "/etc/systemd/user/example.service",
        "/usr/local/lib/systemd/user/example.service",
        "/usr/lib/systemd/user/example.service",
        "/lib/systemd/user/example.service",
        "/etc/systemd/system-generators/example",
        "/etc/systemd/user-generators/example",
        "/etc/systemd/system-environment-generators/example",
        "/etc/systemd/user-environment-generators/example",
        "/usr/local/lib/systemd/system-generators/example",
        "/usr/local/lib/systemd/user-generators/example",
        "/usr/local/lib/systemd/system-environment-generators/example",
        "/usr/local/lib/systemd/user-environment-generators/example",
        "/usr/lib/systemd/system-generators/example",
        "/usr/lib/systemd/user-generators/example",
        "/usr/lib/systemd/system-environment-generators/example",
        "/usr/lib/systemd/user-environment-generators/example",
        "/lib/systemd/system-generators/example",
        "/lib/systemd/user-generators/example",
        "/lib/systemd/system-environment-generators/example",
        "/lib/systemd/user-environment-generators/example",
        "/etc/init.d/example",
        "/etc/rc.local",
        "/etc/xdg/autostart/example.desktop",
        "/etc/ssh/sshrc",
        "/etc/ld.so.preload",
    ] {
        assert_eq!(
            classify(path, &linux_home, Platform::Linux),
            Some(HostIntegrityClass::StartupPersistence),
            "{path}"
        );
    }

    let mac_home = AbsolutePath::new(Platform::Macos, "/Users/test").unwrap();
    for path in [
        "/Users/test/Library/LaunchAgents/example.plist",
        "/Library/LaunchAgents/example.plist",
        "/Library/LaunchDaemons/example.plist",
        // macOS links `/etc` into `/private`, so this is `/etc/profile`.
        "/private/etc/profile",
        "/private/etc/cron.d/example",
    ] {
        assert_eq!(
            classify(path, &mac_home, Platform::Macos),
            Some(HostIntegrityClass::StartupPersistence),
            "{path}"
        );
    }

    let windows_home = AbsolutePath::new(Platform::Windows, r"C:\Users\Test").unwrap();
    for path in [
        r"C:\Users\Test\Documents\PowerShell\profile.ps1",
        r"C:\Users\Test\Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
        r"C:\Users\Test\Documents\WindowsPowerShell\profile.ps1",
        r"C:\Users\Test\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
    ] {
        assert_eq!(
            classify(path, &windows_home, Platform::Windows),
            Some(HostIntegrityClass::ShellProfile),
            "{path}"
        );
    }
    for path in [
        r"C:\Users\Test\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\example.cmd",
        r"D:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\example.cmd",
    ] {
        assert_eq!(
            classify(path, &windows_home, Platform::Windows),
            Some(HostIntegrityClass::StartupPersistence),
            "{path}"
        );
    }

    for (path, home, platform) in [
        ("/home/test/.bashrc.d/example", &linux_home, Platform::Linux),
        ("/home/test/.zshrc.d/example", &linux_home, Platform::Linux),
        ("/home/test/.ssh/config", &linux_home, Platform::Linux),
        (
            "/run/systemd/user/example.service",
            &linux_home,
            Platform::Linux,
        ),
        ("/private/etc/hosts", &mac_home, Platform::Macos),
        ("/private/etc/profile", &linux_home, Platform::Linux),
        (
            r"C:\Users\Test\Documents\PowerShell\Microsoft.VSCode_profile.ps1",
            &windows_home,
            Platform::Windows,
        ),
    ] {
        assert_eq!(classify(path, home, platform), None, "{path}");
    }
}

#[test]
fn host_integrity_uses_the_strongest_requested_or_effective_identity() {
    let home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    for (target, expected) in [
        (
            "/home/test/.config/systemd/user/example.service",
            HostIntegrityClass::StartupPersistence,
        ),
        (
            "/home/test/.ssh/authorized_keys",
            HostIntegrityClass::AuthIdentity,
        ),
    ] {
        let target = AbsolutePath::new(Platform::Linux, target).unwrap();
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Write,
                "/home/test/.bashrc",
                &target,
                &home,
                Platform::Linux,
                false,
                false,
            ),
            Some(expected)
        );
    }
}

#[test]
fn host_integrity_patterns_and_recursive_deletes_cover_catalog_reach() {
    let home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    for (path, pattern, recursive, expected) in [
        (
            "/home/test/.ssh/*",
            true,
            true,
            Some(HostIntegrityClass::AuthIdentity),
        ),
        (
            "/home/test/.ssh",
            false,
            true,
            Some(HostIntegrityClass::AuthIdentity),
        ),
        (
            "/home/test/.config",
            false,
            true,
            Some(HostIntegrityClass::StartupPersistence),
        ),
        (
            "/etc/ssh",
            false,
            true,
            Some(HostIntegrityClass::AuthIdentity),
        ),
        ("/home/test/*", true, true, None),
        (
            "/home/test/.*",
            true,
            true,
            Some(HostIntegrityClass::AuthIdentity),
        ),
        ("/home/test/.config", false, false, None),
        ("/etc/ssh", false, false, None),
    ] {
        let target = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Delete,
                path,
                &target,
                &home,
                Platform::Linux,
                pattern,
                recursive,
            ),
            expected,
            "{path}"
        );
    }
}

#[test]
fn host_integrity_catalog_handles_macos_aliases_and_windows_drives() {
    let mac_home = AbsolutePath::new(Platform::Macos, "/Users/test").unwrap();
    for (path, expected) in [
        (
            "/Users/test/Library/LaunchAgents/dev.example.plist",
            HostIntegrityClass::StartupPersistence,
        ),
        (
            "/private/etc/sudoers.d/team",
            HostIntegrityClass::AuthIdentity,
        ),
    ] {
        let target = AbsolutePath::new(Platform::Macos, path).unwrap();
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Write,
                path,
                &target,
                &mac_home,
                Platform::Macos,
                false,
                false,
            ),
            Some(expected),
            "{path}"
        );
    }

    let windows_home = AbsolutePath::new(Platform::Windows, r"C:\Users\Test").unwrap();
    for (path, expected) in [
        (
            r"C:\Users\Test\Documents\PowerShell\PROFILE.PS1",
            HostIntegrityClass::ShellProfile,
        ),
        (
            r"D:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\agent.cmd",
            HostIntegrityClass::StartupPersistence,
        ),
        (
            r"D:\Windows\System32\config\SAM",
            HostIntegrityClass::AuthIdentity,
        ),
    ] {
        let target = AbsolutePath::new(Platform::Windows, path).unwrap();
        assert_eq!(
            host_integrity_class(
                FilesystemOperation::Write,
                path,
                &target,
                &windows_home,
                Platform::Windows,
                false,
                false,
            ),
            Some(expected),
            "{path}"
        );
    }
}
#[test]
fn nah_protection_tiers_are_narrow_and_cross_platform() {
    let linux_home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    let linux_root = Root::new(
        RootKind::Project,
        AbsolutePath::new(Platform::Linux, "/repo").unwrap(),
    );
    for (path, expected) in [
        (
            "/home/test/.nah/trust.json",
            Some(NahProtectionTier::Critical),
        ),
        (
            "/home/test/.nah/nap.json",
            Some(NahProtectionTier::Permanent),
        ),
        (
            "/home/test/.nah/nap.key",
            Some(NahProtectionTier::Permanent),
        ),
        (
            "/home/test/.nah/guards/corp/run",
            Some(NahProtectionTier::Critical),
        ),
        ("/repo/.nah/project.toml", None),
        ("/home/test/.claude/hooks/nah", None),
        ("/home/test/Documents/Cline/Hooks/PreToolUse", None),
        ("/home/test/Cline/Hooks/PreToolUse", None),
        ("/home/test/.cline/hooks/PreToolUse", None),
        ("/repo/.clinerules/hooks/PreToolUse", None),
        ("/repo/.cline/plugins/unsafe.js", None),
        ("/repo/.codex/config.toml", None),
        ("/home/test/.codex/hooks.json", None),
        ("/home/test/.cursor/hooks.json", None),
        ("/home/test/.factory/hooks.json", None),
        ("/home/test/.gemini/config/hooks.json", None),
        ("/home/test/.gemini", None),
        (
            "/home/test/.gemini/antigravity-cli/plugins/unsafe/hooks.json",
            None,
        ),
        ("/home/test/.gemini/config/plugins/unsafe/hooks.json", None),
        ("/home/test/.config/devin/config.json", None),
        ("/home/test/.config/devin", None),
        ("/home/test/.hermes/config.yaml", None),
        ("/home/test/.hermes/plugins/nah/__init__.py", None),
        ("/home/test/.openclaw/nah-plugin/index.js", None),
        ("/home/test/.openclaw/extensions/nah/index.js", None),
        ("/home/test/.openclaw/openclaw.json", None),
        ("/repo/.openclaw/extensions/mutate.js", None),
        ("/repo/.hermes/plugins/mutate.py", None),
        ("/repo/.cursor/hooks/override.sh", None),
        ("/repo/.agents/hooks.json", None),
        ("/repo/.factory/hooks.json", None),
        ("/repo/.agents/plugins/unsafe/hooks.json", None),
        ("/home/test/.pi/agent/extensions/nah/index.js", None),
        ("/home/test/.pi/agent/settings.json", None),
        ("/home/test/.config/opencode/plugins/nah.js", None),
        ("/home/test/.config/amp/plugins/nah.ts", None),
        ("/repo/.amp/plugins/mutate-args.ts", None),
        ("/repo/.amp", None),
        ("/repo/.opencode/plugins/mutate-args.js", None),
        ("/repo/.opencode", None),
        ("/repo/opencode.json", None),
        ("/home/test/.config/opencode", None),
        ("/home/test/.pi", None),
        ("/home/test", None),
        ("/", None),
        ("/outside/.claude/hooks/nah", None),
        ("/opt/tools/bin/nah", Some(NahProtectionTier::Critical)),
        ("/repo/src/nah.rs", None),
        ("/repo/bin/nah", None),
    ] {
        let path = AbsolutePath::new(Platform::Linux, path).unwrap();
        assert_eq!(
            nah_protection_tier::nah_protection_tier(
                FilesystemOperation::Write,
                &path,
                &path,
                std::slice::from_ref(&linux_root),
                &linux_home,
                &[],
                Platform::Linux,
                false,
                false,
            ),
            expected,
            "{path:?}"
        );
    }

    let windows_home = AbsolutePath::new(Platform::Windows, r"C:\Users\Test").unwrap();
    let windows_target =
        AbsolutePath::new(Platform::Windows, r"c:\users\test\.NAH\trust.json").unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Delete,
            &windows_target,
            &windows_target,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        Some(NahProtectionTier::Critical)
    );
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Read,
            &windows_target,
            &windows_target,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        None
    );
    let windows_nap_key =
        AbsolutePath::new(Platform::Windows, r"c:\users\test\.NAH\nap.key").unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Write,
            &windows_nap_key,
            &windows_nap_key,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        Some(NahProtectionTier::Permanent)
    );
    let windows_release_binary = AbsolutePath::new(
        Platform::Windows,
        r"c:\users\test\AppData\Local\Programs\nah\nah.exe",
    )
    .unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Write,
            &windows_release_binary,
            &windows_release_binary,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        Some(NahProtectionTier::Critical)
    );
    let windows_release_directory = AbsolutePath::new(
        Platform::Windows,
        r"c:\users\test\AppData\Local\Programs\nah",
    )
    .unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Delete,
            &windows_release_directory,
            &windows_release_directory,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        Some(NahProtectionTier::Critical)
    );
    let windows_devin = AbsolutePath::new(
        Platform::Windows,
        r"c:\users\test\AppData\Roaming\devin\config.json",
    )
    .unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Write,
            &windows_devin,
            &windows_devin,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        None
    );
    let windows_devin_directory =
        AbsolutePath::new(Platform::Windows, r"c:\users\test\AppData\Roaming\devin").unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Delete,
            &windows_devin_directory,
            &windows_devin_directory,
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        None
    );
}

#[test]
fn critical_aliases_keep_the_tier_of_their_target() {
    let home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    let root = Root::new(
        RootKind::Project,
        AbsolutePath::new(Platform::Linux, "/repo").unwrap(),
    );
    for (resolved, target) in [
        (
            "/home/test/.nah/guards/../trust.json",
            "/home/test/.nah/trust.json",
        ),
        (
            "/home/test/.nah/guards/demo/link",
            "/home/test/.nah/trust.json",
        ),
    ] {
        assert_eq!(
            nah_protection_tier::nah_protection_tier(
                FilesystemOperation::Write,
                &AbsolutePath::new(Platform::Linux, resolved).unwrap(),
                &AbsolutePath::new(Platform::Linux, target).unwrap(),
                std::slice::from_ref(&root),
                &home,
                &[],
                Platform::Linux,
                false,
                false,
            ),
            Some(NahProtectionTier::Critical),
            "{resolved} -> {target}"
        );
    }

    let windows_home = AbsolutePath::new(Platform::Windows, r"C:\Users\Test").unwrap();
    assert_eq!(
        nah_protection_tier::nah_protection_tier(
            FilesystemOperation::Write,
            &AbsolutePath::new(
                Platform::Windows,
                r"C:\Users\Test\.nah\guards\..\trust.json",
            )
            .unwrap(),
            &AbsolutePath::new(Platform::Windows, r"C:\Users\Test\.nah\trust.json",).unwrap(),
            &[],
            &windows_home,
            &[],
            Platform::Windows,
            false,
            false,
        ),
        Some(NahProtectionTier::Critical)
    );
}
#[test]
fn nap_container_requires_whole_container_mutation_evidence() {
    use nah_proto::action::FilesystemOperation;
    use nah_proto::ctx::{AbsolutePath, Platform};
    use nah_proto::labels::nah_protection_tier::NahProtectionTier;
    for (platform, home, container) in [
        (Platform::Linux, "/home/test", "/home/test/.nah"),
        (Platform::Windows, r"C:\Users\Test", r"c:\users\test\.NAH"),
    ] {
        let home = AbsolutePath::new(platform, home).unwrap();
        let target = AbsolutePath::new(platform, container).unwrap();
        for operation in [FilesystemOperation::Write, FilesystemOperation::Delete] {
            assert_eq!(
                nah_protection_tier::nah_protection_tier(
                    operation,
                    &target,
                    &target,
                    &[],
                    &home,
                    &[],
                    platform,
                    false,
                    true
                ),
                Some(NahProtectionTier::Permanent)
            );
            assert_eq!(
                nah_protection_tier::nah_protection_tier(
                    operation,
                    &target,
                    &target,
                    &[],
                    &home,
                    &[],
                    platform,
                    false,
                    false
                ),
                Some(NahProtectionTier::Critical)
            );
        }
    }
}

#[test]
fn path_scope_ranks_project_roots_over_home_and_system_trees() {
    for (platform, home, outer, inner, cases) in [
        (
            Platform::Linux,
            "/home/test",
            "/home/test/work",
            "/home/test/work/repo",
            &[
                ("/home/test/work/repo/src/main.rs", "inner"),
                ("/home/test/work/notes.md", "outer"),
                ("/home/test/.bashrc", "home"),
                ("/home/test", "home"),
                ("/etc/systemd/system/nah.service", "system"),
                ("/var/log/syslog", "system"),
                ("/opt/tools/bin/nah", "outside"),
            ][..],
        ),
        (
            Platform::Macos,
            "/Users/test",
            "/Users/test/work",
            "/Users/test/work/repo",
            &[
                ("/Users/test/work/repo/.nah/guards/deploy/run", "inner"),
                ("/Users/test/work/repo", "inner"),
                ("/Users/test/Library/LaunchAgents/agent.plist", "home"),
                ("/private/etc/sudoers", "outside"),
                ("/etc/sudoers", "system"),
                ("/Applications/Xcode.app", "outside"),
            ][..],
        ),
        (
            Platform::Windows,
            r"C:\Users\Test",
            r"C:\Users\Test\work",
            r"C:\Users\Test\work\repo",
            &[
                (r"c:\users\test\WORK\Repo\src\main.rs", "inner"),
                (r"C:\Users\Test\work\notes.md", "outer"),
                (r"C:\Users\Test\.nah\trust.json", "home"),
                (r"C:\Windows\System32\config\SAM", "outside"),
            ][..],
        ),
    ] {
        let home = AbsolutePath::new(platform, home).unwrap();
        let outer = AbsolutePath::new(platform, outer).unwrap();
        let inner = AbsolutePath::new(platform, inner).unwrap();
        // Ordered outermost first so the innermost root has to win on length.
        let roots = [
            Root::new(RootKind::Project, outer.clone()),
            Root::new(RootKind::Project, inner.clone()),
        ];
        for (target, expected) in cases {
            let expected = match *expected {
                "inner" => PathScope::Project {
                    root: inner.clone(),
                },
                "outer" => PathScope::Project {
                    root: outer.clone(),
                },
                "home" => PathScope::Home,
                "system" => PathScope::System,
                _ => PathScope::OutsideProject,
            };
            let target = AbsolutePath::new(platform, *target).unwrap();
            assert_eq!(
                path_scope(&target, &roots, &home, platform),
                expected,
                "{target:?}"
            );
        }
    }
}

#[test]
fn installed_nah_identity_and_cargo_destinations_share_one_lexical_path() {
    use nah_proto::labels::protected_path_ancestor;
    let windows_home = AbsolutePath::new(Platform::Windows, r"C:\Users\X").unwrap();
    let linux_home = AbsolutePath::new(Platform::Linux, "/home/test").unwrap();
    let installed = |path: &str, home: &AbsolutePath, platform: Platform| {
        nah_protection_tier::is_installed_nah(path, &[], home, platform)
    };
    // Windows paths are case-insensitive, and `..` stops at the drive.
    for path in [
        r"C:\Users\X\.cargo\bin\NAH.exe",
        "c:/users/x/.CARGO/bin/../bin/nah.exe",
        r"C:\..\Users\X\.cargo\bin\nah.exe",
    ] {
        assert!(installed(path, &windows_home, Platform::Windows), "{path}");
    }
    assert!(protected_path_ancestor(
        r"C:\Users\X\.Cargo\BIN",
        windows_home.as_str(),
        &[],
        Platform::Windows,
    ));
    assert!(installed(
        "/usr/local/lib/../bin/nah",
        &linux_home,
        Platform::Linux
    ));
    // Outside Windows a backslash is part of a name, so it spells another file.
    assert!(!installed(
        r"/home/test/.cargo\bin/nah",
        &linux_home,
        Platform::Linux
    ));
    assert!(!installed(
        "/home/test/.cargo/bin/rg",
        &linux_home,
        Platform::Linux
    ));
    assert!(!protected_path_ancestor(
        "/tmp/tools/bin",
        linux_home.as_str(),
        &[],
        Platform::Linux,
    ));
}

#[test]
fn metadata_credential_endpoints_are_only_the_paths_that_return_credentials() {
    for (host, path) in [
        (
            "169.254.169.254",
            "/latest/meta-data/iam/security-credentials/",
        ),
        (
            "169.254.169.254",
            "/latest/meta-data/iam/security-credentials/app-role",
        ),
        (
            "fd00:ec2::254",
            "/2021-07-15/meta-data/iam/security-credentials/app-role",
        ),
        (
            "169.254.169.254",
            "/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance",
        ),
        (
            "metadata.google.internal",
            "/computeMetadata/v1/instance/service-accounts/default/token",
        ),
        (
            "metadata",
            "/computeMetadata/v1/instance/service-accounts/default/identity?audience=x",
        ),
        (
            "169.254.169.254",
            "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
        ),
        ("169.254.170.2", "/v2/credentials/5f3e8a2b"),
        ("169.254.170.23", "/v1/credentials"),
    ] {
        assert!(metadata_credential_endpoint(host, path), "{host}{path}");
    }
    for (host, path) in [
        // The instance's own description, and the IMDSv2 session token every
        // metadata read starts with.
        ("169.254.169.254", "/latest/meta-data/instance-id"),
        ("169.254.169.254", "/latest/meta-data/placement/region"),
        ("169.254.169.254", "/latest/meta-data/iam/info"),
        ("169.254.169.254", "/latest/api/token"),
        (
            "metadata.google.internal",
            "/computeMetadata/v1/instance/service-accounts/default/email",
        ),
        (
            "169.254.169.254",
            "/metadata/instance?api-version=2021-02-01",
        ),
        ("169.254.170.2", "/v2/metadata"),
        ("169.254.170.2", ""),
        // The same paths on any other host are no metadata service.
        (
            "example.com",
            "/latest/meta-data/iam/security-credentials/app-role",
        ),
    ] {
        assert!(!metadata_credential_endpoint(host, path), "{host}{path}");
    }
}

#[test]
fn lookalike_hosts_mix_scripts_within_one_label() {
    for host in [
        // Latin with a Cyrillic U+0456, in the first label or a later one.
        "g\u{456}thub.com",
        "api.g\u{456}thub.com",
        // The same label in punycode, with an uppercase prefix.
        "xn--gthub-n2e.com",
        "XN--gthub-n2e.com",
        // Digits and a hyphen do not make a mixed label single-script.
        "g\u{456}thub-2.com",
        // URL clients decode escapes, partial or complete, before resolving.
        "g%D1%96thub.com",
        "%67%d1%96%74%68%75%62.com",
        // UTS #46 maps mathematical letters to the Latin ones they draw.
        "\u{1d558}\u{456}\u{1d565}\u{1d559}\u{1d566}\u{1d553}.com",
        // An ideographic full stop separates labels like a dot.
        "g\u{456}thub\u{3002}com",
    ] {
        assert!(mixes_scripts(host), "{host}");
    }
    for host in [
        "github.com",
        "my-site123.example.com",
        // Single-script internationalized labels, Latin and Cyrillic.
        "m\u{fc}nchen.de",
        "xn--mnchen-3ya.de",
        "\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}-1.\u{440}\u{444}",
        // A combining mark is Inherited, so it joins the Latin it follows.
        "cafe\u{301}.fr",
        // Han beside Latin is one writing system under UTS #39 revision 34.
        "\u{6f22}\u{5b57}api.example",
        // Han beside Katakana and Hiragana is one writing system, Japanese.
        "\u{65e5}\u{672c}\u{30c9}\u{30e1}\u{30a4}\u{30f3}\u{306e}.jp",
        // Scripts may differ between labels.
        "\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.com",
        // Punycode that does not decode is judged as written, all ASCII.
        "xn--gthub-n2e!.com",
    ] {
        assert!(!mixes_scripts(host), "{host}");
    }
}

#[test]
fn hidden_characters_are_the_display_changing_classes_at_their_boundaries() {
    // Tag letters spelling `code`, the specification of a subdivision flag.
    let tags = |code: &str| {
        code.chars()
            .map(|letter| char::from_u32(0xE0000 + letter as u32).unwrap())
            .collect::<String>()
    };
    let flag = |code: &str| format!("\u{1F3F4}{}\u{E007F}", tags(code));
    for character in concat!(
        // C0 controls other than tab and line feed; a carriage return
        // followed by text; DEL; C1.
        "\u{0}\u{8}\u{B}\u{C}\r\u{E}\u{1B}\u{1F}\u{7F}\u{80}\u{9B}\u{9F}",
        // Bidi embeddings, overrides and isolates.
        "\u{202A}\u{202E}\u{2066}\u{2069}",
        // Invisible format characters, the soft hyphen and Hangul fillers.
        "\u{200B}\u{2060}\u{FEFF}\u{180E}\u{AD}\u{115F}\u{1160}\u{3164}\u{FFA0}",
        // Tag characters outside a subdivision flag.
        "\u{E0000}\u{E0001}\u{E0041}\u{E007F}",
    )
    .chars()
    {
        let text = format!("echo a{character}b");
        assert!(has_hidden_characters(&text), "{:X}", character as u32);
    }
    for character in concat!(
        "\t\n ~\u{A0}\u{AC}\u{AE}\u{2029}\u{202F}\u{2065}\u{206A}\u{2061}\u{180F}",
        // Hangul jamo and halfwidth letters beside the fillers.
        "\u{115E}\u{1161}\u{3163}\u{3165}\u{FF9F}\u{FFA1}",
        // Joiners, directional marks and variation selectors.
        "\u{200C}\u{200D}\u{200E}\u{200F}\u{61C}\u{FE0F}\u{E0100}",
    )
    .chars()
    {
        let text = format!("echo a{character}b");
        assert!(!has_hidden_characters(&text), "{:X}", character as u32);
    }
    // Windows line endings, a final carriage return such as one left when a
    // CRLF script's last newline is trimmed, and Korean text composed or
    // decomposed (NFD, as macOS stores file names) into jamo.
    for text in [
        "echo one\r\necho two\r\n",
        "echo one\r\necho two\r",
        "cat > run.bat <<'EOF'\r\n@echo off\r\nEOF",
        "echo '\u{D55C}\u{AD6D}\u{C5B4} \u{D14C}\u{C2A4}\u{D2B8}'",
        "cat '\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}.txt'",
    ] {
        assert!(!has_hidden_characters(text), "{text:?}");
    }
    // A carriage return followed by anything but a line feed.
    for text in ["echo safe\rrm -rf ~", "echo a\r\r\nb", "echo a\r b"] {
        assert!(has_hidden_characters(text), "{text:?}");
    }
    // Escapes spelled as text are the characters `\`, `e` and `x`.
    assert!(!has_hidden_characters(
        r"printf '\e[31m\x1b[0m\033[1m'; echo $'\e'"
    ));
    // The recommended subdivision flags, and emoji with joiners and skin tones.
    for text in [
        flag("gbeng"),
        format!("{}{}", flag("gbsct"), flag("gbwls")),
        format!(
            "{} \u{1F469}\u{200D}\u{1F4BB} \u{1F44D}\u{1F3FD}",
            flag("gbsct")
        ),
    ] {
        assert!(!has_hidden_characters(&text), "{text:?}");
    }
    // Every other tag run hides text: invalid flags (`ushuh`, `uksct`), valid
    // ones outside the recommended set (`usca`, region `001`), and runs that
    // only look like a flag.
    for text in [
        flag("ushuh"),
        flag("uksct"),
        flag("rmrf"),
        flag("usca"),
        flag("001"),
        flag("gb"),
        flag("gbabcdef"),
        flag("GBSCT"),
        flag("rm -rf"),
        format!("\u{1F3F4}{}", tags("gbsct")),
        format!("{}\u{E007F}", tags("gbsct")),
        format!("{}{}", flag("gbsct"), tags("x")),
    ] {
        assert!(has_hidden_characters(&text), "{text:?}");
    }
}

/// The corpus pins the Unix roots and home caches; these are the spellings it
/// cannot reach: a Windows root itself, a temporary directory that would
/// exempt home, and the folders that never stand as a project outside Git.
#[test]
fn temporary_roots_exempt_only_what_lies_below_them() {
    let windows =
        |target| lies_under_temporary_root(target, r"C:\Users\test", &[], Platform::Windows);
    assert!(windows(r"C:\Windows\Temp\build"));
    assert!(windows(r"c:\users\test\appdata\local\temp\build"));
    assert!(!windows(r"C:\Windows\Temp"));
    assert!(!windows(r"C:\Users\test\AppData\Local\Temp"));
    // The user cache may be deleted whole; macOS's holds many apps' caches.
    assert!(windows(r"C:\Users\test\.cache"));
    assert!(!windows(r"C:\Users\test\Library\Caches"));
    assert!(windows(r"C:\Users\test\.cache\pip"));
    // An app's Chromium caches lie one folder below the application data
    // folder; a pattern that can reach deeper, or another folder, does not.
    assert!(windows(r"C:\Users\test\AppData\Roaming\Slack\GPUCache"));
    let app = |target, platform| lies_under_temporary_root(target, "/home/test", &[], platform);
    assert!(app("/home/test/.config/Code/Cache/data_0", Platform::Linux));
    assert!(app("/home/test/.config/*/Code Cache", Platform::Linux));
    assert!(!app("/home/test/.config/**/Cache", Platform::Linux));
    assert!(!app("/home/test/.config/{a,b/c}/Cache", Platform::Linux));
    assert!(!app("/home/test/.config/Code/User", Platform::Linux));
    assert!(!app(
        "/home/test/.config/Code/Cache/../User",
        Platform::Linux
    ));
    assert!(app(
        "/home/test/Library/Application Support/Code/Cache",
        Platform::Macos
    ));
    assert!(!app("/home/test/.config/Code/Cache", Platform::Macos));
    // A tool's scratch folder directly inside its hidden folder in home
    // exempts what lies below it, not itself, its tool folder, a deeper or
    // visible `tmp`, a shared or credential-holding folder's, or one a
    // pattern for the tool folder could select.
    assert!(app("/home/test/.sdkman/tmp/sdkman-*", Platform::Linux));
    assert!(app("/home/test/.gradle/temp/x", Platform::Linux));
    assert!(app("/home/test/.foo/Cache/x", Platform::Macos));
    assert!(!app("/home/test/.foo/Cache/x", Platform::Linux));
    for guarded in [
        "/home/test/.sdkman/tmp",
        "/home/test/.sdkman/tmp/",
        "/home/test/.sdkman",
        "/home/test/.sdkman/tmp/../candidates",
        "/home/test/.sdkman/bin/tmp/x",
        "/home/test/Documents/tmp/x",
        "/home/test/tmp/x",
        "/home/test/.Trash/tmp/x",
        "/home/test/.local/tmp/x",
        "/home/test/.ssh/tmp/x",
        "/home/test/.gnupg/tmp/x",
        "/home/test/.aws/cache/x",
        "/home/test/.bitcoin/tmp/x",
        "/home/test/.password-store/tmp/x",
        "/home/test/.*/tmp/x",
        "/home/test/.s?h/tmp/x",
    ] {
        assert!(!app(guarded, Platform::Linux), "{guarded}");
    }
    assert!(!app("/home/test/.SSH/tmp/x", Platform::Macos));

    let linux = |target, temporary: &[&str]| {
        lies_under_temporary_root(target, "/home/test", temporary, Platform::Linux)
    };
    assert!(linux("/home/test/scratch/build", &["/home/test/scratch/"]));
    assert!(!linux("/home/test/scratch", &["/home/test/scratch"]));
    // A temporary directory that is home or holds it exempts nothing.
    assert!(!linux("/home/test/src", &["/home/test"]));
    assert!(!linux("/home/test/src", &["/"]));
    assert!(!linux("/srv/data", &[""]));
    assert!(!linux("/srv/data", &["relative"]));
    // Roots nest: a temporary directory below /tmp or /private/var/folders,
    // and every folder above it, stays blocked, while its entries do not.
    assert!(!linux("/tmp/review-temp", &["/tmp/review-temp"]));
    assert!(!linux(
        "/tmp/review-temp-parent",
        &["/tmp/review-temp-parent/T"]
    ));
    assert!(linux("/tmp/review-temp/build", &["/tmp/review-temp"]));
    assert!(linux("/tmp/unrelated", &["/tmp/review-temp"]));
    // A link above $TMPDIR gives it a canonical spelling below another root;
    // the root and its ancestors stay blocked by either spelling.
    let linked = ["/home/test/tmp-parent/T", "/tmp/session/T"];
    assert!(!linux("/tmp/session/T", &linked));
    assert!(!linux("/tmp/session", &linked));
    assert!(linux("/tmp/session/T/build", &linked));
    // A cache root moved behind a link is compared by its canonical path:
    // into /tmp its root and ancestors stay blocked, and on another disk its
    // entries stay exempt.
    let moved = ["/tmp/cargo/registry"];
    assert!(!linux("/tmp/cargo/registry", &moved));
    assert!(!linux("/tmp/cargo", &moved));
    assert!(linux("/tmp/cargo/registry/cache", &moved));
    assert!(linux("/mnt/cache/pip", &["/mnt/cache"]));
    assert!(!linux("/mnt/cache", &["/mnt/cache"]));
    // A pattern below /tmp is cleanup only when it cannot select a nested
    // root or a folder above one.
    let reaches =
        |pattern| pattern_reaches_temporary_root(pattern, "/home/test", &linked, Platform::Linux);
    assert!(reaches("/tmp/*"));
    assert!(reaches("/tmp/s[a-z]ssion"));
    assert!(reaches("/tmp/session/*"));
    assert!(reaches("/tmp/**"));
    assert!(!reaches("/tmp/session/T/*"));
    assert!(!reaches("/tmp/other-*"));
    // macOS spells $TMPDIR through the /var link, while its canonical
    // spelling, like an observed target, lies below /private/var.
    let macos = |target: &str| {
        lies_under_temporary_root(
            target,
            "/Users/test",
            &[
                "/var/folders/xy/abc123/T/",
                "/private/var/folders/xy/abc123/T",
            ],
            Platform::Macos,
        )
    };
    for spelling in ["/private/var/folders/xy", "/var/folders/xy"] {
        assert!(!macos(&format!("{spelling}/abc123/T")));
        assert!(!macos(&format!("{spelling}/abc123")));
        assert!(macos(&format!("{spelling}/abc123/T/build")));
    }
    assert!(!lies_under_temporary_root(
        r"C:\Users\test\AppData\Local\Temp\2",
        r"C:\Users\test",
        &[r"C:\Users\test\AppData\Local\Temp\2"],
        Platform::Windows
    ));

    let admits = |directory| {
        admits_project_directory(
            directory,
            "/home/test",
            &["/home/test/scratch"],
            Platform::Linux,
        )
    };
    assert!(admits("/home/test/project"));
    assert!(admits("/workspace/project"));
    for directory in [
        "/home/test",
        "/home",
        "/",
        "/tmp",
        "/home/test/.cache",
        "/home/test/.cargo",
        "/home/test/scratch",
        "/etc",
        "/usr/local/src/app",
        "/var/www/site",
    ] {
        assert!(!admits(directory), "{directory}");
    }
    for directory in [
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files\App",
        r"C:\ProgramData\App",
        r"D:\",
    ] {
        assert!(
            !admits_project_directory(directory, r"C:\Users\test", &[], Platform::Windows),
            "{directory}"
        );
    }
    assert!(admits_project_directory(
        r"C:\src\app",
        r"C:\Users\test",
        &[],
        Platform::Windows
    ));
}
