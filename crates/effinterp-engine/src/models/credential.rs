//! Secret store identities and operations, including credential groups of cloud CLIs.

mod aws_credential_options;
mod aws_secrets_manager;
mod aws_ssm_parameters;
mod az_keyvault;
mod bitwarden;
mod bitwarden_secrets_manager;
pub(super) mod client_output;
mod credential_cli_args;
mod credential_effects;
mod credential_read_output;
mod credential_resource;
mod doppler;
mod doppler_run;
mod gcloud_format;
mod gcloud_secrets;
mod gopass;
mod infisical;
mod jmespath;
mod keepassxc;
mod kubernetes_secret;
mod kwallet;
mod macos_keychain;
mod networkmanager;
mod onepassword;
mod pass;
mod python_keyring;
mod secret_service;
mod sops;
mod vault;
mod vault_kv_destroy;

use crate::models::CommandModel;

pub(crate) use aws_secrets_manager::aws_secrets_manager;
pub(crate) use aws_ssm_parameters::aws_ssm_parameters;
pub(crate) use az_keyvault::{az_keyvault, az_keyvault_download_to_stdout};
pub(super) use credential_cli_args::parse_go_cli_bool;
pub(crate) use credential_read_output::credential_read_output_bindings;
pub(crate) use gcloud_secrets::gcloud_secrets;
pub(super) use kubernetes_secret::kubernetes_secret_read;
pub(crate) use vault_kv_destroy::{vault_http_destroy, vault_kv_destroy_target};

pub(crate) const CREDENTIAL_READ: &str = "credential.read";
pub(crate) const CREDENTIAL_WRITE: &str = "credential.write";
pub(crate) const CREDENTIAL_DELETE: &str = "credential.delete";
pub(crate) const CREDENTIAL_READ_REQUEST: &str = "credential.read_request";
pub(crate) const CREDENTIAL_DELETE_REQUEST: &str = "credential.delete_request";

// Multiselects nested deeper than this are left unrecognized, so an analyzed
// query cannot recurse the recognizer off the stack.
const JMESPATH_QUERY_DEPTH_LIMIT: usize = 32;

pub(super) fn credential_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(vault::Vault),
        Box::new(doppler::Doppler),
        Box::new(infisical::Infisical),
        Box::new(onepassword::OnePassword),
        Box::new(macos_keychain::MacosKeychain),
        Box::new(bitwarden::Bitwarden),
        Box::new(bitwarden_secrets_manager::BitwardenSecretsManager),
        Box::new(pass::Pass),
        Box::new(gopass::Gopass),
        Box::new(sops::Sops),
        Box::new(secret_service::SecretTool),
        Box::new(python_keyring::PythonKeyring),
        Box::new(networkmanager::Nmcli),
        Box::new(kwallet::KwalletQuery),
        Box::new(keepassxc::KeepassxcCli),
    ]
}
