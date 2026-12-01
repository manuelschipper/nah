//! Artifact command model entry points for package registries, Docker images, and GitHub releases.

mod artifact_effects;
mod artifact_options;
mod docker_push;
mod github_gist;
mod github_release;
mod github_release_download;
pub(super) mod github_release_options;
mod github_release_paths;
mod literal_package_publication;
mod npm_options;
mod npm_publication;
mod package_metadata;
mod registry_ownership;

pub(super) use artifact_effects::{
    artifact_boundary, artifact_environment_boundary, emit_artifact_mutation, unresolved_artifact,
};
pub(super) use docker_push::docker_push;
pub(super) use github_release::with_github_releases;
pub(super) use literal_package_publication::{
    literal_package_dispatch, literal_package_publication_models, with_package_publication,
};
pub(super) use npm_options::{
    NpmOptions, NpmSetting, npm_environment_setting, npm_options, npx_options,
};
pub(super) use npm_publication::npm_artifact_dispatch;
pub(super) use package_metadata::observe_package_data_file;
