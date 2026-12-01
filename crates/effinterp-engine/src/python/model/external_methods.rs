//! External Python constructor types and their method effects for repository composition.

use effinterp_proto::{AttrValue, Effect, Modality, Operation, ResourceExpr, ResourceIdentity};

use super::network_calls::{python_http_operation, python_network_resource};
use super::pathlib_methods::pathlib_glob_patterns;
use crate::value::unresolved_resource;
use crate::{TypeRef, ValueArgument};

/// Record an external Python type only for a canonical constructor we model.
pub(in crate::python) fn python_external_type(path: &str) -> Option<TypeRef> {
    let path = match path {
        "requests.session" => "requests.Session",
        "argparse.ArgumentParser"
        | "requests.Session"
        | "pathlib.Path"
        | "pathlib.PurePath"
        | "pathlib.PosixPath"
        | "pathlib.PurePosixPath"
        | "pathlib.WindowsPath"
        | "httpx.Client"
        | "httpx.AsyncClient" => path,
        _ => return None,
    };
    Some(TypeRef::External {
        path: path.to_string(),
    })
}

/// Effects of methods on instances whose constructor has an exact external
/// type. The caller supplies the receiver resource separately because method
/// arguments do not contain a `pathlib.Path` object's constructed path.
pub fn python_external_method_effects(
    receiver_type: &str,
    method: &str,
    receiver_resource: Option<ResourceExpr>,
    args: &[ValueArgument],
) -> Option<Vec<Effect>> {
    let effect = |operation: &str, resource: ResourceExpr| Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes: Default::default(),
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: Vec::new(),
    };
    match receiver_type {
        "requests.Session" | "httpx.Client" | "httpx.AsyncClient" => {
            let (operation, endpoint) = match method {
                "post" | "put" | "patch" => ("network.upload", Some((0, "url"))),
                "delete" | "get" | "head" | "options" => ("network.request", Some((0, "url"))),
                "request" => (
                    python_external_argument(args, 0, "method")
                        .as_ref()
                        .and_then(|argument| match argument {
                            ResourceExpr::Literal { value }
                            | ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path: value },
                            } => Some(python_http_operation(value)),
                            _ => None,
                        })
                        .unwrap_or("network.request"),
                    Some((1, "url")),
                ),
                // requests and httpx both accept a prepared request here, not a URL.
                "send" => ("network.request", None),
                _ => return None,
            };
            Some(vec![effect(
                operation,
                endpoint
                    .and_then(|(index, name)| python_external_argument(args, index, name))
                    .map(python_network_resource)
                    .unwrap_or_else(|| unresolved_resource("network")),
            )])
        }
        "pathlib.Path"
        | "pathlib.PurePath"
        | "pathlib.PosixPath"
        | "pathlib.PurePosixPath"
        | "pathlib.WindowsPath" => {
            let resource = receiver_resource.unwrap_or_else(|| unresolved_resource("filesystem"));
            if method == "open" {
                let mode_argument = python_external_argument(args, 0, "mode");
                let mode = mode_argument
                    .as_ref()
                    .and_then(|argument| match argument {
                        ResourceExpr::Literal { value }
                        | ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: value },
                        } => Some(value.as_str()),
                        _ => None,
                    })
                    .unwrap_or("r");
                let mut effects = Vec::new();
                if mode.contains('r') || mode.contains('+') {
                    let mut read = effect("filesystem.read", resource.clone());
                    read.attributes.insert(
                        "access_purpose".into(),
                        AttrValue::String("program_input".into()),
                    );
                    effects.push(read);
                }
                if mode.contains(['w', 'a', 'x', '+']) {
                    let mut write = effect("filesystem.write", resource);
                    if mode.contains('a') {
                        write
                            .attributes
                            .insert("append".into(), AttrValue::Bool(true));
                    }
                    effects.push(write);
                }
                return Some(effects);
            }
            match method {
                "read_text" | "read_bytes" => {
                    let mut read = effect("filesystem.read", resource);
                    read.attributes.insert(
                        "access_purpose".into(),
                        AttrValue::String("program_input".into()),
                    );
                    Some(vec![read])
                }
                "write_text" | "write_bytes" => {
                    let mut write = effect("filesystem.write", resource);
                    write
                        .attributes
                        .insert("truncate".into(), AttrValue::Bool(true));
                    write
                        .attributes
                        .insert("disclosure".into(), AttrValue::String("contents".into()));
                    if let Some(ResourceExpr::Literal { value }) =
                        python_external_argument(args, 0, "data")
                    {
                        write
                            .attributes
                            .insert("written_content".into(), AttrValue::String(value));
                    }
                    Some(vec![write])
                }
                "touch" => Some(vec![effect("filesystem.write", resource)]),
                "mkdir" => {
                    let mut create = effect("filesystem.create", resource);
                    if python_external_bool(args, "parents") == Some(true) {
                        create
                            .attributes
                            .insert("parents".into(), AttrValue::Bool(true));
                    }
                    Some(vec![create])
                }
                "unlink" | "rmdir" => Some(vec![effect("filesystem.delete", resource)]),
                "rename" | "replace" => {
                    let mut destination = effect(
                        "filesystem.write",
                        python_external_argument(args, 0, "target")
                            .unwrap_or_else(|| unresolved_resource("filesystem")),
                    );
                    destination
                        .attributes
                        .insert("disclosure".into(), AttrValue::String("contents".into()));
                    Some(vec![effect("filesystem.move", resource), destination])
                }
                "exists" | "is_file" | "is_dir" | "stat" => {
                    let mut read = effect("filesystem.read", resource);
                    read.attributes
                        .insert("metadata".into(), AttrValue::Bool(true));
                    Some(vec![read])
                }
                // The same permission change `os.chmod` states.
                "chmod" => {
                    let mut change = effect("filesystem.metadata", resource);
                    change
                        .attributes
                        .insert("action".into(), AttrValue::String("chmod".into()));
                    Some(vec![change])
                }
                "iterdir" => {
                    let mut read = effect("filesystem.read", resource);
                    read.attributes.insert(
                        "access_purpose".into(),
                        AttrValue::String("program_input".into()),
                    );
                    Some(vec![read])
                }
                "glob" | "rglob" => {
                    let glob =
                        python_external_argument(args, 0, "pattern").and_then(
                            |value| match value {
                                ResourceExpr::Literal { value }
                                | ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { path: value },
                                } => Some(value),
                                _ => None,
                            },
                        );
                    let patterns = match (&resource, glob) {
                        (
                            ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path },
                            },
                            Some(glob),
                        ) => pathlib_glob_patterns(
                            path,
                            &glob,
                            method == "rglob",
                            // A stated `case_sensitive` is not read here, so
                            // it is matched as if it may fold case.
                            args.iter()
                                .all(|argument| argument.name.as_deref() != Some("case_sensitive")),
                        )
                        .into_iter()
                        .map(|glob| ResourceExpr::Pattern {
                            pattern: effinterp_proto::ResourcePattern::FsPath {
                                glob,
                                narrowing: Default::default(),
                            },
                        })
                        .collect(),
                        _ => vec![resource],
                    };
                    Some(
                        patterns
                            .into_iter()
                            .map(|pattern| {
                                let mut read = effect("filesystem.read", pattern);
                                read.attributes.insert(
                                    "access_purpose".into(),
                                    AttrValue::String("program_input".into()),
                                );
                                read
                            })
                            .collect(),
                    )
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn python_external_bool(args: &[ValueArgument], name: &str) -> Option<bool> {
    let value = args
        .iter()
        .find(|argument| argument.name.as_deref() == Some(name))?
        .value
        .lower_resource();
    match value {
        ResourceExpr::Literal { value } => value.parse().ok(),
        _ => None,
    }
}

fn python_external_argument(
    args: &[ValueArgument],
    index: usize,
    name: &str,
) -> Option<ResourceExpr> {
    args.iter()
        .find(|argument| argument.name.is_none() && argument.index == index)
        .or_else(|| {
            args.iter()
                .find(|argument| argument.name.as_deref() == Some(name))
        })
        .map(|argument| argument.value.lower_resource())
}
