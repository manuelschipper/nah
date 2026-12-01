//! Semantic values recovered by engine frontends before resource lowering.

mod call_arguments;
mod callable_value;
mod canonicalization;
mod parameter_substitution;
mod property_access;
mod resource_joins;
mod resource_lowering;
mod url_endpoint;

use std::collections::{BTreeMap, HashMap};

use effinterp_proto::{
    ExecutionRealm, Modality, PathPlatform, ResourceExpr, ResourceFamily, ResourceIdentity,
};

use crate::{ScopeKey, TypeRef, ValueOrigin};

pub(crate) use call_arguments::bind_arguments;
pub use call_arguments::{ValueArgument, merge_arguments, positional_arguments};
pub use callable_value::{CallableValue, contains_callable};
use canonicalization::canonicalize_at;
pub use canonicalization::join_branches;
pub use parameter_substitution::substitute_value;
pub(crate) use parameter_substitution::substitute_value_counted;
pub use property_access::property_access;
pub(crate) use resource_joins::{
    anchor_fs_text_concat, sink_typed_concat, sink_typed_join, typed_concat,
};
pub use resource_lowering::lower_effect_value;
use resource_lowering::{lower_resource, lower_resource_for_domain};
pub(crate) use url_endpoint::{parse_url_endpoint, url_endpoint_resource};

/// Depth and cardinality bounds past which a semantic value widens to unresolved;
/// derived from `AnalysisLimits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueLimits {
    pub max_depth: usize,
    pub max_cardinality: usize,
}

impl From<&crate::AnalysisLimits> for ValueLimits {
    fn from(limits: &crate::AnalysisLimits) -> Self {
        Self {
            max_depth: usize::try_from(limits.max_value_depth).unwrap_or(usize::MAX),
            max_cardinality: usize::try_from(limits.max_value_cardinality).unwrap_or(usize::MAX),
        }
    }
}

/// How many run-time values a semantic value stands for: at least `min`, at most
/// `max`, where `None` is unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Cardinality {
    pub min: usize,
    pub max: Option<usize>,
}

impl Cardinality {
    pub const ONE: Self = Self {
        min: 1,
        max: Some(1),
    };

    pub const UNKNOWN: Self = Self { min: 0, max: None };
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ValueEvidence {
    pub origin: Option<ValueOrigin>,
    pub ty: Option<TypeRef>,
    pub realm: ExecutionRealm,
    pub modality: Modality,
    pub cardinality: Cardinality,
}

impl Default for ValueEvidence {
    fn default() -> Self {
        Self {
            origin: None,
            ty: None,
            realm: ExecutionRealm::Host,
            modality: Modality::May,
            cardinality: Cardinality::ONE,
        }
    }
}

/// Which value limit widened a semantic value to unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WidenReason {
    Depth,
    Cardinality,
}

/// A statically recovered program value and the evidence for it (origin, type,
/// realm, modality, cardinality). It is lowered to a protocol `ResourceExpr` where
/// it reaches an effect.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SemanticValue {
    pub kind: SemanticValueKind,
    pub evidence: ValueEvidence,
}

/// The shape of a semantic value: literal, symbolic, compound, or unresolved with
/// the family it would belong to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SemanticValueKind {
    Literal(String),
    Symbol(String),
    Parameter(String),
    Union(Vec<SemanticValue>),
    Unresolved {
        family: String,
        widened_by: Option<WidenReason>,
    },
    Path {
        parts: Vec<SemanticValue>,
        source: Option<String>,
    },
    Endpoint {
        host: String,
        scheme: Option<String>,
        port: Option<u16>,
        path: Option<String>,
    },
    Executable(String),
    Process {
        executable: String,
        path: Option<String>,
        argv: Vec<SemanticValue>,
        cwd: Option<Box<SemanticValue>>,
    },
    Cwd(Box<SemanticValue>),
    Environment(String),
    Collection {
        elements: Vec<SemanticValue>,
        properties: BTreeMap<String, SemanticValue>,
    },
    Property {
        base: Box<SemanticValue>,
        name: String,
    },
    Object(ObjectValue),
    Callable(CallableValue),
    Alias {
        name: String,
        value: Box<SemanticValue>,
    },
    Join(Vec<SemanticValue>),
    Pattern {
        pattern: effinterp_proto::ResourcePattern,
    },
    Resource(ResourceIdentity),
    Exception(Box<SemanticValue>),
}

/// An object semantic value: what it is an instance of and the properties known for it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectValue {
    pub identity: ObjectIdentity,
    pub properties: BTreeMap<String, SemanticValue>,
}

/// A repository-resolved object value used while composing call targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedObject {
    pub file: String,
    pub class_name: String,
    pub attrs: HashMap<String, ResolvedObject>,
    pub values: BTreeMap<String, SemanticValue>,
    pub origin: Option<ValueOrigin>,
    pub ty: Option<TypeRef>,
}

/// What an object value is an instance of, as far as analysis can name it: a
/// constructed class, a module binding, the receiver or a local, or a
/// repository-resolved class.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ObjectIdentity {
    Class {
        name: String,
        constructor: Vec<ValueArgument>,
    },
    ModuleBinding {
        scope: ScopeKey,
        name: String,
    },
    DynamicClass,
    Receiver,
    ReceiverProperty(String),
    Parameter {
        name: String,
        fallback: Option<String>,
    },
    Local {
        name: String,
        fallback: Option<String>,
    },
    LocalProperty {
        name: String,
        property: String,
    },
    Resolved {
        file: String,
        class_name: String,
    },
}

impl SemanticValue {
    pub fn new(kind: SemanticValueKind) -> Self {
        Self {
            kind,
            evidence: ValueEvidence::default(),
        }
    }

    pub fn literal(value: impl Into<String>) -> Self {
        Self::new(SemanticValueKind::Literal(value.into()))
    }

    /// Retain path spelling for the consuming effect domain. A URL with a
    /// scheme and authority becomes an endpoint.
    pub fn source_literal(value: impl Into<String>) -> Self {
        let value = value.into();
        if let Some((scheme, _)) = value.split_once("://")
            && !scheme.is_empty()
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
            && let Some(ResourceIdentity::NetworkEndpoint {
                host, port, path, ..
            }) = parse_url_endpoint(&value)
        {
            return Self::new(SemanticValueKind::Endpoint {
                host,
                scheme: Some(scheme.to_ascii_lowercase()),
                port,
                path,
            });
        }
        Self::new(SemanticValueKind::Path {
            parts: vec![Self::literal(effinterp_proto::normalize_path(
                &value,
                PathPlatform::Posix,
            ))],
            source: Some(value),
        })
    }

    pub fn symbol(name: impl Into<String>) -> Self {
        Self::new(SemanticValueKind::Symbol(name.into()))
    }

    pub fn parameter(name: impl Into<String>) -> Self {
        Self::new(SemanticValueKind::Parameter(name.into()))
    }

    pub fn unresolved(family: impl Into<String>) -> Self {
        let mut value = Self::new(SemanticValueKind::Unresolved {
            family: family.into(),
            widened_by: None,
        });
        value.evidence.cardinality = Cardinality::UNKNOWN;
        value
    }

    pub fn object(identity: ObjectIdentity) -> Self {
        Self::new(SemanticValueKind::Object(ObjectValue {
            identity,
            properties: BTreeMap::new(),
        }))
    }

    pub fn callable(name: impl Into<String>) -> Self {
        Self::new(SemanticValueKind::Callable(CallableValue::Function {
            name: name.into(),
        }))
    }

    pub fn with_origin(mut self, origin: Option<ValueOrigin>) -> Self {
        self.evidence.origin = origin;
        self
    }

    pub fn with_type(mut self, ty: Option<TypeRef>) -> Self {
        self.evidence.ty = ty;
        self
    }

    /// [`SemanticValue::canonicalize`], reporting how many value nodes the
    /// walk visited so an engine caller can charge those steps.
    pub fn canonicalize_counted(self, limits: ValueLimits, visited: &mut u64) -> Self {
        canonicalize_at(self, limits, 0, visited)
    }

    pub fn canonicalize(self, limits: ValueLimits) -> Self {
        canonicalize_at(self, limits, 0, &mut 0)
    }

    pub fn property(&self, name: impl Into<String>, limits: ValueLimits) -> Self {
        property_access(self, &name.into(), limits)
    }

    pub fn as_object(&self) -> Option<&ObjectValue> {
        match &self.kind {
            SemanticValueKind::Object(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_callable(&self) -> Option<&CallableValue> {
        match &self.kind {
            SemanticValueKind::Callable(value) => Some(value),
            _ => None,
        }
    }

    pub fn lower_resource(&self) -> ResourceExpr {
        lower_resource(self)
    }

    pub fn lower_resource_for_domain(&self, domain: &str) -> ResourceExpr {
        lower_resource_for_domain(self, domain)
    }
}

/// An unresolved resource of `family` ("filesystem", "network", "db", ...): the
/// effect reaches that family but the frontend could not name the target.
pub(crate) fn unresolved_resource(family: &str) -> ResourceExpr {
    ResourceExpr::Unresolved {
        family: ResourceFamily::new(family),
    }
}

pub(crate) const HOME_DIRECTORY_PROPERTY: &str = "home_directory";

/// Home-directory APIs fall back to the account home when HOME is absent;
/// an ordinary read of HOME does not. Preserve that distinction until the
/// execution's environment is available.
pub(crate) fn home_directory_resource(value: ResourceExpr) -> ResourceExpr {
    if matches!(&value, ResourceExpr::Environment { name } if name == "HOME") {
        ResourceExpr::Property {
            base: Box::new(value),
            name: HOME_DIRECTORY_PROPERTY.into(),
        }
    } else {
        value
    }
}

/// The concrete filesystem path resource for `path`, taken exactly as written:
/// no cwd is applied and nothing is normalized.
pub(crate) fn fs_path_resource(path: &str) -> ResourceExpr {
    ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: path.to_string(),
        },
    }
}
