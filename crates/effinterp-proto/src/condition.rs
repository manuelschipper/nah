use serde::{Deserialize, Deserializer, Serialize};

use crate::ByteSpan;

/// Reusable hashing state for condition identities within one immutable source.
/// Call-site hashes are byte-identical to stable_hash over `(source, ...tail)`.
pub struct ConditionSource {
    digest: String,
    call_prefix: blake3::Hasher,
}

impl ConditionSource {
    pub fn new(source: &str) -> Self {
        let mut call_prefix = blake3::Hasher::new();
        call_prefix.update(b"effinterp/stable-id/v1\0");
        call_prefix.update(crate::CONDITION_SITE_HASH_DOMAIN.as_bytes());
        call_prefix.update(b"\0[");
        call_prefix.update(&serde_json::to_vec(source).expect("source serializes"));
        Self {
            digest: crate::stable_hash(crate::CONDITION_SOURCE_HASH_DOMAIN, &source),
            call_prefix,
        }
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// `tail` must serialize as a nonempty tuple or array of call-site coordinates.
    pub fn call_site(&self, tail: &impl Serialize) -> String {
        let value = serde_json::to_value(tail).expect("call site serializes");
        assert!(value.as_array().is_some_and(|array| !array.is_empty()));
        let bytes = serde_json::to_vec(&value).expect("call site serializes");
        let mut hash = self.call_prefix.clone();
        hash.update(b",");
        hash.update(&bytes[1..]);
        format!("blake3:{}", hash.finalize().to_hex())
    }
}

/// Fixed protocol limits; analysis budgets may widen earlier.
pub const MAX_CONDITION_NODES: usize = 64;
pub const MAX_CONDITION_DEPTH: usize = 16;
pub const MAX_CONDITION_EXCERPT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionKind {
    Branch,
    ShortCircuit,
    Loop,
    Dispatch,
    UnresolvedExecution,
}

/// Source-local construct identity. Call instances are digest chains, never paths.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionOrigin {
    pub source_digest: String,
    pub span: ByteSpan,
    pub kind: ConditionKind,
    pub ordinal: u32,
    pub call_instance: Option<String>,
}

/// Evidence is deliberately absent from the identity projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConditionEvidence {
    Source {
        path: Option<String>,
        excerpt: Option<String>,
    },
    Redacted {
        path: Option<String>,
        excerpt: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionAtom {
    pub origin: ConditionOrigin,
    pub arm: u32,
    pub arms: u32,
    pub exhaustive: bool,
    pub polarity: Option<bool>,
    pub evidence: ConditionEvidence,
}

/// Bounded reachability formula. Missing conditions alone mean unconditional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Condition {
    Atom { atom: ConditionAtom },
    All { conditions: Vec<Condition> },
    Any { conditions: Vec<Condition> },
    Widened,
}

struct ConditionSeed<'a> {
    depth: usize,
    remaining: &'a mut usize,
}
impl<'de> serde::de::DeserializeSeed<'de> for ConditionSeed<'_> {
    type Value = Condition;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Condition, D::Error> {
        if self.depth > MAX_CONDITION_DEPTH || *self.remaining == 0 {
            return Err(serde::de::Error::custom("condition bound exceeded"));
        }
        *self.remaining -= 1;
        deserializer.deserialize_map(self)
    }
}
impl<'de> serde::de::Visitor<'de> for ConditionSeed<'_> {
    type Value = Condition;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("bounded condition")
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Condition, M::Error> {
        let mut kind: Option<String> = None;
        let mut atom = None;
        let mut conditions = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "kind" if kind.is_none() => kind = Some(map.next_value()?),
                "atom" if atom.is_none() => atom = Some(map.next_value()?),
                "conditions" if conditions.is_none() => {
                    conditions = Some(map.next_value_seed(ConditionsSeed {
                        depth: self.depth + 1,
                        remaining: self.remaining,
                    })?)
                }
                _ => {
                    return Err(serde::de::Error::custom(
                        "unknown or duplicate condition field",
                    ));
                }
            }
        }
        let result = match (kind.as_deref(), atom, conditions) {
            (Some("atom"), Some(atom), None) => Condition::Atom { atom },
            (Some("all"), None, Some(conditions)) => Condition::All { conditions },
            (Some("any"), None, Some(conditions)) => Condition::Any { conditions },
            (Some("widened"), None, None) => Condition::Widened,
            _ => return Err(serde::de::Error::custom("invalid condition fields")),
        };
        if !result.is_valid() {
            return Err(serde::de::Error::custom("invalid condition"));
        }
        Ok(result)
    }
}
struct ConditionsSeed<'a> {
    depth: usize,
    remaining: &'a mut usize,
}
impl<'de> serde::de::DeserializeSeed<'de> for ConditionsSeed<'_> {
    type Value = Vec<Condition>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}
impl<'de> serde::de::Visitor<'de> for ConditionsSeed<'_> {
    type Value = Vec<Condition>;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("bounded condition terms")
    }
    fn visit_seq<S: serde::de::SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
        let mut result = Vec::new();
        while let Some(condition) = seq.next_element_seed(ConditionSeed {
            depth: self.depth,
            remaining: self.remaining,
        })? {
            result.push(condition);
        }
        Ok(result)
    }
}
impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::DeserializeSeed;
        ConditionSeed {
            depth: 1,
            remaining: &mut MAX_CONDITION_NODES.clone(),
        }
        .deserialize(deserializer)
    }
}

impl Condition {
    pub fn from_source(
        source: &str,
        span: ByteSpan,
        kind: ConditionKind,
        arm: u32,
        arms: u32,
        exhaustive: bool,
        boolean: bool,
    ) -> Self {
        Self::from_source_with_digest(
            source,
            crate::stable_hash(crate::CONDITION_SOURCE_HASH_DOMAIN, &source),
            span,
            kind,
            arm,
            arms,
            exhaustive,
            boolean,
        )
    }

    /// Reuse the source digest for repeated conditions in one immutable source.
    /// `source_digest` must be the condition-source/v1 stable hash of `source`.
    // The condition facts are independent scalars; a wrapper struct would only
    // move the same argument list one call out.
    #[allow(clippy::too_many_arguments)]
    pub fn from_source_with_digest(
        source: &str,
        source_digest: String,
        span: ByteSpan,
        kind: ConditionKind,
        arm: u32,
        arms: u32,
        exhaustive: bool,
        boolean: bool,
    ) -> Self {
        Self::atom(ConditionAtom {
            origin: ConditionOrigin {
                source_digest,
                span,
                kind,
                ordinal: span.start,
                call_instance: None,
            },
            arm,
            arms,
            exhaustive,
            polarity: boolean.then_some(arm == 0),
            evidence: ConditionEvidence::Source {
                path: None,
                excerpt: source
                    .get(span.start as usize..span.end as usize)
                    .map(|text| {
                        let mut end = text.len().min(MAX_CONDITION_EXCERPT_BYTES);
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        text[..end].to_string()
                    }),
            },
        })
    }

    pub fn atom(mut atom: ConditionAtom) -> Self {
        if let ConditionEvidence::Source {
            excerpt: Some(excerpt),
            ..
        } = &mut atom.evidence
        {
            let mut end = excerpt.len().min(MAX_CONDITION_EXCERPT_BYTES);
            while !excerpt.is_char_boundary(end) {
                end -= 1;
            }
            excerpt.truncate(end);
        }
        let condition = Self::Atom { atom };
        if condition.is_valid() {
            condition
        } else {
            Self::Widened
        }
    }

    pub fn is_valid(&self) -> bool {
        fn visit(condition: &Condition, depth: usize, nodes: &mut usize) -> bool {
            *nodes += 1;
            if depth > MAX_CONDITION_DEPTH || *nodes > MAX_CONDITION_NODES {
                return false;
            }
            match condition {
                Condition::Widened => true,
                Condition::Atom { atom } => {
                    let origin = &atom.origin;
                    let evidence_valid = match &atom.evidence {
                        ConditionEvidence::Source { excerpt, .. } => excerpt
                            .as_ref()
                            .is_none_or(|s| s.len() <= MAX_CONDITION_EXCERPT_BYTES),
                        ConditionEvidence::Redacted { path, excerpt } => path
                            .iter()
                            .chain(excerpt.iter())
                            .all(|s| redaction_digest(s)),
                    };
                    origin.span.start <= origin.span.end
                        && atom.arms >= 1
                        && atom.arm < atom.arms
                        && atom
                            .polarity
                            .is_none_or(|p| atom.arms == 2 && p == (atom.arm == 0))
                        && digest(&origin.source_digest)
                        && origin.call_instance.as_ref().is_none_or(|s| digest(s))
                        && evidence_valid
                }
                Condition::All { conditions } | Condition::Any { conditions } => {
                    conditions.len() >= 2
                        && conditions.len() < MAX_CONDITION_NODES
                        && conditions.iter().all(|c| visit(c, depth + 1, nodes))
                }
            }
        }
        visit(self, 1, &mut 0)
    }

    /// The identity projection strips source evidence while preserving the formula.
    pub fn identity(&self) -> Self {
        let mut result = self.clone();
        result.map_atoms(&mut |atom| {
            atom.evidence = ConditionEvidence::Source {
                path: None,
                excerpt: None,
            }
        });
        result
    }

    pub fn identity_key(&self) -> String {
        serde_json::to_string(&IdentityCondition(self)).expect("condition serializes")
    }

    pub fn rebind(&mut self, call_site: &str) {
        self.map_atoms(&mut |atom| {
            atom.origin.call_instance = Some(crate::stable_hash(
                crate::CONDITION_CALL_HASH_DOMAIN,
                &(&atom.origin.call_instance, call_site),
            ));
        });
    }

    pub fn redacted(&self) -> Self {
        let mut result = self.clone();
        result.map_atoms(&mut |atom| {
            if let ConditionEvidence::Source { path, excerpt } = &atom.evidence {
                let redact = |text: &String| {
                    crate::stable_hash(crate::REDACTED_LITERAL_HASH_DOMAIN, text)[..23].to_string()
                };
                atom.evidence = ConditionEvidence::Redacted {
                    path: path.as_ref().map(redact),
                    excerpt: excerpt.as_ref().map(redact),
                };
            }
        });
        result
    }

    pub fn is_redacted(&self) -> bool {
        self.is_valid()
            && self
                .atoms()
                .iter()
                .all(|a| matches!(a.evidence, ConditionEvidence::Redacted { .. }))
    }

    pub fn is_widened(&self) -> bool {
        match self {
            Self::Widened => true,
            Self::All { conditions } | Self::Any { conditions } => {
                conditions.iter().any(Self::is_widened)
            }
            Self::Atom { .. } => false,
        }
    }

    fn node_count(&self) -> usize {
        match self {
            Self::All { conditions } | Self::Any { conditions } => {
                1 + conditions.iter().map(Self::node_count).sum::<usize>()
            }
            _ => 1,
        }
    }

    pub fn retained_bytes(&self) -> u64 {
        match self {
            Self::Widened => 32,
            Self::All { conditions } | Self::Any { conditions } => {
                32 + conditions.iter().map(Self::retained_bytes).sum::<u64>()
            }
            Self::Atom { atom } => {
                let (path, excerpt) = match &atom.evidence {
                    ConditionEvidence::Source { path, excerpt }
                    | ConditionEvidence::Redacted { path, excerpt } => (path, excerpt),
                };
                128 + atom.origin.source_digest.len() as u64
                    + atom
                        .origin
                        .call_instance
                        .as_ref()
                        .map_or(0, |s| s.len() as u64)
                    + path.as_ref().map_or(0, |s| s.len() as u64)
                    + excerpt.as_ref().map_or(0, |s| s.len() as u64)
            }
        }
    }

    /// Whether no single run reaches both `self` and `other`: however each
    /// holds, some construct takes one arm in one and another arm in the
    /// other. Arms exclude each other only within one run of their
    /// construct, so only atoms `counts` accepts take part: a construct that
    /// can run more than once (a loop body, a script run twice) may take both
    /// arms in one call. Invalid formulas never exclude: the protocol forbids
    /// them, and an empty `Any` would otherwise exclude everything.
    pub fn excludes(&self, other: &Condition, counts: &impl Fn(&ConditionAtom) -> bool) -> bool {
        self.is_valid() && other.is_valid() && self.excludes_valid(other, counts)
    }

    fn excludes_valid(&self, other: &Condition, counts: &impl Fn(&ConditionAtom) -> bool) -> bool {
        match (self, other) {
            (Self::Any { conditions }, other) | (other, Self::Any { conditions }) => conditions
                .iter()
                .all(|condition| condition.excludes_valid(other, counts)),
            (Self::All { conditions }, other) | (other, Self::All { conditions }) => conditions
                .iter()
                .any(|condition| condition.excludes_valid(other, counts)),
            (Self::Atom { atom: left }, Self::Atom { atom: right }) => {
                atoms_exclude(left, right, counts)
            }
            _ => false,
        }
    }

    pub fn atoms(&self) -> Vec<&ConditionAtom> {
        let mut atoms = Vec::new();
        self.collect_atoms(&mut atoms);
        atoms
    }

    fn collect_atoms<'a>(&'a self, atoms: &mut Vec<&'a ConditionAtom>) {
        match self {
            Self::Atom { atom } => atoms.push(atom),
            Self::All { conditions } | Self::Any { conditions } => {
                for c in conditions {
                    c.collect_atoms(atoms);
                }
            }
            Self::Widened => (),
        }
    }

    fn map_atoms(&mut self, f: &mut impl FnMut(&mut ConditionAtom)) {
        match self {
            Self::Atom { atom } => f(atom),
            Self::All { conditions } | Self::Any { conditions } => {
                for c in conditions {
                    c.map_atoms(f);
                }
            }
            Self::Widened => (),
        }
    }

    pub fn compose<'a>(conditions: impl IntoIterator<Item = &'a Condition>) -> Option<Self> {
        Self::combine(conditions, true)
    }

    pub fn disjoin<'a>(conditions: impl IntoIterator<Item = &'a Condition>) -> Option<Self> {
        Self::combine(conditions, false)
    }

    fn max_depth_within(&self, remaining: usize) -> bool {
        if remaining == 0 {
            return false;
        }
        match self {
            Self::All { conditions } | Self::Any { conditions } => conditions
                .iter()
                .all(|child| child.max_depth_within(remaining - 1)),
            Self::Atom { .. } | Self::Widened => true,
        }
    }

    fn combine<'a>(conditions: impl IntoIterator<Item = &'a Condition>, all: bool) -> Option<Self> {
        let conditions = conditions.into_iter().collect::<Vec<_>>();
        // Copies of an already-canonical condition combine to it, as a causal
        // edge between two occurrences under the same condition asks: this
        // avoids allocating a map or re-flattening identical compound guards.
        if let Some((first, rest)) = conditions.split_first()
            && rest.iter().all(|condition| condition == first)
        {
            let already_canonical = match first {
                Self::All { conditions } if all => {
                    conditions
                        .iter()
                        .all(|child| !matches!(child, Self::All { .. } | Self::Widened))
                        && conditions
                            .windows(2)
                            .all(|pair| IdentityRef(&pair[0]) < IdentityRef(&pair[1]))
                }
                Self::Any { conditions } if !all => {
                    conditions
                        .iter()
                        .all(|child| !matches!(child, Self::Any { .. } | Self::Widened))
                        && conditions
                            .windows(2)
                            .all(|pair| IdentityRef(&pair[0]) < IdentityRef(&pair[1]))
                }
                _ => true,
            };
            if already_canonical {
                return Some(if first.is_valid() && !first.is_widened() {
                    (*first).clone()
                } else {
                    Self::Widened
                });
            }
        }
        let mut terms = std::collections::BTreeMap::<IdentityRef<'a>, &'a Condition>::new();
        let mut nodes = 0;
        for condition in conditions {
            if !condition.is_valid() || condition.is_widened() {
                return Some(Self::Widened);
            }
            let children = match condition {
                Self::All { conditions } if all => conditions.as_slice(),
                Self::Any { conditions } if !all => conditions.as_slice(),
                _ => std::slice::from_ref(condition),
            };
            for child in children {
                let key = IdentityRef(child);
                if !terms.contains_key(&key) {
                    nodes += child.node_count();
                    if nodes + usize::from(!terms.is_empty()) > MAX_CONDITION_NODES {
                        return Some(Self::Widened);
                    }
                    terms.insert(key, child);
                }
                if terms.len() >= MAX_CONDITION_NODES {
                    return Some(Self::Widened);
                }
            }
        }
        if terms.is_empty() {
            return None;
        }
        if terms.len() == 1 {
            return terms.into_values().next().cloned();
        }
        let conditions: Vec<_> = terms.into_values().cloned().collect();
        let result = if all {
            Self::All { conditions }
        } else {
            Self::Any { conditions }
        };
        Some(if result.max_depth_within(MAX_CONDITION_DEPTH) {
            result
        } else {
            Self::Widened
        })
    }
}

/// Zero-allocation structural ordering key for [`Condition`] with source
/// evidence stripped, used to deduplicate and order terms in `Condition::combine`.
#[derive(Clone, Copy)]
struct IdentityRef<'a>(&'a Condition);

impl IdentityRef<'_> {
    fn tag(self) -> u8 {
        match self.0 {
            Condition::Atom { .. } => 0,
            Condition::All { .. } => 1,
            Condition::Any { .. } => 2,
            Condition::Widened => 3,
        }
    }
}

impl PartialEq for IdentityRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for IdentityRef<'_> {}

impl PartialOrd for IdentityRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for IdentityRef<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self.0, other.0) {
            (Condition::Atom { atom: a }, Condition::Atom { atom: b }) => (
                &a.origin,
                a.arm,
                a.arms,
                a.exhaustive,
                a.polarity,
            )
                .cmp(&(&b.origin, b.arm, b.arms, b.exhaustive, b.polarity)),
            (Condition::All { conditions: a }, Condition::All { conditions: b })
            | (Condition::Any { conditions: a }, Condition::Any { conditions: b }) => {
                a.iter().map(IdentityRef).cmp(b.iter().map(IdentityRef))
            }
            (Condition::Widened, Condition::Widened) => std::cmp::Ordering::Equal,
            _ => self.tag().cmp(&other.tag()),
        }
    }
}

/// Zero-clone serializer for [`Condition::identity_key`], emitting compact
/// JSON equivalent to `serde_json::to_string(&condition.identity())`.
struct IdentityCondition<'a>(&'a Condition);

impl Serialize for IdentityCondition<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self.0 {
            Condition::Atom { atom } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("kind", "atom")?;
                map.serialize_entry("atom", &IdentityAtom(atom))?;
                map.end()
            }
            Condition::All { conditions } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("kind", "all")?;
                map.serialize_entry("conditions", &IdentityConditions(conditions))?;
                map.end()
            }
            Condition::Any { conditions } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("kind", "any")?;
                map.serialize_entry("conditions", &IdentityConditions(conditions))?;
                map.end()
            }
            Condition::Widened => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("kind", "widened")?;
                map.end()
            }
        }
    }
}

struct IdentityConditions<'a>(&'a [Condition]);

impl Serialize for IdentityConditions<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for condition in self.0 {
            seq.serialize_element(&IdentityCondition(condition))?;
        }
        seq.end()
    }
}

struct IdentityAtom<'a>(&'a ConditionAtom);

impl Serialize for IdentityAtom<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        const EMPTY_EVIDENCE: ConditionEvidence = ConditionEvidence::Source {
            path: None,
            excerpt: None,
        };
        let mut state = serializer.serialize_struct("ConditionAtom", 6)?;
        state.serialize_field("origin", &self.0.origin)?;
        state.serialize_field("arm", &self.0.arm)?;
        state.serialize_field("arms", &self.0.arms)?;
        state.serialize_field("exhaustive", &self.0.exhaustive)?;
        state.serialize_field("polarity", &self.0.polarity)?;
        state.serialize_field("evidence", &EMPTY_EVIDENCE)?;
        state.end()
    }
}

impl std::fmt::Display for Condition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Widened => f.write_str("unknown condition"),
            Self::Atom { atom } => {
                if atom.polarity == Some(false) {
                    f.write_str("!(")?;
                }
                match &atom.evidence {
                    ConditionEvidence::Source {
                        excerpt: Some(text),
                        ..
                    } => {
                        f.write_str(text)?;
                        if atom.polarity.is_none() {
                            write!(f, " [arm {}/{}]", atom.arm + 1, atom.arms)?;
                        }
                    }
                    _ => write!(
                        f,
                        "{:?} {}:{}..{} arm {}/{}",
                        atom.origin.kind,
                        atom.origin.source_digest,
                        atom.origin.span.start,
                        atom.origin.span.end,
                        atom.arm + 1,
                        atom.arms
                    )?,
                }
                if atom.polarity == Some(false) {
                    f.write_str(")")?;
                }
                Ok(())
            }
            Self::All { conditions } | Self::Any { conditions } => {
                let separator = if matches!(self, Self::All { .. }) {
                    " && "
                } else {
                    " || "
                };
                for (index, condition) in conditions.iter().enumerate() {
                    if index > 0 {
                        f.write_str(separator)?;
                    }
                    write!(f, "({condition})")?;
                }
                Ok(())
            }
        }
    }
}

/// Base case of [`Condition::excludes`]: two atoms exclude each other iff they
/// come from the same construct origin, select different arms, and `counts`
/// certifies that the construct runs at most once.
fn atoms_exclude(
    left: &ConditionAtom,
    right: &ConditionAtom,
    counts: &impl Fn(&ConditionAtom) -> bool,
) -> bool {
    left.origin == right.origin && left.arm != right.arm && counts(left) && counts(right)
}

fn digest(value: &str) -> bool {
    value.strip_prefix("blake3:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn redaction_digest(value: &str) -> bool {
    value.strip_prefix("blake3:").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod source_identity_tests {
    use super::*;

    // Reusing a hash prefix must preserve exact identities, including JSON escaping
    // and structured coordinates, or composed conditions cease to correlate.
    #[test]
    fn cached_condition_source_preserves_canonical_identities() {
        for source in ["", "print(\"héllo\")\n# \\ path\t", "x"]
            .map(str::to_string)
            .into_iter()
            .chain(["large source\n".repeat(10_000)])
        {
            let cached = ConditionSource::new(&source);
            assert_eq!(
                cached.digest(),
                crate::stable_hash(crate::CONDITION_SOURCE_HASH_DOMAIN, &source)
            );
            assert_eq!(
                cached.call_site(&(3u32,)),
                crate::stable_hash(crate::CONDITION_SITE_HASH_DOMAIN, &(&source, 3u32))
            );
            assert_eq!(
                cached.call_site(&(3u32, 19u32)),
                crate::stable_hash(crate::CONDITION_SITE_HASH_DOMAIN, &(&source, 3u32, 19u32))
            );
            let origin = std::collections::BTreeMap::from([("z", 1), ("a", 2)]);
            assert_eq!(
                cached.call_site(&(Some(4u32), &origin)),
                crate::stable_hash(
                    crate::CONDITION_SITE_HASH_DOMAIN,
                    &(&source, Some(4u32), &origin)
                )
            );
        }
    }
}
