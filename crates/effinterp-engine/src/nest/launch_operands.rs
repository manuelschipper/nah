//! Launch operands retain symbolic words, inherited descriptor contents,
//! and captures for the callee until the launcher restores its own view.

use std::cell::RefCell;
use std::collections::BTreeMap;

use effinterp_proto::{AttrValue, ExecutionAssurance, ProvenanceRef, ResourceExpr};

use crate::shell::captured_file::{CapturedFile, CapturedOperands};
use crate::value::unresolved_resource;
use crate::word::Word;

use super::Budget;

/// A socket descriptor a language runtime leaves open for a shell it starts.
#[derive(Clone)]
pub(crate) struct InheritedSocketDescriptor {
    pub(crate) descriptor: u32,
    pub(crate) resource: ResourceExpr,
    pub(crate) attributes: BTreeMap<String, AttrValue>,
    pub(crate) provenance: Vec<ProvenanceRef>,
}

#[derive(Default)]
pub(super) struct LaunchOperands {
    /// What the launching shell holds open on a descriptor, beside the
    /// operand the program being launched names it with (`/dev/fd/3`): what
    /// that program reads when it opens the operand as a file.
    descriptor_sources: RefCell<Vec<(Word, Word)>>,
    inherited_socket_descriptors: RefCell<Vec<InheritedSocketDescriptor>>,
    captured_operands: RefCell<CapturedOperands>,
}

impl Budget {
    /// Replace the descriptor contents a launched program inherits,
    /// returning the previous ones for the launcher to restore.
    pub(crate) fn replace_descriptor_sources(
        &self,
        sources: Vec<(Word, Word)>,
    ) -> Vec<(Word, Word)> {
        self.launch_operands.descriptor_sources.replace(sources)
    }

    /// Replace the sockets a nested shell inherits, returning the previous set.
    pub(crate) fn replace_inherited_socket_descriptors(
        &self,
        sockets: Vec<InheritedSocketDescriptor>,
    ) -> Vec<InheritedSocketDescriptor> {
        self.launch_operands
            .inherited_socket_descriptors
            .replace(sockets)
    }

    /// The sockets the current nested shell inherits from its language runtime.
    pub(crate) fn inherited_socket_descriptors(&self) -> Vec<InheritedSocketDescriptor> {
        self.launch_operands
            .inherited_socket_descriptors
            .borrow()
            .clone()
    }

    /// What the launching shell holds open on the descriptor `operand` names.
    pub(crate) fn descriptor_content(&self, operand: &Word) -> Option<Word> {
        self.launch_operands
            .descriptor_sources
            .borrow()
            .iter()
            .find(|(named, _)| named == operand)
            .map(|(_, content)| content.clone())
    }

    /// The path source resolution names a descriptor operand by. A process
    /// substitution's descriptor number is allocated at run time, so its
    /// operand is not literal text; when the launching shell supplied its
    /// bytes, the allocation's own name stands for the number.
    pub(crate) fn descriptor_operand_path(&self, operand: &Word) -> Option<String> {
        self.launch_operands
            .descriptor_sources
            .borrow()
            .iter()
            .any(|(named, _)| named == operand)
            .then(|| descriptor_path_text(operand))
            .flatten()
    }

    /// Replace the captured operands of the argv about to be launched,
    /// returning the previous ones for the launcher to restore.
    pub(crate) fn replace_captured_operands(&self, operands: CapturedOperands) -> CapturedOperands {
        self.launch_operands.captured_operands.replace(operands)
    }

    /// The request computation that supplied the operand at `index` of `argv`.
    pub(crate) fn argv_request_computation(
        &self,
        argv: &[Word],
        index: usize,
    ) -> Option<ProvenanceRef> {
        self.launch_operands
            .captured_operands
            .borrow()
            .request_computation(argv, index)
    }

    pub(crate) fn argv_has_fixed_field(&self, argv: &[Word], index: usize) -> bool {
        self.launch_operands
            .captured_operands
            .borrow()
            .fixed_field(argv, index)
    }

    /// The `--NAME=` prefix of the option word at `index` of `argv` and the
    /// file whose bytes its attached value captures.
    pub(crate) fn captured_option_value(
        &self,
        argv: &[Word],
        index: usize,
    ) -> Option<(String, CapturedFile)> {
        self.launch_operands
            .captured_operands
            .borrow()
            .attached(argv, index)
            .cloned()
    }

    /// The file whose bytes the operand at `index` of `argv` captures.
    pub(crate) fn captured_operand(&self, argv: &[Word], index: usize) -> Option<CapturedFile> {
        self.launch_operands
            .captured_operands
            .borrow()
            .operand(argv, index)
            .cloned()
    }

    /// What the launching shell holds open on the descriptor `path` names.
    pub(super) fn descriptor_content_at(&self, path: &str) -> Option<Word> {
        self.launch_operands
            .descriptor_sources
            .borrow()
            .iter()
            .find(|(named, _)| descriptor_path_text(named).as_deref() == Some(path))
            .map(|(_, content)| content.clone())
    }
}

/// A descriptor path as text: literal parts, with an allocated descriptor
/// spelled by the parameter that stands for its number.
fn descriptor_path_text(word: &Word) -> Option<String> {
    word.parts
        .iter()
        .map(|part| match part {
            crate::word::WordPart::Literal(text) => Some(text.as_str()),
            crate::word::WordPart::Value(ResourceExpr::Parameter { name }) => Some(name.as_str()),
            _ => None,
        })
        .collect()
}

/// Preserve literal and symbolic launch operands when a frontend spawns a process.
pub(crate) fn argument_word(resource: &ResourceExpr) -> Word {
    use crate::word::WordPart;
    match resource {
        ResourceExpr::Literal { value } => Word::literal(value),
        ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } => Word::literal(path),
        ResourceExpr::Environment { name } => Word::new(vec![WordPart::Env(name.clone())]),
        ResourceExpr::Parameter { .. } => Word::new(vec![WordPart::Value(resource.clone())]),
        ResourceExpr::Join { parts } => Word::new(
            parts
                .iter()
                .flat_map(|part| argument_word(part).parts)
                .collect(),
        ),
        ResourceExpr::Union { alternatives } => Word::new(vec![WordPart::Union(
            alternatives.iter().map(argument_word).collect(),
        )]),
        _ => Word::new(vec![WordPart::Unknown]),
    }
}

/// Preserve symbolic launch operands when recording them as resource expressions.
pub(crate) fn word_resource(word: &Word) -> ResourceExpr {
    if let [crate::word::WordPart::Union(alternatives)] = word.parts.as_slice() {
        return ResourceExpr::Union {
            alternatives: alternatives.iter().map(word_resource).collect(),
        };
    }
    let mut parts = word.parts.iter().map(|part| match part {
        crate::word::WordPart::Literal(value) => ResourceExpr::Literal {
            value: value.clone(),
        },
        crate::word::WordPart::Env(name) => ResourceExpr::Environment { name: name.clone() },
        crate::word::WordPart::Value(value) => value.clone(),
        crate::word::WordPart::Glob(pattern) => ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: pattern.clone(),
                narrowing: Default::default(),
            },
        },
        crate::word::WordPart::Union(alternatives) => ResourceExpr::Union {
            alternatives: alternatives.iter().map(word_resource).collect(),
        },
        crate::word::WordPart::Unknown => unresolved_resource("value"),
    });
    let Some(first) = parts.next() else {
        return ResourceExpr::Literal {
            value: String::new(),
        };
    };
    let rest: Vec<_> = parts.collect();
    if rest.is_empty() {
        first
    } else {
        let mut all = vec![first];
        all.extend(rest);
        ResourceExpr::Join { parts: all }
    }
}

/// How well a launch's head word selects its program. A word whose path is
/// not established but whose program name is ([`crate::exec::fixed_program_name`])
/// is named: its model, chosen by that name, holds for every program it may
/// run. The caller supplies the separators its launcher recognizes.
pub(super) fn execution_assurance(word: &Word, separators: &[char]) -> ExecutionAssurance {
    if word.as_literal().is_some() {
        ExecutionAssurance::Exact
    } else if crate::exec::fixed_program_name(word, separators).is_some() {
        ExecutionAssurance::Named
    } else if word
        .parts
        .iter()
        .any(|part| matches!(part, crate::word::WordPart::Unknown))
    {
        ExecutionAssurance::Widened
    } else if word.parts.iter().any(|part| {
        matches!(
            part,
            crate::word::WordPart::Glob(_) | crate::word::WordPart::Union(_)
        )
    }) {
        ExecutionAssurance::Alternatives
    } else {
        ExecutionAssurance::Heuristic
    }
}
