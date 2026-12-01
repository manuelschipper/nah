use effinterp_proto::{ProvenanceKind, ProvenanceNode, ProvenanceRef};

use super::PlanBuilder;

impl PlanBuilder {
    /// Add provenance whose overflow is known to be confined to one domain.
    pub(crate) fn node_in_domain(
        &mut self,
        kind: ProvenanceKind,
        antecedents: &[ProvenanceRef],
        domain: &'static str,
    ) -> ProvenanceRef {
        self.node_with_saturation_domains(kind, antecedents, &[domain])
    }

    /// Intern provenance nodes and retain one in-bounds sentinel when their limit saturates.
    pub(super) fn node_with_saturation_domains(
        &mut self,
        mut kind: ProvenanceKind,
        antecedents: &[ProvenanceRef],
        domains: &[&str],
    ) -> ProvenanceRef {
        // Captured before the offset is applied: `reserved_span_node` applies
        // the same offset itself.
        let source_span = match kind {
            ProvenanceKind::SourceSpan { start, end } => Some((start, end)),
            _ => None,
        };
        if let Some(source_span) = source_span {
            self.last_source_span = Some(source_span);
        }
        if let ProvenanceKind::SourceSpan { start, end } = &mut kind {
            let offset = self.source_span_offsets.last().copied().unwrap_or_default();
            *start += offset;
            *end += offset;
        }
        if let ProvenanceKind::Argument { index } = &mut kind
            && let Some((scope, positions)) = &self.argument_positions
            && antecedents.first() == Some(scope)
            && let Some(written) = positions.get(*index as usize)
        {
            *index = *written;
        }
        let node = ProvenanceNode {
            kind,
            antecedents: antecedents.to_vec(),
        };
        if !self.budget.try_charge_steps(1) {
            self.note_saturated_at("max_analysis_steps", source_span);
        }
        if let Some(existing) = self.provenance_memo.get(&node) {
            return *existing;
        }
        if self.provenance.len() as u64 >= self.limits.max_provenance_nodes {
            // Escape hatch: keep exactly one sentinel node past the limit so
            // every returned ref stays in bounds even when the limit is 0. The
            // saturation boundary marks provenance as incomplete.
            if self.note_saturated_domains("max_provenance_nodes", domains) {
                self.provenance.push(ProvenanceNode {
                    kind: ProvenanceKind::SourceSpan { start: 0, end: 0 },
                    antecedents: Vec::new(),
                });
            }
            return ProvenanceRef((self.provenance.len() - 1) as u32);
        }
        self.provenance.push(node.clone());
        let r = ProvenanceRef((self.provenance.len() - 1) as u32);
        self.provenance_memo.insert(node, r);
        r
    }

    /// The first source span among `provenance`, already offset into the host
    /// file. Spans handed to `note_saturated_at` are re-offset, so this
    /// subtracts the current offset back out.
    pub(super) fn first_source_span(&self, provenance: &[ProvenanceRef]) -> Option<(u32, u32)> {
        let offset = self.source_span_offsets.last().copied().unwrap_or_default();
        provenance.iter().find_map(|reference| {
            match self.provenance.get(reference.0 as usize)?.kind {
                ProvenanceKind::SourceSpan { start, end } => {
                    Some((start.saturating_sub(offset), end.saturating_sub(offset)))
                }
                _ => None,
            }
        })
    }

    /// Mint one source-span node regardless of `max_provenance_nodes`, so a
    /// budget-saturation boundary always carries its span.
    pub(super) fn reserved_span_node(&mut self, start: u32, end: u32) -> ProvenanceRef {
        let offset = self.source_span_offsets.last().copied().unwrap_or_default();
        let node = ProvenanceNode {
            kind: ProvenanceKind::SourceSpan {
                start: start + offset,
                end: end + offset,
            },
            antecedents: Vec::new(),
        };
        if let Some(existing) = self.provenance_memo.get(&node) {
            return *existing;
        }
        self.provenance.push(node.clone());
        let reference = ProvenanceRef((self.provenance.len() - 1) as u32);
        self.provenance_memo.insert(node, reference);
        reference
    }

    pub(crate) fn current_source_span_offset(&self) -> u32 {
        self.source_span_offsets.last().copied().unwrap_or_default()
    }

    pub(crate) fn push_source_span_offset(&mut self, offset: u32) {
        self.source_span_offsets.push(offset);
    }

    pub(crate) fn pop_source_span_offset(&mut self) {
        self.source_span_offsets.pop();
    }

    /// The source spans the execution of effect `index` was launched from,
    /// as its execution's provenance node records them: the command's own
    /// span and those of the bindings it runs under, such as a loop
    /// variable's. Spans its operands' values came from are not among them.
    pub(crate) fn effect_launch_spans(&self, index: usize) -> Vec<effinterp_proto::ByteSpan> {
        let Some(effect) = self.effects.get(index) else {
            return Vec::new();
        };
        let mut work = effect.provenance.clone();
        let mut seen = std::collections::BTreeSet::new();
        while let Some(reference) = work.pop() {
            if !seen.insert(reference) {
                continue;
            }
            let Some(node) = self.provenance.get(reference.0 as usize) else {
                continue;
            };
            if node.kind
                == (ProvenanceKind::Execution {
                    node: effect.execution.0,
                })
            {
                return node
                    .antecedents
                    .iter()
                    .filter_map(|antecedent| {
                        match self.provenance.get(antecedent.0 as usize)?.kind {
                            ProvenanceKind::SourceSpan { start, end } => {
                                Some(effinterp_proto::ByteSpan { start, end })
                            }
                            _ => None,
                        }
                    })
                    .collect();
            }
            work.extend(node.antecedents.iter().copied());
        }
        Vec::new()
    }

    pub(crate) fn source_span(&self, roots: &[ProvenanceRef]) -> Option<effinterp_proto::ByteSpan> {
        let mut work = roots.to_vec();
        let mut seen = std::collections::BTreeSet::new();
        while let Some(reference) = work.pop() {
            if !seen.insert(reference) {
                continue;
            }
            let node = self.provenance.get(reference.0 as usize)?;
            if let ProvenanceKind::SourceSpan { start, end } = node.kind {
                return Some(effinterp_proto::ByteSpan { start, end });
            }
            work.extend(node.antecedents.iter().copied());
        }
        None
    }
}
