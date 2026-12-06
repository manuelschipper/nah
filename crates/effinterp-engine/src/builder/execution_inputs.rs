use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Effect, ExecutionAssurance, ExecutionNode, ExecutionNodeRef, ProvenanceRef,
    ResourceExpr, ResourceIdentity, Subject,
};

use super::PlanBuilder;

impl PlanBuilder {
    /// A selected module file is read even when its bytes are unobserved.
    /// An executable module supplies code to the runtime, unlike a data module.
    pub(crate) fn module_input_effects(
        &mut self,
        path: &str,
        component: Option<&str>,
        selection: Option<ExecutionNodeRef>,
    ) {
        use effinterp_proto::{Modality, Operation, ProvenanceKind};
        let evidence = selection
            .map(|selection| self.node(ProvenanceKind::Execution { node: selection.0 }, &[]));
        let provenance = vec![self.node(
            ProvenanceKind::ModelApplication {
                model: "module/file-input@v0".into(),
            },
            evidence.as_slice(),
        )];
        let mut effect = Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("filesystem.read"),
            resource: crate::value::fs_path_resource(path),
            attributes: if component.is_some() {
                crate::models::common::program_input_attrs()
            } else {
                BTreeMap::new()
            },
            modality: Modality::May,
            realm: self.current_realm(),
            condition: None,
            execution: self.current_execution(),
            provenance,
        };
        let read = self.effect(effect.clone());
        let Some(component) = component else {
            return;
        };
        effect.operation = Operation::new("process.code_execution");
        effect.resource = ResourceExpr::Concrete {
            identity: crate::paths::executable_identity(component, None),
        };
        effect.attributes = BTreeMap::from([("source".into(), AttrValue::String("file".into()))]);
        let execution = self.effect(effect);
        if let (Some(read), Some(execution)) = (read, execution) {
            self.transfer_binding(crate::resource_transfer::TransferBinding::new(
                read, execution,
            ));
        }
    }

    /// Emit program-input effects only for selected files with observed or predicted content.
    pub(crate) fn selected_input_effects(&mut self, node: &ExecutionNode) {
        use effinterp_proto::{ExecutionContent, Modality, Operation};
        let Some(input) = &node.input else {
            return;
        };
        if !matches!(
            input.content,
            ExecutionContent::Observed { .. } | ExecutionContent::Predicted { .. }
        ) {
            return;
        }
        let Some(path) = node.selected_source_path() else {
            return;
        };
        if input.role == effinterp_proto::ExecutionInputRole::DependencyRequest
            && self.current_source_language() == Some("js")
            && path.ends_with(".json")
        {
            self.module_input_effects(path, None, None);
            return;
        }
        let read = ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: path.to_string(),
            },
        };
        let process = ResourceExpr::Concrete {
            identity: crate::paths::executable_identity(&input.requester_component, None),
        };
        // The selected file is read as the program the execution runs, as a
        // launched script's own read and execution record it.
        for (operation, resource, attribute) in [
            ("filesystem.read", read, ("access_purpose", "program_input")),
            ("process.code_execution", process, ("source", "file")),
        ] {
            if self.effects.iter().any(|effect| {
                effect.execution == self.current_execution()
                    && effect.operation.as_str() == operation
                    && (effect.resource == resource
                        || (operation == "process.code_execution"
                            && !effect.provenance.is_empty()
                            && effect
                                .provenance
                                .iter()
                                .all(|reference| node.evidence.contains(reference))))
            }) {
                continue;
            }
            self.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new(operation),
                resource,
                attributes: BTreeMap::from([(
                    attribute.0.to_string(),
                    AttrValue::String(attribute.1.to_string()),
                )]),
                modality: Modality::May,
                realm: self.current_realm(),
                condition: None,
                execution: self.current_execution(),
                provenance: node.evidence.clone(),
            });
        }
    }

    // A new script launch owns a separate module cache, even when it selects
    // a file already imported elsewhere.
    fn dependency_launch(&self, mut execution: ExecutionNodeRef) -> ExecutionNodeRef {
        loop {
            match &self.execution_nodes[execution.0 as usize].input {
                Some(input)
                    if input.role == effinterp_proto::ExecutionInputRole::DependencyRequest =>
                {
                    execution = input.requester;
                }
                None => {
                    let Some((requester, _)) = self.js_evaluations.get(&execution) else {
                        return execution;
                    };
                    execution = *requester;
                }
                Some(_) => return execution,
            }
        }
    }

    /// The launch whose dependency graph contains the current execution.
    pub(crate) fn current_dependency_launch(&self) -> ExecutionNodeRef {
        self.dependency_launch(self.current_execution())
    }

    /// Whether the launch running the current execution runs inline code
    /// (`node -e CODE`) rather than a selected file, so its argv holds no
    /// script after the interpreter.
    pub(crate) fn current_launch_is_inline(&self) -> bool {
        self.execution_nodes[self.current_dependency_launch().0 as usize]
            .input
            .is_none()
    }

    /// Whether code the current launch already ran, in any module of its
    /// dependency graph, may have written the environment variable `name`: a
    /// write names it, or names no single variable.
    pub(crate) fn launch_may_have_written_environment(&self, name: &str) -> bool {
        let launch = self.current_dependency_launch();
        self.effects.iter().any(|effect| {
            effect.operation.as_str() == "environment.write"
                && self.dependency_launch(effect.execution) == launch
                && !matches!(
                    &effect.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name: written },
                    } if written != name
                )
        })
    }

    pub(crate) fn dependency_source_recorded(&self, path: &str) -> bool {
        let launch = self.dependency_launch(self.current_execution());
        self.execution_nodes
            .iter()
            .enumerate()
            .any(|(index, node)| {
                node.selected_source_path() == Some(path)
                    && self.dependency_launch(ExecutionNodeRef(index as u32)) == launch
                    && node.input.as_ref().is_some_and(|input| {
                        matches!(
                            input.content,
                            effinterp_proto::ExecutionContent::Observed { .. }
                                | effinterp_proto::ExecutionContent::Predicted { .. }
                        )
                    })
            })
    }

    pub(crate) fn current_source_language(&self) -> Option<&str> {
        match &self.execution_nodes[self.current_execution().0 as usize].subject {
            Subject::Source { language, .. } => Some(language),
            _ => None,
        }
    }

    pub(crate) fn dependency_request_recorded(&self, specifier: &str) -> bool {
        self.execution_nodes.iter().any(|node| node.input.as_ref().is_some_and(|input| {
            input.requester == self.current_execution()
                && matches!(&input.selector, effinterp_proto::ExecutionSelector::Dependency { specifier: prior } if prior == specifier)
        }))
    }

    /// Selected inputs execute once per requesting invocation and phase. The
    /// requester retains every argv/environment selector, including duplicates.
    pub(crate) fn runtime_input_recorded(
        &self,
        path: &str,
        input: &effinterp_proto::ExecutionInput,
    ) -> bool {
        input.role == effinterp_proto::ExecutionInputRole::UnexpectedSelected
            && self.execution_nodes.iter().any(|node| {
                node.selected_source_path() == Some(path)
                    && node.input.as_ref().is_some_and(|prior| {
                        prior.requester == input.requester
                            && prior.phase == input.phase
                            && prior.role == input.role
                            && matches!(
                                prior.content,
                                effinterp_proto::ExecutionContent::Observed { .. }
                                    | effinterp_proto::ExecutionContent::Predicted { .. }
                            )
                    })
            })
    }

    pub(crate) fn current_source_origin(&self) -> Option<String> {
        self.execution_nodes[self.current_execution().0 as usize]
            .selected_source_path()
            .map(str::to_string)
    }

    /// Whether the current execution is a module loaded by a dependency
    /// request. Its declared callables run only where callers reach them.
    pub(crate) fn current_execution_is_dependency(&self) -> bool {
        self.execution_nodes[self.current_execution().0 as usize]
            .input
            .as_ref()
            .is_some_and(|input| {
                input.role == effinterp_proto::ExecutionInputRole::DependencyRequest
            })
    }

    /// Whether the current execution is source a launch runs: a selected
    /// input, code a launched process takes from its arguments or stdin
    /// (`node -e CODE`), or a dependency one of those loaded.
    pub(crate) fn current_execution_is_launched_source(&self) -> bool {
        let reference = self.current_dependency_launch();
        self.execution_nodes[reference.0 as usize].input.is_some()
            || self
                .execution_stack
                .iter()
                .rposition(|node| *node == reference)
                .and_then(|position| position.checked_sub(1))
                .is_some_and(|parent| {
                    matches!(
                        self.execution_nodes[self.execution_stack[parent].0 as usize].subject,
                        Subject::Exec { .. }
                    )
                })
    }

    pub(crate) fn record_js_evaluation(
        &mut self,
        execution: ExecutionNodeRef,
        require_shadowed: bool,
    ) {
        self.js_evaluations
            .insert(execution, (self.current_execution(), require_shadowed));
    }

    pub(crate) fn js_eval_require_shadowed(&self) -> bool {
        self.js_evaluations
            .get(&self.current_execution())
            .is_some_and(|(_, shadowed)| *shadowed)
    }

    pub(crate) fn has_unique_direct_main_input(
        &self,
        requester: ExecutionNodeRef,
        selected: &ResourceExpr,
        provenance: &[ProvenanceRef],
    ) -> bool {
        use effinterp_proto::{
            ExecutionInputRole, ExecutionPhase, ExecutionSelection, ExecutionSelector,
        };
        if !matches!(
            selected,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. }
            }
        ) || provenance.is_empty()
        {
            return false;
        }
        let mut candidates = self.execution_nodes.iter().filter(|node| {
            node.input.as_ref().is_some_and(|input| {
                input.requester == requester
                    && input.role == ExecutionInputRole::ExplicitInvocation
                    && input.phase == ExecutionPhase::Main
                    && input.selected.as_ref() == Some(selected)
            })
        });
        let Some(node) = candidates.next() else {
            return false;
        };
        let input = node.input.as_ref().unwrap();
        candidates.next().is_none()
            && input.assurance == ExecutionAssurance::Exact
            && input.selector == ExecutionSelector::InvocationPath
            && matches!(input.selection, ExecutionSelection::Direct { .. })
            // Unobserved inputs retain their selector but have no source-body
            // evidence. Observed children must corroborate this argument site.
            && (node.evidence.is_empty()
                || provenance.iter().all(|reference| node.evidence.contains(reference)))
    }
}
