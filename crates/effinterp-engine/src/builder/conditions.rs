use effinterp_proto::{Condition, Effect};

use super::PlanBuilder;

impl PlanBuilder {
    pub(crate) fn condition_call(&self) -> Option<&str> {
        self.condition_call.as_deref()
    }

    /// Give an unread shell scalar a fresh identity at each binding.
    pub(crate) fn unread_shell_scalar(&mut self) -> crate::word::Word {
        use effinterp_proto::ResourceExpr;
        crate::word::Word::new(vec![crate::word::WordPart::Value(ResourceExpr::Property {
            base: Box::new(ResourceExpr::Parameter {
                name: self.shell_scalar_binding(),
            }),
            name: "shell.scalar".into(),
        })])
    }

    pub(crate) fn shell_scalar_binding(&mut self) -> String {
        let name = self.shell_scalar_bindings.to_string();
        self.shell_scalar_bindings += 1;
        name
    }

    /// Give conditions a separate origin for each call site of a reused body.
    pub(crate) fn enter_condition_call(&mut self, site: &str) -> Option<String> {
        let next = effinterp_proto::stable_hash(
            effinterp_proto::CONDITION_CALL_HASH_DOMAIN,
            &(&self.condition_call, site),
        );
        self.condition_call.replace(next)
    }

    pub(crate) fn leave_condition_call(&mut self, previous: Option<String>) {
        self.condition_call = previous;
    }

    pub(crate) fn bind_source_condition(&self, condition: &mut Option<Condition>) {
        if let (Some(condition), Some(instance)) = (condition, &self.condition_call) {
            condition.rebind(instance);
        }
    }

    pub(crate) fn current_condition(&self) -> Option<Condition> {
        self.condition_since(0)
    }

    pub(crate) fn enter_source_read_conditions(
        &mut self,
        conditions: &[Condition],
    ) -> Vec<Condition> {
        let mut conditions = conditions.to_vec();
        if let Some(instance) = &self.condition_call {
            for condition in &mut conditions {
                condition.rebind(instance);
            }
        }
        let previous = self.source_read_conditions.clone();
        self.source_read_conditions.extend(conditions);
        previous
    }

    pub(crate) fn leave_source_read_conditions(&mut self, previous: Vec<Condition>) {
        self.source_read_conditions = previous;
    }

    /// Summary inference excludes conditions belonging to its caller.
    pub(crate) fn condition_since(&self, depth: usize) -> Option<Condition> {
        if self.condition_overflow > 0 && self.condition_depth() > depth {
            Some(Condition::Widened)
        } else {
            Condition::compose(self.condition_stack.iter().skip(depth))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn source_condition(
        &self,
        source: &str,
        span: effinterp_proto::ByteSpan,
        kind: effinterp_proto::ConditionKind,
        arm: u32,
        arms: u32,
        exhaustive: bool,
        boolean: bool,
    ) -> Condition {
        self.source_condition_path(Condition::from_source(
            source, span, kind, arm, arms, exhaustive, boolean,
        ))
    }

    pub(crate) fn source_condition_path(&self, mut condition: Condition) -> Condition {
        let node = &self.execution_nodes[self.current_execution().0 as usize];
        if let Condition::Atom { atom } = &mut condition
            && let effinterp_proto::ConditionEvidence::Source { path, .. } = &mut atom.evidence
        {
            *path = node.selected_source_path().map(str::to_owned);
        }
        condition
    }

    pub(crate) fn push_condition(&mut self, mut condition: Condition) {
        if let Some(instance) = &self.condition_call {
            condition.rebind(instance);
        }
        self.push_bound_condition(condition);
    }

    pub(crate) fn push_bound_condition(&mut self, mut condition: Condition) {
        if self.condition_stack.len() >= effinterp_proto::MAX_CONDITION_DEPTH {
            self.condition_overflow += 1;
            return;
        }
        let mut reservation =
            crate::condition_budget::ConditionReservation::new(self.budget.clone());
        if !reservation.charge(1, condition.retained_bytes()) {
            condition = Condition::Widened;
        }
        self.condition_stack.push(condition);
        self.condition_reservations.push(reservation);
    }

    /// How deeply the current effect is nested in conditions. Frontends use
    /// it to order the branch atoms they emit, which composition sorts.
    pub(crate) fn condition_depth(&self) -> usize {
        self.condition_stack.len() + self.condition_overflow
    }

    pub(crate) fn pop_condition(&mut self) {
        if self.condition_overflow > 0 {
            self.condition_overflow -= 1;
        } else {
            self.condition_stack.pop();
            self.condition_reservations.pop();
        }
    }

    /// The conditions the effects emitted now run under, as a later
    /// `conditions_held` reads them; none past the condition budget.
    pub(crate) fn held_conditions(&self) -> Option<Vec<Condition>> {
        (self.condition_overflow == 0).then(|| self.condition_stack.clone())
    }

    /// Whether every one of `conditions` holds wherever effects emitted now
    /// run.
    pub(crate) fn conditions_held(&self, conditions: &[Condition]) -> bool {
        conditions
            .iter()
            .all(|condition| self.condition_is_held(condition))
    }

    pub(super) fn condition_is_held(&self, required: &Condition) -> bool {
        fn contains(current: &Condition, required: &Condition) -> bool {
            current == required
                || matches!(current, Condition::All { conditions }
                if conditions.iter().any(|current| contains(current, required)))
        }
        match required {
            Condition::All { conditions } => conditions
                .iter()
                .all(|required| self.condition_is_held(required)),
            Condition::Widened => false,
            _ => self
                .condition_stack
                .iter()
                .chain(&self.source_read_conditions)
                .any(|current| contains(current, required)),
        }
    }

    /// An effect every arm of an exhaustive choice states alike, under the
    /// same conditions of its own, takes place whichever arm runs: drop the
    /// choice's atom, which `choice` recognizes, from the first arm's copy of
    /// each such effect, keeping what the arm adds inside it. The other arms'
    /// copies keep the atom, so resource states still never chain from one
    /// arm into a sibling arm.
    pub(crate) fn establish_agreed_effects(
        &mut self,
        arms: &[std::ops::Range<usize>],
        choice: impl Fn(&effinterp_proto::ConditionAtom) -> bool,
    ) {
        let Some(first) = arms.first() else {
            return;
        };
        let outside =
            |condition: &&Condition| !matches!(condition, Condition::Atom { atom } if choice(atom));
        let without_choice = |condition: &Option<Condition>| match condition {
            Some(Condition::All { conditions }) => {
                Condition::compose(conditions.iter().filter(outside))
            }
            Some(single) => Condition::compose(std::iter::once(single).filter(outside)),
            None => None,
        };
        // What an arm adds is compared as the source construct that states
        // it: each arm runs as an execution of its own, which numbers the
        // same construct apart.
        fn construct(condition: &Condition) -> Condition {
            match condition {
                Condition::Atom { atom } => {
                    let mut atom = atom.clone();
                    atom.origin.ordinal = 0;
                    atom.origin.call_instance = None;
                    Condition::Atom { atom }
                }
                Condition::All { conditions } => Condition::All {
                    conditions: conditions.iter().map(construct).collect(),
                },
                Condition::Any { conditions } => Condition::Any {
                    conditions: conditions.iter().map(construct).collect(),
                },
                Condition::Widened => Condition::Widened,
            }
        }
        let alike = |a: &Effect, b: &Effect| {
            a.operation == b.operation
                && a.resource == b.resource
                && a.attributes == b.attributes
                && a.modality == b.modality
                && a.realm == b.realm
                && without_choice(&a.condition).as_ref().map(construct)
                    == without_choice(&b.condition).as_ref().map(construct)
        };
        let agreed = first
            .clone()
            .filter(|&index| {
                arms.iter().all(|arm| {
                    arm.clone()
                        .any(|other| alike(&self.effects[index], &self.effects[other]))
                })
            })
            .collect::<Vec<_>>();
        for index in agreed {
            self.effects[index].condition = without_choice(&self.effects[index].condition);
        }
    }
}
