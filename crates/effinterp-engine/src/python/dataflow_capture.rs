//! Python dataflow capture starts at `flow_assign` and `flow_expr`.
//! Plan values use stages. Summary value flow keeps effect slots and parameter
//! origins until the summary is applied.

mod call_flow;
mod call_return_flow;
mod class_namespace;
mod container_values;
mod parameter_defaults;
mod stdout_flow;
mod summary_bindings;
mod summary_value_flow;
mod summary_writes;

use rustpython_parser::ast::{self, Expr, Ranged};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use super::literal_values::{element_key, literal_unpack};
use super::name_bindings::rebound_target_names;
use super::text_flow::text_parts;
use container_values::{LOCAL_CONTAINER, stored_container};

pub(super) use class_namespace::PythonClassOuterBindings;
pub(super) use container_values::{is_local_container, written_container};
pub(super) use parameter_defaults::{PythonParameterDefault, parameter_default_origin};

impl PythonWalker<'_, '_> {
    /// Handle an assignment's value in dataflow-tracking mode: walk it for
    /// effects, then bind (or drop) the target name's producer stage.
    pub(super) fn flow_assign(&mut self, targets: &[Expr], value: &Expr) {
        self.flow_assign_inner(targets, value);
        self.bind_evaluated_call_value(targets, value);
        self.bind_logging_values(targets, value);
        if targets.iter().any(|target| !target.is_name_expr()) {
            self.invalidate_call_binding(value);
        }
    }

    fn flow_assign_inner(&mut self, targets: &[Expr], value: &Expr) {
        self.each_given(|walker| walker.assign_environment(targets, value));
        if self.capture.is_some() {
            // `x = y = v` binds `v` to both names. Unpacking a literal
            // `a, b = p, q` binds each name its element; other unpacking is
            // not projected.
            let before = self
                .capture
                .as_ref()
                .map_or(0, |capture| capture.effects.len());
            self.walk_expr(value);
            for target in targets {
                if let Expr::Name(name) = target {
                    let effects = self.carried_effects(value, before);
                    let origins = self.returned_params(value);
                    // `x = d` makes `x` the container `d` holds: the
                    // caller's where `d` may be one, else a local one, known
                    // by where the two names first met.
                    let aliased = match (value, self.capture.as_mut()) {
                        (Expr::Name(held), Some(capture)) => Some(
                            capture
                                .aliases
                                .entry(held.id.to_string())
                                .or_insert_with(|| {
                                    vec![format!(
                                        "{LOCAL_CONTAINER}{}",
                                        u32::from(held.range.start())
                                    )]
                                })
                                .clone(),
                        ),
                        _ => None,
                    };
                    self.capture_assign(name.id.as_str(), effects, origins);
                    if let (Some(aliased), Some(capture)) = (aliased, self.capture.as_mut()) {
                        let aliases = capture.aliases.entry(name.id.to_string()).or_default();
                        aliases.extend(aliased);
                        aliases.sort_unstable();
                        aliases.dedup();
                    }
                    let elements = self.constant_elements(name.id.as_str(), value);
                    if let Some(capture) = self.capture.as_mut() {
                        match elements {
                            Some(elements) => {
                                let held = capture
                                    .print_vars
                                    .get(name.id.as_str())
                                    .cloned()
                                    .unwrap_or_default();
                                capture
                                    .print_elements
                                    .insert(name.id.to_string(), (held, elements));
                            }
                            None => {
                                capture.print_elements.remove(name.id.as_str());
                            }
                        }
                    }
                    continue;
                }
                // `box[k] = v` adds what `v` carries to what `box` holds.
                if let Some(name) = stored_container(target) {
                    self.capture_accumulate(name, &[value], before);
                    continue;
                }
                let projected = literal_unpack(target, value);
                for name in rebound_target_names(target) {
                    let (effects, origins) = projected
                        .iter()
                        .find(|(bound, _)| *bound == name)
                        .map(|(_, element)| {
                            (
                                self.carried_effects(element, before),
                                self.returned_params(element),
                            )
                        })
                        .unwrap_or_default();
                    self.capture_assign(&name, effects, origins);
                }
            }
            return;
        }
        // `a, b = p, q` binds each name its own element's producer, when
        // every target is a plain name.
        if let [target @ (Expr::Tuple(_) | Expr::List(_))] = targets {
            let width = match target {
                Expr::Tuple(tuple) => tuple.elts.len(),
                Expr::List(list) => list.elts.len(),
                _ => 0,
            };
            let projected = literal_unpack(target, value);
            if !projected.is_empty() && projected.len() == width {
                let stages = projected
                    .iter()
                    .map(|(_, element)| self.flow_expr(element))
                    .collect::<Vec<_>>();
                for ((name, _), stage) in projected.into_iter().zip(stages) {
                    match stage {
                        Some(stage) => self.flow_vars.insert(name, stage),
                        None => self.flow_vars.remove(&name),
                    };
                }
                return;
            }
        }
        for target in targets {
            if let Expr::Name(name) = target {
                self.flow_elements.remove(name.id.as_str());
            }
        }
        let stage = self.flow_expr(value);
        if let [Expr::Name(target)] = targets
            && let Some(elements) = self.constant_elements(target.id.as_str(), value)
        {
            self.flow_elements
                .insert(target.id.to_string(), (stage, elements));
        }
        for target in targets {
            if let Some(name) = stored_container(target) {
                self.flow_accumulate(name, target.range(), stage.into_iter().collect());
            }
        }
        if let [Expr::Name(t)] = targets {
            match stage {
                Some(s) => {
                    self.flow_vars.insert(t.id.as_str().to_string(), s);
                }
                None => {
                    // Reassignment to a non-producer drops the binding.
                    self.flow_vars.remove(t.id.as_str());
                }
            }
        } else {
            for target in targets {
                if let Expr::Name(n) = target {
                    self.flow_vars.remove(n.id.as_str());
                }
            }
        }
    }

    /// Walk an expression for effects while tracking dataflow, returning the
    /// flow stage whose produced value this expression evaluates to, if any.
    /// In capture (summary) mode dataflow is inactive — flow lives on the real
    /// plan only — so it falls back to plain effect emission.
    pub(super) fn flow_expr(&mut self, expr: &Expr) -> Option<usize> {
        if self.capture.is_some() {
            self.walk_expr(expr);
            return None;
        }
        match expr {
            // A bare name evaluates to its tracked producer's value.
            Expr::Name(n) => {
                self.record_namespace_escape(expr);
                self.flow_vars.get(n.id.as_str()).copied()
            }
            Expr::Call(call) => self.flow_call(call),
            // A `.text`/`.content` attribute (a `requests`/`httpx` response
            // body) carries its receiver's value.
            Expr::Attribute(attr) if matches!(attr.attr.as_str(), "text" | "content") => {
                let stage = self.flow_expr(&attr.value);
                self.check_value_use(expr);
                stage
            }
            Expr::Subscript(sub)
                if self.imports.resolve_callee(&sub.value).as_deref() == Some("os.environ") =>
            {
                let before = self.builder.effects_len();
                self.walk_expr(expr);
                let after = self.builder.effects_len();
                self.new_stage(sub.range, before, after)
            }
            Expr::Dict(_) | Expr::List(_) | Expr::Tuple(_) | Expr::Set(_) | Expr::Starred(_) => {
                let mut producers = Vec::new();
                self.collect_flow_producers(expr, &mut producers);
                if producers.len() == 1 {
                    Some(producers[0])
                } else {
                    None
                }
            }
            // Text built from other values carries each of them. A call is
            // read by `flow_call`, which knows whether it has effects.
            // A literal subscript selecting a constant element of the
            // literal container a name still holds carries nothing; any
            // other subscript or slice may be any part of the value.
            Expr::Subscript(subscript) => {
                self.walk_expr(&subscript.slice);
                let mut producers = Vec::new();
                let constant = match (subscript.value.as_ref(), element_key(&subscript.slice)) {
                    (Expr::Name(name), Some(key)) => {
                        self.selects_constant_element(name.id.as_str(), &key)
                    }
                    _ => false,
                };
                if !constant {
                    self.collect_flow_producers(&subscript.value, &mut producers);
                }
                self.check_value_use(expr);
                self.joined_value(subscript.range, &producers)
            }
            Expr::BinOp(_) | Expr::JoinedStr(_) | Expr::FormattedValue(_) => {
                let Some(parts) = text_parts(expr, &|func| self.imports.resolve_callee(func))
                else {
                    self.walk_expr(expr);
                    return None;
                };
                if let Expr::FormattedValue(formatted) = expr
                    && let Some(spec) = formatted.format_spec.as_deref()
                {
                    self.walk_expr(spec);
                }
                let mut producers = Vec::new();
                for part in parts {
                    self.collect_flow_producers(part, &mut producers);
                }
                self.check_value_use(expr);
                self.joined_value(expr.range(), &producers)
            }
            // `a if c else b` is either arm a literal test does not rule
            // out; the other arm is walked for its effects only.
            Expr::IfExp(branch) if self.charge(expr.range()) => {
                self.walk_expr(&branch.test);
                let test = super::control::truthy(&branch.test);
                let mut producers = Vec::new();
                for (arm, body) in [(0, &branch.body), (1, &branch.orelse)] {
                    self.push_expression_condition(
                        expr,
                        effinterp_proto::ConditionKind::Branch,
                        arm,
                    );
                    if test.is_none_or(|test| test == (arm == 0)) {
                        self.collect_flow_producers(body, &mut producers);
                    } else {
                        self.walk_expr(body);
                    }
                    self.builder.pop_condition();
                }
                self.check_value_use(expr);
                self.joined_value(expr.range(), &producers)
            }
            // `a or b` and `a and b` are one of their operands.
            Expr::BoolOp(operands) if self.charge(expr.range()) => {
                let mut producers = Vec::new();
                for (index, operand) in operands.values.iter().enumerate() {
                    if index > 0 {
                        self.push_expression_condition(
                            &operands.values[index - 1],
                            effinterp_proto::ConditionKind::ShortCircuit,
                            u32::from(matches!(operands.op, ast::BoolOp::Or)),
                        );
                    }
                    self.collect_flow_producers(operand, &mut producers);
                }
                for _ in 1..operands.values.len() {
                    self.builder.pop_condition();
                }
                self.check_value_use(expr);
                self.joined_value(expr.range(), &producers)
            }
            // A shape we do not thread dataflow through; emit effects normally.
            _ => {
                self.walk_expr(expr);
                None
            }
        }
    }

    /// The stage a value built from `producers` evaluates to: a join, since
    /// transformed text depends on each without being the same bytes.
    pub(super) fn joined_value(&mut self, range: TextRange, producers: &[usize]) -> Option<usize> {
        if producers.is_empty() {
            return None;
        }
        let node = self.span_node(range);
        let stage = self.stage_writer.join_values(node, producers);
        self.join_environment_stages(stage, producers);
        Some(stage)
    }

    /// Buffer a flow stage for the effects in `[before, after)`, binding each
    /// effect to the stage's `Value` port. None when the expression produced none.
    pub(super) fn new_stage(
        &mut self,
        range: TextRange,
        before: usize,
        after: usize,
    ) -> Option<usize> {
        if after <= before {
            return None;
        }
        let node = self.span_node(range);
        let id = self.stage_writer.new_stage(node, before, after)?;
        self.note_environment_stage(id, before, after);
        Some(id)
    }
}
