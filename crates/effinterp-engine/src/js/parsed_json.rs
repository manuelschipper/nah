//! Parsed JSON in JavaScript value flow: `JSON.parse(text)` returns data
//! made of `text`'s bytes, and every property reached in it
//! (`JSON.parse(text).steps[0].run`, `config.cmd` for a `config` bound to a
//! parse) still carries them. A binding that holds a parse has the
//! [`FlowShape::ParsedJson`] shape, so its properties resolve to its stage
//! until one of them is assigned. Parsed data has no type the program
//! proves, so its `length` is whatever the text says (a downloaded
//! `{"length": "..."}`), not a count, and carries the text like any field.

use oxc_ast::ast::{Argument, BindingPattern, CallExpression, Expression};
use oxc_span::{GetSpan, Span};

use super::binding_paths::expression_flow_key;
use super::expression_values::unparen;
use super::flow_tracking::FlowShape;
use super::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// The text a call of the runtime's own `JSON.parse` parses. A reviver is
    /// the program's own function and is not followed.
    pub(super) fn json_parse_input<'b>(
        &self,
        call: &'b CallExpression<'a>,
    ) -> Option<&'b Expression<'a>> {
        let Expression::StaticMemberExpression(member) = unparen(&call.callee) else {
            return None;
        };
        let json = unparen(&member.object);
        (member.property.name == "parse"
            && matches!(json, Expression::Identifier(id) if id.name == "JSON")
            && self.bindings.is_runtime_text(json))
        .then(|| call.arguments.first().and_then(Argument::as_expression))
        .flatten()
    }

    /// Whether `expr` is parsed JSON data or a property reached in it,
    /// pushing the stages its text came from into `out`.
    pub(super) fn parsed_json_producers(
        &self,
        expr: &Expression<'a>,
        out: &mut Vec<usize>,
    ) -> bool {
        let expr = unparen(expr);
        if let Some(key) = expression_flow_key(expr) {
            return self.parsed_json_key(&key, out);
        }
        match expr {
            Expression::CallExpression(call) => {
                let Some(text) = self.json_parse_input(call) else {
                    return false;
                };
                self.collect_producers(text, out);
                true
            }
            Expression::AwaitExpression(awaited) => {
                self.parsed_json_producers(&awaited.argument, out)
            }
            Expression::StaticMemberExpression(member) => {
                self.parsed_json_producers(&member.object, out)
            }
            // `config[name]`: whichever property it reads is parsed data.
            Expression::ComputedMemberExpression(member) => {
                self.parsed_json_producers(&member.object, out)
            }
            _ => false,
        }
    }

    /// Whether the flow slot `key`, or the nearest tracked binding it is a
    /// property of, holds parsed JSON. A property the program assigned is a
    /// slot of its own and holds what was assigned.
    fn parsed_json_key(&self, key: &str, out: &mut Vec<usize>) -> bool {
        let mut key = key;
        loop {
            if self.flow_slots.contains(key) {
                if self.flow_shapes.get(key) != Some(&FlowShape::ParsedJson) {
                    return false;
                }
                if let Some(&stage) = self.flow_vars.get(key)
                    && !out.contains(&stage)
                {
                    out.push(stage);
                }
                return true;
            }
            let Some((parent, _)) = key.rsplit_once('.') else {
                return false;
            };
            key = parent;
        }
    }

    /// The stage parsed JSON data at `span` carries: its text's one producer,
    /// or a join of several. `None` when it is not parsed data or its text
    /// came from no producer.
    pub(super) fn parsed_json_stage(&mut self, expr: &Expression<'a>, span: Span) -> Option<usize> {
        let mut producers = Vec::new();
        if !self.parsed_json_producers(expr, &mut producers) {
            return None;
        }
        self.parsed_json_join(&producers, span)
    }

    fn parsed_json_join(&mut self, producers: &[usize], span: Span) -> Option<usize> {
        match producers {
            [] => None,
            [stage] => Some(*stage),
            _ => {
                let node = self.span_node(span);
                let stage = self.stage_writer.join_values(node, producers);
                self.join_environment_stages(stage, producers);
                Some(stage)
            }
        }
    }

    /// Mark the binding `name`, just bound to `init`, as holding parsed JSON
    /// when `init` is parsed data, so its properties resolve to its stage.
    pub(super) fn note_parsed_json_binding(&mut self, name: &str, init: &Expression<'a>) {
        if self.flow_slots_saturated || !self.flow_slots.contains(name) {
            return;
        }
        if self.parsed_json_producers(init, &mut Vec::new()) {
            self.flow_shapes
                .insert(name.to_string(), FlowShape::ParsedJson);
        }
    }

    /// Bind a destructuring `pattern` whose value is parsed JSON with no
    /// flow slot of its own (`const { cmd } = JSON.parse(text)`): each name
    /// a property selects holds parsed data from the same text. False,
    /// binding nothing, when
    /// `init` is not such a value; a bound value's properties are selected
    /// through its slots instead (see [`Self::bind_parsed_json_property`]).
    pub(super) fn bind_parsed_json_pattern(
        &mut self,
        pattern: &BindingPattern<'a>,
        init: &Expression<'a>,
    ) -> bool {
        if expression_flow_key(init).is_some() {
            return false;
        }
        let mut producers = Vec::new();
        if !self.parsed_json_producers(init, &mut producers) {
            return false;
        }
        let stage = self.parsed_json_join(&producers, init.span());
        self.bind_parsed_json_selection(pattern, stage);
        true
    }

    fn bind_parsed_json_selection(&mut self, pattern: &BindingPattern<'a>, stage: Option<usize>) {
        match pattern {
            BindingPattern::BindingIdentifier(id) => {
                self.bind_parsed_json_name(id.name.as_str(), stage);
            }
            BindingPattern::AssignmentPattern(assignment) => {
                self.bind_parsed_json_selection(&assignment.left, stage);
            }
            BindingPattern::ObjectPattern(object) => {
                for property in &object.properties {
                    self.bind_parsed_json_selection(&property.value, stage);
                }
                if let Some(rest) = &object.rest {
                    self.bind_parsed_json_selection(&rest.argument, stage);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for element in array.elements.iter().flatten() {
                    self.bind_parsed_json_selection(element, stage);
                }
                if let Some(rest) = &array.rest {
                    self.bind_parsed_json_selection(&rest.argument, stage);
                }
            }
        }
    }

    /// Bind the destructured `name` to the property `source` when that
    /// property is reached in parsed JSON. False, binding nothing, otherwise.
    pub(super) fn bind_parsed_json_property(
        &mut self,
        name: &str,
        source: &str,
        span: Span,
    ) -> bool {
        let mut producers = Vec::new();
        if !self.parsed_json_key(source, &mut producers) {
            return false;
        }
        let stage = self.parsed_json_join(&producers, span);
        self.bind_parsed_json_name(name, stage);
        true
    }

    fn bind_parsed_json_name(&mut self, name: &str, stage: Option<usize>) {
        self.kill_flow_name(name);
        if self.flow_slots_saturated || !self.insert_flow_slot(name.to_string()) {
            return;
        }
        if let Some(stage) = stage {
            self.flow_vars.insert(name.to_string(), stage);
        }
        self.flow_shapes
            .insert(name.to_string(), FlowShape::ParsedJson);
    }
}
