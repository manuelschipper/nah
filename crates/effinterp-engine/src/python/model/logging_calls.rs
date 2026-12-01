//! File destinations established by Python's logging configuration.

use effinterp_proto::{AttrValue, ResourceExpr};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use rustpython_parser::ast::{self, Constant, Expr, Ranged, Stmt, UnaryOp};
use rustpython_parser::text_size::TextRange;

use crate::models::common::attrs;

use super::super::{
    PythonWalker, call_arguments::repeats_positional_argument,
    call_resolution::python_call_argument,
};
use super::python_call_signature_matches;
use crate::python::{ast_expressions::child_exprs, name_bindings::rebound_target_names};

mod operand_dispatch;
mod state;

use state::{Event, Handler, LoggerId, RootHandlers};

const BASIC_CONFIG_KEYWORDS: &[&str] = &[
    "filename", "filemode", "format", "datefmt", "style", "level", "stream", "handlers", "force",
    "encoding", "errors",
];

impl PythonWalker<'_, '_> {
    pub(super) fn known_logging_threshold_change(&self, call: &ast::ExprCall) -> bool {
        matches!(
            self.logging_value(&call.func),
            Some(Value::BoundMethod(receiver, method)) if method == "setLevel"
                && matches!(*receiver, Value::Handler(_) | Value::Logger(_))
        ) && python_call_signature_matches(call, 0, 1, &["level"])
            && !repeats_positional_argument(call, &["level"])
            && python_call_argument(call, 0, "level")
                .is_some_and(|expr| self.logging_level(expr).is_some())
    }

    pub(super) fn logging_level_call(&self, name: &str, call: &ast::ExprCall) -> bool {
        match name {
            "logging.getLevelNamesMapping" => python_call_signature_matches(call, 0, 0, &[]),
            "logging.getLevelName" => {
                python_call_signature_matches(call, 0, 1, &["level"])
                    && !repeats_positional_argument(call, &["level"])
                    && python_call_argument(call, 0, "level")
                        .is_some_and(|expr| self.logging_level(expr).is_some())
            }
            "logging.addLevelName" => {
                let params = &["level", "levelName"];
                python_call_signature_matches(call, 0, 2, params)
                    && !repeats_positional_argument(call, params)
                    && matches!(
                        python_call_argument(call, 0, "level")
                            .and_then(|expr| self.logging_level(expr)),
                        Some(Level::Number(_) | Level::Lookup(_) | Level::MappingItem(..))
                    )
                    && matches!(
                        python_call_argument(call, 1, "levelName")
                            .and_then(|expr| self.logging_level(expr)),
                        Some(Level::Name(_) | Level::Lookup(_))
                    )
            }
            _ => false,
        }
    }

    pub(super) fn model_logging_call(&mut self, name: &str, call: &ast::ExprCall) -> bool {
        let file_handler = name == "logging.FileHandler";
        let (max_args, keywords, mode_index, mode_key) = if file_handler {
            (5, FILE_HANDLER_KEYWORDS, 1, "mode")
        } else {
            (0, BASIC_CONFIG_KEYWORDS, 0, "filemode")
        };
        let arg = |index, key| python_call_argument(call, index, key);
        if !python_call_signature_matches(call, 0, max_args, keywords)
            || (file_handler && repeats_positional_argument(call, FILE_HANDLER_KEYWORDS))
        {
            return false;
        }
        if !file_handler && (arg(0, "handlers").is_some() || arg(0, "stream").is_some()) {
            return arg(0, "filename").is_none()
                && arg(0, "stream").is_none()
                && matches!(
                    arg(0, "handlers").and_then(|expr| self.logging_value(expr)),
                    Some(Value::Sequence(LoggingSequence { items, exact: true, .. }))
                        if items.iter().all(|item| matches!(item, Some(Value::Handler(_))))
                )
                && call.keywords.iter().all(|keyword| {
                    keyword.arg.as_deref() == Some("handlers")
                        || matches!(keyword.value, Expr::Constant(_))
                        || self.logging_level(&keyword.value).is_some()
                });
        }
        let Some(path) = arg(0, "filename") else {
            return false;
        };
        let mode = arg(mode_index, mode_key)
            .map_or_else(|| Some("a".into()), |expr| self.known_string(expr));
        let access = mode
            .as_deref()
            .and_then(|mode| mode.chars().find(|ch| matches!(ch, 'a' | 'w' | 'x' | 'r')));
        if access == Some('r') && mode.as_ref().is_some_and(|mode| !mode.contains('+')) {
            return false;
        }
        let resource = self.resolve_fs(path);
        let mut attributes = attrs(&[
            ("append", access == Some('a')),
            ("truncate", access == Some('w')),
        ]);
        attributes.insert("logging_api".into(), AttrValue::String(name.into()));
        if let Some(mode) = mode {
            attributes.insert("logging_mode".into(), AttrValue::String(mode));
        }
        let write = LoggingFileWrite {
            resource,
            attributes,
        };
        if !file_handler && self.capture.is_none() {
            // The callee opens the file after its original operands have run.
            self.logging.config_writes.insert(call.range, write);
        } else if let Some(slot) = self.emit_logging_write(call.range, write) {
            self.logging.writes.insert(call.range, slot);
        }
        true
    }

    fn emit_logging_write(&mut self, range: TextRange, write: LoggingFileWrite) -> Option<u32> {
        let node = self.span_node(range);
        self.emit_request(
            "filesystem.write",
            write.resource,
            write.attributes,
            node,
            None,
        )
    }

    pub(in crate::python) fn note_unmodeled_logging_call(&mut self, range: TextRange) {
        self.logging.unmodeled_calls.insert(range);
    }

    pub(in crate::python) fn note_untracked_logging_value(&mut self) {
        // A stored callable can run during an operand protocol without being
        // one of the class's named methods.
        self.logging.untracked_values = true;
        if let Some(capture) = &mut self.capture {
            capture.call_binding_access.untracked_values = true;
        }
    }
}

const FILE_HANDLER_KEYWORDS: &[&str] = &["filename", "mode", "encoding", "delay", "errors"];

#[derive(Clone, PartialEq, Eq)]
enum Value {
    Level(Level),
    Bool(bool),
    Logger(LoggerId),
    Handler(Handler),
    PossibleHandlers(Vec<Handler>),
    BoundMethod(Box<Value>, String),
    UnknownObject,
    Sequence(LoggingSequence),
    LevelNames(usize),
    DispatchData,
    Class { name: String, dataclass: bool },
}

#[derive(Clone, PartialEq, Eq)]
struct LoggingSequence {
    items: Vec<Option<Value>>,
    exact: bool,
    mutable: Option<TextRange>,
}

#[derive(Clone, PartialEq, Eq)]
enum Level {
    Number(i64),
    Name(String),
    Lookup(usize),
    MappingItem(usize, String),
}

const CAPTURED_LOGGING_ARGUMENT: &str = "\0logging:";

fn captured_logging_argument(name: &str) -> Option<Value> {
    let (kind, value) = name
        .strip_prefix(CAPTURED_LOGGING_ARGUMENT)?
        .split_once(':')?;
    match kind {
        "lookup" => Some(Value::Level(Level::Lookup(value.parse().ok()?))),
        "mapping" => {
            let (id, key) = value.split_once(':')?;
            Some(Value::Level(Level::MappingItem(
                id.parse().ok()?,
                key.into(),
            )))
        }
        "handler" => Some(Value::Handler(value.parse().ok()?)),
        "handlers" => Some(Value::Sequence(LoggingSequence {
            items: value
                .split_terminator(',')
                .map(|id| Some(Some(Value::Handler(id.parse().ok()?))))
                .collect::<Option<_>>()?,
            exact: true,
            mutable: None,
        })),
        _ => None,
    }
}

const STANDARD_LEVELS: [(i64, &str); 6] = [
    (0, "NOTSET"),
    (10, "DEBUG"),
    (20, "INFO"),
    (30, "WARNING"),
    (40, "ERROR"),
    (50, "CRITICAL"),
];

fn named_level(name: &str) -> Option<i64> {
    let name = match name {
        "WARN" => "WARNING",
        "FATAL" => "CRITICAL",
        _ => name,
    };
    STANDARD_LEVELS
        .iter()
        .find(|(_, label)| *label == name)
        .map(|(level, _)| *level)
}

fn level_label(level: i64) -> String {
    STANDARD_LEVELS
        .iter()
        .find(|(number, _)| *number == level)
        .map_or_else(|| level.to_string(), |(_, label)| (*label).into())
}

struct LoggingFileWrite {
    resource: ResourceExpr,
    attributes: BTreeMap<String, AttrValue>,
}

#[derive(Default)]
pub(in crate::python) struct LoggingTrace {
    names: LoggingNames,
    results: HashMap<TextRange, Value>,
    writes: HashMap<TextRange, u32>,
    config_writes: HashMap<TextRange, LoggingFileWrite>,
    unmodeled_calls: HashSet<TextRange>,
    source_calls: HashMap<TextRange, bool>,
    operand_dispatch_results: HashSet<TextRange>,
    uses_operand_dispatch: bool,
    untracked_values: bool,
    // Code the model cannot see has run, so an unknown object may carry it.
    unseen_code: bool,
    escapes: Option<Rc<operand_dispatch::LoggingEscapes>>,
    bound_names: Option<Rc<HashSet<String>>>,
    replay: Option<state::Replay>,
    branch_depth: usize,
    pending: HashMap<TextRange, Vec<Event>>,
    events: Vec<Event>,
    next_object: Handler,
    returns: HashMap<TextRange, Handler>,
    free_receivers: BTreeSet<String>,
    has_activity: bool,
    pub(in crate::python) condition_depth: usize,
    pub(in crate::python) unreachable: bool,
}

#[derive(Clone, Default)]
pub(in crate::python) struct LoggingNames(HashMap<String, Value>);

impl LoggingNames {
    pub(in crate::python) fn intersect(&mut self, other: &Self) {
        self.0.retain(|name, value| {
            if other.0.get(name) == Some(value) {
                true
            } else if let Some(joined) = join_values(Some(value), other.0.get(name)) {
                *value = joined;
                true
            } else {
                false
            }
        });
        for (name, value) in &other.0 {
            if let Some(joined) = join_values(None, Some(value)) {
                self.0.entry(name.clone()).or_insert(joined);
            }
        }
    }
}

pub(in crate::python) struct LoggingFunction {
    events: Vec<Event>,
    objects: usize,
    returned: Option<Handler>,
    untracked_return: bool,
    free_receivers: BTreeSet<String>,
    changes_configuration: bool,
    uses_operand_dispatch: bool,
    unseen_code: bool,
}

pub(in crate::python) struct LoggingBranches(Vec<Vec<Event>>);

impl LoggingTrace {
    fn alloc_object(&mut self) -> usize {
        let object = self.next_object;
        self.next_object += 1;
        object
    }

    pub(in crate::python) fn forget(&mut self, name: &str) {
        self.names.0.remove(name);
    }

    pub(in crate::python) fn names(&self) -> LoggingNames {
        self.names.clone()
    }

    pub(in crate::python) fn restore_names(&mut self, names: LoggingNames) {
        self.names = names;
    }

    pub(in crate::python) fn begin_branches(&mut self) -> LoggingBranches {
        self.branch_depth += 1;
        LoggingBranches(vec![std::mem::take(&mut self.events)])
    }

    pub(in crate::python) fn next_branch(&mut self, branches: &mut LoggingBranches) {
        branches.0.push(std::mem::take(&mut self.events));
    }

    pub(in crate::python) fn end_branches(
        &mut self,
        branches: LoggingBranches,
        repeats: bool,
        single_iteration: bool,
    ) {
        self.branch_depth -= 1;
        let mut arms = branches.0.into_iter();
        self.events = arms.next().unwrap_or_default();
        if single_iteration {
            self.events.extend(arms.next().unwrap_or_default());
            return;
        }
        let mut arms: Vec<_> = arms.collect();
        if repeats
            && let Some(body) = arms.first_mut()
            && body.iter().any(Event::changes_configuration)
        {
            // A later pass can start with configuration left by any earlier pass.
            body.insert(0, Event::Invalidate);
        }
        if arms.iter().any(|arm| !arm.is_empty()) {
            self.events.push(Event::Choice(arms));
        }
    }

    pub(in crate::python) fn end_finally(&mut self, mut parts: LoggingBranches) {
        self.branch_depth -= 1;
        let cleanup = std::mem::take(&mut self.events);
        let body = parts.0.pop().unwrap_or_default();
        self.events = parts.0.pop().unwrap_or_default();
        if cleanup.is_empty() {
            self.events.extend(body);
        } else {
            self.events.push(Event::Finally { body, cleanup });
        }
    }

    pub(in crate::python) fn function(
        &mut self,
        body: &[Stmt],
        live_returns: &HashMap<TextRange, Vec<super::super::returns::ReturnPathGuard>>,
        complete: bool,
    ) -> Option<Rc<LoggingFunction>> {
        if !complete {
            self.events.push(Event::Incomplete);
        }
        if complete
            && !self.has_activity
            && self.free_receivers.is_empty()
            && !self.uses_operand_dispatch
        {
            return None;
        }
        // A final return excludes an implicit None on fallthrough. Require
        // every reachable return to identify the same constructed object.
        let returned = body
            .last()
            .and_then(|last| self.returns.get(&last.range()))
            .copied()
            .filter(|handler| {
                live_returns
                    .keys()
                    .all(|range| self.returns.get(range) == Some(handler))
            });
        Some(Rc::new(LoggingFunction {
            changes_configuration: self.events.iter().any(Event::changes_configuration),
            uses_operand_dispatch: self.uses_operand_dispatch,
            unseen_code: self.unseen_code,
            events: std::mem::take(&mut self.events),
            objects: self.next_object,
            returned,
            untracked_return: returned.is_none() && !self.returns.is_empty(),
            free_receivers: std::mem::take(&mut self.free_receivers),
        }))
    }
}

impl PythonWalker<'_, '_> {
    fn logging_constant(&self, expr: &Expr) -> Option<Level> {
        if let Expr::Constant(value) = expr {
            return match &value.value {
                Constant::Int(level) => level.to_string().parse().ok().map(Level::Number),
                Constant::Str(name) if name.len() <= 80 => Some(Level::Name(name.clone())),
                _ => None,
            };
        }
        if let Expr::UnaryOp(unary) = expr
            && let Expr::Constant(value) = unary.operand.as_ref()
            && let Constant::Int(level) = &value.value
        {
            let sign = match unary.op {
                UnaryOp::USub => "-",
                UnaryOp::UAdd => "",
                _ => return None,
            };
            return format!("{sign}{level}").parse().ok().map(Level::Number);
        }
        let name = self.imports.resolve_callee(expr)?;
        named_level(name.strip_prefix("logging.")?).map(Level::Number)
    }

    fn logging_value(&self, expr: &Expr) -> Option<Value> {
        if let Expr::Name(name) = expr
            && name.id.as_str().starts_with(CAPTURED_LOGGING_ARGUMENT)
        {
            return captured_logging_argument(name.id.as_str());
        }
        if let Some(value) = self.logging.results.get(&expr.range()) {
            return Some(value.clone());
        }
        match expr {
            Expr::Name(name) if self.logging.names.0.contains_key(name.id.as_str()) => {
                self.logging.names.0.get(name.id.as_str()).cloned()
            }
            Expr::Call(call) if self.logging.operand_dispatch_results.contains(&call.range) => {
                Some(Value::DispatchData)
            }
            Expr::Call(_) | Expr::NamedExpr(_) => None,
            Expr::Constant(ast::ExprConstant {
                value: Constant::Bool(value),
                ..
            }) => Some(Value::Bool(*value)),
            Expr::Tuple(_) | Expr::List(_) => {
                let elements = super::super::literal_values::sequence_expr_elements(expr)?;
                let mut sequence = LoggingSequence {
                    items: Vec::new(),
                    exact: true,
                    mutable: matches!(expr, Expr::List(_)).then_some(expr.range()),
                };
                for element in elements {
                    if let Expr::Starred(star) = element {
                        match self.logging_value(&star.value) {
                            Some(Value::Sequence(part)) => {
                                sequence.items.extend(part.items);
                                sequence.exact &= part.exact;
                            }
                            _ => sequence.exact = false,
                        }
                    } else {
                        sequence.items.push(self.logging_value(element));
                    }
                }
                Some(Value::Sequence(sequence))
            }
            Expr::Name(_) | Expr::Attribute(_)
                if self.imports.resolve_callee(expr).as_deref() == Some("logging.root") =>
            {
                Some(Value::Logger(LoggerId::root()))
            }
            Expr::Attribute(attr) if is_logging_method(attr.attr.as_str()) => {
                let receiver = self.logging_value(&attr.value)?;
                is_logging_object(&receiver)
                    .then(|| Value::BoundMethod(Box::new(receiver), attr.attr.to_string()))
            }
            Expr::Subscript(sub) => {
                let container = self.logging_value(&sub.value)?;
                if let Value::LevelNames(id) = container {
                    let key = self.logging_text(&sub.slice)?;
                    return Some(Value::Level(Level::MappingItem(id, key)));
                }
                let Value::Sequence(LoggingSequence {
                    items, exact: true, ..
                }) = container
                else {
                    return None;
                };
                let index = super::super::literal_values::int_literal(&sub.slice)?;
                items.get(usize::from(index)).cloned().flatten()
            }
            Expr::BoolOp(expr) => expr.values.iter().fold(None, |prior, item| {
                join_values(prior.as_ref(), self.logging_value(item).as_ref())
            }),
            Expr::IfExp(expr) => join_values(
                self.logging_value(&expr.body).as_ref(),
                self.logging_value(&expr.orelse).as_ref(),
            ),
            _ => self.logging_constant(expr).map(Value::Level).or_else(|| {
                let name = self.imports.resolve_callee(expr)?;
                (name == "logging" || name.starts_with("logging.")).then_some(Value::UnknownObject)
            }),
        }
    }

    pub(in crate::python) fn check_logging_use(&mut self, expr: &Expr) {
        if let Expr::Call(call) = expr {
            self.finish_logging_call(call);
            return;
        }
        let before = self.logging.events.len();
        self.logging.results.remove(&expr.range());
        if let Expr::BinOp(_)
        | Expr::UnaryOp(_)
        | Expr::Compare(_)
        | Expr::Subscript(_)
        | Expr::FormattedValue(_) = expr
        {
            let mut operands = child_exprs(expr);
            if let Expr::Subscript(subscript) = expr {
                operands.push(&subscript.slice);
            }
            self.logging_protocol_use(&operands);
        }
        if matches!(expr, Expr::Dict(_)) && self.call_binding_value(expr, true).is_some() {
            return;
        }
        if let Expr::BinOp(sum) = expr
            && sum.op == ast::Operator::Add
        {
            let left = self.logging_value(&sum.left);
            let right = self.logging_value(&sum.right);
            let result = match (left, right) {
                (
                    Some(Value::Level(Level::Number(left))),
                    Some(Value::Level(Level::Number(right))),
                ) => left
                    .checked_add(right)
                    .map(|level| Value::Level(Level::Number(level))),
                (Some(Value::Sequence(mut left)), Some(Value::Sequence(right)))
                    if left.mutable.is_some() == right.mutable.is_some()
                        && left.items.len() + right.items.len()
                            <= self.nest.limits.value_limits().max_cardinality =>
                {
                    left.items.extend(right.items);
                    left.exact &= right.exact;
                    left.mutable = left.mutable.map(|_| expr.range());
                    Some(Value::Sequence(left))
                }
                _ => None,
            };
            if let Some(result) = result {
                self.logging.results.insert(expr.range(), result);
                return;
            }
        }
        if matches!(
            expr,
            Expr::List(_) | Expr::Tuple(_) | Expr::BoolOp(_) | Expr::IfExp(_)
        ) {
            for operand in child_exprs(expr) {
                if matches!(operand, Expr::Name(_) | Expr::Call(_) | Expr::NamedExpr(_))
                    && let Some(value @ Value::LevelNames(_)) = self.logging_value(operand)
                {
                    self.escape_logging_value(Some(value));
                }
            }
        }
        match expr {
            Expr::Attribute(attr)
                if matches!(self.logging_value(expr), None | Some(Value::UnknownObject))
                    && !matches!(
                        self.imports.resolve_callee(&attr.value).as_deref(),
                        Some("logging" | "logging.config")
                    ) =>
            {
                self.opaque_logging_operand(&attr.value);
            }
            Expr::Subscript(subscript) => {
                if self.logging_value(expr).is_none() {
                    self.opaque_logging_operand(&subscript.value);
                }
                self.opaque_logging_operand(&subscript.slice);
            }
            Expr::Attribute(_)
            | Expr::List(_)
            | Expr::Tuple(_)
            | Expr::Starred(_)
            | Expr::BoolOp(_)
            | Expr::IfExp(_) => {}
            _ => {
                for operand in child_exprs(expr) {
                    self.opaque_logging_operand(operand);
                }
            }
        }
        self.remember_opaque_result(expr.range(), before);
    }

    fn remember_opaque_result(&mut self, range: TextRange, before: usize) {
        if self.logging.events.len() > before {
            let results = &mut self.logging.results;
            results.entry(range).or_insert(Value::UnknownObject);
        }
    }

    pub(in crate::python) fn opaque_logging_operand(&mut self, expr: &Expr) {
        if matches!(
            self.imports.resolve_callee(expr).as_deref(),
            Some(
                "logging"
                    | "logging.addLevelName"
                    | "logging._nameToLevel"
                    | "logging._levelToName"
            )
        ) {
            self.logging_event(Event::RegisterLevel(None));
        }
        match self.logging_value(expr) {
            Some(value) => self.escape_logging_value(Some(value)),
            None => match expr {
                Expr::Name(name) => self.note_free_logging_receiver(name.id.as_str()),
                Expr::Starred(star) => self.opaque_logging_operand(&star.value),
                _ => {}
            },
        }
    }

    fn invalidate_logging(&mut self) {
        if !self.logging.unreachable {
            self.logging
                .names
                .0
                .retain(|_, value| !matches!(value, Value::Sequence(_)));
            self.logging_event(Event::Invalidate);
        }
    }

    /// The literal scalar already known for an expression, before level-name
    /// lookup or threshold interpretation.
    pub(in crate::python) fn known_scalar(&self, expr: &Expr) -> Option<Constant> {
        match self.logging_value(expr)? {
            Value::Level(Level::Number(number)) => Some(Constant::Int(number.into())),
            Value::Level(Level::Name(name)) => Some(Constant::Str(name)),
            Value::Bool(value) => Some(Constant::Bool(value)),
            _ => None,
        }
    }

    pub(in crate::python) fn snapshot_logging_argument(&self, expr: &Expr) -> Option<Expr> {
        let key = match self.logging_value(expr)? {
            Value::Level(Level::Lookup(id)) => format!("lookup:{id}"),
            Value::Level(Level::MappingItem(id, key)) => format!("mapping:{id}:{key}"),
            Value::Handler(id) => format!("handler:{id}"),
            Value::Sequence(LoggingSequence {
                items,
                exact: true,
                mutable: None,
            }) if items.len() <= self.nest.limits.value_limits().max_cardinality => {
                let ids = items
                    .iter()
                    .map(|item| match item {
                        Some(Value::Handler(id)) => Some(id.to_string()),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                format!("handlers:{}", ids.join(","))
            }
            _ => return None,
        };
        Some(Expr::Name(ast::ExprName {
            range: expr.range(),
            id: ast::Identifier::new(format!("{CAPTURED_LOGGING_ARGUMENT}{key}")),
            ctx: ast::ExprContext::Load,
        }))
    }

    pub(in crate::python) fn invalidate_captured_logging_objects<'a>(
        &mut self,
        mut arguments: impl Iterator<Item = &'a Expr>,
    ) {
        if arguments.any(|argument| {
            matches!(argument, Expr::Name(name) if
                captured_logging_argument(name.id.as_str()).is_some_and(|value| is_logging_object(&value)))
        }) {
            self.invalidate_logging();
        }
    }

    fn logging_text(&self, expr: &Expr) -> Option<String> {
        if let Expr::Constant(value) = expr
            && let Constant::Str(text) = &value.value
        {
            return Some(text.clone());
        }
        match self.logging_value(expr)? {
            Value::Level(Level::Name(text)) => Some(text),
            _ => None,
        }
    }

    fn logging_level(&self, expr: &Expr) -> Option<Level> {
        match self.logging_value(expr)? {
            Value::Level(level) => Some(level),
            _ => None,
        }
    }

    fn logging_truth(&self, expr: &Expr) -> Option<bool> {
        match self.logging_value(expr) {
            Some(Value::Bool(value)) => Some(value),
            Some(Value::Level(Level::Number(number))) => Some(number != 0),
            Some(Value::Level(Level::Name(name))) => Some(!name.is_empty()),
            _ => super::super::control::truthy(expr),
        }
    }

    pub(in crate::python) fn bind_logging_values(&mut self, targets: &[Expr], expr: &Expr) {
        if self.logging.unreachable {
            return;
        }
        let value = self.logging_value(expr);
        let truth = self.logging_truth(expr);
        let optional = self.builder.condition_depth() > self.logging.condition_depth;
        for target in targets {
            if value.is_none() && !matches!(target, Expr::Name(_) | Expr::Tuple(_) | Expr::List(_))
            {
                self.opaque_logging_operand(expr);
            }
            self.bind_logging_target(target, value.clone(), truth, optional);
        }
    }

    fn bind_logging_target(
        &mut self,
        target: &Expr,
        value: Option<Value>,
        truth: Option<bool>,
        optional: bool,
    ) {
        match target {
            Expr::Name(name) => {
                let name = name.id.as_str();
                let value = if optional && self.logging.names.0.get(name) != value.as_ref() {
                    join_values(self.logging.names.0.get(name), value.as_ref())
                } else {
                    value
                };
                self.logging.forget(name);
                if let Some(value) = value {
                    self.logging.names.0.insert(name.into(), value);
                }
            }
            Expr::Tuple(_) | Expr::List(_) => {
                let targets = super::super::literal_values::sequence_expr_elements(target).unwrap();
                if let Some(Value::Sequence(LoggingSequence {
                    items: values,
                    exact: true,
                    ..
                })) = &value
                    && targets.len() == values.len()
                    && !targets.iter().any(Expr::is_starred_expr)
                {
                    for (target, value) in targets.iter().zip(values.iter().cloned()) {
                        self.bind_logging_target(target, value, None, optional);
                    }
                } else {
                    for name in rebound_target_names(target) {
                        self.logging.forget(&name);
                    }
                    self.escape_logging_value(value);
                }
            }
            _ => {
                self.escape_logging_value(value);
                self.track_logging_store(target, truth);
            }
        }
    }

    pub(in crate::python) fn bind_logging_named_expression(&mut self, named: &ast::ExprNamedExpr) {
        self.logging.results.remove(&named.range);
        if let Some(value) = self.logging_value(&named.value) {
            self.logging.results.insert(named.range, value);
        }
        self.bind_logging_values(std::slice::from_ref(named.target.as_ref()), &named.value);
    }

    pub(in crate::python) fn bind_logging_class(
        &mut self,
        class: &ast::StmtClassDef,
        dataclass: bool,
    ) {
        if !self.logging.unreachable
            && class.bases.is_empty()
            && class.keywords.is_empty()
            && (class.decorator_list.is_empty() || dataclass)
        {
            let name = class.name.to_string();
            self.logging
                .names
                .0
                .insert(name.clone(), Value::Class { name, dataclass });
        }
    }

    pub(in crate::python) fn augment_logging_target(&mut self, assign: &ast::StmtAugAssign) {
        if assign.op == ast::Operator::Add
            && self.builder.condition_depth() == self.logging.condition_depth
            && let Some(Value::Sequence(target)) = self.logging_value(&assign.target)
            && let Some(origin) = target.mutable
            && let Some(Value::Sequence(added)) = self.logging_value(&assign.value)
        {
            for value in self.logging.names.0.values_mut() {
                if let Value::Sequence(sequence) = value
                    && sequence.mutable == Some(origin)
                {
                    sequence.items.extend(added.items.iter().cloned());
                    sequence.exact &= added.exact;
                }
            }
        } else {
            self.logging_protocol_use(&[&assign.target, &assign.value]);
            self.opaque_logging_operand(&assign.value);
            self.opaque_logging_operand(&assign.target);
            self.track_logging_store(&assign.target, None);
            if let Expr::Name(name) = assign.target.as_ref() {
                self.logging.forget(name.id.as_str());
            }
        }
    }

    pub(in crate::python) fn logging_iterations(&self, iterable: &Expr) -> LoggingIterations {
        match self.logging_value(iterable) {
            Some(Value::Sequence(LoggingSequence {
                items, exact: true, ..
            })) => LoggingIterations(items),
            _ => LoggingIterations(Vec::new()),
        }
    }

    pub(in crate::python) fn bind_logging_iteration(
        &mut self,
        target: &Expr,
        elements: &LoggingIterations,
        index: usize,
    ) {
        self.bind_logging_target(
            target,
            elements.0.get(index).cloned().flatten(),
            None,
            false,
        );
    }

    pub(in crate::python) fn track_logging_store(&mut self, target: &Expr, truth: Option<bool>) {
        if let Some(items) = super::super::literal_values::sequence_expr_elements(target) {
            for item in items {
                self.track_logging_store(item, None);
            }
            return;
        }
        match target {
            Expr::Attribute(attr) => {
                if attr.attr.as_str() == "propagate"
                    && let (Some(Value::Logger(id)), Some(truth)) =
                        (self.logging_value(&attr.value), truth)
                {
                    self.logging_event(Event::Propagate(id, truth));
                } else {
                    self.opaque_logging_operand(&attr.value);
                }
            }
            Expr::Subscript(sub) => self.opaque_logging_operand(&sub.value),
            _ => {}
        }
    }

    pub(in crate::python) fn note_logging_return(&mut self, stmt: &ast::StmtReturn) {
        if let Some(Value::Handler(handler)) = stmt
            .value
            .as_ref()
            .and_then(|expr| self.logging_value(expr))
        {
            self.logging.returns.insert(stmt.range, handler);
        } else if let Some(value) = &stmt.value {
            self.opaque_logging_operand(value);
        }
        self.logging_event(Event::Return);
    }

    fn logging_event(&mut self, event: Event) {
        if self.logging.unreachable {
            return;
        }
        self.logging.has_activity |= !matches!(event, Event::Return);
        if self.builder.condition_depth() > self.logging.condition_depth {
            self.logging
                .events
                .push(Event::Choice(vec![vec![], vec![event]]));
        } else {
            self.logging.events.push(event);
        }
    }

    pub(in crate::python) fn apply_logging_function(
        &mut self,
        name: &str,
        span: TextRange,
        effects: &[Option<u32>],
    ) {
        let imported = self.imported_summaries.get(name);
        let owned = imported.map_or_else(
            || self.logging_source_definition_inputs(name),
            |imported| imported.logging_data_inputs,
        );
        self.logging
            .source_calls
            .entry(span)
            .and_modify(|prior| *prior &= owned)
            .or_insert(owned);
        let function = imported
            .and_then(|imported| imported.logging.clone())
            .or_else(|| self.logging_functions.get(name).cloned());
        let Some(function) = function else {
            return;
        };
        if self.logging.unreachable {
            return;
        }
        let offset = self.logging.next_object;
        let next = offset.saturating_add(function.objects);
        if next as u64 > self.nest.limits.max_python_nodes {
            self.logging_event(Event::Incomplete);
            return;
        }
        self.logging.next_object = next;
        self.logging
            .pending
            .entry(span)
            .or_default()
            .push(Event::Call {
                offset,
                effects: effects.to_vec(),
                function,
                imported_inputs: imported.map(|imported| imported.logging_data_inputs),
            });
    }

    pub(in crate::python) fn finish_logging_call(&mut self, original: &ast::ExprCall) {
        self.logging.results.remove(&original.range);
        self.logging
            .operand_dispatch_results
            .remove(&original.range);
        let unmodeled = self.logging.unmodeled_calls.remove(&original.range);
        let pending = self.logging.config_writes.remove(&original.range);
        let mut slot = self.logging.writes.remove(&original.range);
        let bound = self.bind_call(original);
        let name = bound
            .as_ref()
            .and_then(|call| self.imports.resolve_callee(&call.func));
        let source_call = self.logging.source_calls.contains_key(&original.range);
        self.finish_logging_calls(original.range, bound.as_deref());
        if let Some(write) = pending {
            let Some(call) = bound.as_deref().filter(|call| {
                name.as_deref() == Some("logging.basicConfig")
                    && python_call_signature_matches(call, 0, 0, BASIC_CONFIG_KEYWORDS)
                    && python_call_argument(call, 0, "filename").is_some()
                    && !self.logging.unreachable
            }) else {
                // The operands withdrew the binding. Keep the possible open.
                self.emit_logging_write(original.range, write);
                self.invalidate_logging();
                return;
            };
            let force = python_call_argument(call, 0, "force")
                .map_or(Some(false), |expr| self.logging_truth(expr));
            if force == Some(false)
                && self.logging.branch_depth == 0
                && self
                    .logging
                    .replay
                    .get_or_insert_with(|| state::Replay::new(self.nest.limits.max_python_nodes))
                    .root_occupied(&self.logging.events)
                    == Some(true)
            {
                return;
            }
            slot = self.emit_logging_write(original.range, write);
        }
        let Some(call) = bound.as_deref() else { return };
        let before = self.logging.events.len();
        if self.logging.unreachable {
            return;
        }
        let arg = |index, keyword| python_call_argument(call, index, keyword);
        let method = self.logging_value(&call.func);
        if let Some(partial) = self.partial_call(call) {
            if self
                .call_binding_value(&Expr::Call(call.clone()), true)
                .is_none()
            {
                for argument in partial
                    .args
                    .iter()
                    .chain(partial.keywords.iter().map(|kw| &kw.value))
                {
                    self.opaque_logging_operand(argument);
                }
            }
            return;
        }
        if self.fixed_keyword_dict(call)
            && self
                .call_binding_value(&Expr::Call(call.clone()), true)
                .is_some()
        {
            return;
        }
        if matches!(
            name.as_deref(),
            Some("list" | "tuple" | "builtins.list" | "builtins.tuple")
        ) && let [operand] = call.args.as_slice()
            && call.keywords.is_empty()
            && let Some(Value::Sequence(mut sequence)) = self.logging_value(operand)
        {
            sequence.mutable =
                matches!(name.as_deref(), Some("list" | "builtins.list")).then_some(call.range);
            self.logging
                .results
                .insert(call.range, Value::Sequence(sequence));
            return;
        }
        // These arguments still describe the values that the call receives.
        // Escapes below may withdraw identities for subsequent statements.
        let dispatch_reaches =
            self.dispatch_reaches_logging(name.as_deref(), call, source_call, unmodeled);
        let modeled_argument = match (name.as_deref(), &method) {
            (Some("logging.basicConfig"), _) => arg(0, "handlers"),
            (_, Some(Value::BoundMethod(receiver, name)))
                if matches!(receiver.as_ref(), Value::Logger(_))
                    && matches!(name.as_str(), "addHandler" | "removeHandler") =>
            {
                arg(0, "hdlr")
            }
            _ => None,
        };
        for expr in call
            .args
            .iter()
            .chain(call.keywords.iter().map(|kw| &kw.value))
        {
            if !modeled_argument.is_some_and(|known| std::ptr::eq(known, expr)) {
                self.opaque_logging_operand(expr);
            }
        }
        match name.as_deref() {
            Some("logging.getLogger") if python_call_signature_matches(call, 0, 1, &["name"]) => {
                let logger = match arg(0, "name") {
                    None => LoggerId::root(),
                    Some(Expr::Constant(value)) if value.value.is_none() => LoggerId::root(),
                    Some(expr) => match self.logging_text(expr) {
                        Some(name) if name == "root" => LoggerId::root(),
                        Some(name) => LoggerId::Named(name),
                        None => LoggerId::Opaque(self.logging.alloc_object()),
                    },
                };
                self.logging
                    .results
                    .insert(call.range, Value::Logger(logger));
            }
            Some("logging.FileHandler" | "logging.StreamHandler" | "logging.NullHandler")
                if name.as_deref() != Some("logging.FileHandler")
                    || (arg(0, "filename").is_some()
                        && python_call_signature_matches(call, 0, 5, FILE_HANDLER_KEYWORDS)
                        && !repeats_positional_argument(call, FILE_HANDLER_KEYWORDS)) =>
            {
                let handler = self.logging.alloc_object();
                self.logging
                    .results
                    .insert(call.range, Value::Handler(handler));
                self.logging_event(Event::Create(handler, slot));
            }
            Some("logging.basicConfig") => {
                if !python_call_signature_matches(call, 0, 0, BASIC_CONFIG_KEYWORDS) {
                    self.invalidate_logging();
                    return;
                }
                let (filename, stream) = (arg(0, "filename"), arg(0, "stream"));
                let supplied = arg(0, "handlers")
                    .filter(|expr| !matches!(expr, Expr::Constant(value) if value.value.is_none()));
                if (filename.is_some() && stream.is_some())
                    || (supplied.is_some() && (filename.is_some() || stream.is_some()))
                {
                    return;
                }
                let handlers = match supplied {
                    Some(expr) => match self.logging_value(expr) {
                        Some(Value::Sequence(sequence)) => {
                            let handlers: Vec<_> = sequence
                                .items
                                .iter()
                                .filter_map(|item| match item {
                                    Some(Value::Handler(handler)) => Some(*handler),
                                    _ => None,
                                })
                                .collect();
                            let other = if handlers.len() < sequence.items.len() {
                                Some(true)
                            } else {
                                sequence.exact.then_some(false)
                            };
                            RootHandlers::Known(handlers, other)
                        }
                        _ => RootHandlers::Known(Vec::new(), None),
                    },
                    None => match slot {
                        Some(slot) => RootHandlers::File(self.logging.alloc_object(), slot),
                        None => RootHandlers::Known(Vec::new(), Some(true)),
                    },
                };
                self.logging_event(Event::Configure {
                    force: arg(0, "force").map_or(Some(false), |expr| self.logging_truth(expr)),
                    level: arg(0, "level")
                        .filter(
                            |expr| !matches!(expr, Expr::Constant(value) if value.value.is_none()),
                        )
                        .map(|expr| self.logging_level(expr)),
                    handlers,
                });
            }
            Some("logging.getLevelName")
                if python_call_signature_matches(call, 0, 1, &["level"])
                    && !repeats_positional_argument(call, &["level"]) =>
            {
                if let Some(level) = arg(0, "level").and_then(|expr| self.logging_level(expr)) {
                    let id = self.logging.alloc_object();
                    self.logging_event(Event::LookupLevel(id, level));
                    self.logging
                        .results
                        .insert(call.range, Value::Level(Level::Lookup(id)));
                }
            }
            Some("logging.getLevelNamesMapping")
                if python_call_signature_matches(call, 0, 0, &[]) =>
            {
                let id = self.logging.alloc_object();
                self.logging_event(Event::SnapshotLevels(id));
                self.logging
                    .results
                    .insert(call.range, Value::LevelNames(id));
            }
            Some("logging.addLevelName") => {
                let params = &["level", "levelName"];
                if python_call_signature_matches(call, 0, 2, params)
                    && !repeats_positional_argument(call, params)
                {
                    let number = arg(0, "level").and_then(|expr| self.logging_level(expr));
                    let name = arg(1, "levelName").and_then(|expr| self.logging_level(expr));
                    self.logging_event(Event::RegisterLevel(number.zip(name)));
                }
            }
            Some("logging.disable")
                if python_call_signature_matches(call, 0, 1, &["level"])
                    && !repeats_positional_argument(call, &["level"]) =>
            {
                let level = match arg(0, "level") {
                    Some(level) => self.logging_level(level),
                    None => Some(Level::Number(50)),
                };
                self.logging_event(Event::Disable(level));
            }
            Some(name) if name.strip_prefix("logging.").is_some_and(is_log_method) => {
                let severity = self.record_severity(name.trim_start_matches("logging."), call);
                self.logging_event(Event::Record(LoggerId::root(), severity, true));
                // Formatting the record runs its arguments' hooks after the
                // threshold has been read.
                if dispatch_reaches {
                    self.logging_event(Event::UnknownConfiguration);
                }
            }
            _ => {
                if let Some(Value::BoundMethod(receiver, method)) = method
                    && self.logging_method(*receiver, &method, call)
                {
                    if dispatch_reaches && is_log_method(&method) {
                        self.logging_event(Event::UnknownConfiguration);
                    }
                    return;
                }
                self.opaque_logging_operand(&call.func);
                if let Expr::Attribute(attr) = call.func.as_ref() {
                    self.opaque_logging_operand(&attr.value);
                }
                self.remember_opaque_result(call.range, before);
                if dispatch_reaches {
                    self.logging_event(Event::UnknownConfiguration);
                }
            }
        }
    }

    pub(in crate::python) fn finish_logging_functions(&mut self, span: TextRange) {
        self.finish_logging_calls(span, None);
    }

    pub(in crate::python) fn unresolved_logging_decorator(&mut self, decorator: &Expr) {
        let target = match decorator {
            Expr::Call(call)
                if self.imports.resolve_callee(&call.func).as_deref()
                    == Some("dataclasses.dataclass") =>
            {
                call.func.as_ref()
            }
            target => target,
        };
        let call = ast::ExprCall {
            range: decorator.range(),
            func: Box::new(target.clone()),
            args: Vec::new(),
            keywords: Vec::new(),
        };
        let name = self.imports.resolve_callee(target);
        if self.dispatch_reaches_logging(name.as_deref(), &call, false, true) {
            self.logging_event(Event::UnknownConfiguration);
        }
    }

    fn finish_logging_calls(&mut self, span: TextRange, call: Option<&ast::ExprCall>) {
        let owned_operands = self.logging.source_calls.remove(&span) == Some(true)
            && call.is_some_and(|call| {
                self.logging_dispatch_inputs(call)
                    && match call.func.as_ref() {
                        Expr::Name(_) => true,
                        Expr::Attribute(method) => {
                            self.imports.resolve_local_callee(&call.func).is_some()
                                || self.logging_dispatch_operand(&method.value, 0)
                        }
                        _ => false,
                    }
            });
        if owned_operands {
            self.logging.operand_dispatch_results.insert(span);
        }
        let Some(events) = self.logging.pending.remove(&span) else {
            return;
        };
        if let [
            Event::Call {
                offset, function, ..
            },
        ] = events.as_slice()
            && let Some(handler) = function.returned
        {
            self.logging
                .results
                .insert(span, Value::Handler(offset + handler));
        }
        let mut untracked_return = false;
        // A body that defers to its operands may run what they carry.
        let unseen_operands = call.is_some_and(|call| {
            call.args
                .iter()
                .chain(call.keywords.iter().map(|keyword| &keyword.value))
                .any(|operand| self.references_unseen_code(operand))
        });
        self.logging.unseen_code |= unseen_operands;
        for event in &events {
            if let Event::Call {
                function,
                imported_inputs,
                ..
            } = event
            {
                self.logging.unseen_code |= function.unseen_code;
                if function.uses_operand_dispatch
                    && (unseen_operands || self.hidden_logging_reach())
                {
                    self.logging_event(Event::UnknownConfiguration);
                }
                untracked_return |= function.untracked_return;
                for receiver in &function.free_receivers {
                    let reaches = match imported_inputs {
                        Some(owned) => !owned,
                        None => self
                            .logging
                            .names
                            .0
                            .get(receiver)
                            .is_some_and(is_logging_object),
                    };
                    if reaches {
                        self.invalidate_logging();
                        return;
                    }
                    if imported_inputs.is_none() {
                        self.note_free_logging_receiver(receiver);
                    }
                }
            }
        }
        let event = if events.len() == 1 {
            events.into_iter().next().unwrap()
        } else {
            Event::Choice(events.into_iter().map(|event| vec![event]).collect())
        };
        self.logging_event(event);
        if untracked_return {
            self.invalidate_logging();
        }
    }

    fn logging_method(&mut self, receiver: Value, method: &str, call: &ast::ExprCall) -> bool {
        let level = || {
            python_call_signature_matches(call, 0, 1, &["level"])
                .then(|| python_call_argument(call, 0, "level"))
                .flatten()
                .and_then(|expr| self.logging_level(expr))
        };
        let event = match (receiver, method) {
            (Value::Handler(handler), "setLevel") => Event::SetHandler(handler, level()),
            (Value::PossibleHandlers(handlers), "setLevel") => {
                let level = level();
                let mut arms = vec![Vec::new()];
                arms.extend(
                    handlers
                        .into_iter()
                        .map(|handler| vec![Event::SetHandler(handler, level.clone())]),
                );
                Event::Choice(arms)
            }
            (Value::Logger(id), "setLevel") => Event::SetLogger(id, level()),
            (Value::Logger(id), "getChild") => {
                let suffix = python_call_argument(call, 0, "suffix")
                    .and_then(|expr| self.logging_text(expr));
                let child = match (id, suffix) {
                    (LoggerId::Named(name), Some(suffix)) if name.is_empty() => {
                        LoggerId::Named(suffix)
                    }
                    (LoggerId::Named(name), Some(suffix)) => {
                        LoggerId::Named(format!("{name}.{suffix}"))
                    }
                    _ => LoggerId::Opaque(self.logging.alloc_object()),
                };
                self.logging
                    .results
                    .insert(call.range, Value::Logger(child));
                return true;
            }
            (Value::Logger(id), "addHandler" | "removeHandler") => {
                let handler = match python_call_argument(call, 0, "hdlr")
                    .and_then(|expr| self.logging_value(expr))
                {
                    Some(Value::Handler(handler)) => Some(handler),
                    _ => None,
                };
                Event::Attach(id, handler, method == "addHandler")
            }
            (Value::Logger(id), method) if is_log_method(method) => {
                Event::Record(id, self.record_severity(method, call), false)
            }
            _ => return false,
        };
        self.logging_event(event);
        true
    }

    fn record_severity(&self, method: &str, call: &ast::ExprCall) -> Option<Level> {
        if method == "log" {
            match python_call_argument(call, 0, "level").and_then(|expr| self.logging_value(expr)) {
                Some(Value::Level(level)) => Some(level),
                Some(Value::Bool(level)) => Some(Level::Number(i64::from(level))),
                _ => None,
            }
        } else {
            let method = if method == "exception" {
                "error"
            } else {
                method
            };
            named_level(&method.to_ascii_uppercase()).map(Level::Number)
        }
    }

    fn note_free_logging_receiver(&mut self, name: &str) {
        let Some(capture) = &self.capture else { return };
        if capture.free.contains_key(name) {
            self.logging.free_receivers.insert(name.to_owned());
        }
    }

    fn escape_logging_value(&mut self, value: Option<Value>) {
        match value {
            Some(Value::LevelNames(id)) => {
                self.logging
                    .names
                    .0
                    .retain(|_, value| *value != Value::LevelNames(id));
                self.logging
                    .results
                    .retain(|_, value| *value != Value::LevelNames(id));
            }
            Some(value) if is_logging_object(&value) => self.invalidate_logging(),
            Some(Value::Sequence(LoggingSequence {
                mutable: Some(origin),
                ..
            })) => {
                self.logging.names.0.retain(
                    |_, value| !matches!(value, Value::Sequence(seq) if seq.mutable == Some(origin)),
                );
            }
            _ => {}
        }
    }

    pub(in crate::python) fn finish_logging(&mut self) {
        if self.node_budget_hit {
            return;
        }
        let replay = self
            .logging
            .replay
            .take()
            .unwrap_or_else(|| state::Replay::new(self.nest.limits.max_python_nodes));
        let Some(attributes) = replay.attributes(&self.logging.events) else {
            return;
        };
        for (slot, logger, handler) in attributes {
            for (name, level) in [
                ("logging_level", logger),
                ("logging_handler_level", handler),
            ] {
                if let Some(level) = level {
                    self.builder.extend_effect_evidence(
                        slot as usize,
                        [(name.into(), AttrValue::String(level_label(level)))],
                    );
                }
            }
        }
    }
}

pub(in crate::python) struct LoggingIterations(Vec<Option<Value>>);

impl LoggingIterations {
    pub(in crate::python) fn is_singleton(&self) -> bool {
        self.0.len() == 1
    }
}

fn join_values(left: Option<&Value>, right: Option<&Value>) -> Option<Value> {
    let mut handlers = BTreeSet::new();
    for value in [left, right].into_iter().flatten() {
        match value {
            Value::Handler(handler) => {
                handlers.insert(*handler);
            }
            Value::PossibleHandlers(choices) => handlers.extend(choices),
            other if is_logging_object(other) => return Some(Value::UnknownObject),
            _ => {}
        }
    }
    (!handlers.is_empty()).then(|| Value::PossibleHandlers(handlers.into_iter().collect()))
}

fn is_logging_object(value: &Value) -> bool {
    match value {
        Value::Level(_)
        | Value::Bool(_)
        | Value::LevelNames(_)
        | Value::DispatchData
        | Value::Class { .. } => false,
        Value::Sequence(sequence) => sequence.items.iter().flatten().any(is_logging_object),
        _ => true,
    }
}

fn is_logging_method(method: &str) -> bool {
    matches!(
        method,
        "setLevel" | "addHandler" | "removeHandler" | "getChild"
    ) || is_log_method(method)
}

fn is_log_method(method: &str) -> bool {
    matches!(
        method,
        "debug"
            | "info"
            | "warning"
            | "warn"
            | "error"
            | "exception"
            | "critical"
            | "fatal"
            | "log"
    )
}
