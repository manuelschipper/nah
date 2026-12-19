//! Loader bindings discovered from globals, imports, assignments and object property writes.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{BindingPattern, Expression, ImportDeclaration, ImportDeclarationSpecifier};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;

use super::loader_base::JsLoaderBase;
use super::loader_values::{
    JsLoaderAlias, JsLoaderPropertySlot, JsStoredLoader, array_contains_stored_loader,
    contains_stored_loader, destructured_loader, is_module_builtin, is_module_namespace_value,
    literal_loader_slots, loader_alias, stored_loader_value,
};
use super::{JsLoaderBindings, MAX_LOADER_BINDING_PASSES};
use crate::js::expression_values::sequence_callee_value;
use crate::js::identifier_references::global_reference_spans;
use crate::lang::frontend::MAX_WALK_DEPTH;

/// Discover loader bindings before classifying calls. Each pass reads the previous
/// pass's facts, and unsupported storage leaves gap spans even without a later call.
pub(super) fn collect_loader_bindings(
    program: &oxc_ast::ast::Program<'_>,
    semantic: &oxc_semantic::Semantic<'_>,
    require_shadowed: bool,
    commonjs_globals: bool,
    global_require_spans: &HashSet<u32>,
    source_cwd: Option<String>,
) -> (JsLoaderBindings, Vec<(u32, u32)>) {
    let mut bindings = JsLoaderBindings {
        loaders: if require_shadowed {
            HashSet::new()
        } else {
            global_require_spans.clone()
        },
        fixed: HashMap::new(),
        fixed_gap: HashSet::new(),
        methods: HashMap::new(),
        forwards: HashMap::new(),
        factories: HashSet::new(),
        namespaces: HashSet::new(),
        module_objects: HashSet::new(),
        module_uncertain: HashSet::new(),
        reflect: global_reference_spans(semantic, "Reflect"),
        promise: global_reference_spans(semantic, "Promise"),
        filenames: if commonjs_globals {
            global_reference_spans(semantic, "__filename")
        } else {
            HashSet::new()
        },
        source_cwd,
        bases: HashMap::new(),
        paths: HashMap::new(),
        properties: HashMap::new(),
        seen: HashSet::new(),
    };
    let (module_spans, module_written) = unresolved_references(semantic, "module");
    if commonjs_globals {
        if module_written {
            bindings.module_uncertain = module_spans;
        } else {
            bindings.module_objects = module_spans;
        }
    }
    seed_loader_imports(program, semantic, &mut bindings);

    let mut escaped = Vec::new();
    for _ in 0..MAX_LOADER_BINDING_PASSES {
        let mut found = Vec::new();
        let mut writes = Vec::new();
        escaped.clear();
        let mut finder = JsLoaderBindingFinder {
            bindings: &bindings,
            semantic,
            found: &mut found,
            writes: &mut writes,
            escaped: &mut escaped,
            depth: 0,
        };
        finder.visit_program(program);
        let before = bindings.loaders.len()
            + bindings.bases.len()
            + bindings.factories.len()
            + bindings.namespaces.len()
            + bindings.paths.len()
            + bindings.fixed.len()
            + bindings.fixed_gap.len()
            + bindings.methods.len()
            + bindings.forwards.len()
            + bindings.properties.len();
        for (symbol, kind) in found {
            if !bindings.seen.insert(symbol) || !stable_loader_binding(semantic.scoping(), symbol) {
                continue;
            }
            let spans = reference_spans(semantic, symbol);
            match kind {
                JsLoaderAlias::Loader => bindings.loaders.extend(spans),
                JsLoaderAlias::Based(base) => {
                    for span in spans {
                        bindings.loaders.insert(span);
                        bindings.bases.insert(span, base.clone());
                    }
                }
                JsLoaderAlias::Factory => bindings.factories.extend(spans),
                JsLoaderAlias::Namespace => bindings.namespaces.extend(spans),
                JsLoaderAlias::Path(specifier) => {
                    for span in spans {
                        bindings.paths.insert(span, specifier.clone());
                    }
                }
                JsLoaderAlias::Fixed(specifier) => {
                    for span in spans {
                        bindings.fixed.insert(span, specifier.clone());
                    }
                }
                JsLoaderAlias::FixedUnknown => bindings.fixed_gap.extend(spans),
                JsLoaderAlias::Method(method) => {
                    for span in spans {
                        bindings.methods.insert(span, method);
                    }
                }
                JsLoaderAlias::Forward(source, base) => {
                    for span in spans {
                        bindings
                            .forwards
                            .insert(span, (source.clone(), base.clone()));
                    }
                }
            }
        }
        let collected = collect_loader_property_slots(&writes, semantic);
        escaped.extend(collected.unstable);
        bindings.properties = collected.properties;
        let after = bindings.loaders.len()
            + bindings.bases.len()
            + bindings.factories.len()
            + bindings.namespaces.len()
            + bindings.paths.len()
            + bindings.fixed.len()
            + bindings.fixed_gap.len()
            + bindings.methods.len()
            + bindings.forwards.len()
            + bindings.properties.len();
        if after == before {
            break;
        }
    }
    (bindings, escaped)
}

/// Spans of every reference to the global `require`, written or not. A write
/// to `require` can run after a call, be skipped, or leave a loader in place,
/// so literal requests through unbound references are still loads. Lexically
/// shadowed calls do not reach the loader.
pub(in crate::js) fn global_require_spans(semantic: &oxc_semantic::Semantic<'_>) -> HashSet<u32> {
    unresolved_references(semantic, "require").0
}

/// Spans of the `require` references some program scope binds: a local
/// function, parameter or variable named `require`, which is not the
/// runtime's loader.
pub(in crate::js) fn bound_require_spans(semantic: &oxc_semantic::Semantic<'_>) -> HashSet<u32> {
    let scoping = semantic.scoping();
    scoping
        .symbol_ids()
        .filter(|symbol| scoping.symbol_name(*symbol) == "require")
        .flat_map(|symbol| scoping.get_resolved_reference_ids(symbol))
        .map(|reference| {
            semantic
                .reference_span(scoping.get_reference(*reference))
                .start
        })
        .collect()
}

/// Spans of the references to `name` that no scope binds, and whether any of
/// them writes it.
fn unresolved_references(
    semantic: &oxc_semantic::Semantic<'_>,
    name: &str,
) -> (HashSet<u32>, bool) {
    let scoping = semantic.scoping();
    let Some(references) = scoping.root_unresolved_references().get(name) else {
        return (HashSet::new(), false);
    };
    let mut spans = HashSet::new();
    let mut written = false;
    for reference in references {
        let reference = scoping.get_reference(*reference);
        written |= reference.is_write();
        spans.insert(semantic.reference_span(reference).start);
    }
    (spans, written)
}

fn reference_spans(semantic: &oxc_semantic::Semantic<'_>, symbol: SymbolId) -> Vec<u32> {
    let scoping = semantic.scoping();
    scoping
        .get_resolved_reference_ids(symbol)
        .iter()
        .map(|reference| {
            semantic
                .reference_span(scoping.get_reference(*reference))
                .start
        })
        .collect()
}

fn stable_loader_binding(scoping: &oxc_semantic::Scoping, symbol: SymbolId) -> bool {
    scoping.symbol_flags(symbol).is_const_variable()
        || scoping
            .get_resolved_reference_ids(symbol)
            .iter()
            .all(|reference| !scoping.get_reference(*reference).is_write())
}

fn seed_loader_imports(
    program: &oxc_ast::ast::Program<'_>,
    semantic: &oxc_semantic::Semantic<'_>,
    bindings: &mut JsLoaderBindings,
) {
    let mut found = Vec::new();
    let mut seeder = JsLoaderImportSeeder {
        found: &mut found,
        depth: 0,
    };
    seeder.visit_program(program);
    for (symbol, kind) in found {
        // An import binding cannot be assigned. Its references are the factory
        // or the namespace for the whole program.
        if !bindings.seen.insert(symbol) {
            continue;
        }
        let spans = reference_spans(semantic, symbol);
        match kind {
            JsLoaderImportKind::Factory => bindings.factories.extend(spans),
            JsLoaderImportKind::Namespace => bindings.namespaces.extend(spans),
        }
    }
}

enum JsLoaderImportKind {
    Factory,
    Namespace,
}

struct JsLoaderImportSeeder<'s> {
    found: &'s mut Vec<(SymbolId, JsLoaderImportKind)>,
    depth: u32,
}

impl<'a> Visit<'a> for JsLoaderImportSeeder<'_> {
    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if self.depth >= MAX_WALK_DEPTH || !is_module_builtin(it.source.value.as_str()) {
            return;
        }
        let Some(specifiers) = &it.specifiers else {
            return;
        };
        for specifier in specifiers {
            match specifier {
                ImportDeclarationSpecifier::ImportSpecifier(specifier) => {
                    if specifier.import_kind.is_value()
                        && specifier.imported.name().as_str() == "createRequire"
                        && let Some(symbol) = specifier.local.symbol_id.get()
                    {
                        self.found.push((symbol, JsLoaderImportKind::Factory));
                    }
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(specifier) => {
                    if let Some(symbol) = specifier.local.symbol_id.get() {
                        self.found.push((symbol, JsLoaderImportKind::Namespace));
                    }
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(specifier) => {
                    if let Some(symbol) = specifier.local.symbol_id.get() {
                        self.found.push((symbol, JsLoaderImportKind::Namespace));
                    }
                }
            }
        }
    }

    fn visit_statement(&mut self, it: &oxc_ast::ast::Statement<'a>) {
        if self.depth >= MAX_WALK_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_statement(self, it);
        self.depth -= 1;
    }
}

struct JsLoaderPropertyWrite {
    symbol: SymbolId,
    name: String,
    slot: Option<JsLoaderPropertySlot>,
    span: (u32, u32),
}

struct JsLoaderBindingFinder<'a, 's> {
    bindings: &'s JsLoaderBindings,
    semantic: &'s oxc_semantic::Semantic<'a>,
    found: &'s mut Vec<(SymbolId, JsLoaderAlias)>,
    writes: &'s mut Vec<JsLoaderPropertyWrite>,
    escaped: &'s mut Vec<(u32, u32)>,
    depth: u32,
}

impl<'a> Visit<'a> for JsLoaderBindingFinder<'a, '_> {
    fn visit_statement(&mut self, it: &oxc_ast::ast::Statement<'a>) {
        if self.depth >= MAX_WALK_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_statement(self, it);
        self.depth -= 1;
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.depth >= MAX_WALK_DEPTH {
            return;
        }
        if let Expression::ObjectExpression(object) = it {
            let literal = literal_loader_slots(object, self.bindings);
            if literal.loose || (literal.open && literal.contains_loader) {
                self.escaped.push((object.span.start, object.span.end));
            }
        }
        if let Expression::ArrayExpression(array) = it
            && array_contains_stored_loader(array, self.bindings)
        {
            self.escaped.push((array.span.start, array.span.end));
        }
        self.depth += 1;
        walk::walk_expression(self, it);
        self.depth -= 1;
    }

    fn visit_assignment_expression(&mut self, it: &oxc_ast::ast::AssignmentExpression<'a>) {
        self.note_assignment(it);
        walk::walk_assignment_expression(self, it);
    }

    fn visit_return_statement(&mut self, it: &oxc_ast::ast::ReturnStatement<'a>) {
        if it
            .argument
            .as_ref()
            .is_some_and(|argument| contains_stored_loader(argument, self.bindings))
        {
            self.escaped.push((it.span.start, it.span.end));
        }
        walk::walk_return_statement(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &oxc_ast::ast::VariableDeclarator<'a>) {
        let Some(init) = &it.init else {
            walk::walk_variable_declarator(self, it);
            return;
        };
        let carried = match (&it.id, sequence_callee_value(init)) {
            (BindingPattern::BindingIdentifier(id), Expression::ObjectExpression(object)) => {
                let literal = literal_loader_slots(object, self.bindings);
                if !literal.loose
                    && !literal.open
                    && let Some(symbol) = id.symbol_id.get()
                {
                    for (name, slot) in &literal.slots {
                        self.writes.push(JsLoaderPropertyWrite {
                            symbol,
                            name: name.clone(),
                            slot: Some(slot.clone()),
                            span: (object.span.start, object.span.end),
                        });
                    }
                    Some((object.span.start, object.span.end))
                } else {
                    None
                }
            }
            _ => None,
        };
        let first_alias = self.found.len();
        match &it.id {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(symbol) = id.symbol_id.get()
                    && let Some(kind) = loader_alias(init, self.bindings)
                {
                    self.found.push((symbol, kind));
                }
            }
            BindingPattern::ObjectPattern(pattern)
                if is_module_namespace_value(init, self.bindings) =>
            {
                for property in &pattern.properties {
                    if property.key.static_name().as_deref() == Some("createRequire")
                        && let BindingPattern::BindingIdentifier(id) = &property.value
                        && let Some(symbol) = id.symbol_id.get()
                    {
                        self.found.push((symbol, JsLoaderAlias::Factory));
                    }
                }
            }
            BindingPattern::ObjectPattern(pattern) => {
                for property in &pattern.properties {
                    let name = property.key.static_name();
                    let Some(name) = name.as_deref() else {
                        continue;
                    };
                    let BindingPattern::BindingIdentifier(id) = &property.value else {
                        continue;
                    };
                    let Some(symbol) = id.symbol_id.get() else {
                        continue;
                    };
                    let Some(kind) = destructured_loader(init, name, self.bindings) else {
                        continue;
                    };
                    self.found.push((symbol, kind));
                }
            }
            _ => {}
        }
        let aliases = &self.found[first_alias..];
        if aliases.iter().any(|(symbol, kind)| {
            !matches!(kind, JsLoaderAlias::Path(_))
                && !stable_loader_binding(self.semantic.scoping(), *symbol)
        }) || (aliases.is_empty()
            && carried.is_none()
            && (!matches!(&it.id, BindingPattern::BindingIdentifier(_))
                || !matches!(sequence_callee_value(init), Expression::CallExpression(_)))
            && !matches!(
                stored_loader_value(init, self.bindings),
                JsStoredLoader::Plain
            ))
        {
            self.escaped.push((it.span.start, it.span.end));
        }
        // A binding of the loader does not hide nested calls in its initializer.
        walk::walk_variable_declarator(self, it);
        // The initializer's own object is carried. Nested objects stay gaps.
        if let Some(span) = carried {
            self.escaped.retain(|item| *item != span);
        }
    }
}

impl JsLoaderBindingFinder<'_, '_> {
    fn note_assignment(&mut self, it: &oxc_ast::ast::AssignmentExpression<'_>) {
        let span = (it.span.start, it.span.end);
        if !it.operator.is_assign() {
            if !matches!(
                stored_loader_value(&it.right, self.bindings),
                JsStoredLoader::Plain
            ) {
                self.escaped.push(span);
            }
            return;
        }
        let Some((symbol, name)) = assigned_property(it, self.semantic) else {
            // Reassigning the global loader to itself creates no new binding.
            let keeps_require = matches!(
                (&it.left, sequence_callee_value(&it.right)),
                (oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(left),
                 Expression::Identifier(right))
                    if left.name == "require" && right.name == "require"
                        && self.bindings.loaders.contains(&left.span.start)
                        && self.bindings.loaders.contains(&right.span.start)
            );
            if !keeps_require
                && !matches!(
                    stored_loader_value(&it.right, self.bindings),
                    JsStoredLoader::Plain
                )
            {
                self.escaped.push(span);
            }
            return;
        };
        if !stable_loader_binding(self.semantic.scoping(), symbol) {
            if !matches!(
                stored_loader_value(&it.right, self.bindings),
                JsStoredLoader::Plain
            ) {
                self.escaped.push(span);
            }
            return;
        }
        match stored_loader_value(&it.right, self.bindings) {
            JsStoredLoader::Slot(slot) => self.writes.push(JsLoaderPropertyWrite {
                symbol,
                name,
                slot: Some(slot),
                span,
            }),
            JsStoredLoader::Escape => {
                self.escaped.push(span);
                self.writes.push(JsLoaderPropertyWrite {
                    symbol,
                    name,
                    slot: None,
                    span,
                });
            }
            JsStoredLoader::Plain => self.writes.push(JsLoaderPropertyWrite {
                symbol,
                name,
                slot: None,
                span,
            }),
        }
    }
}

fn assigned_property(
    it: &oxc_ast::ast::AssignmentExpression<'_>,
    semantic: &oxc_semantic::Semantic<'_>,
) -> Option<(SymbolId, String)> {
    let oxc_ast::ast::AssignmentTarget::StaticMemberExpression(member) = &it.left else {
        return None;
    };
    let Expression::Identifier(id) = sequence_callee_value(&member.object) else {
        return None;
    };
    let symbol = reference_symbol(semantic, id)?;
    Some((symbol, member.property.name.to_string()))
}

fn reference_symbol(
    semantic: &oxc_semantic::Semantic<'_>,
    id: &oxc_ast::ast::IdentifierReference<'_>,
) -> Option<SymbolId> {
    semantic
        .scoping()
        .get_reference(id.reference_id.get()?)
        .symbol_id()
}

struct JsLoaderPropertySlots {
    properties: HashMap<(u32, String), JsLoaderPropertySlot>,
    unstable: Vec<(u32, u32)>,
}

fn collect_loader_property_slots(
    writes: &[JsLoaderPropertyWrite],
    semantic: &oxc_semantic::Semantic<'_>,
) -> JsLoaderPropertySlots {
    let mut grouped: HashMap<(SymbolId, String), Vec<&JsLoaderPropertyWrite>> = HashMap::new();
    for write in writes {
        grouped
            .entry((write.symbol, write.name.clone()))
            .or_default()
            .push(write);
    }
    let mut properties = HashMap::new();
    let mut unstable = Vec::new();
    for ((symbol, name), group) in grouped {
        let Some(slot) = merge_slots(group.iter().map(|write| write.slot.clone())) else {
            continue;
        };
        if !stable_loader_binding(semantic.scoping(), symbol) {
            unstable.extend(
                group
                    .iter()
                    .filter(|write| write.slot.is_some())
                    .map(|write| write.span),
            );
            continue;
        }
        for span in reference_spans(semantic, symbol) {
            properties.insert((span, name.clone()), slot.clone());
        }
    }
    JsLoaderPropertySlots {
        properties,
        unstable,
    }
}

fn merge_slots(
    slots: impl Iterator<Item = Option<JsLoaderPropertySlot>>,
) -> Option<JsLoaderPropertySlot> {
    let mut loader: Option<JsLoaderBase> = None;
    let mut saw_loader = false;
    let mut saw_clear = false;
    for slot in slots {
        match slot {
            Some(JsLoaderPropertySlot::Uncertain) => return Some(JsLoaderPropertySlot::Uncertain),
            Some(JsLoaderPropertySlot::Loader(base)) => {
                saw_loader = true;
                match &loader {
                    None => loader = Some(base),
                    Some(existing) if existing == &base => {}
                    Some(_) => return Some(JsLoaderPropertySlot::Uncertain),
                }
            }
            None => saw_clear = true,
        }
    }
    if saw_loader && saw_clear {
        return Some(JsLoaderPropertySlot::Uncertain);
    }
    loader.map(JsLoaderPropertySlot::Loader)
}
