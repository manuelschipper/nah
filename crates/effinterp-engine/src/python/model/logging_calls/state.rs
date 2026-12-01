//! Replay logging configuration in Python evaluation order. The same state
//! decides whether basicConfig opens a file and supplies its thresholds.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use super::{Level, LoggingFunction, STANDARD_LEVELS, named_level};

pub(super) type Handler = usize;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum LoggerId {
    Named(String),
    Opaque(usize),
}

impl LoggerId {
    pub(super) fn root() -> Self {
        Self::Named(String::new())
    }

    fn at_call(&self, offset: usize) -> Self {
        match self {
            Self::Named(_) => self.clone(),
            Self::Opaque(id) => Self::Opaque(offset + id),
        }
    }

    fn may_alias(&self, other: &Self) -> bool {
        self != other && matches!((self, other), (Self::Opaque(_), _) | (_, Self::Opaque(_)))
    }
}

pub(super) enum RootHandlers {
    File(Handler, u32),
    Known(Vec<Handler>, Option<bool>),
}

pub(super) enum Event {
    Create(Handler, Option<u32>),
    Configure {
        force: Option<bool>,
        // None means omitted; Some(None) means the supplied value is unknown.
        level: Option<Option<Level>>,
        handlers: RootHandlers,
    },
    SetHandler(Handler, Option<Level>),
    SetLogger(LoggerId, Option<Level>),
    Disable(Option<Level>),
    Attach(LoggerId, Option<Handler>, bool),
    Propagate(LoggerId, bool),
    Record(LoggerId, Option<Level>, bool),
    Return,
    RegisterLevel(Option<(Level, Level)>),
    LookupLevel(usize, Level),
    SnapshotLevels(usize),
    UnknownConfiguration,
    Invalidate,
    Incomplete,
    Choice(Vec<Vec<Event>>),
    Finally {
        body: Vec<Event>,
        cleanup: Vec<Event>,
    },
    Call {
        offset: Handler,
        effects: Vec<Option<u32>>,
        function: Rc<LoggingFunction>,
        imported_inputs: Option<bool>,
    },
}

impl Event {
    pub(super) fn changes_configuration(&self) -> bool {
        match self {
            Self::Create(..)
            | Self::Record(..)
            | Self::Return
            | Self::LookupLevel(..)
            | Self::SnapshotLevels(_) => false,
            Self::Choice(arms) => arms.iter().flatten().any(Self::changes_configuration),
            Self::Finally { body, cleanup } => {
                body.iter().chain(cleanup).any(Self::changes_configuration)
            }
            Self::Call { function, .. } => function.changes_configuration,
            _ => true,
        }
    }
}

#[derive(Clone)]
struct World {
    handlers: BTreeMap<Handler, FileHandler>,
    loggers: HashMap<LoggerId, Logger>,
    opaque_configuration: bool,
    disabled_through: Option<i64>,
    levels: Rc<LevelNames>,
    lookups: HashMap<usize, Level>,
    mappings: HashMap<usize, Rc<LevelNames>>,
}

impl Default for World {
    fn default() -> Self {
        Self {
            handlers: BTreeMap::new(),
            loggers: HashMap::new(),
            opaque_configuration: false,
            disabled_through: Some(0),
            levels: Rc::default(),
            lookups: HashMap::new(),
            mappings: HashMap::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct LevelNames {
    by_name: HashMap<String, i64>,
    by_number: HashMap<i64, String>,
}

impl Default for LevelNames {
    fn default() -> Self {
        Self {
            by_name: STANDARD_LEVELS
                .iter()
                .map(|(number, name)| ((*name).into(), *number))
                .chain(
                    ["WARN", "FATAL"]
                        .into_iter()
                        .filter_map(|name| Some((name.into(), named_level(name)?))),
                )
                .collect(),
            by_number: STANDARD_LEVELS
                .iter()
                .map(|(number, name)| (*number, (*name).into()))
                .collect(),
        }
    }
}

impl LevelNames {
    fn size(&self) -> usize {
        self.by_name.len() + self.by_number.len()
    }

    fn join(&mut self, other: &Self) {
        self.by_name
            .retain(|name, number| other.by_name.get(name) == Some(number));
        self.by_number
            .retain(|number, name| other.by_number.get(number) == Some(name));
    }
}

#[derive(Clone)]
struct FileHandler {
    slot: u32,
    level: Option<i64>,
    logger_at_record: Threshold,
    handler_at_record: Threshold,
}

#[derive(Clone, Copy, Default)]
enum Threshold {
    #[default]
    NoRecord,
    Known(i64),
    Unknown,
    Invalidated,
}

impl Threshold {
    fn from_level(level: Option<i64>) -> Self {
        level.map_or(Self::Unknown, Self::Known)
    }

    fn merge(&mut self, other: Self) {
        *self = match (*self, other) {
            (Self::Invalidated, _) | (_, Self::Invalidated) => Self::Invalidated,
            (Self::NoRecord, known) | (known, Self::NoRecord) => known,
            (Self::Known(a), Self::Known(b)) if a == b => Self::Known(a),
            _ => Self::Unknown,
        };
    }

    fn observe(&mut self, level: Option<i64>) {
        if matches!(self, Self::Invalidated) {
            *self = Self::NoRecord;
        }
        self.merge(Self::from_level(level));
    }

    fn level(self, configured: Option<i64>) -> Option<i64> {
        match self {
            Self::NoRecord | Self::Invalidated => configured,
            Self::Known(level) => Some(level),
            Self::Unknown => None,
        }
    }
}

#[derive(Clone)]
struct Logger {
    level: Option<i64>,
    propagate: Option<bool>,
    // False means a tracked handler is possibly attached.
    handlers: BTreeMap<Handler, bool>,
    // Other handlers can occupy the root even without a tracked identity.
    other: Option<bool>,
    occupied: Option<bool>,
}

impl Logger {
    fn initial(id: &LoggerId, opaque: bool) -> Self {
        let level = match id {
            LoggerId::Named(name) if !opaque => Some(if name.is_empty() { 30 } else { 0 }),
            _ => None,
        };
        Self {
            level,
            propagate: (!opaque).then_some(true),
            handlers: BTreeMap::new(),
            other: (!opaque).then_some(false),
            occupied: (!opaque).then_some(false),
        }
    }

    fn merge(&mut self, other: Self) {
        self.level = agree(self.level, other.level);
        self.propagate = agree(self.propagate, other.propagate);
        self.other = agree(self.other, other.other);
        self.occupied = agree(self.occupied, other.occupied);
        for (handler, definite) in &mut self.handlers {
            *definite &= other.handlers.get(handler) == Some(&true);
        }
        for handler in other.handlers.into_keys() {
            self.handlers.entry(handler).or_insert(false);
        }
    }

    fn occupancy_from_handlers(&self) -> Option<bool> {
        if self.other == Some(true) || self.handlers.values().any(|definite| *definite) {
            Some(true)
        } else if self.handlers.is_empty() {
            self.other
        } else {
            None
        }
    }
}

fn agree<T: Copy + Eq>(first: Option<T>, second: Option<T>) -> Option<T> {
    first.filter(|_| first == second)
}

impl World {
    fn logger(&mut self, id: &LoggerId) -> &mut Logger {
        self.loggers
            .entry(id.clone())
            .or_insert_with(|| Logger::initial(id, self.opaque_configuration))
    }

    fn effective_level(&self, origin: &LoggerId) -> Option<i64> {
        let LoggerId::Named(name) = origin else {
            return self.loggers.get(origin)?.level.filter(|level| *level != 0);
        };
        for ancestor in ancestors(name) {
            let identity = LoggerId::Named(ancestor.into());
            let level = match self.loggers.get(&identity) {
                Some(logger) => logger.level,
                None => Logger::initial(&identity, self.opaque_configuration).level,
            }?;
            if level != 0 || ancestor.is_empty() {
                return Some(level);
            }
        }
        None
    }

    /// A dynamic name can denote a logger already obtained by another lookup.
    /// Keep the exact receiver's state and widen only its possible aliases.
    fn logger_aliases(&mut self, receiver: &LoggerId) -> impl Iterator<Item = &mut Logger> {
        if matches!(receiver, LoggerId::Opaque(_)) {
            self.opaque_configuration = true;
        }
        self.loggers
            .iter_mut()
            .filter(move |(id, _)| receiver.may_alias(id))
            .map(|(_, logger)| logger)
    }

    fn raw_level(&self, value: &Level, offset: Handler) -> Option<Level> {
        match value {
            Level::Number(_) | Level::Name(_) => Some(value.clone()),
            Level::Lookup(id) => self.lookups.get(&(offset + id)).cloned(),
            Level::MappingItem(id, key) => self
                .mappings
                .get(&(offset + id))?
                .by_name
                .get(key)
                .copied()
                .map(Level::Number),
        }
    }

    fn level(&self, value: &Level, offset: Handler) -> Option<i64> {
        match self.raw_level(value, offset)? {
            Level::Number(number) => Some(number),
            Level::Name(name) => self.levels.by_name.get(&name).copied(),
            _ => None,
        }
    }

    fn create(&mut self, handler: Handler, slot: Option<u32>) {
        if let Some(slot) = slot {
            self.handlers.insert(
                handler,
                FileHandler {
                    slot,
                    level: Some(0),
                    logger_at_record: Threshold::NoRecord,
                    handler_at_record: Threshold::NoRecord,
                },
            );
        }
    }

    fn configure(
        &mut self,
        force: Option<bool>,
        level: &Option<Option<Level>>,
        handlers: &RootHandlers,
        offset: Handler,
        effect: &impl Fn(u32) -> Option<u32>,
    ) {
        let id = LoggerId::root();
        let occupied = self.logger(&id).occupied;
        if force == Some(false) && occupied == Some(true) {
            return;
        }
        let skipped = (force != Some(true) && occupied != Some(false)).then(|| {
            let mut skipped = self.logger(&id).clone();
            skipped.occupied = Some(true);
            skipped
        });
        if let RootHandlers::File(handler, slot) = handlers
            && skipped.is_none()
        {
            self.create(offset + handler, effect(*slot));
        }
        let level = level
            .as_ref()
            .map(|spec| spec.as_ref().and_then(|spec| self.level(spec, offset)));
        for alias in self.logger_aliases(&id) {
            alias.level = None;
            alias
                .handlers
                .values_mut()
                .for_each(|definite| *definite = false);
        }
        let root = self.logger(&id);
        root.handlers.clear();
        root.other = match handlers {
            RootHandlers::File(handler, _) => {
                root.handlers.insert(offset + handler, true);
                Some(false)
            }
            RootHandlers::Known(handlers, other) => {
                root.handlers
                    .extend(handlers.iter().map(|handler| (offset + handler, true)));
                *other
            }
        };
        root.occupied = root.occupancy_from_handlers();
        if let Some(level) = level {
            root.level = level;
        }
        if let Some(skipped) = skipped {
            root.merge(skipped);
        }
    }

    fn record(
        &mut self,
        origin: &LoggerId,
        severity: Option<i64>,
        auto_configure: bool,
        steps: &mut u64,
    ) -> Option<()> {
        if auto_configure {
            let root = self.logger(&LoggerId::root());
            if root.occupied != Some(true) {
                root.other = agree(root.occupied, Some(false)).map(|_| true);
                root.occupied = Some(true);
            }
        }
        let level = self.effective_level(origin);
        if severity
            .zip(self.disabled_through)
            .is_some_and(|(record, disabled)| record <= disabled)
            || below_threshold(severity, level)
        {
            return Some(());
        }
        let mut definite_path = true;
        let mut routes = BTreeMap::new();
        let name = match origin {
            LoggerId::Named(name) => name.as_str(),
            LoggerId::Opaque(_) => "",
        };
        let ancestry = std::iter::once(origin.clone()).chain(
            ancestors(name)
                .skip(1)
                .map(|name| LoggerId::Named(name.into())),
        );
        for ancestor in ancestry {
            *steps = steps.checked_sub(1)?;
            if let Some(logger) = self.loggers.get(&ancestor) {
                *steps = steps.checked_sub(logger.handlers.len() as u64)?;
                for (&handler, &definite) in &logger.handlers {
                    *routes.entry(handler).or_insert(false) |= definite_path && definite;
                }
                match logger.propagate {
                    Some(false) => break,
                    None => definite_path = false,
                    Some(true) => {}
                }
            } else if self.opaque_configuration {
                definite_path = false;
            }
        }
        let may_propagate = matches!(origin, LoggerId::Named(_))
            || self
                .loggers
                .get(origin)
                .is_none_or(|logger| logger.propagate != Some(false));
        for (id, logger) in &self.loggers {
            if may_propagate && origin.may_alias(id) {
                *steps = steps.checked_sub(logger.handlers.len() as u64)?;
                for handler in logger.handlers.keys() {
                    routes.entry(*handler).or_insert(false);
                }
            }
        }
        for (handler, definite) in routes {
            if let Some(handler) = self.handlers.get_mut(&handler)
                && !below_threshold(severity, handler.level)
            {
                handler
                    .logger_at_record
                    .observe(if definite { level } else { None });
                handler.handler_at_record.observe(handler.level);
            }
        }
        Some(())
    }

    fn invalidate(&mut self) {
        self.opaque_configuration = true;
        self.disabled_through = None;
        for handler in self.handlers.values_mut() {
            handler.level = None;
            handler.logger_at_record = Threshold::Invalidated;
            handler.handler_at_record = Threshold::Invalidated;
        }
        for logger in self.loggers.values_mut() {
            logger.level = None;
            logger.propagate = None;
            logger.other = None;
            logger.occupied = None;
            logger
                .handlers
                .values_mut()
                .for_each(|definite| *definite = false);
        }
    }

    fn merge(&mut self, other: Self) {
        self.disabled_through = agree(self.disabled_through, other.disabled_through);
        for (handler, next) in other.handlers {
            self.handlers
                .entry(handler)
                .and_modify(|previous| {
                    previous.level = agree(previous.level, next.level);
                    previous.logger_at_record.merge(next.logger_at_record);
                    previous.handler_at_record.merge(next.handler_at_record);
                })
                .or_insert(next);
        }
        let mut other_loggers = other.loggers;
        for (name, logger) in &mut self.loggers {
            logger.merge(
                other_loggers
                    .remove(name)
                    .unwrap_or_else(|| Logger::initial(name, other.opaque_configuration)),
            );
        }
        self.loggers
            .extend(other_loggers.into_iter().map(|(name, logger)| {
                let mut initial = Logger::initial(&name, self.opaque_configuration);
                initial.merge(logger);
                (name, initial)
            }));
        if !Rc::ptr_eq(&self.levels, &other.levels) {
            Rc::make_mut(&mut self.levels).join(&other.levels);
        }
        self.lookups
            .retain(|id, value| other.lookups.get(id) == Some(value));
        self.mappings
            .retain(|id, value| other.mappings.get(id) == Some(value));
        self.opaque_configuration |= other.opaque_configuration;
    }

    fn replay(
        &mut self,
        events: &[Event],
        offset: Handler,
        effects: Option<&[Option<u32>]>,
        steps: &mut u64,
        depth: u32,
        returned: &mut Option<Self>,
    ) -> Option<bool> {
        if depth >= crate::lang::frontend::MAX_WALK_DEPTH {
            return None;
        }
        let effect = |slot: u32| match effects {
            Some(effects) => effects.get(slot as usize).copied().flatten(),
            None => Some(slot),
        };
        for event in events {
            *steps = steps.checked_sub(1)?;
            match event {
                Event::Create(handler, slot) => {
                    self.create(offset + handler, slot.and_then(effect))
                }
                Event::Configure {
                    force,
                    level,
                    handlers,
                } => {
                    self.configure(*force, level, handlers, offset, &effect);
                }
                Event::SetHandler(handler, level) => {
                    let level = level.as_ref().and_then(|level| self.level(level, offset));
                    if let Some(handler) = self.handlers.get_mut(&(offset + handler)) {
                        handler.level = level;
                    }
                }
                Event::SetLogger(id, level) => {
                    let id = id.at_call(offset);
                    let level = level.as_ref().and_then(|level| self.level(level, offset));
                    for alias in self.logger_aliases(&id) {
                        alias.level = None;
                    }
                    self.logger(&id).level = level;
                }
                Event::Disable(level) => {
                    self.disabled_through =
                        level
                            .as_ref()
                            .and_then(|level| match self.raw_level(level, offset) {
                                Some(Level::Number(number)) => Some(number),
                                _ => None,
                            });
                }
                Event::Attach(id, handler, add) => {
                    let id = id.at_call(offset);
                    for alias in self.logger_aliases(&id) {
                        if !add {
                            alias
                                .handlers
                                .values_mut()
                                .for_each(|definite| *definite = false);
                        }
                        alias.other = None;
                        alias.occupied = alias.occupancy_from_handlers();
                    }
                    let logger = self.logger(&id);
                    match (handler, add) {
                        (Some(handler), true) => {
                            logger.handlers.insert(offset + handler, true);
                            logger.occupied = Some(true);
                        }
                        (Some(handler), false) => {
                            if logger.handlers.remove(&(offset + handler)).is_some() {
                                logger.occupied = logger.occupancy_from_handlers();
                            }
                        }
                        (None, true) => {
                            logger.other = Some(true);
                            logger.occupied = Some(true);
                        }
                        (None, false) => {
                            logger.other = None;
                            logger.occupied = None;
                            logger
                                .handlers
                                .values_mut()
                                .for_each(|definite| *definite = false);
                        }
                    }
                }
                Event::Propagate(id, propagate) => {
                    let id = id.at_call(offset);
                    for alias in self.logger_aliases(&id) {
                        alias.propagate = None;
                    }
                    self.logger(&id).propagate = Some(*propagate);
                }
                Event::Record(origin, severity, auto) => {
                    let severity =
                        severity
                            .as_ref()
                            .and_then(|level| match self.raw_level(level, offset) {
                                Some(Level::Number(number)) => Some(number),
                                _ => None,
                            });
                    self.record(&origin.at_call(offset), severity, *auto, steps)?;
                }
                Event::Return => {
                    merge_world(returned, std::mem::take(self));
                    return Some(false);
                }
                Event::RegisterLevel(registration) => {
                    let resolved = registration.as_ref().and_then(|(number, name)| {
                        match (
                            self.raw_level(number, offset)?,
                            self.raw_level(name, offset)?,
                        ) {
                            (Level::Number(number), Level::Name(name)) => Some((number, name)),
                            _ => None,
                        }
                    });
                    if let Some((number, name)) = resolved {
                        if Rc::strong_count(&self.levels) > 1 {
                            *steps = steps.checked_sub(self.levels.size() as u64)?;
                        }
                        let levels = Rc::make_mut(&mut self.levels);
                        levels.by_name.insert(name.clone(), number);
                        levels.by_number.insert(number, name);
                    } else {
                        self.levels = Rc::new(LevelNames {
                            by_name: HashMap::new(),
                            by_number: HashMap::new(),
                        });
                    }
                }
                Event::LookupLevel(id, level) => {
                    let result = match self.raw_level(level, offset) {
                        Some(Level::Name(name)) => {
                            self.levels.by_name.get(&name).copied().map(Level::Number)
                        }
                        Some(Level::Number(number)) => {
                            self.levels.by_number.get(&number).cloned().map(Level::Name)
                        }
                        _ => None,
                    };
                    let id = offset + id;
                    self.lookups.remove(&id);
                    if let Some(result) = result {
                        self.lookups.insert(id, result);
                    }
                }
                Event::SnapshotLevels(id) => {
                    self.mappings.insert(offset + id, Rc::clone(&self.levels));
                }
                Event::UnknownConfiguration => {
                    self.disabled_through = None;
                    let root = self.logger(&LoggerId::root());
                    root.occupied = None;
                    root.other = None;
                    root.level = None;
                    root.handlers
                        .values_mut()
                        .for_each(|definite| *definite = false);
                }
                Event::Invalidate => self.invalidate(),
                Event::Incomplete => return None,
                Event::Choice(arms) => {
                    let mut joined: Option<Self> = None;
                    for arm in arms {
                        let state_size = self.handlers.len()
                            + self.loggers.len()
                            + self.levels.size()
                            + self.lookups.len()
                            + self.mappings.len();
                        *steps = steps.checked_sub(state_size as u64)?;
                        let mut world = self.clone();
                        if world.replay(arm, offset, effects, steps, depth + 1, returned)? {
                            merge_world(&mut joined, world);
                        }
                    }
                    *self = match joined {
                        Some(joined) => joined,
                        None => return Some(false),
                    };
                }
                Event::Finally { body, cleanup } => {
                    let mut prior_returns = None;
                    let falls_through =
                        self.replay(body, offset, effects, steps, depth + 1, &mut prior_returns)?;
                    if let Some(mut exiting) = prior_returns
                        && exiting.replay(cleanup, offset, effects, steps, depth + 1, returned)?
                    {
                        merge_world(returned, exiting);
                    }
                    if !falls_through
                        || !self.replay(cleanup, offset, effects, steps, depth + 1, returned)?
                    {
                        return Some(false);
                    }
                }
                Event::Call {
                    offset: child,
                    effects: slots,
                    function,
                    ..
                } => {
                    *steps = steps.checked_sub(slots.len() as u64)?;
                    let mapped: Vec<_> = slots.iter().map(|slot| slot.and_then(effect)).collect();
                    let mut callee_returns = None;
                    let falls_through = self.replay(
                        &function.events,
                        offset + child,
                        Some(&mapped),
                        steps,
                        depth + 1,
                        &mut callee_returns,
                    )?;
                    if let Some(completed) = callee_returns {
                        if falls_through {
                            self.merge(completed);
                        } else {
                            *self = completed;
                        }
                    }
                }
            }
        }
        Some(true)
    }
}

fn merge_world(joined: &mut Option<World>, world: World) {
    match joined {
        Some(joined) => joined.merge(world),
        None => *joined = Some(world),
    }
}

fn below_threshold(severity: Option<i64>, threshold: Option<i64>) -> bool {
    severity
        .zip(threshold)
        .is_some_and(|(severity, threshold)| severity < threshold)
}

fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| {
        if name.is_empty() {
            None
        } else {
            Some(name.rsplit_once('.').map_or("", |(parent, _)| parent))
        }
    })
}

type Attributes = (u32, Option<i64>, Option<i64>);

/// A cursor over the completed top-level trace. Nested branch traces are
/// spliced into this trace at their join, where replay can consider all arms.
pub(super) struct Replay {
    world: World,
    cursor: Option<usize>,
    steps: u64,
}

impl Replay {
    pub(super) fn new(steps: u64) -> Self {
        Self {
            world: World::default(),
            cursor: Some(0),
            steps,
        }
    }

    fn advance(&mut self, events: &[Event]) -> Option<()> {
        let cursor = self.cursor.take()?;
        if !self.world.replay(
            events.get(cursor..)?,
            0,
            None,
            &mut self.steps,
            0,
            &mut None,
        )? {
            return None;
        }
        self.cursor = Some(events.len());
        Some(())
    }

    pub(super) fn root_occupied(&mut self, events: &[Event]) -> Option<bool> {
        self.advance(events)?;
        self.world.logger(&LoggerId::root()).occupied
    }

    pub(super) fn attributes(mut self, events: &[Event]) -> Option<Vec<Attributes>> {
        self.advance(events)?;
        let world = self.world;
        let mut configured = BTreeMap::<_, Threshold>::new();
        for (name, logger) in &world.loggers {
            let level = world.effective_level(name);
            for (handler, definite) in &logger.handlers {
                configured
                    .entry(*handler)
                    .or_default()
                    .merge(Threshold::from_level(if *definite { level } else { None }));
            }
        }
        Some(
            world
                .handlers
                .into_iter()
                .map(|(id, handler)| {
                    let configured = configured.get(&id).and_then(|level| level.level(None));
                    (
                        handler.slot,
                        handler.logger_at_record.level(configured),
                        handler.handler_at_record.level(handler.level),
                    )
                })
                .collect(),
        )
    }
}
