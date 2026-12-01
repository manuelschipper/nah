//! Invocation-scoped condition budget and reservations for retained and scratch evidence.

use std::{cell::RefCell, rc::Rc};

thread_local! {
    static CONDITION_BUDGET: RefCell<Option<Rc<crate::nest::Budget>>> = const { RefCell::new(None) };
}

pub(crate) struct ConditionScope(Option<Rc<crate::nest::Budget>>);
impl Drop for ConditionScope {
    fn drop(&mut self) {
        CONDITION_BUDGET.with(|slot| {
            slot.replace(self.0.take());
        });
    }
}
pub(crate) fn enter_budget(budget: Rc<crate::nest::Budget>) -> ConditionScope {
    ConditionScope(CONDITION_BUDGET.with(|slot| slot.replace(Some(budget))))
}

pub(crate) fn invocation_timed_out() -> bool {
    CONDITION_BUDGET.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|budget| budget.timed_out())
    })
}

/// Live condition evidence and composition scratch return their bytes when dropped.
/// Work charges remain spent; retained effects have their own byte charges.
pub(crate) struct ConditionReservation {
    budget: Option<Rc<crate::nest::Budget>>,
    bytes: u64,
}

impl ConditionReservation {
    pub(crate) fn new(budget: Rc<crate::nest::Budget>) -> Self {
        Self {
            budget: Some(budget),
            bytes: 0,
        }
    }

    pub(crate) fn current() -> Self {
        Self {
            budget: CONDITION_BUDGET.with(|slot| slot.borrow().clone()),
            bytes: 0,
        }
    }

    pub(crate) fn charge(&mut self, steps: u64, bytes: u64) -> bool {
        match &self.budget {
            Some(budget) => {
                if !budget.try_charge_condition(steps, bytes) {
                    return false;
                }
                self.bytes += bytes;
                true
            }
            None => (0..steps).all(|_| crate::limits::summary_step()),
        }
    }
}

impl Drop for ConditionReservation {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.release_bytes(self.bytes);
        }
    }
}
