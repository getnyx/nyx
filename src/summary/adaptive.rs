//! Stage boundaries for adaptive summaries. Recursive workers can only use
//! the intersection-closed projection. A later consumer compiles a new
//! projection from the exact selector stored in the stable summary.

use std::cell::Cell;

thread_local! {
    // None means the reader is outside an SCC. Some(true) means at
    // least one caller lost precision to a closed cover in this file.
    static ITERATING: Cell<Option<bool>> = const { Cell::new(None) };
}

pub(crate) struct Iteration(Option<bool>);

impl Iteration {
    pub(crate) fn enter() -> Self {
        Self(ITERATING.replace(Some(false)))
    }

    pub(crate) fn active() -> bool {
        ITERATING.get().is_some()
    }

    pub(crate) fn request_publication() {
        if Self::active() {
            ITERATING.set(Some(true));
        }
    }

    pub(crate) fn needs_publication(&self) -> bool {
        ITERATING.get() == Some(true)
    }
}

impl Drop for Iteration {
    fn drop(&mut self) {
        ITERATING.set(self.0);
    }
}
