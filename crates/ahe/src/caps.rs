//! Lifecycle and evaluation consult the operator supplied by the adapter.
pub use a4aa::hooks::runtime::caps::{HarnessCaps, ScopeCaps, HARNESSES};
use a4aa::hooks::{operator, HookOps};

pub fn capabilities_with(ops: &dyn HookOps) -> Option<HarnessCaps> {
    ops.capabilities()
}

pub fn capabilities(harness: &str) -> Option<HarnessCaps> {
    capabilities_with(operator(harness)?)
}
