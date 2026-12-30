//! ahe — Agent Hook Engine: agent lifecycle-hook engine.
//!
//! One hook program, written once in the DSL ([`model`]), is evaluated by the
//! engine and lowered onto each agent harness's native hook surface — the
//! per-harness reality lives in [`caps`].
//!
//! Core principle: extract universal primitives that cover every agent
//! harness. A harness-specific capability is not rejected — it is converted
//! into a primitive that other harnesses may record as unsupported. The
//! capability matrix that falls out of this is itself the scoreboard for how
//! well each harness exposes hooks.

pub mod caps;
pub mod check;
mod context;
pub mod defense;
pub use a4aa::hooks::runtime::{emit, freshness, ActionKind, HookEvent, Support};
pub mod eval;
pub mod install;
pub mod lifecycle;
pub mod model;
pub mod scope;
pub mod verdict;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_level_and_lifecycle_events_stay_distinct() {
        // Conflating them once produced first-turn-only distills — pin the
        // wire names, not just enum identity.
        assert_eq!(
            serde_json::from_str::<HookEvent>("\"stop\"").unwrap(),
            HookEvent::Stop
        );
        assert_eq!(
            serde_json::from_str::<HookEvent>("\"session_end\"").unwrap(),
            HookEvent::SessionEnd
        );
    }

    #[test]
    fn explicit_spellings_match_serde_and_stay_unique() {
        // `dsl_name` is the non-allocating twin of serde's snake_case rename;
        // a divergence would make checks and programs disagree about an event.
        let mut dsl = std::collections::BTreeSet::new();
        let mut pascal = std::collections::BTreeSet::new();
        for &event in HookEvent::ALL {
            let serde_name = serde_json::to_value(event).unwrap();
            assert_eq!(serde_name, event.dsl_name(), "{event:?}");
            assert!(dsl.insert(event.dsl_name()), "{event:?}");
            assert!(pascal.insert(event.pascal_name()), "{event:?}");
        }
        // The union vocabulary is exhaustive over the enum.
        assert_eq!(dsl.len(), HookEvent::ALL.len());
    }
}
