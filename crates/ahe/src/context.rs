use crate::model::{collect_expr, Declarations, Expr, Patterns};
use std::collections::{HashMap, HashSet};

/// Inputs for one evaluation. Host values never enter compiled or persisted state.
pub struct EvalContext<'a> {
    pub(crate) patterns: &'a Patterns<'a>,
    pub(crate) env: HashMap<&'a str, String>,
}

impl<'a> EvalContext<'a> {
    pub fn new(patterns: &'a Patterns<'a>, env: HashMap<&'a str, String>) -> Self {
        Self { patterns, env }
    }

    pub(crate) fn for_hook(patterns: &'a Patterns<'a>) -> Self {
        Self::new(patterns, host_values(&patterns.env_keys))
    }

    pub(crate) fn for_expression(patterns: &'a Patterns<'a>, expr: &'a Expr) -> Self {
        let mut declarations = Declarations::default();
        collect_expr(expr, &mut declarations);
        Self::new(patterns, host_values(&declarations.env_keys))
    }
}

fn host_values<'a>(keys: &HashSet<&'a str>) -> HashMap<&'a str, String> {
    keys.iter()
        .filter_map(|&key| std::env::var(key).ok().map(|text| (key, text)))
        .collect()
}
