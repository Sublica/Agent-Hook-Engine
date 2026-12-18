use a4aa::hooks::{HookDescriptor, HookIntent, HookOps, HookSurface, NativeStatus};
use ahe::install::{
    bundle_conflicts_with, install_bundle_with, uninstall_bundle_with, HookEvent, Support,
};
use ahe::lifecycle::{self, Binding, Guard, Reaction, Spec};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Synthetic {
    descriptor: HookDescriptor,
    deliveries: AtomicUsize,
}

impl HookOps for Synthetic {
    fn descriptor(&self) -> &HookDescriptor {
        &self.descriptor
    }
    fn normalize(
        &self,
        _: HookEvent,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, &'static str> {
        self.deliveries.fetch_add(1, Ordering::SeqCst);
        Ok(input.clone())
    }
    fn capabilities(&self) -> Option<ahe::caps::HarnessCaps> {
        a4aa::hooks::operator("claude")?.capabilities()
    }
}

#[test]
fn previously_unknown_operator_drives_install_fire_and_cleanup() {
    let op = Synthetic {
        descriptor: HookDescriptor {
            id: "synthetic",
            surface: HookSurface::Claude {
                file: "settings.json",
                at: "hooks",
                events: &[HookEvent::PreToolUse],
            },
            config_path: "settings.json",
            native_status: NativeStatus::Native,
            native_note: "fixture",
            inheritance: ahe::Support::Unknown,
        },
        deliveries: AtomicUsize::new(0),
    };
    let base = std::env::temp_dir().join(format!("ahe-operator-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let original = "{\"preserve\":1}\n";
    fs::write(base.join("settings.json"), original).unwrap();
    let bindings = [Binding {
        name: "notify".into(),
        event: HookEvent::PreToolUse,
        reaction: Reaction::Prompt {
            text: "fixture".into(),
        },
        guard: Guard::OncePerSession,
        condition: None,
        matcher: None,
        timeout: None,
        intent: Some(HookIntent::Inject),
    }];
    let state = base.join("state");
    let state = state.to_str().unwrap();
    let support = lifecycle::capabilities_with(&op);
    assert!(support
        .iter()
        .any(|row| row.event == "pre-tool-use" && row.support == Support::Native));
    let plan = lifecycle::plan_with(&op, "demo", &bindings, state).unwrap();
    assert_eq!(plan.report[0].support, Support::Native);
    let bundle = lifecycle::bundle_with(&op, "demo", &bindings, state).unwrap();
    assert!(bundle.plan().is_err());
    assert!(bundle_conflicts_with(&base, &bundle, &[&op])
        .unwrap()
        .is_empty());
    install_bundle_with(&base, &bundle, &[&op]).unwrap();
    install_bundle_with(&base, &bundle, &[&op]).unwrap();
    let spec_path: PathBuf = base.join(&bundle.artifacts[0].path);
    let spec = Spec::from_json(&fs::read_to_string(&spec_path).unwrap()).unwrap();
    let output = lifecycle::fire_with(&op, &spec, &json!({}), "s", None);
    assert!(output.fired, "{:?}", output.diagnostics);
    assert_eq!(
        output.contract["hookSpecificOutput"]["additionalContext"],
        "fixture"
    );
    assert!(!lifecycle::fire_with(&op, &spec, &json!({}), "s", None).fired);
    assert_eq!(op.deliveries.load(Ordering::SeqCst), 2);
    assert!(uninstall_bundle_with(&base, "demo", &[]).is_err());
    let report = uninstall_bundle_with(&base, "demo", &[&op]).unwrap();
    assert!(report.ledger_removed && report.conflicts.is_empty());
    assert_eq!(
        fs::read_to_string(base.join("settings.json")).unwrap(),
        original
    );
    assert!(!spec_path.exists());
    fs::remove_dir_all(base).unwrap();
}
