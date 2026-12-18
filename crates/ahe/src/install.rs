//! Domain transactions over adapter-supplied installation plans.
pub mod apply;
pub mod bundle;

use a4aa::hooks::scope_relative;
pub use a4aa::hooks::{
    adapt, harnesses, merge, validate, Artifact, ExtensionKind, Harness, HookDecl, HookDescriptor,
    HookEvent, HookIntent, HookOps, HookSurface, InstallationPlan, NativeStatus, Support,
    SupportEntry, WriteMode,
};
pub use apply::{apply_plan, ApplyError, ApplyReport};
pub use bundle::{
    bundle_conflicts, bundle_conflicts_with, install_bundle, install_bundle_with, uninstall_bundle,
    uninstall_bundle_with, Bundle, BundleConflict, InstallError, InstallReport, UninstallError,
    UninstallReport,
};

/// The engine's own namespace under `root`. Artifact targets may only be
/// lifecycle-spec files below it; the bundle ledger store
/// ([`LEDGER_DIR`]) and pending records ([`PENDING_DIR`]) are never
/// artifact targets — a plan deserialized from an untrusted file cannot
/// aim a write at the record of the installation itself.
pub(crate) const ENGINE_NAMESPACE: &str = ".ahe";
/// Installed-bundle ledger records live under `<root>/.ahe/bundles/`.
pub(crate) const LEDGER_DIR: &str = ".ahe/bundles";
/// Records of an install that crashed mid-application live under
/// `<root>/.ahe/pending/` until the install commits or an uninstall
/// restores what was written.
pub(crate) const PENDING_DIR: &str = ".ahe/pending";
