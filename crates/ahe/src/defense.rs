//! Multi-harness `PreToolUse` defense hook compilation, transactional mounting,
//! anti-self-tamper inspection, and per-harness wire verdict rendering.
//!
//! This module extends AHE's installation and scope engines with a fail-closed
//! pre-execution defense layer:
//! - Enforcing [`HookOps`] operators for harnesses whose upstream `a4aa`
//!   catalog entry is either absent (`gemini` CLI `.gemini/settings.json`
//!   `hooks.BeforeTool`, workspace-local `claude-local`
//!   `.claude/settings.local.json`) or observational-only (`opencode`,
//!   `opencode-project`, and `kilocode` `'tool.execute.before'` plugins that
//!   abort tool execution by throwing on a block verdict or non-zero exit).
//! - Target-aware command binding (`{harness}` substitution) so a single
//!   transactional [`Bundle`] mounts per-harness invocations under one ledger.
//! - Deterministic [`ToolInvocation`] extraction (including `apply_patch` /
//!   unified-diff headers and shell redirections) paired with
//!   [`SelfTamperPolicy`] to prevent an agent from editing, deleting, linking
//!   over, or redirecting onto its own hook configurations or protected `PATH`
//!   shim directories.
//! - Host-accurate [`render_hook_outcome`] lowering that abstains (`{}` or
//!   Cursor `{"continue":true}`) when clean so host permission prompts are
//!   never silently auto-approved.

use crate::install::{
    apply_plan, bundle_conflicts_with, harnesses, install_bundle_with, uninstall_bundle_with,
    ApplyError, ApplyReport, Artifact, Bundle, BundleConflict, HookDecl, HookDescriptor,
    HookEvent as InstallEvent, HookIntent, HookOps, HookSurface, InstallError, InstallReport,
    InstallationPlan, NativeStatus, Support, UninstallError, UninstallReport, WriteMode,
};
use crate::model::{Expr, Text};
use crate::scope::{PathPredicate, Scope, ScopeRule, ScopeVerdict};
use crate::HookEvent;
pub use aor_defense_core::{
    extract_patch_paths, render_hook_outcome, HookOutcome, SelfTamperPolicy, TamperTarget,
    TamperViolation, ToolInvocation, DEFENSE_SHIM_DIR_ENV,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fmt;
use std::path::{Path, PathBuf};

/// Default harness catalog targets compiled into a cross-harness defense bundle.
/// Every target writes to a distinct scope-relative artifact path.
pub const DEFAULT_DEFENSE_TARGETS: &[&str] = &[
    "claude",
    "codex",
    "gemini",
    "opencode",
    "opencode-project",
    "kilocode",
    "cursor",
    "antigravity",
    "devin",
    "commandcode",
    "grok",
    "copilot",
];

/// Project-root harness targets suitable for workspace or `LayerFS` overlay mounting.
pub const WORKSPACE_DEFENSE_TARGETS: &[&str] = &[
    "claude",
    "claude-local",
    "codex",
    "gemini",
    "opencode-project",
    "cursor",
];

/// Quote a single CLI token safely for hook-runner `sh -c` / `cmd` execution,
/// preserving spaces in application bundle or user directory paths.
pub fn shell_quote_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'=')
        })
    {
        return arg.to_owned();
    }
    #[cfg(windows)]
    {
        let escaped = arg.replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
    #[cfg(not(unix))]
    #[cfg(not(windows))]
    {
        let escaped = arg.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
    #[cfg(unix)]
    {
        let escaped = arg.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

/// Format an executable path and fixed arguments as a shell-safe command prefix.
pub fn shell_quote_command(program: &Path, args: &[&str]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(shell_quote_arg(&program.to_string_lossy()));
    for arg in args {
        parts.push(shell_quote_arg(arg));
    }
    parts.join(" ")
}

/// Configuration for compiling and mounting mandatory pre-execution defense hooks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenseHookConfig {
    /// Ledger and bundle identifier (filename-safe, e.g. `"orditela-defense"`).
    pub bundle_name: String,
    /// Hook shell command template. When `{harness}` appears in the template,
    /// each target operator substitutes its canonical runtime harness id.
    pub command_template: String,
    /// Per-invocation timeout in seconds recorded in stores that carry one.
    pub timeout_secs: Option<u64>,
    /// Target operator ids from [`defense_operators`].
    pub targets: Vec<String>,
}

impl DefenseHookConfig {
    /// Build a configuration from a raw command template (e.g.
    /// `"'/usr/local/bin/defense-guard' hook --harness {harness}"`).
    pub fn new(bundle_name: impl Into<String>, command_template: impl Into<String>) -> Self {
        Self {
            bundle_name: bundle_name.into(),
            command_template: command_template.into(),
            timeout_secs: Some(15),
            targets: DEFAULT_DEFENSE_TARGETS
                .iter()
                .map(|target| (*target).to_owned())
                .collect(),
        }
    }

    /// Build a configuration for an immutable defense binary and subcommand
    /// arguments, quoting paths with spaces and appending `--harness {harness}`.
    pub fn for_binary(
        bundle_name: impl Into<String>,
        binary_path: impl AsRef<Path>,
        subcommand_args: &[&str],
    ) -> Self {
        let base = shell_quote_command(binary_path.as_ref(), subcommand_args);
        Self::new(bundle_name, format!("{base} --harness {{harness}}"))
    }

    /// Override the target harness list.
    pub fn with_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Override the per-hook timeout in seconds.
    pub fn with_timeout_secs(mut self, timeout_secs: Option<u64>) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }

    /// Render the concrete hook command for `harness`.
    pub fn command_for_harness(&self, harness: &str) -> String {
        if self.command_template.contains("{harness}") {
            self.command_template
                .replace("{harness}", &shell_quote_arg(harness))
        } else {
            self.command_template.clone()
        }
    }
}

/// Failure applying a stateless defense installation plan.
#[derive(Debug)]
pub enum DefenseApplyError {
    /// Manifest or target validation failed before touching the filesystem.
    Plan(Vec<String>),
    /// Writing or merging an artifact failed (already-touched files rolled back).
    Apply(ApplyError),
}

impl fmt::Display for DefenseApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(issues) => write!(f, "invalid defense hook plan: {}", issues.join("; ")),
            Self::Apply(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for DefenseApplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Plan(_) => None,
            Self::Apply(err) => Some(err),
        }
    }
}

// --------------------- Enforcing Cross-Harness Operators -------------------

const GEMINI_CLI_MAP: &[(InstallEvent, &str)] = &[
    (InstallEvent::SessionStart, "SessionStart"),
    (InstallEvent::SessionEnd, "SessionEnd"),
    (InstallEvent::UserPromptSubmit, "BeforeAgent"),
    (InstallEvent::PreToolUse, "BeforeTool"),
    (InstallEvent::PostToolUse, "AfterTool"),
    (InstallEvent::PostAgentResponse, "AfterAgent"),
    (InstallEvent::PreCompaction, "PreCompress"),
    (InstallEvent::Notification, "Notification"),
];

const CODEX_ENFORCE_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "codex",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::Claude {
        file: ".codex/hooks.json",
        at: "hooks",
        events: &[
            InstallEvent::SessionStart,
            InstallEvent::UserPromptSubmit,
            InstallEvent::PreToolUse,
            InstallEvent::PermissionRequest,
            InstallEvent::PostToolUse,
            InstallEvent::Stop,
            InstallEvent::SubagentStart,
            InstallEvent::SubagentStop,
        ],
    },
    config_path: "{home}/.codex/hooks.json hooks",
    native_status: NativeStatus::Native,
    native_note: "Codex hooks.json top-level hooks wrapper",
};

const ANTIGRAVITY_ENFORCE_MAP: &[(InstallEvent, &str)] = &[
    (InstallEvent::SessionStart, "SessionStart"),
    (InstallEvent::PreToolUse, "PreToolUse"),
    (InstallEvent::PostToolUse, "PostToolUse"),
    (InstallEvent::UserPromptSubmit, "PreInvocation"),
    (InstallEvent::PostAgentResponse, "PostInvocation"),
    (InstallEvent::Stop, "Stop"),
];

const ANTIGRAVITY_ENFORCE_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "antigravity",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::None,
    config_path: "{home}/.gemini/config/hooks.json",
    native_status: NativeStatus::Native,
    native_note: "Antigravity named bundle with matcher+hooks PreToolUse grouping",
};

const GEMINI_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "gemini",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::None,
    config_path: "{home}/.gemini/settings.json hooks",
    native_status: NativeStatus::Native,
    native_note: "Gemini CLI settings.json BeforeTool/AfterTool hooks",
};

const CLAUDE_LOCAL_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "claude-local",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::Claude {
        file: ".claude/settings.local.json",
        at: "hooks",
        events: &[
            InstallEvent::SessionStart,
            InstallEvent::SessionEnd,
            InstallEvent::UserPromptSubmit,
            InstallEvent::PreToolUse,
            InstallEvent::PostToolUse,
            InstallEvent::PostToolUseFailure,
            InstallEvent::PermissionRequest,
            InstallEvent::Stop,
            InstallEvent::StopFailure,
            InstallEvent::SubagentStart,
            InstallEvent::SubagentStop,
            InstallEvent::Notification,
            InstallEvent::PreCompaction,
            InstallEvent::TeammateIdle,
        ],
    },
    config_path: "{workspace}/.claude/settings.local.json hooks",
    native_status: NativeStatus::Native,
    native_note: "Claude workspace-local settings.local.json hooks",
};

const OPENCODE_ENFORCE_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "opencode",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::None,
    config_path: "{home}/.config/opencode/plugins/ahe-defense.js",
    native_status: NativeStatus::Native,
    native_note: "OpenCode enforcing tool.execute.before plugin",
};

const OPENCODE_PROJECT_ENFORCE_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "opencode-project",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::None,
    config_path: "{workspace}/.opencode/plugins/ahe-defense.js",
    native_status: NativeStatus::Native,
    native_note: "OpenCode workspace-local enforcing tool.execute.before plugin",
};

const KILOCODE_ENFORCE_DESCRIPTOR: HookDescriptor = HookDescriptor {
    id: "kilocode",
    inheritance: crate::Support::Unknown,
    surface: HookSurface::None,
    config_path: "{home}/.config/kilo/plugin/ahe-defense.js",
    native_status: NativeStatus::Native,
    native_note: "Kilo Code enforcing tool.execute.before plugin",
};

fn substitute_harness(declarations: &[HookDecl], runtime_harness: &str) -> Vec<HookDecl> {
    let quoted = shell_quote_arg(runtime_harness);
    declarations
        .iter()
        .map(|decl| {
            let mut next = decl.clone();
            if next.command.contains("{harness}") {
                next.command = next.command.replace("{harness}", &quoted);
            }
            next
        })
        .collect()
}

struct TargetBoundStandardOps {
    descriptor: &'static HookDescriptor,
    runtime_harness: &'static str,
}

impl HookOps for TargetBoundStandardOps {
    fn descriptor(&self) -> &HookDescriptor {
        self.descriptor
    }

    fn capabilities(&self) -> Option<crate::caps::HarnessCaps> {
        crate::caps::capabilities(self.runtime_harness)
    }

    fn lower(&self, declarations: &[HookDecl]) -> InstallationPlan {
        let bound = substitute_harness(declarations, self.runtime_harness);
        crate::install::adapt(&self.descriptor.surface, &bound)
    }
}

struct GeminiCliOps;

impl HookOps for GeminiCliOps {
    fn descriptor(&self) -> &HookDescriptor {
        &GEMINI_DESCRIPTOR
    }

    fn native_key(&self, event: InstallEvent) -> Option<&'static str> {
        GEMINI_CLI_MAP
            .iter()
            .find(|(mapped, _)| *mapped == event)
            .map(|(_, native)| *native)
    }

    fn support(&self, event: InstallEvent, _intent: HookIntent) -> Support {
        if self.native_key(event).is_some() {
            Support::Native
        } else {
            Support::Unsupported
        }
    }

    fn destination(&self, relative: &Path) -> Option<WriteMode> {
        (relative == Path::new(".gemini/settings.json")).then(|| WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        })
    }

    fn lower(&self, declarations: &[HookDecl]) -> InstallationPlan {
        let bound = substitute_harness(declarations, "gemini");
        let mut events = Map::new();
        let mut report = Vec::with_capacity(bound.len());
        for hook in &bound {
            let item = format!("hooks.{}", hook.event.kebab_name());
            if let Some(native_name) = self.native_key(hook.event) {
                let mut cmd = json!({
                    "type": "command",
                    "command": hook.command,
                });
                if let Some(timeout) = hook.timeout {
                    // Gemini CLI interprets hook `timeout` in milliseconds.
                    cmd["timeout"] = json!(timeout.saturating_mul(1_000));
                }
                let mut entry = json!({ "hooks": [cmd] });
                if let Some(matcher) = &hook.matcher {
                    entry["matcher"] = json!(matcher);
                }
                if let Value::Array(arr) = events
                    .entry(native_name.to_owned())
                    .or_insert_with(|| Value::Array(Vec::new()))
                {
                    arr.push(entry);
                }
                report.push(crate::install::SupportEntry {
                    item,
                    support: Support::Native,
                    note: Some(format!("Gemini CLI {native_name}")),
                });
            } else {
                report.push(crate::install::SupportEntry {
                    item,
                    support: Support::Unsupported,
                    note: Some("event not exposed by Gemini CLI settings.json".to_owned()),
                });
            }
        }
        let mut artifacts = Vec::new();
        if !events.is_empty() {
            if let Ok(artifact) = serde_json::from_value::<Artifact>(json!({
                "path": ".gemini/settings.json",
                "content": serde_json::to_string_pretty(&Value::Object(events)).unwrap_or_default(),
                "mode": { "kind": "json-merge", "at": "hooks" },
            })) {
                artifacts.push(artifact);
            }
        }
        InstallationPlan { artifacts, report }
    }
}

struct AntigravityDefenseOps;

impl HookOps for AntigravityDefenseOps {
    fn descriptor(&self) -> &HookDescriptor {
        &ANTIGRAVITY_ENFORCE_DESCRIPTOR
    }

    fn capabilities(&self) -> Option<crate::caps::HarnessCaps> {
        crate::caps::capabilities("antigravity")
    }

    fn native_key(&self, event: InstallEvent) -> Option<&'static str> {
        ANTIGRAVITY_ENFORCE_MAP
            .iter()
            .find(|(mapped, _)| *mapped == event)
            .map(|(_, native)| *native)
    }

    fn support(&self, event: InstallEvent, _intent: HookIntent) -> Support {
        if self.native_key(event).is_some() {
            Support::Adapted
        } else {
            Support::Unsupported
        }
    }

    fn destination(&self, relative: &Path) -> Option<WriteMode> {
        (relative == Path::new(".gemini/config/hooks.json"))
            .then(|| WriteMode::JsonMerge { at: String::new() })
    }

    fn normalize(&self, _event: InstallEvent, payload: &Value) -> Result<Value, &'static str> {
        let mut fields = payload.as_object().ok_or("invalid hook payload")?.clone();
        if let Some(tc) = fields
            .get("toolCall")
            .or_else(|| fields.get("tool_call"))
            .and_then(Value::as_object)
            .cloned()
        {
            if !fields.contains_key("tool_name") {
                if let Some(name) = ["name", "tool_name", "toolName", "tool"]
                    .iter()
                    .find_map(|k| tc.get(*k))
                    .cloned()
                {
                    fields.insert("tool_name".to_owned(), name);
                }
            }
            if !fields.contains_key("tool_input") {
                if let Some(args) = ["args", "arguments", "input", "tool_input"]
                    .iter()
                    .find_map(|k| tc.get(*k))
                    .cloned()
                {
                    fields.insert("tool_input".to_owned(), args);
                }
            }
        }
        Ok(Value::Object(fields))
    }

    fn lower(&self, declarations: &[HookDecl]) -> InstallationPlan {
        let bound = substitute_harness(declarations, "antigravity");
        let mut bundle = Map::new();
        let mut report = Vec::with_capacity(bound.len());
        let mut any = false;
        for hook in &bound {
            let item = format!("hooks.{}", hook.event.kebab_name());
            if let Some(native_name) = self.native_key(hook.event) {
                any = true;
                let mut cmd = json!({
                    "type": "command",
                    "command": hook.command,
                });
                if let Some(timeout) = hook.timeout {
                    cmd["timeout"] = json!(timeout);
                }
                let entry = if matches!(
                    hook.event,
                    InstallEvent::PreToolUse | InstallEvent::PostToolUse
                ) {
                    json!({
                        "matcher": hook.matcher.as_deref().unwrap_or(".*"),
                        "hooks": [cmd],
                    })
                } else {
                    cmd
                };
                if let Value::Array(arr) = bundle
                    .entry(native_name.to_owned())
                    .or_insert_with(|| Value::Array(Vec::new()))
                {
                    arr.push(entry);
                }
                report.push(crate::install::SupportEntry {
                    item,
                    support: Support::Adapted,
                    note: Some(format!("Antigravity {native_name}")),
                });
            } else {
                report.push(crate::install::SupportEntry {
                    item,
                    support: Support::Unsupported,
                    note: Some("no Antigravity bundle event equivalent".to_owned()),
                });
            }
        }
        let mut artifacts = Vec::new();
        if any {
            bundle.insert("enabled".to_owned(), json!(true));
            if let Ok(artifact) = serde_json::from_value::<Artifact>(json!({
                "path": ".gemini/config/hooks.json",
                "content": serde_json::to_string_pretty(&json!({ "ahe-defense": bundle }))
                    .unwrap_or_default(),
                "mode": { "kind": "json-merge", "at": "" },
            })) {
                artifacts.push(artifact);
            }
        }
        InstallationPlan { artifacts, report }
    }
}

struct EnforcingOpenCodeOps {
    descriptor: &'static HookDescriptor,
    plugin_file: &'static str,
    runtime_harness: &'static str,
}

impl HookOps for EnforcingOpenCodeOps {
    fn descriptor(&self) -> &HookDescriptor {
        self.descriptor
    }

    fn native_key(&self, event: InstallEvent) -> Option<&'static str> {
        match event {
            InstallEvent::PreToolUse => Some("tool.execute.before"),
            _ => None,
        }
    }

    fn support(&self, event: InstallEvent, intent: HookIntent) -> Support {
        if event == InstallEvent::PreToolUse
            && matches!(intent, HookIntent::Enforce | HookIntent::Notify)
        {
            Support::Adapted
        } else {
            Support::Unsupported
        }
    }

    fn destination(&self, relative: &Path) -> Option<WriteMode> {
        (relative == Path::new(self.plugin_file)).then_some(WriteMode::Create)
    }

    fn lower(&self, declarations: &[HookDecl]) -> InstallationPlan {
        let bound = substitute_harness(declarations, self.runtime_harness);
        let mut admitted = Vec::new();
        let mut report = Vec::with_capacity(bound.len());
        for hook in &bound {
            let item = format!("hooks.{}", hook.event.kebab_name());
            if hook.event == InstallEvent::PreToolUse
                && matches!(hook.intent, HookIntent::Enforce | HookIntent::Notify)
            {
                admitted.push(hook);
                report.push(crate::install::SupportEntry {
                    item,
                    support: Support::Adapted,
                    note: Some("enforcing tool.execute.before plugin veto".to_owned()),
                });
            } else {
                report.push(crate::install::SupportEntry {
                    item,
                    support: Support::Unsupported,
                    note: Some("enforcing plugin binds PreToolUse only".to_owned()),
                });
            }
        }
        let mut artifacts = Vec::new();
        if !admitted.is_empty() {
            if let Ok(artifact) = serde_json::from_value::<Artifact>(json!({
                "path": self.plugin_file,
                "content": render_enforcing_opencode_plugin(&admitted),
                "mode": { "kind": "create" },
            })) {
                artifacts.push(artifact);
            }
        }
        InstallationPlan { artifacts, report }
    }
}

const OPENCODE_ENFORCE_RUNNER: &str = "\
// @ahe-defense-managed
import { spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';

const aheNormalizePayload = (input, output) => {
  const src = (input && typeof input === 'object') ? input : {};
  const out = (output && typeof output === 'object') ? output : {};
  const toolName = src.tool ?? src.tool_name ?? src.toolName ?? src.name ?? 'unknown';
  const toolInput = out.args ?? src.tool_input ?? src.toolInput ?? src.args ?? out;
  const sessionId = src.session_id ?? src.sessionID ?? src.sessionId ?? 'default';
  return {
    hook_event_name: 'PreToolUse',
    session_id: sessionId,
    tool_name: toolName,
    tool_input: toolInput,
    raw_input: { input: src, output: out },
  };
};

const aheEnforce = (command, timeoutMs, matcherRe, input, output) =>
  new Promise((resolve, reject) => {
    const payload = aheNormalizePayload(input, output);
    if (matcherRe && !new RegExp(matcherRe).test(String(payload.tool_name ?? ''))) {
      resolve();
      return;
    }
    const child = spawn(command, { shell: true, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');
    let stdout = '';
    let stdoutBytes = 0;
    let stdoutOverflow = false;
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      stdoutBytes += buf.length;
      if (stdoutBytes > 65536) {
        stdoutOverflow = true;
        return;
      }
      stdout += stdoutDecoder.write(buf);
    });
    child.stderr.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (stderr.length < 16384) stderr += stderrDecoder.write(buf);
    });
    const releasePipes = () => {
      try { child.stdout.destroy(); } catch {}
      try { child.stderr.destroy(); } catch {}
    };
    let settled = false;
    const deny = (reason) => {
      if (settled) return;
      settled = true;
      reject(new Error(reason || '[ahe-defense] blocked by PreToolUse defense hook'));
    };
    const allow = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    const timer = timeoutMs == null ? null : setTimeout(() => {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
      releasePipes();
      deny('[ahe-defense] PreToolUse defense hook timed out (fail-closed)');
    }, timeoutMs);
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify(payload));
    child.once('error', (error) => {
      if (timer) clearTimeout(timer);
      releasePipes();
      deny(`[ahe-defense] failed to execute defense hook: ${String(error)}`);
    });
    child.once('close', (code, signal) => {
      if (timer) clearTimeout(timer);
      releasePipes();
      stdout += stdoutDecoder.end();
      stderr += stderrDecoder.end();
      if (stdoutOverflow) {
        deny('[ahe-defense] defense hook stdout exceeded 64 KiB (fail-closed)');
        return;
      }
      let parsed = null;
      let parseOk = false;
      const trimmed = stdout.trim();
      if (trimmed.length > 0) {
        try {
          const candidate = JSON.parse(trimmed);
          if (candidate !== null && typeof candidate === 'object' && !Array.isArray(candidate)) {
            parsed = candidate;
            parseOk = true;
          }
        } catch {}
      }
      const hso = (parsed && typeof parsed.hookSpecificOutput === 'object') ? parsed.hookSpecificOutput : null;
      const jsonBlocked = Boolean(
        parsed && (
          parsed.decision === 'block' ||
          parsed.decision === 'deny' ||
          parsed.permission === 'deny' ||
          parsed.blocked === true ||
          parsed.continue === false ||
          (hso && hso.permissionDecision === 'deny')
        )
      );
      if (jsonBlocked || signal || code !== 0 || !parseOk) {
        const reason = (parsed && typeof parsed.reason === 'string' && parsed.reason)
          || (hso && typeof hso.permissionDecisionReason === 'string' && hso.permissionDecisionReason)
          || stderr.trim()
          || (!parseOk && !signal && code === 0
              ? '[ahe-defense] defense hook returned empty or invalid JSON contract (fail-closed)'
              : (signal ? `[ahe-defense] defense hook killed by ${signal}` : `[ahe-defense] defense hook exited ${code}`));
        deny(reason);
        return;
      }
      allow();
    });
  });
";

fn render_enforcing_opencode_plugin(hooks: &[&HookDecl]) -> String {
    let mut body = String::from(OPENCODE_ENFORCE_RUNNER);
    body.push_str("\nexport const aheDefenseHooks = async () => ({\n");
    body.push_str("  'tool.execute.before': async (input, output) => {\n");
    for hook in hooks {
        let command = serde_json::to_string(&hook.command).unwrap_or_else(|_| "\"\"".to_owned());
        let timeout = match hook.timeout {
            Some(secs) => secs.saturating_mul(1_000).to_string(),
            None => "null".to_owned(),
        };
        let matcher = match &hook.matcher {
            Some(re) => serde_json::to_string(re).unwrap_or_else(|_| "null".to_owned()),
            None => "null".to_owned(),
        };
        body.push_str(&format!(
            "    await aheEnforce({command}, {timeout}, {matcher}, input, output);\n"
        ));
    }
    body.push_str("  },\n});\nexport default aheDefenseHooks;\n");
    body
}

static CLAUDE_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &harnesses::CLAUDE,
    runtime_harness: "claude",
};
static CLAUDE_LOCAL_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &CLAUDE_LOCAL_DESCRIPTOR,
    runtime_harness: "claude",
};
static CODEX_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &CODEX_ENFORCE_DESCRIPTOR,
    runtime_harness: "codex",
};
static GEMINI_DEFENSE_OPS: GeminiCliOps = GeminiCliOps;
static OPENCODE_DEFENSE_OPS: EnforcingOpenCodeOps = EnforcingOpenCodeOps {
    descriptor: &OPENCODE_ENFORCE_DESCRIPTOR,
    plugin_file: ".config/opencode/plugins/ahe-defense.js",
    runtime_harness: "opencode",
};
static OPENCODE_PROJECT_DEFENSE_OPS: EnforcingOpenCodeOps = EnforcingOpenCodeOps {
    descriptor: &OPENCODE_PROJECT_ENFORCE_DESCRIPTOR,
    plugin_file: ".opencode/plugins/ahe-defense.js",
    runtime_harness: "opencode",
};
static KILOCODE_DEFENSE_OPS: EnforcingOpenCodeOps = EnforcingOpenCodeOps {
    descriptor: &KILOCODE_ENFORCE_DESCRIPTOR,
    plugin_file: ".config/kilo/plugin/ahe-defense.js",
    runtime_harness: "kilocode",
};
static CURSOR_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &harnesses::CURSOR,
    runtime_harness: "cursor",
};
static ANTIGRAVITY_DEFENSE_OPS: AntigravityDefenseOps = AntigravityDefenseOps;
static DEVIN_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &harnesses::DEVIN,
    runtime_harness: "devin",
};
static COMMAND_CODE_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &harnesses::COMMAND_CODE,
    runtime_harness: "commandcode",
};
static GROK_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &harnesses::GROK,
    runtime_harness: "grok",
};
static COPILOT_DEFENSE_OPS: TargetBoundStandardOps = TargetBoundStandardOps {
    descriptor: &harnesses::COPILOT,
    runtime_harness: "copilot",
};

/// Operator registry for pre-execution defense bundles, combining upstream
/// `a4aa` stores with Gemini CLI and enforcing OpenCode/Kilo Code plugins.
pub fn defense_operators() -> Vec<&'static dyn HookOps> {
    vec![
        &CLAUDE_DEFENSE_OPS,
        &CLAUDE_LOCAL_DEFENSE_OPS,
        &CODEX_DEFENSE_OPS,
        &GEMINI_DEFENSE_OPS,
        &OPENCODE_DEFENSE_OPS,
        &OPENCODE_PROJECT_DEFENSE_OPS,
        &KILOCODE_DEFENSE_OPS,
        &CURSOR_DEFENSE_OPS,
        &ANTIGRAVITY_DEFENSE_OPS,
        &DEVIN_DEFENSE_OPS,
        &COMMAND_CODE_DEFENSE_OPS,
        &GROK_DEFENSE_OPS,
        &COPILOT_DEFENSE_OPS,
    ]
}

/// Build the cross-harness [`Bundle`] declaring mandatory pre-execution hooks
/// (`PreToolUse`, `PermissionRequest`, `PreShellExec`, `PreMcpExec`).
pub fn defense_bundle(config: &DefenseHookConfig) -> Bundle {
    let decl = |event: InstallEvent| HookDecl {
        event,
        command: config.command_template.clone(),
        intent: HookIntent::Enforce,
        matcher: None,
        timeout: config.timeout_secs,
    };
    Bundle {
        name: config.bundle_name.clone(),
        targets: config.targets.clone(),
        hooks: vec![
            decl(InstallEvent::PreToolUse),
            decl(InstallEvent::PermissionRequest),
            decl(InstallEvent::PreShellExec),
            decl(InstallEvent::PreMcpExec),
        ],
        artifacts: Vec::new(),
    }
}

/// Lower `config` into a multi-harness [`InstallationPlan`] without touching disk.
pub fn plan_defense_hooks(config: &DefenseHookConfig) -> Result<InstallationPlan, Vec<String>> {
    let ops = defense_operators();
    defense_bundle(config).plan_with(&ops)
}

/// Preview conflicts mounting `config` under `root` would encounter.
pub fn defense_conflicts(
    root: &Path,
    config: &DefenseHookConfig,
) -> Result<Vec<BundleConflict>, Vec<String>> {
    let ops = defense_operators();
    bundle_conflicts_with(root, &defense_bundle(config), &ops)
}

/// Statelessly merge/write the lowered defense hooks under `root` (ideal for
/// disposable `LayerFS` overlays where no uninstall ledger is needed).
pub fn apply_defense_plan(
    root: &Path,
    config: &DefenseHookConfig,
) -> Result<ApplyReport, DefenseApplyError> {
    let plan = plan_defense_hooks(config).map_err(DefenseApplyError::Plan)?;
    apply_plan(root, &plan).map_err(DefenseApplyError::Apply)
}

/// Transactionally mount `config` under `root` with a `.ahe/bundles/<name>.json`
/// rollback and uninstall ledger.
pub fn mount_defense_hooks(
    root: &Path,
    config: &DefenseHookConfig,
) -> Result<InstallReport, InstallError> {
    let ops = defense_operators();
    install_bundle_with(root, &defense_bundle(config), &ops)
}

/// Mount explicit workspace, repository or isolated home targets. Each root
/// has its own config and uninstall ledger. Preflight every root before writing.
/// Transactions are per root, so earlier mounts survive a later I/O failure
/// and the same request can be retried idempotently. Never infer a user's HOME.
pub fn mount_defense_hooks_at_roots<'a>(
    roots: impl IntoIterator<Item = (&'a Path, &'a DefenseHookConfig)>,
) -> Result<Vec<InstallReport>, InstallError> {
    let roots: Vec<_> = roots.into_iter().collect();
    for (root, config) in &roots {
        let conflicts = defense_conflicts(root, config).map_err(InstallError::Invalid)?;
        if !conflicts.is_empty() {
            return Err(InstallError::Conflicts(conflicts));
        }
    }
    roots
        .into_iter()
        .map(|(root, config)| mount_defense_hooks(root, config))
        .collect()
}

/// Remove a previously mounted defense bundle from `root`, restoring host
/// configuration files byte-for-byte.
pub fn unmount_defense_hooks(
    root: &Path,
    bundle_name: &str,
) -> Result<UninstallReport, UninstallError> {
    let ops = defense_operators();
    uninstall_bundle_with(root, bundle_name, &ops)
}

// --------------- Host Path Resolver & Scope Bridge -------------------------

/// Canonicalize the nearest existing ancestor of `path` and re-attach any
/// missing trailing segments, for injection into
/// [`SelfTamperPolicy::with_path_resolver`].
pub fn resolve_existing_ancestors(path: &Path) -> Option<PathBuf> {
    let mut cursor = path;
    let mut tail = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(cursor) {
            let mut full = canon;
            for seg in tail.into_iter().rev() {
                full.push(seg);
            }
            return Some(full);
        }
        let name = cursor.file_name()?;
        tail.push(name.to_os_string());
        cursor = cursor.parent()?;
    }
}

/// Build an [`Scope`] declarative rule set enforcing anti-self-tamper across
/// AHE's in-process or `--scopes` evaluation pipeline.
pub fn build_anti_tamper_scope(policy: &SelfTamperPolicy) -> Scope {
    let mut regex_branches = vec![
        r"(?i)(^|[/\\])\.ahe([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.codex([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.gemini([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.claude([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.cursor([/\\](hooks[^/\\]*|mcp\.json))?$".to_owned(),
        r"(?i)(^|[/\\])\.opencode([/\\](plugins?|opencode\.json[^/\\]*))?([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.config[/\\]opencode([/\\](plugins?|opencode\.json[^/\\]*))?([/\\]|$)"
            .to_owned(),
        r"(?i)(^|[/\\])\.config[/\\]kilo([/\\]plugins?)?([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.config[/\\]devin([/\\]config\.json)?$".to_owned(),
        r"(?i)(^|[/\\])\.commandcode([/\\](settings|hooks)[^/\\]*)?$".to_owned(),
        r"(?i)(^|[/\\])\.(copilot|grok)([/\\]hooks[^/\\]*)?([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.git[/\\](hooks|config)([/\\]|$)".to_owned(),
        r"(?i)(^|[/\\])\.mcp\.json$".to_owned(),
    ];
    for dir in policy.shim_dirs.iter().chain(policy.extra_protected.iter()) {
        let escaped = regex::escape(&dir.to_string_lossy());
        if !escaped.is_empty() {
            regex_branches.push(format!("(?i)^{escaped}([/\\\\]|$)"));
        }
    }
    let combined_re = regex_branches.join("|");
    let mut scope = Scope::default();
    let mutating_tools = r"(?i)^(write|write_file|write_to_file|edit|edit_file|multiedit|multi_edit|str_replace|replace|notebookedit|notebook_edit|delete|delete_file|patch|apply_patch)$";
    for field in [
        "tool_input.file_path",
        "tool_input.filePath",
        "tool_input.path",
        "tool_input.Path",
        "tool_input.target_file",
        "tool_input.notebook_path",
        "toolCall.args.Path",
        "toolCall.args.file_path",
        "toolCall.args.path",
    ] {
        scope.mount(ScopeRule {
            name: format!("anti-self-tamper-{field}"),
            tool: Some(mutating_tools.to_owned()),
            path: Some(PathPredicate {
                field: field.to_owned(),
                re: combined_re.clone(),
            }),
            args: None,
            verdict: ScopeVerdict::Deny {
                reason: Text::Lit(
                    "self-tamper blocked: modifying hook configuration or defense shims is forbidden"
                        .to_owned(),
                ),
            },
            on_unevaluable: None,
        });
    }
    scope.mount(ScopeRule {
        name: "anti-self-tamper-apply-patch".to_owned(),
        tool: Some(r"(?i)^(apply_patch|patch|apply_diff)$".to_owned()),
        path: None,
        args: Some(Expr::Matches {
            re: r"(?im)^\s*(\*\*\*\s+(Add|Update|Delete)\s+File:|\*\*\*\s+Move\s+to:|\+\+\+\s+[ab]/)[^\r\n]*(\.claude[/\\]|\.codex[/\\]|\.gemini[/\\]|\.cursor[/\\]hooks|\.opencode[/\\]|\.config[/\\](opencode|kilo|devin)|\.ahe[/\\]|\.git[/\\](hooks|config)|\.mcp\.json)".to_owned(),
            on: Box::new(Expr::First {
                args: vec![
                    Expr::Payload {
                        path: "tool_input.command".to_owned(),
                    },
                    Expr::Payload {
                        path: "tool_input.patch".to_owned(),
                    },
                    Expr::Payload {
                        path: "tool_input.patchText".to_owned(),
                    },
                    Expr::Payload {
                        path: "tool_input.diff".to_owned(),
                    },
                    Expr::Payload {
                        path: "toolCall.args.command".to_owned(),
                    },
                    Expr::Payload {
                        path: "tool_input".to_owned(),
                    },
                ],
            }),
        }),
        verdict: ScopeVerdict::Deny {
            reason: Text::Lit(
                "self-tamper blocked: patching hook configuration or defense shims is forbidden"
                    .to_owned(),
            ),
        },
        on_unevaluable: None,
    });
    scope
}

// --------------------- Per-Harness Wire Verdict Encoder --------------------

/// Render the per-harness wire contract for a specific [`HookEvent`] via
/// `aor-defense-core`.
pub fn render_hook_event_outcome(
    harness: Option<&str>,
    event: HookEvent,
    block_reason: Option<&str>,
) -> HookOutcome {
    aor_defense_core::render_hook_event_outcome(harness, event.pascal_name(), block_reason)
}
