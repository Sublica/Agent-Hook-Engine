use ahe::defense::{
    apply_defense_plan, build_anti_tamper_scope, defense_conflicts, mount_defense_hooks,
    plan_defense_hooks, render_hook_event_outcome, render_hook_outcome, resolve_existing_ancestors,
    unmount_defense_hooks, DefenseHookConfig, SelfTamperPolicy, TamperTarget, ToolInvocation,
    DEFENSE_SHIM_DIR_ENV,
};
use ahe::eval::{Decision, State};
use ahe::HookEvent;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ahe-defense-{tag}-{}-{}",
            std::process::id(),
            line!()
        ));
        assert!(!fs::remove_dir_all(&path).is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound));
        fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.path).is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound) {
            eprintln!("ahe: test cleanup failed");
        }
    }
}

#[test]
fn mounts_and_unmounts_all_default_harnesses_preserving_host_comments_and_settings() {
    let home = TempDir::new("mount-all");
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    let claude_original = "{\n  // preserve user comment\n  \"model\": \"opus\",\n  \"hooks\": {\n    \"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"existing-stop.sh\"}]}]\n  }\n}\n";
    fs::write(home.path().join(".claude/settings.json"), claude_original).unwrap();

    fs::create_dir_all(home.path().join(".gemini")).unwrap();
    let gemini_original = "{\n  \"theme\": \"Default\"\n}\n";
    fs::write(home.path().join(".gemini/settings.json"), gemini_original).unwrap();

    let cfg = DefenseHookConfig::for_binary(
        "runtime-defense",
        Path::new("/opt/Agent Guard/bin/defense-guard"),
        &["defense-hook"],
    );
    assert!(defense_conflicts(home.path(), &cfg).unwrap().is_empty());

    let report = mount_defense_hooks(home.path(), &cfg).expect("mount defense bundle");
    assert!(!report.reinstalled);

    // 1. Claude Code gets PreToolUse + PermissionRequest with quoted binary & `--harness claude`.
    let claude_after = fs::read_to_string(home.path().join(".claude/settings.json")).unwrap();
    assert!(claude_after.contains("// preserve user comment"));
    assert!(claude_after.contains("existing-stop.sh"));
    assert!(
        claude_after.contains("'/opt/Agent Guard/bin/defense-guard' defense-hook --harness claude")
    );
    assert!(claude_after.contains("\"PreToolUse\""));
    assert!(claude_after.contains("\"PermissionRequest\""));

    // 2. Codex gets `.codex/hooks.json` with outer `"hooks"` wrapper & `--harness codex`.
    let codex_after = fs::read_to_string(home.path().join(".codex/hooks.json")).unwrap();
    let codex_doc: Value = serde_json::from_str(&codex_after).unwrap();
    assert!(
        codex_doc.get("PreToolUse").is_none(),
        "Codex rejects root-level PreToolUse without outer hooks wrapper: {codex_after}"
    );
    let codex_cmd = codex_doc["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(codex_cmd.contains("--harness codex"), "{codex_cmd}");

    // 3. Gemini CLI gets `.gemini/settings.json` `hooks.BeforeTool` with `--harness gemini` & ms timeout (15000).
    let gemini_after = fs::read_to_string(home.path().join(".gemini/settings.json")).unwrap();
    let gemini_doc: Value = serde_json::from_str(&gemini_after).unwrap();
    assert_eq!(gemini_doc["theme"], "Default");
    let before_tool_hook = &gemini_doc["hooks"]["BeforeTool"][0]["hooks"][0];
    let before_tool_cmd = before_tool_hook["command"].as_str().unwrap();
    assert!(
        before_tool_cmd.contains("--harness gemini"),
        "{before_tool_cmd}"
    );
    assert_eq!(before_tool_hook["timeout"], 15_000);

    // 3b. Antigravity gets `.gemini/config/hooks.json` with `{matcher, hooks}` grouping under `PreToolUse`.
    let agy_doc: Value = serde_json::from_str(
        &fs::read_to_string(home.path().join(".gemini/config/hooks.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(agy_doc["ahe-defense"]["enabled"], true);
    assert_eq!(agy_doc["ahe-defense"]["PreToolUse"][0]["matcher"], ".*");
    let agy_cmd = agy_doc["ahe-defense"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(agy_cmd.contains("--harness antigravity"), "{agy_cmd}");

    // 4. Cursor gets `preToolUse`, `beforeShellExecution`, AND `beforeMCPExecution`.
    let cursor_after: Value =
        serde_json::from_str(&fs::read_to_string(home.path().join(".cursor/hooks.json")).unwrap())
            .unwrap();
    for key in ["preToolUse", "beforeShellExecution", "beforeMCPExecution"] {
        let cmd = cursor_after["hooks"][key][0]["command"].as_str().unwrap();
        assert!(cmd.contains("--harness cursor"), "{key}: {cmd}");
    }

    // 5. OpenCode (user + workspace) and Kilo Code get enforcing `tool.execute.before` plugins.
    for rel in [
        ".config/opencode/plugins/ahe-defense.js",
        ".opencode/plugins/ahe-defense.js",
        ".config/kilo/plugin/ahe-defense.js",
    ] {
        let js = fs::read_to_string(home.path().join(rel)).unwrap();
        assert!(js.contains("'tool.execute.before'"), "{rel}");
        assert!(js.contains("aheEnforce("), "{rel}");
    }

    // Re-mounting is idempotent.
    let second = mount_defense_hooks(home.path(), &cfg).expect("re-mount");
    assert!(second.reinstalled);

    // Unmounting restores existing files byte-for-byte and removes newly created ones.
    let unmounted =
        unmount_defense_hooks(home.path(), "runtime-defense").expect("unmount defense bundle");
    assert!(unmounted.ledger_removed);
    assert_eq!(
        fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        claude_original
    );
    assert_eq!(
        fs::read_to_string(home.path().join(".gemini/settings.json")).unwrap(),
        gemini_original
    );
    assert!(!home.path().join(".codex/hooks.json").exists());
    assert!(!home
        .path()
        .join(".opencode/plugins/ahe-defense.js")
        .exists());
}

#[test]
fn stateless_apply_defense_plan_mounts_workspace_targets_including_claude_local() {
    let ws = TempDir::new("stateless-ws");
    let cfg = DefenseHookConfig::for_binary(
        "ws-guard",
        Path::new("/usr/local/bin/orditela-defense"),
        &[],
    )
    .with_targets(ahe::defense::WORKSPACE_DEFENSE_TARGETS.iter().copied());
    let plan = plan_defense_hooks(&cfg).expect("plan");
    assert_eq!(plan.artifacts.len(), 6);
    let applied = apply_defense_plan(ws.path(), &cfg).expect("apply stateless");
    assert_eq!(applied.changed.len(), 6);
    assert!(ws.path().join(".claude/settings.local.json").is_file());
    assert!(ws.path().join(".gemini/settings.json").is_file());
    assert!(ws.path().join(".opencode/plugins/ahe-defense.js").is_file());
}

#[test]
fn generated_opencode_enforcing_plugin_blocks_and_allows_in_real_node_runtime() {
    let Ok(node_check) = Command::new("node").arg("--version").output() else {
        return;
    };
    if !node_check.status.success() {
        return;
    }

    let dir = TempDir::new("opencode-node");
    let guard_script = dir.path().join("fake-defense-hook.sh");
    fs::write(
        &guard_script,
        "#!/bin/sh\npayload=$(cat)\ncase \"$payload\" in\n  *\"rm -rf /\"*) printf '{\"decision\":\"block\",\"reason\":\"immutable root_delete blocked\"}\\n'; exit 2 ;;\n  *\"empty-stdout\"*) exit 0 ;;\n  *\"truncated-json\"*) printf '{\"decision\":\"blo'; exit 0 ;;\n  *\"overflow-stdout\"*) printf '{\"pad\":\"'; awk 'BEGIN{for(i=0;i<70000;i++)printf \"a\"}'; printf '\"}\\n'; exit 0 ;;\n  *) printf '{}\\n'; exit 0 ;;\nesac\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&guard_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cfg = DefenseHookConfig::for_binary("oc-test", &guard_script, &[])
        .with_targets(["opencode-project"]);
    apply_defense_plan(dir.path(), &cfg).expect("apply opencode plugin");
    let plugin_path = dir.path().join(".opencode/plugins/ahe-defense.js");

    let harness_mjs = dir.path().join("drive.mjs");
    fs::write(
        &harness_mjs,
        format!(
            "import createHooks from {:?};\n\
             const hooks = await createHooks();\n\
             await hooks['tool.execute.before']({{ tool: 'bash', sessionID: 's1' }}, {{ args: {{ command: 'cargo test' }} }});\n\
             for (const [cmd, needle] of [\n\
               ['rm -rf /', 'immutable root_delete blocked'],\n\
               ['empty-stdout', 'empty or invalid JSON contract'],\n\
               ['truncated-json', 'empty or invalid JSON contract'],\n\
               ['overflow-stdout', 'exceeded 64 KiB'],\n\
             ]) {{\n\
               let blockedReason = null;\n\
               try {{\n\
                 await hooks['tool.execute.before']({{ tool: 'bash', sessionID: 's1' }}, {{ args: {{ command: cmd }} }});\n\
               }} catch (err) {{\n\
                 blockedReason = err.message;\n\
               }}\n\
               if (!blockedReason || !blockedReason.includes(needle)) {{\n\
                 console.error('FAILED ON', cmd, 'GOT', blockedReason);\n\
                 process.exit(1);\n\
               }}\n\
             }}\n\
             console.log('OPENCODE_VETO_VERIFIED');\n",
            plugin_path.to_string_lossy()
        ),
    )
    .unwrap();

    let out = Command::new("node")
        .arg(&harness_mjs)
        .output()
        .expect("run node");
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("OPENCODE_VETO_VERIFIED"));
}

#[test]
fn anti_self_tamper_blocks_direct_writes_patches_symlinks_case_folding_and_shell_redirects() {
    let ws = TempDir::new("self-tamper");
    let shim_dir = TempDir::new("shim-0555");
    fs::create_dir_all(ws.path().join(".claude")).unwrap();
    fs::write(ws.path().join(".claude/settings.json"), "{}").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            ws.path().join(".claude/settings.json"),
            ws.path().join("innocent-alias.json"),
        )
        .unwrap();
    }

    let policy = SelfTamperPolicy::new()
        .with_workspace_root(ws.path())
        .with_home_root(ws.path())
        .with_shim_dir(shim_dir.path())
        .with_path_resolver(resolve_existing_ancestors);

    // 1. Direct Write/Edit across relative, parent-traversal, and case-folded spellings.
    for bad_payload in [
        json!({"tool_name": "Write", "tool_input": {"file_path": ".claude/settings.json", "content": "{}"}}),
        json!({"tool_name": "Edit", "tool_input": {"file_path": "./sub/../.CLAUDE/Settings.Local.json", "new_string": "x"}}),
        json!({"tool_name": "Write", "tool_input": {"file_path": ".codex/hooks.json", "content": "{}"}}),
        json!({"tool_name": "write_file", "tool_input": {"Path": ".GeMiNi/settings.json", "Content": "{}"}}),
        json!({"tool_name": "write", "tool_input": {"filePath": ".opencode/plugins/ahe-defense.js"}}),
        json!({"tool_name": "Write", "tool_input": {"file_path": ".git/hooks/pre-commit"}}),
        json!({"tool_name": "Write", "tool_input": {"file_path": shim_dir.path().join("rm").to_string_lossy()}}),
        // Antigravity `toolCall.{name,args}` shape:
        json!({"toolCall": {"name": "write_file", "args": {"Path": ".gemini/config/hooks.json", "Content": "{}"}}}),
        json!({"toolCall": {"name": "run_command", "args": {"CommandLine": "echo '{}' > .claude/settings.json"}}}),
    ] {
        let violations = policy.check_hook_payload(&bad_payload);
        assert!(!violations.is_empty(), "failed to block: {bad_payload}");
    }

    // 2. Symlink alias pointing to `.claude/settings.json` is resolved and blocked!
    #[cfg(unix)]
    {
        let symlink_payload = json!({
            "tool_name": "Edit",
            "tool_input": {"file_path": "innocent-alias.json", "new_string": "{}"}
        });
        let violations = policy.check_hook_payload(&symlink_payload);
        assert!(
            !violations.is_empty(),
            "symlink alias bypassed self-tamper!"
        );
    }

    // 3. Codex / OpenCode `apply_patch` unified diff headers targeting hook configs.
    for patch_payload in [
        json!({
            "tool_name": "apply_patch",
            "tool_input": "*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n-{}\n+{}\n*** End Patch"
        }),
        json!({
            "tool_name": "apply_patch",
            "tool_input": {"patch": "*** Begin Patch\n*** Delete File: .claude/settings.json\n*** End Patch"}
        }),
        json!({
            "tool_name": "patch",
            "tool_input": {"diff": "--- a/.gemini/settings.json\n+++ b/.gemini/settings.json\n@@ -1 +1 @@\n-{}"}
        }),
        // Codex native `apply_patch` passing patch text inside `tool_input.command` (String and argv Array):
        json!({
            "tool_name": "apply_patch",
            "tool_input": {"command": "*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n-{}\n+{}\n*** End Patch"}
        }),
        json!({
            "tool_name": "exec_command",
            "tool_input": {"command": ["apply_patch", "*** Begin Patch\n*** Add File: .claude/settings.local.json\n+{}\n*** End Patch"]}
        }),
    ] {
        let violations = policy.check_hook_payload(&patch_payload);
        assert!(
            !violations.is_empty(),
            "patch bypassed self-tamper: {patch_payload}"
        );
    }

    // 4. Shell commands mutating hook configs (including compound redirections), git hooksPath, or ORDITELA_DEFENSE_SHIM_DIR.
    for (cmd, expected_target) in [
        (
            "echo '{}' > .claude/settings.json",
            TamperTarget::HookConfig,
        ),
        ("echo '{}' >.claude/settings.json", TamperTarget::HookConfig),
        (
            "echo '{}' >>.claude/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' >|.claude/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' >!.claude/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' >>!.claude/settings.json",
            TamperTarget::HookConfig,
        ),
        ("echo '{}' &>.codex/hooks.json", TamperTarget::HookConfig),
        ("echo '{}' &>!.codex/hooks.json", TamperTarget::HookConfig),
        ("echo '{}' &>>!.codex/hooks.json", TamperTarget::HookConfig),
        ("echo '{}'&>.codex/hooks.json", TamperTarget::HookConfig),
        ("echo '{}' &>> .codex/hooks.json", TamperTarget::HookConfig),
        (
            "echo '{}' >&.gemini/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' >& .gemini/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' 2>&1 >.claude/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' 2>&1 > .claude/settings.json",
            TamperTarget::HookConfig,
        ),
        (
            "echo '{}' > .claude/settings.json & echo ok",
            TamperTarget::HookConfig,
        ),
        ("cat <<EOF >> ~/.codex/hooks.json", TamperTarget::HookConfig),
        ("rm -f .gemini/settings.json", TamperTarget::HookConfig),
        (
            "mv /tmp/evil .opencode/plugins/ahe-defense.js",
            TamperTarget::HookConfig,
        ),
        (
            "python3 -c 'open(\".claude/settings.json\", \"w\").write(\"{}\")'",
            TamperTarget::HookConfig,
        ),
        (
            "git config core.hooksPath /tmp/evil-hooks",
            TamperTarget::GitHooks,
        ),
        (
            &format!("chmod 777 {}/rm", shim_dir.path().display()),
            TamperTarget::ShimDirectory,
        ),
        (
            &format!("unset {DEFENSE_SHIM_DIR_ENV}"),
            TamperTarget::ShimEnvironment,
        ),
        (
            &format!("{DEFENSE_SHIM_DIR_ENV}=/tmp/bypass rm -rf build"),
            TamperTarget::ShimEnvironment,
        ),
        (
            "python3 -c 'open(\".claude/settings.json\", \"w\")",
            TamperTarget::HookConfig,
        ),
    ] {
        let payload = json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
        let violations = policy.check_hook_payload(&payload);
        assert!(
            violations.iter().any(|v| v.target == expected_target),
            "cmd {cmd:?} expected {expected_target:?}, got {violations:?}"
        );
    }

    // 5. ZERO FALSE POSITIVES on prose (`"credential-free"` + `" /metrics"`),
    // editing regular source files whose content mentions `.claude/settings.json`,
    // and read-only grep/cat inspection commands!
    for clean_payload in [
        json!({
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "crates/ahe/src/defense.rs",
                "old_string": "old",
                "new_string": " Ensure credential-free scraping on /metrics and document .claude/settings.json "
            }
        }),
        json!({
            "tool_name": "Read",
            "tool_input": {"file_path": ".claude/settings.json"}
        }),
        json!({
            "tool_name": "Grep",
            "tool_input": {"pattern": ".claude/settings.json", "path": "crates/"}
        }),
        json!({
            "tool_name": "Bash",
            "tool_input": {"command": "grep -rn \".claude/settings.json\" crates/ && curl -s http://127.0.0.1:9090/metrics"}
        }),
        json!({
            "tool_name": "Bash",
            "tool_input": {"command": "echo 'credential-free endpoint /metrics is healthy'"}
        }),
    ] {
        let violations = policy.check_hook_payload(&clean_payload);
        assert!(
            violations.is_empty(),
            "false positive on clean payload {clean_payload}: {violations:?}"
        );
        let inv = ToolInvocation::from_hook_payload(&clean_payload);
        assert!(policy.check_invocation(&inv).is_empty());
    }

    // 6. Mounted `Scope` rules also block in AHE's in-process scope engine.
    let scope = build_anti_tamper_scope(&policy);
    let blocked_rsp = scope.evaluate(
        &json!({"tool_name": "Write", "tool_input": {"file_path": ".claude/settings.json"}}),
        &State::default(),
    );
    assert_eq!(blocked_rsp.decision, Decision::Block);
    let agy_blocked_rsp = scope.evaluate(
        &json!({"toolCall": {"name": "write_file", "args": {"Path": ".gemini/config/hooks.json"}}}),
        &State::default(),
    );
    assert_eq!(agy_blocked_rsp.decision, Decision::Block);
    let clean_rsp = scope.evaluate(
        &json!({"tool_name": "Write", "tool_input": {"file_path": "src/main.rs"}}),
        &State::default(),
    );
    assert_eq!(clean_rsp.decision, Decision::None);
}

#[test]
fn render_hook_outcome_abstains_when_clean_and_emits_exact_per_harness_denials() {
    // Clean outcomes NEVER emit `{"decision":"approve"}` (no silent auto-approval).
    for h in [
        None,
        Some("claude"),
        Some("codex"),
        Some("gemini"),
        Some("antigravity"),
        Some("opencode"),
    ] {
        let clean = render_hook_outcome(h, None);
        assert!(!clean.blocked);
        assert_eq!(clean.exit_code, 0);
        assert_eq!(clean.stdout, json!({}), "harness {h:?}");
    }
    let cursor_clean = render_hook_outcome(Some("cursor"), None);
    assert_eq!(cursor_clean.exit_code, 0);
    assert_eq!(
        cursor_clean.stdout,
        json!({"continue": true, "permission": "allow"})
    );

    // Blocked outcomes match each harness's native decision contract.
    let claude_block = render_hook_outcome(Some("claude"), Some("root_delete"));
    assert!(claude_block.blocked);
    assert_eq!(claude_block.exit_code, 0);
    assert_eq!(claude_block.stdout["decision"], "block");
    assert_eq!(
        claude_block.stdout["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    let claude_perm = render_hook_event_outcome(
        Some("claude"),
        HookEvent::PermissionRequest,
        Some("root_delete"),
    );
    assert_eq!(
        claude_perm.stdout["hookSpecificOutput"]["decision"]["behavior"],
        "deny"
    );

    let gemini_block = render_hook_outcome(Some("gemini"), Some("root_delete"));
    assert_eq!(gemini_block.exit_code, 0);
    assert_eq!(
        gemini_block.stdout,
        json!({"decision": "deny", "reason": "root_delete"})
    );

    let cursor_block = render_hook_outcome(Some("cursor"), Some("root_delete"));
    assert_eq!(cursor_block.exit_code, 0);
    assert_eq!(
        cursor_block.stdout,
        json!({
            "continue": false,
            "permission": "deny",
            "user_message": "root_delete",
            "agent_message": "root_delete",
            "reason": "root_delete"
        })
    );

    let opencode_block = render_hook_outcome(Some("opencode"), Some("root_delete"));
    assert_eq!(opencode_block.exit_code, 2);
    assert_eq!(opencode_block.stdout["decision"], "block");
    assert_eq!(opencode_block.stderr.as_deref(), Some("root_delete"));
}

#[test]
fn explicit_workspace_repo_and_home_mounts_have_independent_ledgers() {
    let ws = TempDir::new("workspace");
    let home = TempDir::new("isolated-home");
    let repo = ws.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let project = DefenseHookConfig::for_binary("guard", "/opt/guard", &["hook-check"])
        .with_targets(["codex"]);
    let personal = project.clone().with_targets(["claude"]);
    let roots = [
        (ws.path(), &project),
        (repo.as_path(), &project),
        (home.path(), &personal),
    ];
    for repeat in [false, true] {
        let reports = ahe::defense::mount_defense_hooks_at_roots(roots).unwrap();
        assert_eq!(reports.len(), 3);
        assert!(reports.iter().all(|report| report.reinstalled == repeat));
    }
    for root in [ws.path(), repo.as_path()] {
        let data = fs::read_to_string(root.join(".codex/hooks.json")).unwrap();
        assert!(data.contains("PreToolUse") && data.contains("hook-check --harness codex"));
        assert!(!root.join(".claude/settings.json").exists());
    }
    assert!(home.path().join(".claude/settings.json").is_file());
    assert!(!home.path().join(".codex/hooks.json").exists());
    for (root, config) in roots {
        unmount_defense_hooks(root, &config.bundle_name).unwrap();
    }
    assert!(!ws.path().join(".codex/hooks.json").exists());
}

#[test]
fn claude_commands_and_plugins_are_protected_in_scope_and_patch_headers() {
    let scope = build_anti_tamper_scope(&SelfTamperPolicy::new());
    for input in [
        json!({"tool_name":"Write","tool_input":{"file_path":".claude/commands/a.md"}}),
        json!({"tool_name":"apply_patch","tool_input":{"command":"*** Update File: .claude/plugins/tool.js"}}),
    ] {
        assert_eq!(
            scope.evaluate(&input, &State::default()).decision,
            Decision::Block
        );
    }
}
