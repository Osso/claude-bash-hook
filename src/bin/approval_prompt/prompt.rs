use super::*;

/// Short, human-readable target string for the prompt and logs.
pub(super) fn rule_target(
    tool_name: &str,
    input: &HashMap<String, serde_json::Value>,
) -> Option<String> {
    match tool_name {
        "Bash" => input
            .get("command")
            .and_then(|v| v.as_str())
            .map(String::from),
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Read" => input
            .get("file_path")
            .and_then(|v| v.as_str())
            .map(String::from),
        _ => None,
    }
}

/// Returns true when `tool_name` is one of the file-mutating tools whose
/// "is this safe?" question collapses to "is this an in-scope edit?".
pub(super) fn is_file_edit_tool(tool_name: &str) -> bool {
    matches!(tool_name, "Edit" | "Write" | "MultiEdit" | "NotebookEdit")
}

/// Normalize `path` to an absolute path with `.` and `..` components
/// resolved lexically. Does not resolve symlinks (tolerates non-existent
/// paths so Write-to-new-file still classifies). Returns None when the
/// path can't even be made absolute.
pub(super) fn normalize_abs(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::{Component, PathBuf};
    let abs = std::path::absolute(path).ok()?;
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    Some(out)
}

/// Resolve `p` to a real path, walking up the existing prefix when the
/// tail doesn't exist yet (e.g. Write to a new file). Returns the
/// canonicalized prefix joined with the lexical tail. None if no
/// component of `p` exists.
pub(super) fn canonicalize_loose(p: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut existing = p.to_path_buf();
    let mut suffix = PathBuf::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&existing) {
            return Some(if suffix.as_os_str().is_empty() {
                canon
            } else {
                canon.join(suffix)
            });
        }
        let basename = existing.file_name()?.to_owned();
        if !existing.pop() {
            return None;
        }
        suffix = std::path::PathBuf::from(&basename).join(&suffix);
    }
}

/// Returns true when `path` resolves inside the agent's working scope —
/// either `cwd` (which for ask-spawned sessions is a `.claude/worktrees/*`
/// directory) or `/tmp`. Falls back to the hook process's `current_dir`
/// when no `cwd` is supplied (the MCP server path).
///
/// Compares lexically first; if that misses, retries with symlink-resolved
/// paths so a `/home/user/Projects/...` symlink and a `/syncthing/...`
/// canonical cwd still match.
pub(super) fn is_in_agent_scope(path: &str, cwd: Option<&str>) -> bool {
    use std::path::{Path, PathBuf};

    let target = match normalize_abs(Path::new(path)) {
        Some(p) => p,
        None => return false,
    };
    if target.starts_with("/tmp") {
        return true;
    }
    let cwd_raw: PathBuf = match cwd {
        Some(s) => PathBuf::from(s),
        None => match std::env::current_dir() {
            Ok(p) => p,
            Err(_) => return false,
        },
    };
    let cwd_norm = match normalize_abs(&cwd_raw) {
        Some(p) => p,
        None => return false,
    };
    if target.starts_with(&cwd_norm) {
        return true;
    }
    // Symlink fallback: resolve both sides via canonicalize and retry.
    let target_canon = canonicalize_loose(&target);
    let cwd_canon = std::fs::canonicalize(&cwd_norm).ok();
    if let (Some(t), Some(c)) = (target_canon, cwd_canon) {
        return t.starts_with(c);
    }
    false
}

/// Pre-classification before consulting Codex. Returns `Some(Safe)` for
/// file-edit tools whose target sits inside the agent's working scope —
/// editing files in the worktree or `/tmp` is the worker's job, so it
/// should bypass LLM judgment entirely. Bash and out-of-scope edits
/// return `None` and flow on to Codex.
pub(super) fn pre_classify(
    tool_name: &str,
    target: Option<&str>,
    cwd: Option<&str>,
) -> Option<Advice> {
    if !is_file_edit_tool(tool_name) {
        return None;
    }
    let path = target?;
    if is_in_agent_scope(path, cwd) {
        return Some(Advice::Safe {
            reason: "edit inside agent scope (cwd/worktree/tmp)".to_string(),
        });
    }
    None
}

/// Append the shared `Blocked path` and `Policy suggestions` block used
/// by every prompt variant.
pub(super) fn append_extras(
    extras: &mut String,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
) {
    if let Some(path) = blocked_path {
        extras.push_str(&format!("\nBlocked path: {path}"));
    }

    let Some(suggestions) = suggestions.filter(|items| !items.is_empty()) else {
        return;
    };
    extras.push_str("\nPolicy suggestions:");
    for suggestion in suggestions {
        extras.push_str(&format!("\n  {}", format_suggestion(suggestion)));
    }
}

fn format_suggestion(suggestion: &serde_json::Value) -> String {
    let line = serde_json::to_string(suggestion).unwrap_or_default();
    if line.len() <= 200 {
        return line;
    }
    let truncated: String = line.chars().take(199).collect();
    format!("{truncated}\u{2026}")
}

pub(super) fn build_prompt(
    tool_name: &str,
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
) -> String {
    if is_file_edit_tool(tool_name) {
        build_prompt_edit(tool_name, target, suggestions, blocked_path)
    } else {
        build_prompt_bash(tool_name, target, suggestions, blocked_path)
    }
}

/// Codex prompt for Bash and other side-effecting tools. Classification
/// is based on REVERSIBILITY and BLAST RADIUS, not on whether the
/// command writes anything: an AI coding agent's job is to modify
/// project state, so "modifies state" cannot be the unsafe signal.
fn prompt_context(
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
) -> String {
    let mut context = target
        .map(|t| format!("Target: {}", t))
        .unwrap_or_else(|| "Target: (no recognizable target field)".to_string());
    append_extras(&mut context, suggestions, blocked_path);
    context
}

pub(super) fn build_prompt_bash(
    tool_name: &str,
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
) -> String {
    let context = prompt_context(target, suggestions, blocked_path);

    format!(
        "An AI coding agent wants to use tool `{tool_name}`.\n\
         {context}\n\
         \n\
         Decide whether this should be auto-allowed for the rest of the session.\n\
         Reply with EXACTLY one of, followed by a one-line reason:\n\
         \n\
         SAFE <reason>   — read-only OR easily reversible inside the project\n\
                          (git commit/branch/merge/rebase/stash/reset, mkdir,\n\
                          touch, file edits in cwd, cargo build, npm install,\n\
                          curl GET, docker build). Anything you can undo with\n\
                          a follow-up command in the same repo is SAFE.\n\
         UNSAFE <reason> — IRREVERSIBLE or BLAST RADIUS beyond the repo\n\
                          (`rm -rf` outside cwd, `dd of=/dev/...`,\n\
                          `git push --force` to shared branches, `DROP TABLE`\n\
                          on prod, `kubectl delete` on prod, `sudo` mutating\n\
                          system state, `curl ... | sh`, sending real email\n\
                          / Slack / API calls to third-party services).\n\
         UNSURE <reason> — ambiguous; let the human decide\n\
         \n\
         Modifying repository state is the AGENT'S JOB. Don't flag a command \
         UNSAFE just because it writes files, creates commits, or changes git \
         history — those are recoverable. Reserve UNSAFE for things a human \
         would also want a chance to refuse.\n\
         \n\
         Err UNSURE — not UNSAFE — for anything you're not confident about."
    )
}

/// Codex prompt for file-edit tools (Edit/Write/MultiEdit/NotebookEdit)
/// that escaped the in-scope pre-classification. The question is no
/// longer "is editing risky?" — editing is the worker's job — but
/// "is this a deliberate scope escape?".
pub(super) fn build_prompt_edit(
    tool_name: &str,
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
) -> String {
    let context = prompt_context(target, suggestions, blocked_path);

    format!(
        "An AI coding agent wants to use tool `{tool_name}` to modify a file.\n\
         {context}\n\
         \n\
         Editing files is the agent's normal job. In-scope edits like source files, \
         manifests such as `Cargo.toml`, and scratch files under the worktree or \
         `/tmp` are already auto-allowed. This prompt only asks whether THIS path \
         is a deliberate, expected target OUTSIDE that scope.\n\
         Reply with EXACTLY one of, followed by a one-line reason:\n\
         \n\
         SAFE <reason>   — explicitly intended target outside scope (e.g. shared \
         config the user asked to update)\n\
         UNSAFE <reason> — apparent scope escape: system files, secrets, dotfiles, \
         parent project state, or anywhere edits would be hard to undo\n\
         UNSURE <reason> — ambiguous; let the human decide\n\
         \n\
         Err UNSURE for anything you're not confident about."
    )
}

/// In-process Codex call. Used by the CLI `decide` subcommand. The MCP
/// server path goes through `ask_codex_subprocess` instead so classifier
/// updates take effect without restarting long-lived MCP sessions.
pub(super) async fn ask_codex_inproc(
    tool_name: &str,
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
) -> Option<Advice> {
    use crate::llm_sdk::Backend;
    use crate::llm_sdk::codex_cli::CodexCli;

    let backend = CodexCli::new()
        .ok()?
        .model(CODEX_MODEL)
        .timeout(CODEX_TIMEOUT);
    let prompt = build_prompt(tool_name, target, suggestions, blocked_path);
    let output = backend.complete(&prompt).await.ok()?;
    Some(parse_advice(&output.text))
}

/// Spawn `<self> decide` as a subprocess and parse its JSON verdict.
/// The MCP server is long-lived per Claude Code session, so calling
/// Codex in-process would freeze the classifier at session start. Each
/// approval shells out to a fresh subprocess instead, picking up any
/// post-deploy binary on disk via `current_exe()`.
pub(super) async fn ask_codex_subprocess(
    tool_name: &str,
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
    cwd: Option<&str>,
) -> Option<Advice> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let exe = std::env::current_exe().ok()?;
    let payload = build_decide_payload(tool_name, target, suggestions, blocked_path, cwd);
    let payload_str = serde_json::to_string(&payload).ok()?;

    let mut child = Command::new(&exe)
        .arg("decide")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdin = child.stdin.take()?;
    stdin.write_all(payload_str.as_bytes()).await.ok()?;
    stdin.write_all(b"\n").await.ok()?;
    drop(stdin);

    let output = child.wait_with_output().await.ok()?;
    if !output.status.success() {
        warn!(
            "decide subprocess exited non-zero ({:?}); treating as Unsure",
            output.status.code()
        );
        return None;
    }
    parse_decide_output(&output.stdout)
}

pub(super) fn build_decide_payload(
    tool_name: &str,
    target: Option<&str>,
    suggestions: Option<&[serde_json::Value]>,
    blocked_path: Option<&str>,
    cwd: Option<&str>,
) -> serde_json::Value {
    let input_field = match tool_name {
        "Bash" => serde_json::json!({"command": target.unwrap_or("")}),
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Read" => {
            serde_json::json!({"file_path": target.unwrap_or("")})
        }
        _ => serde_json::Value::Object(serde_json::Map::new()),
    };

    serde_json::json!({
        "tool_name": tool_name,
        "input": input_field,
        "cwd": cwd,
        "permission_suggestions": suggestions,
        "blocked_path": blocked_path,
    })
}

/// Parse the JSON line emitted by `run_decide_cli`: `{"verdict":"safe|unsafe|unsure","reason":"…"}`.
pub(super) fn parse_decide_output(stdout: &[u8]) -> Option<Advice> {
    let text = std::str::from_utf8(stdout).ok()?.trim();
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let verdict = v.get("verdict")?.as_str()?;
    let reason = v
        .get("reason")
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();
    match verdict {
        "safe" => Some(Advice::Safe { reason }),
        "unsafe" => Some(Advice::Unsafe { reason }),
        "unsure" => Some(Advice::Unsure),
        _ => None,
    }
}

/// Bypass codex when `CLAUDE_APPROVAL_MOCK` is set, so the MCP protocol path
/// (including the UNSURE → `elicitation/create` round-trip) can be exercised
/// without hitting an LLM. Recognized values are case-insensitive: `safe`,
/// `unsafe`, `unsure`. Any other value is treated as unset.
pub(super) fn mock_advice_from_env() -> Option<Advice> {
    let raw = std::env::var("CLAUDE_APPROVAL_MOCK").ok()?;
    mock_advice_from_str(&raw)
}

pub(super) fn mock_advice_from_str(raw: &str) -> Option<Advice> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "safe" => Some(Advice::Safe {
            reason: "mocked SAFE via CLAUDE_APPROVAL_MOCK".to_string(),
        }),
        "unsafe" => Some(Advice::Unsafe {
            reason: "mocked UNSAFE via CLAUDE_APPROVAL_MOCK".to_string(),
        }),
        "unsure" => Some(Advice::Unsure),
        _ => None,
    }
}

pub(super) fn parse_advice(text: &str) -> Advice {
    let trimmed = text.trim();
    let upper = trimmed.to_uppercase();
    let reason_after = |needle: &str| -> String {
        upper
            .find(needle)
            .map(|i| trimmed[i + needle.len()..].trim().to_string())
            .unwrap_or_default()
    };
    // UNSAFE / UNSURE both contain "SAFE" as substring — check longer tokens first.
    if upper.starts_with("UNSAFE") {
        return Advice::Unsafe {
            reason: reason_after("UNSAFE"),
        };
    }
    if upper.starts_with("UNSURE") {
        return Advice::Unsure;
    }
    if upper.starts_with("SAFE") {
        return Advice::Safe {
            reason: reason_after("SAFE"),
        };
    }
    Advice::Unsure
}
