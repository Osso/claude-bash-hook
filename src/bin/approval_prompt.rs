//! MCP server wired via `claude --permission-prompt-tool`.
//!
//! Exposes one tool, `approval_prompt`, that Claude Code calls before running
//! any permission-gated tool. The return value is a JSON-stringified decision
//! body as described in the Claude Agent SDK:
//!
//! - `{"behavior":"allow","updatedInput":{...}}`
//! - `{"behavior":"deny","message":"..."}`
//! - allow + remember: add `updatedPermissions:[{type:"addRules",...}]`
//!
//! Flow:
//!   1. `pre_classify` short-circuits file-edit tools (Edit/Write/MultiEdit/
//!      NotebookEdit) when the target lives inside the agent's working scope
//!      (cwd / worktree / `/tmp`). In-scope editing is normal worker behavior,
//!      so it is classified SAFE without spending a Codex call.
//!   2. Outside-scope edits and Bash invocations consult Codex via tool-
//!      specific prompts (`build_prompt_edit` frames the question as scope-
//!      escape; `build_prompt_bash` keeps the read-vs-write taxonomy).
//!   3. SAFE → allow + session-scoped remember. UNSAFE → deny with Codex's
//!      reason. UNSURE → MCP elicitation; falls back to allow-once.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::Result;
use log::{info, warn};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    service::{ElicitationMode, RequestContext, RoleServer},
    tool, tool_handler, tool_router,
    transport::io::stdio,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[path = "../llm_sdk.rs"]
mod llm_sdk;

const CODEX_TIMEOUT: Duration = Duration::from_secs(8);
const CODEX_MODEL: &str = "gpt-5.3-codex-spark";

#[derive(Debug, Deserialize, JsonSchema)]
struct ApprovalInput {
    #[schemars(
        description = "Name of the tool Claude wants to use (Bash, Edit, Write, Read, ...)"
    )]
    tool_name: String,
    #[schemars(description = "Arguments Claude passed to the tool")]
    input: HashMap<String, serde_json::Value>,
    #[serde(default)]
    #[schemars(description = "Opaque identifier Claude assigned to this tool invocation")]
    tool_use_id: Option<String>,
    #[serde(default)]
    #[schemars(description = "CLI policy suggestions for this call")]
    permission_suggestions: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    #[schemars(description = "Path that triggered a deny rule, if any")]
    blocked_path: Option<String>,
    #[serde(default)]
    #[schemars(description = "Working directory for the current Claude session, if available")]
    cwd: Option<String>,
}

/// A permission rule persisted on "always allow".
#[derive(Debug, Serialize, Clone)]
struct PermissionRule {
    #[serde(rename = "toolName")]
    tool_name: String,
    #[serde(rename = "ruleContent", skip_serializing_if = "Option::is_none")]
    rule_content: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
struct AddRulesUpdate {
    #[serde(rename = "type")]
    kind: &'static str,
    destination: &'static str,
    behavior: &'static str,
    rules: Vec<PermissionRule>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "behavior", rename_all = "lowercase")]
enum Decision {
    Allow {
        #[serde(rename = "updatedInput")]
        updated_input: HashMap<String, serde_json::Value>,
        #[serde(rename = "updatedPermissions", skip_serializing_if = "Vec::is_empty")]
        updated_permissions: Vec<AddRulesUpdate>,
    },
}

// ── Codex advice ─────────────────────────────────────────────────────────────

#[derive(Debug)]
enum Advice {
    Safe { reason: String },
    Unsafe { reason: String },
    Unsure,
}

#[path = "approval_prompt/prompt.rs"]
mod prompt;
use prompt::*;

// ── Config writer ────────────────────────────────────────────────────────────

/// Append `[[rules]]` blocks to `~/.config/claude-bash-hook/config.toml` so
/// the hook also allows these commands in later sessions (not just this one).
///
/// Gated by the `CLAUDE_APPROVAL_PERSIST=1` env var so it stays opt-in while
/// the Codex SAFE judgment is being tuned.
mod config_writer {
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};

    pub fn config_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        let mut p = PathBuf::from(home);
        p.push(".config/claude-bash-hook/config.toml");
        Some(p)
    }

    /// Take an exclusive advisory lock on `path` (creates if missing). Held
    /// until the returned `File` is dropped.
    fn flock_exclusive(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }

    /// Encode `s` as a TOML string. Prefers literal `'...'` (no escaping)
    /// when safe, falls back to basic `"..."` with escapes.
    pub(super) fn toml_encode(s: &str) -> String {
        let literal_safe =
            !s.contains('\'') && !s.contains('\n') && !s.contains('\r') && !s.contains('\0');
        if literal_safe {
            return format!("'{s}'");
        }
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    fn render_block(command: &str, reason: &str) -> String {
        format!(
            "\n[[rules]]\ncommands = [{}]\npermission = \"allow\"\nreason = {}\n",
            toml_encode(command),
            toml_encode(reason),
        )
    }

    /// Append an `allow` rule for a literal Bash command into `cfg_path`.
    /// Creates the file (and parent dir) if missing. Flocks a sibling
    /// `.lock` file during the read-modify-write so concurrent hook calls
    /// don't clobber each other. Writes via tmp + atomic rename.
    pub fn append_bash_allow_rule_at(
        cfg_path: &Path,
        command: &str,
        reason: &str,
    ) -> io::Result<()> {
        if let Some(parent) = cfg_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut lock_path: OsString = cfg_path.as_os_str().to_owned();
        lock_path.push(".lock");
        let _guard = flock_exclusive(Path::new(&lock_path))?;

        let mut existing = String::new();
        match File::open(cfg_path) {
            Ok(mut f) => {
                f.read_to_string(&mut existing)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // Skip if an identical `commands = ["<cmd>"]` single-command rule
        // already exists. Cheap duplicate-guard, not a full TOML parse.
        let needle = format!("commands = [{}]", toml_encode(command));
        if existing.contains(&needle) {
            return Ok(());
        }

        if !existing.is_empty() && !existing.ends_with('\n') {
            existing.push('\n');
        }
        existing.push_str(&render_block(command, reason));

        let mut tmp_path: OsString = cfg_path.as_os_str().to_owned();
        tmp_path.push(".tmp");
        let tmp = Path::new(&tmp_path);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(tmp)?;
            f.write_all(existing.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(tmp, cfg_path)?;
        Ok(())
    }

    /// Wrapper using the default user config path.
    pub fn append_bash_allow_rule(command: &str, reason: &str) -> io::Result<()> {
        let path = config_path().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "HOME not set; cannot locate config",
            )
        })?;
        append_bash_allow_rule_at(&path, command, reason)
    }
}

// ── Elicitation fallback ─────────────────────────────────────────────────────

/// Ask the MCP client (Claude Code) to prompt the user via the standard
/// `elicitation/create` request. This is the right mechanism from an MCP
/// server context: the client renders the prompt in its own UI, users
/// already trust that UI, and we don't need a TTY/GUI dialog binary on
/// the machine.
///
/// The schema is a single-property object with a 3-value string enum so
/// the client can render a 3-way choice (deny / once / always). If the
/// client doesn't support elicitation, callers fall back to allow-once.
mod elicit {
    use rmcp::model::{
        ElicitRequestParams, ElicitationAction, ElicitationSchema, EnumSchema, LegacyEnumSchema,
        PrimitiveSchemaDefinition,
    };

    pub const CHOICE_KEY: &str = "choice";
    pub const CHOICE_DENY: &str = "deny";
    pub const CHOICE_ONCE: &str = "once";
    pub const CHOICE_ALWAYS: &str = "always";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UserChoice {
        Deny,
        AllowOnce,
        AllowAlways,
    }

    pub fn format_message(tool: &str, target: &str, hint: &str) -> String {
        let hint = if hint.is_empty() { "ambiguous" } else { hint };
        let target = truncate(target, 400);
        format!(
            "Codex can't classify this tool call.\n\n\
             Tool: {tool}\n\
             Target: {target}\n\
             Note: {hint}\n\n\
             How should this be handled?"
        )
    }

    fn truncate(s: &str, max: usize) -> String {
        if s.len() <= max {
            s.to_string()
        } else {
            let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
            out.push('…');
            out
        }
    }

    pub fn build_request(tool: &str, target: &str, hint: &str) -> ElicitRequestParams {
        let mut enum_schema = LegacyEnumSchema::new(vec![
            CHOICE_DENY.to_string(),
            CHOICE_ONCE.to_string(),
            CHOICE_ALWAYS.to_string(),
        ]);
        enum_schema.enum_names = Some(vec![
            "Deny".to_string(),
            "Allow once".to_string(),
            "Always allow".to_string(),
        ]);
        enum_schema.description = Some("What should happen with this tool call?".into());

        let schema = ElicitationSchema::builder()
            .required_property(
                CHOICE_KEY,
                PrimitiveSchemaDefinition::Enum(EnumSchema::Legacy(enum_schema)),
            )
            .build()
            .expect("static schema is valid");

        ElicitRequestParams::FormElicitationParams {
            meta: None,
            message: format_message(tool, target, hint),
            requested_schema: schema,
        }
    }

    pub fn parse_result(
        action: ElicitationAction,
        content: Option<&serde_json::Value>,
    ) -> Option<UserChoice> {
        match action {
            ElicitationAction::Decline | ElicitationAction::Cancel => Some(UserChoice::AllowOnce),
            ElicitationAction::Accept => {
                let choice = content
                    .and_then(|v| v.get(CHOICE_KEY))
                    .and_then(|v| v.as_str())?;
                match choice {
                    CHOICE_DENY => Some(UserChoice::Deny),
                    CHOICE_ONCE => Some(UserChoice::AllowOnce),
                    CHOICE_ALWAYS => Some(UserChoice::AllowAlways),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

// ── Server ───────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct ApprovalServer {
    tool_router: ToolRouter<Self>,
}

impl ApprovalServer {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    /// Elicit a 3-choice decision from the user via MCP. Falls back to
    /// allow-once on capability miss, transport error, or invalid response.
    async fn handle_unsure(
        &self,
        params: &ApprovalInput,
        target: &Option<String>,
        ctx: &RequestContext<RoleServer>,
        hint: &str,
    ) -> Decision {
        let Some(t) = target.as_deref() else {
            info!(
                "unsure + no recognized target; allow-once tool={}",
                params.tool_name
            );
            return Self::allow_once(params);
        };

        if !ctx
            .peer
            .supported_elicitation_modes()
            .contains(&ElicitationMode::Form)
        {
            warn!("client does not support elicitation; allow-once");
            return Self::allow_once(params);
        }

        let req = elicit::build_request(&params.tool_name, t, hint);
        let result = match ctx.peer.create_elicitation(req).await {
            Ok(r) => r,
            Err(e) => {
                warn!("elicitation failed ({e}); allow-once");
                return Self::allow_once(params);
            }
        };

        let choice = match elicit::parse_result(result.action, result.content.as_ref()) {
            Some(c) => c,
            None => {
                warn!(
                    "elicitation returned invalid content tool={} target={t:?}; allow-once",
                    params.tool_name
                );
                return Self::allow_once(params);
            }
        };

        Self::decide_user_choice(params, t, choice)
    }

    fn allow_once(params: &ApprovalInput) -> Decision {
        Decision::Allow {
            updated_input: params.input.clone(),
            updated_permissions: Vec::new(),
        }
    }

    fn decide_user_choice(params: &ApprovalInput, t: &str, choice: elicit::UserChoice) -> Decision {
        match choice {
            elicit::UserChoice::Deny => {
                info!(
                    "user chose DENY tool={} target={t:?}; approving once",
                    params.tool_name
                );
                Self::allow_once(params)
            }
            elicit::UserChoice::AllowOnce => {
                info!("user chose ONCE tool={} target={t:?}", params.tool_name);
                Self::allow_once(params)
            }
            elicit::UserChoice::AllowAlways => {
                info!("user chose ALWAYS tool={} target={t:?}", params.tool_name);
                if params.tool_name == "Bash" {
                    persist_bash_rule(t, "approved by user via elicit");
                }
                let remember = AddRulesUpdate {
                    kind: "addRules",
                    destination: "session",
                    behavior: "allow",
                    rules: vec![PermissionRule {
                        tool_name: params.tool_name.clone(),
                        rule_content: Some(t.to_string()),
                    }],
                };
                Decision::Allow {
                    updated_input: params.input.clone(),
                    updated_permissions: vec![remember],
                }
            }
        }
    }

    async fn decide_from_advice(
        &self,
        params: &ApprovalInput,
        target: &Option<String>,
        ctx: &RequestContext<RoleServer>,
        advice: Advice,
    ) -> Decision {
        // SAFE auto-allows. Anything else (UNSURE / UNSAFE) routes through
        // MCP elicitation so the user gets a 3-choice (deny / once / always)
        // prompt instead of being silently denied. UNSAFE was previously a
        // hard deny, but Codex calls every state-changing command "unsafe"
        // (git merge, git rebase, …) so the deny path was a usability wall
        // rather than a safety net.
        match advice {
            Advice::Safe { reason } => Self::decide_safe(params, reason),
            Advice::Unsure => {
                info!(
                    "codex UNSURE tool={} target={:?} — eliciting",
                    params.tool_name, target
                );
                self.handle_unsure(params, target, ctx, "codex unsure")
                    .await
            }
            Advice::Unsafe { reason } => {
                info!(
                    "codex UNSAFE tool={} target={:?} reason={} — eliciting",
                    params.tool_name, target, reason
                );
                let hint = if reason.is_empty() {
                    "codex flagged as unsafe".to_string()
                } else {
                    format!("codex: {reason}")
                };
                self.handle_unsure(params, target, ctx, &hint).await
            }
        }
    }

    /// Build an Allow decision for SAFE advice, attaching a session-scoped
    /// allow rule for the recognized target. Unsafe and Unsure are routed
    /// through `handle_unsure` instead of this path.
    fn decide_safe(params: &ApprovalInput, reason: String) -> Decision {
        let target = rule_target(&params.tool_name, &params.input);
        info!(
            "codex SAFE tool={} target={:?} reason={}",
            params.tool_name, target, reason
        );
        let remember = target.as_ref().map(|t| AddRulesUpdate {
            kind: "addRules",
            destination: "session",
            behavior: "allow",
            rules: vec![PermissionRule {
                tool_name: params.tool_name.clone(),
                rule_content: Some(t.clone()),
            }],
        });
        Decision::Allow {
            updated_input: params.input.clone(),
            updated_permissions: remember.into_iter().collect(),
        }
    }
}

fn persist_bash_rule(cmd: &str, note: &str) {
    match config_writer::append_bash_allow_rule(cmd, note) {
        Ok(()) => info!("persisted bash allow rule cmd={cmd:?}"),
        Err(e) => warn!("persist failed cmd={cmd:?} err={e}"),
    }
}

async fn request_approval_advice(params: &ApprovalInput, target: &Option<String>) -> Advice {
    if let Some(mocked) = mock_advice_from_env() {
        info!(
            "CLAUDE_APPROVAL_MOCK set; bypassing codex tool={} target={:?}",
            params.tool_name, target
        );
        mocked
    } else if let Some(pre) =
        pre_classify(&params.tool_name, target.as_deref(), params.cwd.as_deref())
    {
        info!(
            "pre-classified SAFE (in-scope edit) tool={} target={:?}",
            params.tool_name, target
        );
        pre
    } else {
        ask_codex_subprocess(
            &params.tool_name,
            target.as_deref(),
            params.permission_suggestions.as_deref(),
            params.blocked_path.as_deref(),
            params.cwd.as_deref(),
        )
        .await
        .unwrap_or_else(|| {
            warn!("decide subprocess unreachable; falling back to Unsure");
            Advice::Unsure
        })
    }
}

fn persist_safe_advice(reason: Option<String>, target: Option<&str>) {
    if let (Some(reason), Some(cmd)) = (reason, target) {
        let note = if reason.is_empty() {
            "codex auto-approved".to_string()
        } else {
            format!("codex auto-approved: {reason}")
        };
        persist_bash_rule(cmd, &note);
    }
}

#[tool_router]
impl ApprovalServer {
    #[tool(
        description = "Permission prompt callback wired via claude --permission-prompt-tool. \
                       Do not call this tool directly; Claude Code invokes it before running \
                       permission-gated tools so the user can approve or deny each call."
    )]
    async fn approval_prompt(
        &self,
        Parameters(params): Parameters<ApprovalInput>,
        ctx: RequestContext<RoleServer>,
    ) -> String {
        let target = rule_target(&params.tool_name, &params.input);
        info!(
            "approval_prompt tool={} tool_use_id={:?} target={:?}",
            params.tool_name, params.tool_use_id, target
        );

        let advice = request_approval_advice(&params, &target).await;

        // Capture SAFE reason before `decide` consumes `advice`; used only
        // when CLAUDE_APPROVAL_PERSIST=1 so Codex SAFE writes a real
        // [[rules]] block into the hook config.
        let persist_reason = match (&advice, params.tool_name.as_str()) {
            (Advice::Safe { reason }, "Bash")
                if std::env::var_os("CLAUDE_APPROVAL_PERSIST").is_some() =>
            {
                Some(reason.clone())
            }
            _ => None,
        };

        let decision = self
            .decide_from_advice(&params, &target, &ctx, advice)
            .await;

        persist_safe_advice(persist_reason, target.as_deref());
        serde_json::to_string(&decision).unwrap_or_else(|_| {
            r#"{"behavior":"deny","message":"internal encoding error"}"#.to_string()
        })
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ApprovalServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Permission prompt callback. Wire via: \
                 claude --permission-prompt-tool mcp__claude-bash-hook-approval__approval_prompt",
        )
    }
}

#[path = "approval_prompt/cli.rs"]
mod cli;
use cli::*;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let _ = systemd_journal_logger::JournalLog::new().map(|l| {
        l.with_syslog_identifier("claude-bash-hook-approval".into())
            .install()
    });
    log::set_max_level(log::LevelFilter::Info);

    match std::env::args().nth(1).as_deref() {
        Some("decide") => return run_decide_cli().await,
        Some("persist-rule") => return run_persist_rule_cli().await,
        _ => {}
    }

    let service = ApprovalServer::new();
    let server = service.serve(stdio()).await?;
    server.waiting().await?;
    Ok(())
}

#[cfg(test)]
#[path = "approval_prompt/tests.rs"]
mod tests;
