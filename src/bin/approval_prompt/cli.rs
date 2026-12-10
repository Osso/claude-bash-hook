use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct PersistRuleInput {
    pub(super) tool_name: String,
    pub(super) input: HashMap<String, serde_json::Value>,
    pub(super) feedback: String,
    #[serde(default)]
    pub(super) cwd: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct PersistRuleOutput {
    pub(super) rule_written: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) commands: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<String>,
}

pub(super) fn build_persist_prompt(target: &str, feedback: &str) -> String {
    format!(
        "A user wants to permanently auto-approve a class of bash commands.\n\
         \n\
         Original command: {target}\n\
         User's intent: {feedback}\n\
         \n\
         Output ONLY a JSON array of bash command prefixes that should be auto-approved\n\
         based on this intent. Stay conservative — only include commands you would\n\
         allow without asking. Each prefix is matched as a literal string at the\n\
         start of the bash invocation, so \"git status\" allows `git status`, `git status -s`,\n\
         `git status --short`, etc. Do NOT include destructive commands.\n\
         \n\
         Example output: [\"git status\", \"git log\", \"git diff\", \"git show\"]"
    )
}

pub(super) fn parse_command_list(text: &str) -> Option<Vec<String>> {
    let trimmed = text.trim();
    // Strip markdown code fences if present.
    let json_str = if trimmed.starts_with("```") {
        let without_open = trimmed.trim_start_matches('`');
        // Strip optional language tag (e.g. "json\n")
        let after_tag = if let Some(nl) = without_open.find('\n') {
            &without_open[nl + 1..]
        } else {
            without_open
        };
        // Strip closing fence
        let stripped = if let Some(close) = after_tag.rfind("```") {
            &after_tag[..close]
        } else {
            after_tag
        };
        stripped.trim()
    } else {
        trimmed
    };

    let list: Vec<String> = serde_json::from_str(json_str).ok()?;
    // Trim each entry and deduplicate, preserving first-seen order.
    let mut seen = std::collections::HashSet::new();
    let deduped: Vec<String> = list
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect();
    if deduped.is_empty() {
        None
    } else {
        Some(deduped)
    }
}

pub(super) async fn ask_codex_for_commands(target: &str, feedback: &str) -> Option<Vec<String>> {
    use crate::llm_sdk::Backend;
    use crate::llm_sdk::codex_cli::CodexCli;

    // Allow CLAUDE_APPROVAL_MOCK to short-circuit codex during tests.
    if let Ok(mock) = std::env::var("CLAUDE_APPROVAL_MOCK")
        && let Some(rest) = mock.strip_prefix("mock-commands:")
    {
        return parse_command_list(rest);
    }

    let backend = CodexCli::new()
        .ok()?
        .model(CODEX_MODEL)
        .timeout(CODEX_TIMEOUT);
    let prompt = build_persist_prompt(target, feedback);
    let output = backend.complete(&prompt).await.ok()?;
    parse_command_list(&output.text)
}

pub(super) async fn run_persist_rule_cli() -> Result<()> {
    let parsed: PersistRuleInput = read_cli_input()?;

    if let Some(ref cwd) = parsed.cwd {
        info!("persist-rule cwd={cwd}");
    }

    let output = persist_requested_rules(parsed).await;
    write_cli_output(&output)
}

async fn persist_requested_rules(parsed: PersistRuleInput) -> PersistRuleOutput {
    if parsed.tool_name != "Bash" {
        return persist_error("persist-rule v1 only supports tool_name=Bash");
    }

    let target = match parsed.input.get("command").and_then(|v| v.as_str()) {
        Some(t) => t.to_string(),
        None => {
            return persist_error("missing command");
        }
    };

    let commands = match ask_codex_for_commands(&target, &parsed.feedback).await {
        Some(cmds) => cmds,
        None => {
            return persist_error("codex returned no usable commands");
        }
    };

    let reason = format!("user: {}", parsed.feedback);
    for cmd in &commands {
        match config_writer::append_bash_allow_rule(cmd, &reason) {
            Ok(()) => info!("persisted bash allow rule cmd={cmd:?}"),
            Err(e) => warn!("persist failed cmd={cmd:?} err={e}"),
        }
    }

    PersistRuleOutput {
        rule_written: true,
        commands: Some(commands),
        reason: Some(reason),
        error: None,
    }
}

fn persist_error(reason: &str) -> PersistRuleOutput {
    PersistRuleOutput {
        rule_written: false,
        commands: None,
        reason: None,
        error: Some(reason.to_string()),
    }
}

// ── decide subcommand ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub(super) struct DecideInput {
    pub(super) tool_name: String,
    pub(super) input: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
    #[serde(default)]
    pub(super) permission_suggestions: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub(super) blocked_path: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "verdict", rename_all = "lowercase")]
pub(super) enum CliVerdict {
    Safe { reason: String },
    Unsafe { reason: String },
    Unsure,
}

pub(super) async fn run_decide_cli() -> Result<()> {
    let parsed: DecideInput = read_cli_input()?;

    let tool_name = &parsed.tool_name;
    let target = rule_target(tool_name, &parsed.input);

    if let Some(ref cwd) = parsed.cwd {
        info!("decide cwd={cwd}");
    }

    info!("decide tool={} target={:?}", tool_name, target);

    let advice = request_cli_advice(&parsed, &target).await;
    let verdict = verdict_for_advice(tool_name, &target, advice);
    write_cli_output(&verdict)
}

async fn request_cli_advice(parsed: &DecideInput, target: &Option<String>) -> Advice {
    let tool_name = &parsed.tool_name;
    if let Some(mocked) = mock_advice_from_env() {
        info!(
            "CLAUDE_APPROVAL_MOCK set; bypassing codex tool={} target={:?}",
            tool_name, target
        );
        mocked
    } else if let Some(pre) = pre_classify(tool_name, target.as_deref(), parsed.cwd.as_deref()) {
        info!(
            "pre-classified SAFE (in-scope edit) tool={} target={:?} cwd={:?}",
            tool_name, target, parsed.cwd
        );
        pre
    } else {
        ask_codex_inproc(
            tool_name,
            target.as_deref(),
            parsed.permission_suggestions.as_deref(),
            parsed.blocked_path.as_deref(),
        )
        .await
        .unwrap_or_else(|| {
            warn!("codex unreachable; treating as Unsure");
            Advice::Unsure
        })
    }
}

fn verdict_for_advice(tool_name: &str, target: &Option<String>, advice: Advice) -> CliVerdict {
    match advice {
        Advice::Safe { reason } => {
            info!(
                "decide tool={} target={:?} verdict=safe reason={}",
                tool_name, target, reason
            );
            CliVerdict::Safe { reason }
        }
        Advice::Unsafe { reason } => {
            info!(
                "decide tool={} target={:?} verdict=unsafe reason={}",
                tool_name, target, reason
            );
            CliVerdict::Unsafe { reason }
        }
        Advice::Unsure => {
            info!(
                "decide tool={} target={:?} verdict=unsure",
                tool_name, target
            );
            CliVerdict::Unsure
        }
    }
}

fn read_cli_input<T: serde::de::DeserializeOwned>() -> Result<T> {
    use std::io::{self, BufRead};
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    match serde_json::from_str(line.trim()) {
        Ok(value) => Ok(value),
        Err(error) => {
            let error = serde_json::json!({"error": error.to_string()});
            println!("{}", serde_json::to_string(&error)?);
            std::process::exit(2);
        }
    }
}

fn write_cli_output(output: &impl Serialize) -> Result<()> {
    use std::io::{self, Write};
    let out = serde_json::to_string(output)?;
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(out.as_bytes())?;
    handle.write_all(b"\n")?;
    handle.flush()?;

    Ok(())
}
