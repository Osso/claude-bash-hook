//! Command analysis — parse and evaluate bash/nushell commands against permission rules.

use crate::analyzer;
use crate::cargo;
use crate::config::{Config, ExecContext, Permission, PermissionResult};
use crate::copy_move;
use crate::curl;
use crate::docker;
use crate::git;
use crate::kill;
use crate::magick;
use crate::mysql_gc;
use crate::nushell;
use crate::redis;
use crate::rm;
use crate::scripts;
use crate::sql;
use crate::tar;
use crate::tee;
use crate::wrappers;

/// Per-command checking state threaded through a command chain.
#[derive(Clone, Copy)]
struct CheckContext<'a> {
    ctx: ExecContext,
    virtual_cwd: Option<&'a str>,
    initial_cwd: Option<&'a str>,
    has_uncertain_flow: bool,
    piped_query: Option<&'a str>,
    full_command: Option<&'a str>,
    is_remote: bool,
    depth: u32,
}

/// Analyze a command and return the most restrictive permission
pub fn analyze_command(
    command: &str,
    config: &Config,
    ctx: ExecContext,
    initial_cwd: Option<&str>,
) -> PermissionResult {
    analyze_with_piped_query(command, config, ctx, initial_cwd, None, false, 0)
}

/// Analyze a bash command with optional piped query context
pub fn analyze_with_piped_query(
    command: &str,
    config: &Config,
    ctx: ExecContext,
    initial_cwd: Option<&str>,
    outer_piped_query: Option<&str>,
    is_remote: bool,
    depth: u32,
) -> PermissionResult {
    let analysis = analyzer::analyze(command);
    if let Some(result) = check_analysis_errors(&analysis) {
        return result;
    }

    let has_uncertain_flow = detect_uncertain_flow(command);
    let mut virtual_cwd: Option<String> = initial_cwd.map(String::from);
    let mut most_restrictive: Option<PermissionResult> = None;
    let mut prev_cmd: Option<&analyzer::Command> = None;

    // Resolve locally-assigned literal variables (e.g. `api=https://host; curl
    // "$api/x"`) so host- and path-based checks see the real value.
    let resolved = resolve_command_vars(&analysis.commands, &analysis.var_values);

    for cmd in &resolved {
        let local_piped_query = extract_piped_query(prev_cmd);
        let context = CheckContext {
            ctx,
            virtual_cwd: virtual_cwd.as_deref(),
            initial_cwd,
            has_uncertain_flow,
            piped_query: local_piped_query.as_deref().or(outer_piped_query),
            full_command: Some(command),
            is_remote,
            depth,
        };
        let result = check_single_command(cmd, config, context);
        most_restrictive = Some(merge_restrictive(most_restrictive, result));
        update_virtual_cwd(&mut virtual_cwd, cmd, has_uncertain_flow);
        prev_cmd = Some(cmd);
    }

    if let Some(redirect_result) =
        check_write_redirects(&analysis.write_redirects, config, initial_cwd)
    {
        most_restrictive = Some(merge_restrictive(most_restrictive, redirect_result));
    }

    allow_in_bypass(most_restrictive.unwrap_or_else(default_allow), ctx)
}

/// Return copies of `commands` with `$name`/`${name}` references expanded from
/// the literal assignments in `vars`. When there are no known variables the
/// commands are cloned unchanged.
fn resolve_command_vars(
    commands: &[analyzer::Command],
    vars: &std::collections::HashMap<String, String>,
) -> Vec<analyzer::Command> {
    commands
        .iter()
        .map(|cmd| analyzer::Command {
            name: analyzer::expand_known_vars(&cmd.name, vars),
            args: cmd
                .args
                .iter()
                .map(|arg| analyzer::expand_known_vars(arg, vars))
                .collect(),
        })
        .collect()
}

/// Force a prompt when an output redirect (`>`, `>>`) targets a write-protected
/// path, e.g. `echo x > /usr/bin/foo`.
fn check_write_redirects(
    redirects: &[String],
    config: &Config,
    initial_cwd: Option<&str>,
) -> Option<PermissionResult> {
    if config.ask_paths.is_empty() && config.ask_write_paths.is_empty() {
        return None;
    }
    for target in redirects {
        // Decode shell quoting before matching paths. Do not expand from the
        // global assignment map: it does not model assignment order or scope.
        let Some(path) = literal_redirect_target(target) else {
            return Some(PermissionResult {
                permission: Permission::Ask,
                reason: "redirect destination is not a static literal".to_string(),
                suggestion: None,
            });
        };
        if let Some(abs) = redirect_abs_path(&path, initial_cwd)
            && config.is_write_protected(&abs)
        {
            return Some(PermissionResult {
                permission: Permission::Ask,
                reason: format!("redirect writes to protected path {}", abs),
                suggestion: None,
            });
        }
    }
    None
}

/// Apply quote removal to a single shell word without evaluating it. Unknown
/// expansions (including ANSI-C quoting) are deliberately left for approval.
fn literal_redirect_target(raw: &str) -> Option<String> {
    let mut value = String::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' | '"' => append_quoted_redirect(&mut value, &mut chars, ch)?,
            '\\' => append_redirect_escape(&mut value, chars.next()?, false),
            '$' | '`' | '*' | '?' | '[' | '{' | '}' | '(' | ')' => return None,
            '~' if value.is_empty() => return None,
            _ => value.push(ch),
        }
    }
    if value.is_empty() || value.contains('\0') {
        None
    } else {
        Some(value)
    }
}

fn append_quoted_redirect(
    value: &mut String,
    chars: &mut std::str::Chars<'_>,
    quote: char,
) -> Option<()> {
    while let Some(ch) = chars.next() {
        if ch == quote {
            return Some(());
        }
        if quote == '"' {
            match ch {
                '$' | '`' => return None,
                '\\' => append_redirect_escape(value, chars.next()?, true),
                _ => value.push(ch),
            }
        } else {
            value.push(ch);
        }
    }
    None
}

fn append_redirect_escape(value: &mut String, next: char, double_quoted: bool) {
    if next == '\n' {
        return;
    }
    if double_quoted && !matches!(next, '$' | '`' | '"' | '\\') {
        value.push('\\');
    }
    value.push(next);
}

fn redirect_abs_path(path: &str, initial_cwd: Option<&str>) -> Option<String> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    if std::path::Path::new(path).is_absolute() {
        return Some(path.to_string());
    }
    initial_cwd.map(|cwd| format!("{}/{}", cwd.trim_end_matches('/'), path))
}

/// Analyze a nushell command and return the most restrictive permission
pub fn analyze_nushell_command(
    command: &str,
    config: &Config,
    ctx: ExecContext,
    cwd: Option<&str>,
) -> PermissionResult {
    let analysis = nushell::analyze(command);

    if !analysis.success {
        return PermissionResult {
            permission: Permission::Deny,
            reason: format!(
                "Nushell syntax error: {}",
                analysis.error.unwrap_or_default()
            ),
            suggestion: Some("Fix the syntax error and try again".to_string()),
        };
    }

    if analysis.commands.is_empty() {
        return PermissionResult {
            permission: Permission::Allow,
            reason: "Nushell builtins only".to_string(),
            suggestion: None,
        };
    }

    let mut most_restrictive: Option<PermissionResult> = None;
    for cmd in &analysis.commands {
        let result = check_single_command(
            cmd,
            config,
            CheckContext {
                ctx,
                virtual_cwd: cwd,
                initial_cwd: cwd,
                has_uncertain_flow: false,
                piped_query: None,
                full_command: None,
                is_remote: false,
                depth: 0,
            },
        );
        most_restrictive = Some(merge_restrictive(most_restrictive, result));
    }

    allow_in_bypass(most_restrictive.unwrap_or_else(default_allow), ctx)
}

fn check_analysis_errors(analysis: &analyzer::AnalysisResult) -> Option<PermissionResult> {
    if !analysis.success {
        return Some(PermissionResult {
            permission: Permission::Deny,
            reason: format!(
                "Bash syntax error: {}",
                analysis.error.as_deref().unwrap_or_default()
            ),
            suggestion: Some("Fix the syntax error and try again".to_string()),
        });
    }
    None
}

fn default_allow() -> PermissionResult {
    PermissionResult {
        permission: Permission::Allow,
        reason: String::new(),
        suggestion: None,
    }
}

fn detect_uncertain_flow(command: &str) -> bool {
    command.contains(" || ")
        || command.contains("if ")
        || command.contains("case ")
        || command.contains("while ")
        || command.contains("for ")
        || command.contains("until ")
}

fn merge_restrictive(prev: Option<PermissionResult>, result: PermissionResult) -> PermissionResult {
    match prev {
        None => result,
        Some(prev) if result.permission > prev.permission => result,
        Some(prev) => prev,
    }
}

fn update_virtual_cwd(
    virtual_cwd: &mut Option<String>,
    cmd: &analyzer::Command,
    has_uncertain_flow: bool,
) {
    if !has_uncertain_flow
        && cmd.name == "cd"
        && let Some(dir) = cmd.args.first()
    {
        *virtual_cwd = Some(dir.clone());
    }
}

fn extract_piped_query(prev_cmd: Option<&analyzer::Command>) -> Option<String> {
    let prev = prev_cmd?;
    if prev.name != "echo" && prev.name != "printf" {
        return None;
    }
    if prev.args.is_empty() {
        return None;
    }
    Some(prev.args.join(" "))
}

/// Analyze one literal command argv without parsing shell source.
pub(crate) fn analyze_literal_command(
    program: &str,
    args: &[String],
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
) -> PermissionResult {
    let command = analyzer::Command {
        name: program.to_string(),
        args: args.to_vec(),
    };
    let result = check_single_command(
        &command,
        config,
        CheckContext {
            ctx,
            virtual_cwd,
            initial_cwd,
            has_uncertain_flow: false,
            piped_query: None,
            full_command: None,
            is_remote: false,
            depth: 0,
        },
    );
    allow_in_bypass(result, ctx)
}

pub(crate) fn analyze_literal_command_with_unresolved_cwd(
    program: &str,
    args: &[String],
    config: &Config,
    ctx: ExecContext,
) -> PermissionResult {
    let policy_result = analyze_literal_command(program, args, config, ctx, None, None);
    let command = analyzer::Command {
        name: program.to_string(),
        args: args.to_vec(),
    };
    let Some(target) = find_relative_write_target(&command) else {
        return policy_result;
    };
    let relative_write_result = allow_in_bypass(
        PermissionResult {
            permission: Permission::Ask,
            reason: format!(
                "unresolved Pyrun cwd cannot resolve relative {} write target {}",
                command.name, target
            ),
            suggestion: None,
        },
        ctx,
    );
    if relative_write_result.permission > policy_result.permission {
        relative_write_result
    } else {
        policy_result
    }
}

fn find_relative_write_target(command: &analyzer::Command) -> Option<String> {
    copy_move::find_relative_write_target(command)
        .or_else(|| rm::find_relative_write_target(command))
        .or_else(|| tee::find_relative_write_target(command))
        .or_else(|| tar::find_relative_write_target(command))
}

/// Check a single command, handling wrappers recursively
fn check_single_command(
    cmd: &analyzer::Command,
    config: &Config,
    context: CheckContext<'_>,
) -> PermissionResult {
    if let Some(result) = check_docker_compose(cmd, context.is_remote) {
        return result;
    }
    if let Some(result) = check_wrapper(cmd, config, context) {
        return result;
    }
    if !context.is_remote
        && let Some(result) = check_inplace_edit(cmd)
    {
        return result;
    }
    if let Some(result) = check_filesystem_and_git_guards(cmd, config, context) {
        return result;
    }
    if let Some(result) = check_builtin_rules(cmd, config, context) {
        return result;
    }
    config.check_command_with_cwd(&cmd.name, &cmd.args, context.initial_cwd, context.ctx)
}

/// Filesystem write-guards and restrictive Git safety checks, which must run
/// before allow rules so a protected destination forces a prompt.
fn check_filesystem_and_git_guards(
    cmd: &analyzer::Command,
    config: &Config,
    context: CheckContext<'_>,
) -> Option<PermissionResult> {
    let CheckContext {
        virtual_cwd,
        initial_cwd,
        has_uncertain_flow,
        ..
    } = context;
    // Filesystem write-guards run before allow rules so a protected destination
    // (e.g. `cp`/`mv` into /usr) forces a prompt even though `cp`/`mv` are
    // otherwise allow-listed. Unprotected paths return None and fall through.
    if let Some(result) =
        check_filesystem(cmd, config, virtual_cwd, initial_cwd, has_uncertain_flow)
    {
        return Some(result);
    }
    // Restrictive Git safety checks must precede generic and cwd allow rules.
    // Leave built-in allowances below the rules to preserve their precedence.
    if let Some(result) = check_git_special(cmd, config, initial_cwd)
        && result.permission > Permission::Allow
    {
        return Some(result);
    }
    None
}

/// Built-in checks applied after the filesystem and Git guards.
fn check_builtin_rules(
    cmd: &analyzer::Command,
    config: &Config,
    context: CheckContext<'_>,
) -> Option<PermissionResult> {
    let CheckContext {
        ctx,
        virtual_cwd,
        initial_cwd,
        piped_query,
        full_command,
        is_remote,
        ..
    } = context;
    if let Some(result) = check_cwd_rules(cmd, config, ctx, virtual_cwd, initial_cwd, is_remote) {
        return Some(result);
    }
    if let Some(result) = check_database(cmd, config, piped_query) {
        return Some(result);
    }
    if let Some(result) = check_scripting(cmd, config, ctx, virtual_cwd, initial_cwd, full_command)
    {
        return Some(result);
    }
    if let Some(result) = check_git_special(cmd, config, initial_cwd) {
        return Some(result);
    }
    if let Some(result) = check_misc(cmd, config, ctx, virtual_cwd, initial_cwd) {
        return Some(result);
    }
    None
}

fn check_docker_compose(cmd: &analyzer::Command, is_remote: bool) -> Option<PermissionResult> {
    if cmd.name != "docker" || cmd.args.first().map(|s| s.as_str()) != Some("compose") {
        return None;
    }
    if let Some(result) = docker::check_docker_compose_exec(cmd, is_remote) {
        return Some(result);
    }
    docker::check_docker_compose_run(cmd)
}

fn check_wrapper(
    cmd: &analyzer::Command,
    config: &Config,
    context: CheckContext<'_>,
) -> Option<PermissionResult> {
    let unwrap_result = wrappers::unwrap_command(cmd, config, context.depth)?;
    let host = unwrap_result.host.as_deref();

    if let Some(inner) = unwrap_result.inner_command.as_deref() {
        return Some(check_wrapper_inner_command(
            cmd,
            config,
            context,
            inner,
            &unwrap_result.wrapper,
            host,
        ));
    }

    host.map(|_| wrapper_host_result(cmd, config, host, context.ctx))
}

fn check_wrapper_inner_command(
    cmd: &analyzer::Command,
    config: &Config,
    context: CheckContext<'_>,
    inner: &str,
    wrapper: &str,
    host: Option<&str>,
) -> PermissionResult {
    if let Some(host) = host
        && config.host_skips_inner(&cmd.name, &cmd.args, host)
    {
        return wrapper_host_result(cmd, config, Some(host), context.ctx);
    }
    let inner_context = CheckContext {
        is_remote: context.is_remote || host.is_some(),
        ..context
    };
    let inner_result = analyze_wrapper_inner(inner, wrapper, config, inner_context);
    let Some(_) = host else {
        return inner_result;
    };
    let host_result = wrapper_host_result(cmd, config, host, context.ctx);
    more_restrictive_result(inner_result, host_result)
}

fn analyze_wrapper_inner(
    inner: &str,
    wrapper: &str,
    config: &Config,
    context: CheckContext<'_>,
) -> PermissionResult {
    if wrapper == "nu" {
        return analyze_nushell_command(inner, config, context.ctx, context.virtual_cwd);
    }
    analyze_with_piped_query(
        inner,
        config,
        context.ctx,
        context.virtual_cwd,
        context.piped_query,
        context.is_remote,
        wrapper_depth(wrapper, context.depth),
    )
}

fn wrapper_depth(wrapper: &str, depth: u32) -> u32 {
    if matches!(wrapper, "source" | ".") {
        // Increment depth when re-analyzing sourced file contents to prevent recursion
        return depth + 1;
    }
    depth
}

fn wrapper_host_result(
    cmd: &analyzer::Command,
    config: &Config,
    host: Option<&str>,
    ctx: ExecContext,
) -> PermissionResult {
    config.check_command_with_host(&cmd.name, &cmd.args, host, ctx)
}

fn more_restrictive_result(
    inner_result: PermissionResult,
    host_result: PermissionResult,
) -> PermissionResult {
    if host_result.permission > inner_result.permission {
        host_result
    } else {
        inner_result
    }
}

fn check_inplace_edit(cmd: &analyzer::Command) -> Option<PermissionResult> {
    if cmd.name == "sed" && cmd.args.iter().any(|a| a == "-i" || a.starts_with("-i")) {
        return Some(PermissionResult {
            permission: Permission::Deny,
            reason: "sed -i modifies files; use Edit tool or mcp__regex-replace__regex_replace"
                .to_string(),
            suggestion: None,
        });
    }
    if cmd.name == "perl"
        && cmd
            .args
            .iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('i'))
    {
        return Some(PermissionResult {
            permission: Permission::Deny,
            reason: "perl -i modifies files; use Edit tool or mcp__regex-replace__regex_replace"
                .to_string(),
            suggestion: None,
        });
    }
    None
}

mod checks;
pub(crate) use checks::allow_in_bypass;
use checks::*;
