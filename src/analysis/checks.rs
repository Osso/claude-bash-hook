use super::*;

pub(super) fn check_cwd_rules(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
    is_remote: bool,
) -> Option<PermissionResult> {
    if is_remote {
        return None;
    }
    let cwd_result = config.check_command_with_cwd(&cmd.name, &cmd.args, virtual_cwd, ctx);
    if cwd_result.permission == Permission::Allow {
        return Some(cwd_result);
    }
    if initial_cwd != virtual_cwd {
        let cwd_result = config.check_command_with_cwd(&cmd.name, &cmd.args, initial_cwd, ctx);
        if cwd_result.permission == Permission::Allow {
            return Some(cwd_result);
        }
    }
    None
}

pub(super) fn check_database(
    cmd: &analyzer::Command,
    config: &Config,
    piped_query: Option<&str>,
) -> Option<PermissionResult> {
    if let Some(result) = mysql_gc::check_profile(cmd, piped_query) {
        return Some(result);
    }
    let command_name = cmd.name.rsplit('/').next().unwrap_or(&cmd.name);
    if config.is_mysql_alias(command_name) {
        return Some(
            check_database_query(sql::check_mysql_query(cmd), piped_query).unwrap_or_else(|| {
                PermissionResult {
                    permission: Permission::Ask,
                    reason: format!("{} SQL source is not visible to analyzer", cmd.name),
                    suggestion: None,
                }
            }),
        );
    }
    if cmd.name == "sqlite3" {
        return check_database_query(sql::check_sqlite3_query(cmd), piped_query);
    }
    if cmd.name == "clickhouse-client" {
        return check_database_query(sql::check_clickhouse_query(cmd), piped_query);
    }
    if cmd
        .args
        .first()
        .is_some_and(|sub| config.is_positional_sql_command(&cmd.name, sub))
    {
        return check_database_query(sql::check_positional_sql_query(cmd), piped_query);
    }
    if cmd.name == "redis-cli" || cmd.name == "valkey-cli" {
        return redis::check_redis_cli(cmd);
    }
    None
}

pub(super) fn check_scripting(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
    full_command: Option<&str>,
) -> Option<PermissionResult> {
    let result = check_scripting_inner(cmd, config, ctx, virtual_cwd, initial_cwd, full_command)?;
    Some(result)
}

/// In bypass mode, downgrade any ask/deny verdict to allow.
pub(crate) fn allow_in_bypass(mut result: PermissionResult, ctx: ExecContext) -> PermissionResult {
    if ctx.bypass && result.permission != Permission::Allow {
        result.permission = Permission::Allow;
        result.reason = format!("bypassPermissions: {}", result.reason);
    }
    result
}

pub(super) fn check_scripting_inner(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
    full_command: Option<&str>,
) -> Option<PermissionResult> {
    check_php_script(cmd)
        .or_else(|| check_lua_script(cmd))
        .or_else(|| check_perl_script(cmd))
        .or_else(|| check_node_script(cmd, config, virtual_cwd, initial_cwd, ctx, full_command))
        .or_else(|| check_ruby_script(cmd))
        .or_else(|| check_awk_script(cmd))
        .or_else(|| check_sed_script(cmd, config, virtual_cwd))
        .or_else(|| check_python_script(cmd, config, ctx, virtual_cwd, initial_cwd, full_command))
}

pub(super) fn check_php_script(cmd: &analyzer::Command) -> Option<PermissionResult> {
    if cmd.name == "php" {
        return scripts::php::check_php_script(cmd);
    }
    None
}

pub(super) fn check_lua_script(cmd: &analyzer::Command) -> Option<PermissionResult> {
    if cmd.name == "lua" || cmd.name == "luajit" {
        return scripts::lua::check_lua_script(cmd);
    }
    None
}

pub(super) fn check_perl_script(cmd: &analyzer::Command) -> Option<PermissionResult> {
    if cmd.name == "perl" {
        return scripts::perl::check_perl_script(cmd);
    }
    None
}

pub(super) fn check_node_script(
    cmd: &analyzer::Command,
    config: &Config,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
    ctx: ExecContext,
    full_command: Option<&str>,
) -> Option<PermissionResult> {
    if cmd.name == "node" || cmd.name == "nodejs" {
        return scripts::node::check_node_script(
            cmd,
            full_command,
            config,
            virtual_cwd,
            initial_cwd,
            ctx,
        );
    }
    None
}

pub(super) fn check_ruby_script(cmd: &analyzer::Command) -> Option<PermissionResult> {
    if cmd.name == "ruby" {
        return scripts::ruby::check_ruby_script(cmd);
    }
    None
}

pub(super) fn check_awk_script(cmd: &analyzer::Command) -> Option<PermissionResult> {
    if matches!(cmd.name.as_str(), "awk" | "gawk" | "mawk") {
        return scripts::awk::check_awk_script(cmd);
    }
    None
}

pub(super) fn check_sed_script(
    cmd: &analyzer::Command,
    config: &Config,
    virtual_cwd: Option<&str>,
) -> Option<PermissionResult> {
    if cmd.name == "sed" {
        return scripts::sed::check_sed_script(cmd, config, virtual_cwd);
    }
    None
}

pub(super) fn check_python_script(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
    full_command: Option<&str>,
) -> Option<PermissionResult> {
    if cmd.name.starts_with("python") {
        if let Some(result) = scripts::python::check_python_script(cmd, full_command, initial_cwd) {
            return Some(result);
        }
        if let Some(result) =
            scripts::check_interpreter_script(cmd, config, virtual_cwd, initial_cwd, ctx)
        {
            return Some(result);
        }
    }
    None
}

pub(super) fn check_git_special(
    cmd: &analyzer::Command,
    config: &Config,
    initial_cwd: Option<&str>,
) -> Option<PermissionResult> {
    if cmd.name != "git" {
        return None;
    }
    if let Some(result) = git::check_git_dangling_config(cmd) {
        return Some(result);
    }
    let subcmd = cmd.args.first().map(|s| s.as_str())?;
    match subcmd {
        "push" => git::check_git_push(cmd, config, initial_cwd),
        "checkout" => git::check_git_checkout(cmd),
        "reset" => git::check_git_reset(cmd),
        _ => None,
    }
}

pub(super) fn check_filesystem(
    cmd: &analyzer::Command,
    config: &Config,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
    has_uncertain_flow: bool,
) -> Option<PermissionResult> {
    if cmd.name == "docker" && cmd.args.first().map(|s| s.as_str()) == Some("run") {
        return docker::check_docker_run(cmd);
    }
    if cmd.name == "rm" {
        return rm::check_rm(cmd, config, virtual_cwd, initial_cwd);
    }
    if cmd.name == "kill" {
        return kill::check_kill(cmd);
    }
    if cmd.name == "tee" {
        return tee::check_tee(cmd, config, initial_cwd);
    }
    if cmd.name == "tar" {
        return tar::check_tar(cmd, config, virtual_cwd, has_uncertain_flow);
    }
    if copy_move::is_write_command(&cmd.name) {
        return copy_move::check_write_command(cmd, config, virtual_cwd);
    }
    None
}

pub(super) fn check_misc(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
) -> Option<PermissionResult> {
    allow_magick_info(cmd)
        .or_else(|| magick::check_magick(cmd))
        .or_else(|| check_php_readability(cmd))
        .or_else(|| allow_curl(cmd, config, ctx))
        .or_else(|| allow_help_request(cmd))
        .or_else(|| allow_version_request(cmd))
        .or_else(|| allow_tmp_script(cmd))
        .or_else(|| cargo::check_target_binary(cmd, virtual_cwd, initial_cwd))
        .or_else(|| allow_virtual_cwd_match(cmd, config, ctx, virtual_cwd, initial_cwd))
}

pub(super) fn check_database_query(
    direct_result: Option<PermissionResult>,
    piped_query: Option<&str>,
) -> Option<PermissionResult> {
    direct_result.or_else(|| piped_query.map(sql::check_piped_query))
}

pub(super) fn allow_magick_info(cmd: &analyzer::Command) -> Option<PermissionResult> {
    (cmd.name == "magick" && cmd.args.last().is_some_and(|arg| arg == "info:"))
        .then(|| allow_reason("magick with info: output"))
}

pub(super) fn check_php_readability(cmd: &analyzer::Command) -> Option<PermissionResult> {
    let name = cmd.name.rsplit('/').next().unwrap_or(&cmd.name);
    if name != "php-readability" {
        return None;
    }

    if has_any_arg(cmd, &["--fix", "--write-plan"]) {
        return Some(PermissionResult {
            permission: Permission::Ask,
            reason: "php-readability write mode".to_string(),
            suggestion: None,
        });
    }

    Some(allow_reason("php-readability read-only audit"))
}

pub(super) fn allow_curl(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
) -> Option<PermissionResult> {
    (cmd.name == "curl")
        .then(|| curl::check_curl(cmd, config, ctx))
        .flatten()
}

pub(super) fn allow_help_request(cmd: &analyzer::Command) -> Option<PermissionResult> {
    has_any_arg(cmd, &["--help", "-h", "help"]).then(|| allow_reason("help request"))
}

pub(super) fn allow_version_request(cmd: &analyzer::Command) -> Option<PermissionResult> {
    has_any_arg(cmd, &["--version", "-V", "version"]).then(|| allow_reason("version check"))
}

pub(super) fn allow_tmp_script(cmd: &analyzer::Command) -> Option<PermissionResult> {
    cmd.name
        .starts_with("/tmp/")
        .then(|| allow_reason("script in /tmp"))
}

pub(super) fn allow_virtual_cwd_match(
    cmd: &analyzer::Command,
    config: &Config,
    ctx: ExecContext,
    virtual_cwd: Option<&str>,
    initial_cwd: Option<&str>,
) -> Option<PermissionResult> {
    let cwd = virtual_cwd?;
    if Some(cwd) == initial_cwd {
        return None;
    }

    let result = config.check_command_with_cwd(&cmd.name, &cmd.args, Some(cwd), ctx);
    (result.permission == Permission::Allow).then_some(result)
}

pub(super) fn has_any_arg(cmd: &analyzer::Command, needles: &[&str]) -> bool {
    cmd.args
        .iter()
        .any(|arg| needles.iter().any(|needle| arg == needle))
}

pub(super) fn allow_reason(reason: &str) -> PermissionResult {
    PermissionResult {
        permission: Permission::Allow,
        reason: reason.to_string(),
        suggestion: None,
    }
}
