use super::*;

fn pyrun_result(code: &str, config: &Config) -> PermissionResult {
    analyze_pyrun_code(code, config, None, None, ExecContext::default())
}

fn pyrun_result_at(code: &str, config: &Config, cwd: &str, ctx: ExecContext) -> PermissionResult {
    analyze_pyrun_code(code, config, Some(cwd), Some(cwd), ctx)
}

fn pyrun_result_with_cwds(
    code: &str,
    config: &Config,
    virtual_cwd: &str,
    initial_cwd: &str,
) -> PermissionResult {
    analyze_pyrun_code(
        code,
        config,
        Some(virtual_cwd),
        Some(initial_cwd),
        ExecContext::default(),
    )
}

#[test]
fn test_handle_non_bash_tool_handles_claude_pyrun_eval() {
    let mut input = hook_input("mcp__pyrun__pyrun_eval");
    input.tool_input.code = Some("print(1 + 1)".to_string());
    assert!(handle_tool(&input, &Config::default(), false));
}

#[test]
fn test_pyrun_eval_read_only_code_is_allowed() {
    let result = pyrun_result("print(1 + 1)", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_subprocess_asks() {
    let result = pyrun_result(
        "import subprocess; subprocess.run(['rm', '-rf', '/tmp/x'])",
        &Config::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_syntax_error_denies() {
    let result = pyrun_result("run.git(\"diff\"", &Config::default());
    assert_eq!(result.permission, Permission::Deny);
}

#[test]
fn test_pyrun_eval_run_git_diff_allows() {
    let result = pyrun_result("run.git(\"diff\")", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_run_rm_etc_asks() {
    let result = pyrun_result("run.rm(\"-rf\", \"/etc\")", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_literal_run_command_allows() {
    let result = pyrun_result("run.command(\"git\", \"diff\")", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_dynamic_command_asks() {
    let result = pyrun_result("run.command(program, \"diff\")", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_unknown_command_asks() {
    let result = pyrun_result("run.not_a_real_command(\"value\")", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_host_cd_invalidates_relative_path_context() {
    let result = pyrun_result_at(
        "host.cd(\"/etc\"); fs.write(\"passwd\", \"x\")",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_cli_relative_cwd_resolves_from_session_cwd() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        ask_write_paths = ["/etc/*"]
        [[rules]]
        commands = ["rm"]
        permission = "allow"
        "#,
    )
    .expect("config");
    let result = pyrun_result_at(
        "cli.rm(\"passwd\").cwd(\"../../etc\").run()",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_cli_literal_cwd_reanalyzes_relative_command() {
    let result = pyrun_result_at(
        "cli.rm(\"passwd\").cwd(\"/etc\").run()",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_cli_literal_cwd_keeps_read_only_command_allowed() {
    let result = pyrun_result_at(
        "cli.git(\"diff\").cwd(\"/etc\").run()",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_dynamic_cwd_relative_write_targets_ask() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["cp", "mkdir", "sort", "rm", "tee", "tar"]
        permission = "allow"
        reason = "globally allowed"
        "#,
    )
    .expect("config");
    for code in [
        "cli.cp(\"source\", \"destination\").cwd(directory).run()",
        "cli.cp(\"source\", \"destination\").in_(directory).run()",
        "cli.mkdir(\"destination\").cwd(directory).run()",
        "cli.sort(\"input\", \"-o\", \"output\").cwd(directory).run()",
        "cli.rm(\"destination\").cwd(directory).run()",
        "cli.tee(\"destination\").cwd(directory).run()",
        "cli.tar(\"-cf\", \"archive.tar\", \"source\").cwd(directory).run()",
        "cli.tar(\"-xf\", \"archive.tar\").cwd(directory).run()",
    ] {
        let result = pyrun_result_at(code, &config, "/home/project", ExecContext::default());
        assert_eq!(
            result.permission,
            Permission::Ask,
            "{code}: {}",
            result.reason
        );
        assert!(
            result.reason.contains("unresolved Pyrun cwd"),
            "{code}: {}",
            result.reason
        );
    }
}

#[test]
fn test_pyrun_eval_dynamic_cwd_absolute_write_targets_use_global_policy() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["cp", "mkdir", "sort", "rm", "tee", "tar"]
        permission = "allow"
        reason = "globally allowed"
        "#,
    )
    .expect("config");
    for code in [
        "cli.cp(\"source\", \"/tmp/destination\").cwd(directory).run()",
        "cli.mkdir(\"/tmp/destination\").cwd(directory).run()",
        "cli.sort(\"input\", \"-o\", \"/tmp/output\").cwd(directory).run()",
        "cli.rm(\"/tmp/destination\").cwd(directory).run()",
        "cli.tee(\"/tmp/destination\").cwd(directory).run()",
        "cli.tar(\"-cf\", \"/tmp/archive.tar\", \"source\").cwd(directory).run()",
    ] {
        let result = pyrun_result_at(code, &config, "/home/project", ExecContext::default());
        assert_eq!(
            result.permission,
            Permission::Allow,
            "{code}: {}",
            result.reason
        );
    }
}

#[test]
fn test_pyrun_eval_resolved_cwd_relative_write_target_uses_global_policy() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["cp"]
        permission = "allow"
        reason = "globally allowed"
        "#,
    )
    .expect("config");
    let result = pyrun_result_at(
        "cli.cp(\"source\", \"destination\").cwd(\"/tmp\").run()",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_cli_dynamic_cwd_preserves_global_ask() {
    let result = pyrun_result_at(
        "cli.rm(\"passwd\").cwd(directory).run()",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_reported_cwd_after_if_uses_global_git_policy() {
    let code = r#"repo = "/syncthing/Sync/Projects/wow/SpellMeter"
check = cli.git("diff", "--check").cwd(repo).capture().run()
print("diff_check", check.exit_code)
if check.exit_code != 0:
    print(check.stdout)
    raise RuntimeError("diff check failed")
add = cli.git("add", "deploy.sh", "README.md").cwd(repo).capture().run()
if add.exit_code != 0:
    raise RuntimeError("git add failed")
commit = cli.git("commit", "-m", "Deploy to synced Retail addon path").cwd(repo).capture().run()
print(commit.stdout)
print(commit.stderr)
if commit.exit_code != 0:
    raise RuntimeError("git commit failed")
print("HEAD", cli.git("rev-parse", "HEAD").cwd(repo).capture().run().stdout.strip())
print(cli.git("status", "--short", "--branch").cwd(repo).capture().run().stdout)"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reported_static_variable_cwd_allows() {
    let code = "repo='/syncthing/Sync/Projects/globalcomix/cdc-mysql8'\nr=cli.cargo('test','--locked','child_run_id_bounds_the_failed_resync_table_without_losing_determinism').cwd(repo).capture().run()\nprint('exit',r.exit_code)\nprint(r.stdout[-12000:])\nprint(r.stderr[-12000:])";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reassigned_variable_cwd_uses_global_policy() {
    let code = "repo='/tmp/project'\nrepo=choose_repo()\ncli.git('diff').cwd(repo).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_variable_cwd_alias_uses_global_policy() {
    let code = "repo='/tmp/project'\nalias=repo\ncli.git('diff').cwd(alias).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_static_variable_in_cwd_allows() {
    let code =
        "repo='/syncthing/Sync/Projects/claude/claude-bash-hook'\ncli.git('diff').in_(repo).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_cli_dynamic_in_uses_global_allow_policy() {
    let result = pyrun_result_at(
        "cli.git(\"diff\").in_(directory).run()",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_dynamic_cwd_cannot_satisfy_cwd_scoped_rule() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["custom-read"]
        cwd = "/home/project"
        permission = "allow"
        reason = "cwd-scoped"
        "#,
    )
    .expect("config");
    let result = pyrun_result_at(
        "cli.command(\"custom-read\").cwd(directory).run()",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_dynamic_cwd_preserves_global_deny() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["danger", "cp"]
        permission = "deny"
        reason = "globally denied"
        "#,
    )
    .expect("config");
    for code in [
        "cli.danger().cwd(directory).run()",
        "cli.cp(\"source\", \"destination\").cwd(directory).run()",
    ] {
        let result = pyrun_result_at(code, &config, "/home/project", ExecContext::default());
        assert_eq!(
            result.permission,
            Permission::Deny,
            "{code}: {}",
            result.reason
        );
    }
}

#[test]
fn test_pyrun_eval_dynamic_cwd_does_not_allow_dynamic_commands_or_arguments() {
    for code in [
        "cli.git(action).cwd(directory).run()",
        "cli.command(program, \"diff\").cwd(directory).run()",
    ] {
        let result = pyrun_result_at(
            code,
            &Config::default(),
            "/home/project",
            ExecContext::default(),
        );
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_malformed_cwd_call_asks() {
    for code in [
        "cli.git(\"diff\").cwd().run()",
        "cli.git(\"diff\").cwd(one, two).run()",
    ] {
        let result = pyrun_result_at(
            code,
            &Config::default(),
            "/home/project",
            ExecContext::default(),
        );
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_dynamic_cwd_preserves_git_safeguards() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["git switch -f", "git switch --force"]
        permission = "passthrough"
        reason = "force switch can discard changes"
        "#,
    )
    .expect("config");
    let ask = pyrun_result_at(
        "cli.git(\"switch\", \"--force\", \"other\").cwd(directory).run()",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(ask.permission, Permission::Ask);

    let deny = pyrun_result_at(
        "cli.git(\"push\", \"--force\", \"origin\", \"main\").cwd(directory).run()",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(deny.permission, Permission::Deny);
}

#[test]
fn test_pyrun_eval_relative_builder_cwd_uses_virtual_session_cwd() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["rm"]
        permission = "allow"
        cwd = "/home/project/one/two"
        "#,
    )
    .expect("config");
    let result = pyrun_result_with_cwds(
        "cli.rm(\"passwd\").cwd(\"two\").run()",
        &config,
        "/home/project/one",
        "/home/project",
    );
    assert_eq!(result.permission, Permission::Allow);
}

mod path_resolution;
mod static_arguments;
mod write_policy;
