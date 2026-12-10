use super::*;

#[test]
fn test_pyrun_eval_dynamic_attribute_asks() {
    let result = pyrun_result("run[program](\"diff\")", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_known_builder_methods_preserve_command_allow() {
    let result = pyrun_result("cli.git(\"diff\").capture().run()", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_tmp_write_allows() {
    let result = pyrun_result("fs.write(\"/tmp/result.txt\", \"ok\")", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_protected_write_asks() {
    let config = ask_paths_config("/etc/*");
    let result = pyrun_result("fs.write(\"/etc/passwd\", \"x\")", &config);
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_protected_remove_asks() {
    let config = ask_paths_config("/etc/*");
    let result = pyrun_result("fs.remove(\"/etc/passwd\")", &config);
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_unknown_filesystem_method_asks() {
    let result = pyrun_result("fs.chmod(\"/tmp/file\", \"755\")", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_safe_fs_read_allows() {
    let result = pyrun_result_at(
        "fs.read(\"README.md\")",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_protected_fs_read_asks() {
    let config = ask_paths_config("/etc/*");
    let result = pyrun_result("fs.read(\"/etc/passwd\")", &config);
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_cli_output_protected_path_asks() {
    let config: Config = toml::from_str(r#"ask_write_paths = ["/etc/*"]"#).expect("config");
    let result = pyrun_result("cli.git(\"diff\").output(\"/etc/result.txt\")", &config);
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_http_asks() {
    let result = pyrun_result("http.post(\"https://example.com\", {})", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_tools_asks() {
    let result = pyrun_result("tools.ssh(\"host\", \"user\")", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_pi_bridge_asks() {
    let result = pyrun_result("pi.tools.call(\"Bash\", {})", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_selects_most_restrictive_call() {
    let config = ask_paths_config("/etc/*");
    let result = pyrun_result(
        "run.git(\"diff\"); http.post(\"https://example.com\", {}); fs.write(\"/etc/passwd\", \"x\")",
        &config,
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_deny_wins_over_ask() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["touch"]
        permission = "deny"
        "#,
    )
    .expect("config");
    let result = pyrun_result(
        "http.post(\"https://example.com\", {}); fs.write(\"/tmp/result\", \"x\")",
        &config,
    );
    assert_eq!(result.permission, Permission::Deny);
}

fn edit_mode() -> ExecContext {
    ExecContext {
        edit_mode: true,
        ..ExecContext::default()
    }
}

/// Mirrors the deployed `touch` rule: file creation asks outside edit mode.
fn touch_edit_mode_config() -> Config {
    toml::from_str(
        r#"
        [[rules]]
        commands = ["touch"]
        permission = "ask"
        edit_mode_permission = "allow"
        reason = "create files"
        "#,
    )
    .expect("config")
}

#[test]
fn test_pyrun_eval_tools_file_replace_in_cwd_follows_write_policy() {
    let code = "tools.file.replace(\"notes.txt\", \"a\", \"b\")";
    let asked = pyrun_result_at(
        code,
        &touch_edit_mode_config(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(asked.permission, Permission::Ask);
    let allowed = pyrun_result_at(code, &Config::default(), "/home/project", edit_mode());
    assert_eq!(allowed.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_tools_file_replace_outside_cwd_allows_in_edit_mode() {
    let result = pyrun_result_at(
        "tools.file.replace(\"/home/other/notes.txt\", \"a\", \"b\")",
        &Config::default(),
        "/home/project",
        edit_mode(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_tools_file_replace_dynamic_path_allows_in_edit_mode() {
    let code = "p = \"notes.txt\"\ntools.file.replace(p, \"a\", \"b\")";
    let asked = pyrun_result_at(
        code,
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(asked.permission, Permission::Ask);
    let allowed = pyrun_result_at(code, &Config::default(), "/home/project", edit_mode());
    assert_eq!(allowed.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_dynamic_write_paths_allow_in_edit_mode() {
    for code in [
        "p = compute()\nfs.write(p, \"x\")",
        "fs.write(f\"{host.cwd()}/out.txt\", \"x\")",
        "fs.write_json(target, {\"a\": 1})",
        "cli.git(\"diff\").output(target).run()",
        "fs.write(\"~/notes.txt\", \"x\")",
    ] {
        let asked = pyrun_result_at(
            code,
            &Config::default(),
            "/home/project",
            ExecContext::default(),
        );
        assert_eq!(asked.permission, Permission::Ask, "{code}");
        let allowed = pyrun_result_at(code, &Config::default(), "/home/project", edit_mode());
        assert_eq!(allowed.permission, Permission::Allow, "{code}");
    }
}

#[test]
fn test_pyrun_eval_edit_mode_write_outside_cwd_allows() {
    let result = pyrun_result_at(
        "fs.write(\"/home/other/notes.txt\", \"x\")",
        &Config::default(),
        "/home/project",
        edit_mode(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_edit_mode_keeps_protected_literal_write_paths() {
    let config: Config = toml::from_str(
        r#"
        ask_paths = ["/etc/*"]
        ask_write_paths = ["/usr/*"]
        "#,
    )
    .expect("config");
    for code in [
        "fs.write(\"/etc/hosts\", \"x\")",
        "fs.write(\"/usr/share/app.conf\", \"x\")",
        "cli.git(\"diff\").output(\"/etc/report.txt\").run()",
        "tools.file.replace(\"/etc/hosts\", \"a\", \"b\")",
    ] {
        let result = pyrun_result_at(code, &config, "/home/project", edit_mode());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_edit_mode_write_still_honors_deny_rules() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["touch"]
        permission = "deny"
        "#,
    )
    .expect("config");
    let result = pyrun_result_at(
        "fs.write(\"notes.txt\", \"x\")",
        &config,
        "/home/project",
        edit_mode(),
    );
    assert_eq!(result.permission, Permission::Deny);
}

#[test]
fn test_pyrun_eval_tools_file_patch_with_explicit_path_follows_write_policy() {
    let code = "tools.file.patch(\"notes.txt\", \"@@ -1 +1 @@\\n-a\\n+b\")";
    let asked = pyrun_result_at(
        code,
        &touch_edit_mode_config(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(asked.permission, Permission::Ask);
    let allowed = pyrun_result_at(code, &Config::default(), "/home/project", edit_mode());
    assert_eq!(allowed.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_tools_file_patch_with_embedded_path_asks_in_edit_mode() {
    let result = pyrun_result_at(
        "tools.file.patch(\"--- a/notes.txt\\n+++ b/notes.txt\\n@@ -1 +1 @@\\n-a\\n+b\")",
        &Config::default(),
        "/home/project",
        edit_mode(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_tmp_handles_follow_tmp_write_policy() {
    for code in [
        "tmp.file().write(\"x\")",
        "tmp.file(\"report\", \".json\").write_json({\"a\": 1})",
        "tmp.dir(\"work\")",
    ] {
        let asked = pyrun_result_at(
            code,
            &touch_edit_mode_config(),
            "/home/project",
            ExecContext::default(),
        );
        assert_eq!(asked.permission, Permission::Ask, "{code}");
        let allowed = pyrun_result_at(code, &Config::default(), "/home/project", edit_mode());
        assert_eq!(allowed.permission, Permission::Allow, "{code}");
    }
}

#[test]
fn test_pyrun_eval_tmp_handle_methods_do_not_bypass_touch_deny() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["touch"]
        permission = "deny"
        "#,
    )
    .expect("config");
    let result = pyrun_result_at(
        "tmp.file().write(\"x\")",
        &config,
        "/home/project",
        edit_mode(),
    );
    assert_eq!(result.permission, Permission::Deny);
}
