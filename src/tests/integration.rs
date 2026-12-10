use super::*;

#[test]
fn test_is_subagent_from_counter() {
    use crate::subagent_tracker;

    let session = "test-is-subagent-detection";
    let _ = std::fs::remove_file(format!("/tmp/claude/subagents/{}.count", session));

    // No active subagents → main thread
    assert!(!subagent_tracker::has_active_subagents(session));

    // Active subagent → subagent context
    subagent_tracker::increment(session);
    assert!(subagent_tracker::has_active_subagents(session));

    // Cleanup
    subagent_tracker::decrement(session);
    assert!(!subagent_tracker::has_active_subagents(session));
}

// source / . builtin integration tests

#[test]
fn test_source_allowed_file() {
    let config = test_config();
    let mut f = tempfile::NamedTempFile::new().unwrap();
    write!(f, "ls -la").unwrap();
    let path = f.path().to_str().unwrap().to_string();

    let cmd = format!("source {}", path);
    let result = analyze_command(&cmd, &config, ExecContext::default(), None);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_source_dangerous_file() {
    let config = test_config();
    let mut f = tempfile::NamedTempFile::new().unwrap();
    write!(f, "rm -rf /").unwrap();
    let path = f.path().to_str().unwrap().to_string();

    let cmd = format!("source {}", path);
    let result = analyze_command(&cmd, &config, ExecContext::default(), None);
    // rm -rf / falls through to passthrough (not in allow list)
    assert!(matches!(
        result.permission,
        Permission::Ask | Permission::Deny | Permission::Passthrough
    ));
    assert_ne!(result.permission, Permission::Allow);
}

// skip_inner host rule tests

#[test]
fn test_ssh_skip_inner_allows_dangerous_command() {
    // A specific host with skip_inner = true should allow systemctl start
    // without analyzing the inner command at all.
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["ssh"]
        permission = "check_host"
        reason = "remote connection"
        host_rules = [
            { pattern = "starrocks-pilot", permission = "allow", skip_inner = true },
            { pattern = "*", permission = "ask" },
        ]
    "#,
    )
    .unwrap();

    let result = analyze_command(
        "ssh starrocks-pilot 'systemctl start foo'",
        &config,
        ExecContext::default(),
        None,
    );
    // skip_inner bypasses inner command analysis; host rule says allow
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_ssh_no_skip_inner_analyzes_dangerous_command() {
    // Without skip_inner the inner command is analyzed; systemctl start
    // is not in the allow list so it should not be allowed.
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["ssh"]
        permission = "check_host"
        reason = "remote connection"
        host_rules = [
            { pattern = "other-host", permission = "allow" },
            { pattern = "*", permission = "ask" },
        ]
    "#,
    )
    .unwrap();

    let result = analyze_command(
        "ssh other-host 'systemctl start foo'",
        &config,
        ExecContext::default(),
        None,
    );
    // Inner command "systemctl start" is not allowed by any rule → ask
    assert_ne!(result.permission, Permission::Allow);
}

#[test]
fn test_ssh_remote_perl_inplace_edit_is_not_local_edit_denial() {
    let config = test_config();
    let command = concat!(
        "ssh root@192.168.2.1 perl -0pi -e ",
        "'s#/etc/crowdsec/online_api_credentials.yaml#/tmp/crowdsec-capi-test-creds.yaml#' ",
        "/tmp/crowdsec-capi-test.yaml"
    );
    let result = analyze_command(command, &config, ExecContext::default(), None);

    assert_ne!(result.permission, Permission::Deny);
    assert!(!result.reason.contains("use Edit tool"));
}

#[test]
fn test_php_readability_audit_allowed() {
    let config = test_config();
    let result = analyze_command(
        "php-readability upload/src/XF/Mail/Mailer.php tests/Unit/XF/Mail/MailerTest.php --json",
        &config,
        ExecContext::default(),
        None,
    );

    assert_eq!(result.permission, Permission::Allow);
    assert!(result.reason.contains("php-readability read-only audit"));
}

#[test]
fn test_php_readability_absolute_path_allowed() {
    let config = test_config();
    let result = analyze_command(
        "/home/osso/.cargo/bin/php-readability upload/src/XF/Mail/Mailer.php --json",
        &config,
        ExecContext::default(),
        None,
    );

    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_php_readability_write_flags_ask() {
    let config = test_config();

    for command in [
        "php-readability upload/src/XF/Mail/Mailer.php --fix",
        "php-readability upload/src/XF/Mail/Mailer.php --write-plan",
    ] {
        let result = analyze_command(command, &config, ExecContext::default(), None);

        assert_eq!(result.permission, Permission::Ask, "{command}");
        assert!(result.reason.contains("php-readability write mode"));
    }
}

#[test]
fn test_direct_php_readability_python_script_not_allowed() {
    let config = test_config();
    let result = analyze_command(
        "python3 /home/osso/AgentConfig/skills/php-readability/scripts/audit-repo.py upload/src/XF/Mail/Mailer.php --json",
        &config,
        ExecContext::default(),
        None,
    );

    assert_ne!(result.permission, Permission::Allow);
}

#[test]
fn test_git_config_get_alias_diff_allowed() {
    let config = test_config();
    let result = analyze_command(
        "git config --get alias.diff",
        &config,
        ExecContext::default(),
        None,
    );

    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pi_origin_head_symbolic_ref_allowed() {
    let config = test_config();
    let result = analyze_command(
        "git symbolic-ref refs/remotes/origin/HEAD || true",
        &config,
        ExecContext::default(),
        Some("/home/osso/Repos/pi"),
    );

    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pi_origin_head_symbolic_ref_rejects_write_form() {
    let config = test_config();
    let result = analyze_command(
        "git symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/main || true",
        &config,
        ExecContext::default(),
        Some("/home/osso/Repos/pi"),
    );

    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_pi_origin_head_symbolic_ref_cwd_scoped() {
    let config = test_config();
    let result = analyze_command(
        "git symbolic-ref refs/remotes/origin/HEAD || true",
        &config,
        ExecContext::default(),
        Some("/tmp"),
    );

    assert_eq!(result.permission, Permission::Passthrough);
}

// Write-protected path guards (ask_write_paths) — end to end.

fn write_guard_config() -> Config {
    toml::from_str(
        r#"
default = "passthrough"
ask_write_paths = ["/usr/*", "/etc/*"]

[[rules]]
commands = ["cp", "mv", "mkdir", "touch", "chmod", "chown", "ln", "cat", "echo"]
permission = "allow"
reason = "test allow"

[[wrappers]]
command = "sudo"
opts_with_args = ["-u", "-g"]
"#,
    )
    .expect("config")
}

#[test]
fn test_redirect_into_protected_asks() {
    let config = write_guard_config();
    let result = analyze_command(
        "echo hi > /usr/bin/foo",
        &config,
        ExecContext::default(),
        None,
    );
    assert_eq!(result.permission, Permission::Ask);
    assert!(result.reason.contains("redirect writes to protected path"));
}

#[test]
fn test_redirect_append_into_protected_asks() {
    let config = write_guard_config();
    let result = analyze_command(
        "echo hi >> /etc/hosts",
        &config,
        ExecContext::default(),
        None,
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_redirect_into_tmp_allowed() {
    let config = write_guard_config();
    let result = analyze_command("echo hi > /tmp/foo", &config, ExecContext::default(), None);
    assert_ne!(result.permission, Permission::Ask);
}

#[test]
fn test_cp_into_protected_asks_despite_allow_rule() {
    let config = write_guard_config();
    let result = analyze_command("cp a /usr/bin/b", &config, ExecContext::default(), None);
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_mkdir_into_protected_asks() {
    let config = write_guard_config();
    let result = analyze_command(
        "mkdir -p /usr/lib/foo",
        &config,
        ExecContext::default(),
        None,
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_chmod_protected_asks() {
    let config = write_guard_config();
    let result = analyze_command(
        "chmod 755 /usr/bin/foo",
        &config,
        ExecContext::default(),
        None,
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_sudo_tee_into_protected_asks() {
    let config = write_guard_config();
    let result = analyze_command(
        "sudo cp x /etc/hosts",
        &config,
        ExecContext::default(),
        None,
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_read_under_protected_not_asked_by_write_guard() {
    let config = write_guard_config();
    // Reading from a protected dir must not trip the write guard.
    let result = analyze_command("cat /usr/bin/foo", &config, ExecContext::default(), None);
    assert_ne!(result.permission, Permission::Ask);
}

#[test]
fn test_git_safety_precedes_generic_and_cwd_allow_rules() {
    for cwd_rule in ["", "cwd = \"/work\""] {
        let config: Config = toml::from_str(&format!(
            r#"
default = "passthrough"
[[rules]]
commands = ["git"]
permission = "allow"
{cwd_rule}
"#
        ))
        .expect("config");
        for (command, expected) in [
            ("git push --force origin main", Permission::Deny),
            ("git push -f origin master", Permission::Deny),
            ("git push --force origin feature", Permission::Ask),
            ("git push origin main", Permission::Ask),
            ("git push --force-with-lease origin main", Permission::Ask),
            ("git push origin feature", Permission::Allow),
            ("git reset --hard", Permission::Deny),
            ("git checkout existing", Permission::Ask),
            ("git checkout -b new", Permission::Allow),
            ("git status", Permission::Allow),
        ] {
            let result = analyze_command(command, &config, ExecContext::default(), Some("/work"));
            assert_eq!(result.permission, expected, "{command}: {}", result.reason);
        }
    }
}

#[test]
fn test_git_force_guard_preserves_directory_exception_and_bypass() {
    let config: Config = toml::from_str(
        r#"
master_push_allowed = ["/work"]
[[rules]]
commands = ["git push"]
permission = "allow"
"#,
    )
    .expect("config");
    for (command, expected) in [
        ("git push origin main", Permission::Allow),
        ("git push --force-with-lease origin main", Permission::Allow),
        ("git push --force origin main", Permission::Deny),
    ] {
        let result = analyze_command(command, &config, ExecContext::default(), Some("/work"));
        assert_eq!(result.permission, expected, "{command}: {}", result.reason);
    }
    let ctx = ExecContext {
        bypass: true,
        ..ExecContext::default()
    };
    let result = analyze_command("git push --force origin main", &config, ctx, Some("/work"));
    assert_eq!(result.permission, Permission::Allow);
    assert!(result.reason.starts_with("bypassPermissions:"));
}

#[test]
fn test_quoted_and_escaped_redirects_into_protected_paths_ask() {
    let config = write_guard_config();
    for command in [
        r#"echo hi > "/etc/hosts""#,
        "echo hi >> '/etc/hosts'",
        r#"echo hi 2> /"etc"/'hosts'"#,
        r#"echo hi &> /e\tc/hosts"#,
        r#"echo hi >| "/usr/bin/a b""#,
        r#"echo hi > '/etc/a'\''b'"#,
        "echo hi > /et\\\nc/hosts",
        "> '/etc/hosts'",
    ] {
        let result = analyze_command(command, &config, ExecContext::default(), None);
        assert_eq!(
            result.permission,
            Permission::Ask,
            "{command}: {}",
            result.reason
        );
        assert!(result.reason.contains("redirect writes to protected path"));
    }
    let result = analyze_command(
        "echo hi > 'hosts'",
        &config,
        ExecContext::default(),
        Some("/etc"),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_dynamic_redirect_targets_require_approval() {
    let config = write_guard_config();
    for command in [
        r#"echo hi > "$DEST""#,
        "echo hi > ${DEST}/hosts",
        "echo hi > $(echo /etc/hosts)",
        "echo hi > /etc/h*",
        "echo hi > ~/hosts",
        "echo hi > $'/etc/hosts'",
        // A later assignment is not evidence of this redirect's destination.
        "echo hi > $DEST; DEST=/tmp/safe",
    ] {
        let result = analyze_command(command, &config, ExecContext::default(), None);
        assert_eq!(
            result.permission,
            Permission::Ask,
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn test_safe_quoted_redirects_and_literal_dollars_remain_allowed() {
    let config = write_guard_config();
    for command in [
        r#"echo hi > "/tmp/a b""#,
        "echo hi >> '/tmp/a b'",
        r#"echo hi > /tmp/a\ b"#,
        "echo hi > '/tmp/$DEST'",
        r#"echo hi > "/tmp/\$DEST""#,
        "echo hi 2>&1",
        "echo hi 2>&-",
        "cat < '/etc/hosts'",
    ] {
        let result = analyze_command(command, &config, ExecContext::default(), None);
        assert_eq!(
            result.permission,
            Permission::Allow,
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn test_dynamic_redirect_without_protected_paths_preserves_allow() {
    let mut config = write_guard_config();
    config.ask_write_paths.clear();
    let result = analyze_command(
        r#"echo hi > "$DEST""#,
        &config,
        ExecContext::default(),
        None,
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_redirect_quotes_preserve_literal_backslashes_and_newlines() {
    let config = write_guard_config();
    for command in [
        r#"echo hi > "/etc/a\qb""#,
        r#"echo hi > "/etc/a\\b""#,
        "echo hi > '/etc/a\nb'",
    ] {
        let result = analyze_command(command, &config, ExecContext::default(), None);
        assert_eq!(
            result.permission,
            Permission::Ask,
            "{command}: {}",
            result.reason
        );
    }
}
