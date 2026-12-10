use super::*;
use std::fs;
use std::path::Path;

/// Test helper trait to add convenience methods
trait ConfigTestExt {
    fn check_command(&self, name: &str, args: &[String]) -> PermissionResult;
}

impl ConfigTestExt for Config {
    fn check_command(&self, name: &str, args: &[String]) -> PermissionResult {
        self.check_command_with_cwd(name, args, None, ExecContext::default())
    }
}

fn test_config() -> Config {
    Config::load(Path::new("config.default.toml")).expect("Failed to load test config")
}

#[test]
fn test_load_reads_network_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let network_path = dir.path().join("network.toml");

    fs::write(&config_path, r#"default = "passthrough""#).unwrap();
    fs::write(
        network_path,
        r#"
            [[hosts]]
            pattern = "api.example.com"
            permission = "allow"

            [[hosts]]
            pattern = "*"
            permission = "ask"
        "#,
    )
    .unwrap();

    let config = Config::load(&config_path).unwrap();
    let (result, wildcard_matched) =
        config.check_network_host_flagged(Some("api.example.com"), ExecContext::default());

    assert_eq!(result.permission, Permission::Allow);
    assert!(!wildcard_matched);

    let (result, wildcard_matched) =
        config.check_network_host_flagged(Some("unknown.example"), ExecContext::default());

    assert_eq!(result.permission, Permission::Ask);
    assert!(wildcard_matched);
}

#[test]
fn test_load_reads_hostrun_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let hostrun_path = dir.path().join("hostrun.toml");

    fs::write(&config_path, r#"default = "passthrough""#).unwrap();
    fs::write(
        hostrun_path,
        r#"
            [[rules]]
            operation = "fs.read"
            path = "/home/osso/Repos/**"
            permission = "allow"
        "#,
    )
    .unwrap();

    let config = Config::load(&config_path).unwrap();

    assert_eq!(config.hostrun.rules.len(), 1);
    assert_eq!(config.hostrun.rules[0].operation, "fs.read");
    assert_eq!(
        config.hostrun.rules[0].path.as_deref(),
        Some("/home/osso/Repos/**")
    );
    assert_eq!(config.hostrun.rules[0].permission, "allow");
}

#[test]
fn test_hostrun_fs_rule_requires_path() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let hostrun_path = dir.path().join("hostrun.toml");

    fs::write(&config_path, r#"default = "passthrough""#).unwrap();
    fs::write(
        hostrun_path,
        r#"
            [[rules]]
            operation = "fs.read"
            permission = "allow"
        "#,
    )
    .unwrap();

    let err = Config::load(&config_path).unwrap_err();

    assert!(err.contains("fs.read"));
    assert!(err.contains("path"));
}

#[test]
fn test_simple_match() {
    let config = test_config();
    let result = config.check_command("ls", &["-la".into()]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_subcommand_match() {
    let config = test_config();
    let result = config.check_command("git", &["status".into()]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_flag_match() {
    let config = test_config();
    let result = config.check_command("rm", &["-rf".into(), "/tmp/foo".into()]);
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_combined_flags() {
    let config = test_config();
    // rm -rf should match "rm -r" rule
    let result = config.check_command("rm", &["-rf".into(), "/tmp".into()]);
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_suggestion() {
    let config = test_config();
    let result = config.check_command("git", &["checkout".into(), "main".into()]);
    assert!(result.suggestion.is_some());
    assert!(result.suggestion.unwrap().contains("git switch"));
}

#[test]
fn test_unknown_command() {
    let config = test_config();
    let result = config.check_command("unknown_cmd", &[]);
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_git_with_path_flag() {
    let config = test_config();
    // git -C path describe should match "git describe" rule
    let result = config.check_command(
        "git",
        &["-C".into(), "~/Projects/sentry".into(), "describe".into()],
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_git_config_get_read_only_flags_allowed() {
    let config = test_config();
    for args in [
        ["config", "--get", "alias.diff"],
        ["config", "--get", "user.name"],
        ["config", "--get-all", "remote.origin.url"],
    ] {
        let args = args.map(String::from);
        let result = config.check_command("git", &args);
        assert_eq!(result.permission, Permission::Allow);
    }
}

#[test]
fn test_git_config_write_not_allowed_by_read_rule() {
    let config = test_config();
    let result = config.check_command(
        "git",
        &["config".into(), "user.name".into(), "Codex".into()],
    );
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_exact_rule_rejects_extra_arguments() {
    let config: Config = toml::from_str(
        r#"
        default = "passthrough"
        [[rules]]
        commands = ["git symbolic-ref refs/remotes/origin/HEAD"]
        exact = true
        permission = "allow"
        reason = "read symbolic ref"
    "#,
    )
    .unwrap();

    let result = config.check_command(
        "git",
        &["symbolic-ref".into(), "refs/remotes/origin/HEAD".into()],
    );
    assert_eq!(result.permission, Permission::Allow);

    let result = config.check_command(
        "git",
        &[
            "symbolic-ref".into(),
            "refs/remotes/origin/HEAD".into(),
            "refs/remotes/origin/main".into(),
        ],
    );
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_default_config_allows_exact_persistent_loginctl_session_probe() {
    let config = test_config();
    let result = config.check_command(
        "loginctl",
        &[
            "show-session".into(),
            "self".into(),
            "-p".into(),
            "Remote".into(),
            "-p".into(),
            "Class".into(),
            "-p".into(),
            "Type".into(),
            "-p".into(),
            "State".into(),
        ],
    );

    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_default_config_loginctl_rule_rejects_broader_commands() {
    let config = test_config();

    let result = config.check_command(
        "loginctl",
        &[
            "show-session".into(),
            "self".into(),
            "-p".into(),
            "Remote".into(),
            "-p".into(),
            "Class".into(),
            "-p".into(),
            "Type".into(),
            "-p".into(),
            "State".into(),
            "-p".into(),
            "Name".into(),
        ],
    );
    assert_eq!(result.permission, Permission::Passthrough);

    let result = config.check_command("loginctl", &["terminate-session".into(), "self".into()]);
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_kubectl_with_namespace() {
    let config = test_config();
    // kubectl -n namespace get pods should match "kubectl get"
    let result = config.check_command(
        "kubectl",
        &["-n".into(), "prod".into(), "get".into(), "pods".into()],
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_default_config_allows_ls() {
    let config = Config::default();
    let result = config.check_command("ls", &[]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_default_config_passthrough_unknown() {
    let config = Config::default();
    let result = config.check_command("unknown_dangerous_cmd", &[]);
    assert_eq!(result.permission, Permission::Passthrough);
}

#[test]
fn test_full_path_matches_basename() {
    let config = test_config();
    // /usr/bin/ls should match "ls" rule
    let result = config.check_command("/usr/bin/ls", &["-la".into()]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_full_path_with_subcommand() {
    let config = test_config();
    // /usr/bin/git status should match "git status" rule
    let result = config.check_command("/usr/bin/git", &["status".into()]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_dotslash_normalization() {
    // Test that ./path and path are treated equivalently
    let toml = r#"
        [[rules]]
        commands = ["target/release/foo"]
        permission = "allow"
        reason = "test"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // ./target/release/foo should match "target/release/foo" rule
    let result = config.check_command("./target/release/foo", &[]);
    assert_eq!(result.permission, Permission::Allow);

    // target/release/foo should also match
    let result = config.check_command("target/release/foo", &[]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_dotslash_pattern_matches_without_dotslash() {
    // Pattern has ./, command doesn't
    let toml = r#"
        [[rules]]
        commands = ["./target/release/bar"]
        permission = "allow"
        reason = "test"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Both should match
    let result = config.check_command("./target/release/bar", &[]);
    assert_eq!(result.permission, Permission::Allow);

    let result = config.check_command("target/release/bar", &[]);
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_absolute_path_matches_relative_pattern_with_cwd() {
    // Pattern is relative, command is absolute, should match when cwd aligns
    let toml = r#"
        [[rules]]
        commands = ["target/release/myapp"]
        permission = "allow"
        reason = "test"
        cwd = "/home/user/project"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Absolute path matching relative pattern with cwd
    let result = config.check_command_with_cwd(
        "/home/user/project/target/release/myapp",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Should NOT match with different cwd (default is Ask when no rule matches)
    let result = config.check_command_with_cwd(
        "/home/user/project/target/release/myapp",
        &[],
        Some("/home/other/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_cwd_matches_subdirectories() {
    // For cwd-constrained rules, cwd + cmd must resolve to rule_cwd + pattern
    let toml = r#"
        [[rules]]
        commands = ["run-tests.sh"]
        permission = "allow"
        reason = "test"
        cwd = "/home/user/project"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Exact cwd match - run-tests.sh at /home/user/project/run-tests.sh
    let result = config.check_command_with_cwd(
        "run-tests.sh",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Subdirectory matches for bare commands (no path separator in pattern or command)
    // Bare commands are on PATH, cwd only restricts which project tree can use them
    let result = config.check_command_with_cwd(
        "run-tests.sh",
        &[],
        Some("/home/user/project/src"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Should NOT match sibling directory
    let result = config.check_command_with_cwd(
        "run-tests.sh",
        &[],
        Some("/home/user/project2"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);

    // Should NOT match parent directory
    let result = config.check_command_with_cwd(
        "run-tests.sh",
        &[],
        Some("/home/user"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_cwd_with_glob_suffix() {
    // cwd pattern with /** suffix - glob suffix is stripped for base path matching
    let toml = r#"
        [[rules]]
        commands = ["run-tests.sh"]
        permission = "allow"
        reason = "test"
        cwd = "/home/user/project/**"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Exact match (without the /**)
    let result = config.check_command_with_cwd(
        "run-tests.sh",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Subdirectory matches for bare commands (no path separator)
    let result = config.check_command_with_cwd(
        "run-tests.sh",
        &[],
        Some("/home/user/project/src"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_cwd_path_resolution() {
    // cwd + cmd must resolve to rule_cwd + pattern
    let toml = r#"
        [[rules]]
        commands = ["bin/custom-cli"]
        permission = "allow"
        reason = "my project"
        cwd = "/home/user/project"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Case 1: exact cwd, exact cmd -> allow
    let result = config.check_command_with_cwd(
        "bin/custom-cli",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Case 2: exact cwd, ./bin/custom-cli -> allow (normalized)
    let result = config.check_command_with_cwd(
        "./bin/custom-cli",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Case 3: cwd is subdirectory (bin), cmd is ./custom-cli
    // Resolves to /home/user/project/bin/custom-cli == /home/user/project/bin/custom-cli -> allow
    let result = config.check_command_with_cwd(
        "./custom-cli",
        &[],
        Some("/home/user/project/bin"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Case 4: exact cwd, cmd is ./custom-cli (wrong path)
    // Resolves to /home/user/project/custom-cli != /home/user/project/bin/custom-cli -> no match
    let result = config.check_command_with_cwd(
        "./custom-cli",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);

    // Case 5: parent cwd (not under rule_cwd) -> no match
    let result = config.check_command_with_cwd(
        "bin/custom-cli",
        &[],
        Some("/home/user"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);

    // Case 6: cwd is /project/other, cmd is bin/custom-cli
    // Resolves to /home/user/project/other/bin/custom-cli != /home/user/project/bin/custom-cli -> no match
    let result = config.check_command_with_cwd(
        "bin/custom-cli",
        &[],
        Some("/home/user/project/other"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_cwd_bare_command_matches_subdirectories() {
    // Bare commands (no path separators) with cwd constraint should match
    // in subdirectories too - they're global commands on PATH, not local scripts
    let toml = r#"
        default = "ask"
        [[rules]]
        commands = ["browser-cli"]
        permission = "allow"
        reason = "browser automation"
        cwd = "/home/user/project"
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Exact cwd match
    let result = config.check_command_with_cwd(
        "browser-cli",
        &[],
        Some("/home/user/project"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Subdirectory should also match (browser-cli is on PATH, not a local script)
    let result = config.check_command_with_cwd(
        "browser-cli",
        &[],
        Some("/home/user/project/frontend"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);

    // Parent directory should NOT match
    let result = config.check_command_with_cwd(
        "browser-cli",
        &[],
        Some("/home/user"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);

    // Sibling directory should NOT match
    let result = config.check_command_with_cwd(
        "browser-cli",
        &[],
        Some("/home/user/other"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);

    // With subcommands
    let result = config.check_command_with_cwd(
        "browser-cli",
        &["eval".into(), "document.title".into()],
        Some("/home/user/project/frontend"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_rule_opts_with_args() {
    // Rule-specific opts_with_args should be used for subcommand detection
    let toml = r#"
        default = "ask"
        [[rules]]
        commands = ["mycli projects", "mycli issues"]
        permission = "allow"
        reason = "mycli read-only"
        opts_with_args = ["-s", "--slug"]
    "#;
    let config: Config = toml::from_str(toml).unwrap();

    // Without the -s flag, "gc" would be the first subcommand
    let result = config.check_command("mycli", &["gc".into(), "projects".into()]);
    assert_eq!(result.permission, Permission::Ask); // gc != projects

    // With -s flag, "gc" is consumed as argument, "projects" is first subcommand
    let result = config.check_command("mycli", &["-s".into(), "gc".into(), "projects".into()]);
    assert_eq!(result.permission, Permission::Allow);

    // Same with long form
    let result = config.check_command("mycli", &["--slug".into(), "gc".into(), "issues".into()]);
    assert_eq!(result.permission, Permission::Allow);
}

mod helpers;
