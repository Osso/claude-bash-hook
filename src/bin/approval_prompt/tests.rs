use super::*;
use rmcp::model::ElicitationAction;

fn input(pairs: &[(&str, &str)]) -> HashMap<String, serde_json::Value> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string())))
        .collect()
}

#[test]
fn parse_advice_safe() {
    match parse_advice("SAFE read-only listing") {
        Advice::Safe { reason } => assert_eq!(reason, "read-only listing"),
        _ => panic!("expected Safe"),
    }
}

#[test]
fn parse_advice_unsafe_beats_safe_substring() {
    match parse_advice("UNSAFE deletes user data") {
        Advice::Unsafe { reason } => assert_eq!(reason, "deletes user data"),
        _ => panic!("expected Unsafe"),
    }
}

#[test]
fn parse_advice_unsure() {
    assert!(matches!(
        parse_advice("UNSURE depends on cwd"),
        Advice::Unsure
    ));
}

#[test]
fn parse_advice_unknown_is_unsure() {
    assert!(matches!(parse_advice("hmm"), Advice::Unsure));
}

#[test]
fn parse_decide_output_safe() {
    let bytes = br#"{"verdict":"safe","reason":"git merge is reversible"}"#;
    match parse_decide_output(bytes) {
        Some(Advice::Safe { reason }) => assert_eq!(reason, "git merge is reversible"),
        other => panic!("expected Safe, got {other:?}"),
    }
}

#[test]
fn parse_decide_output_unsafe() {
    let bytes = br#"{"verdict":"unsafe","reason":"rm -rf /"}"#;
    match parse_decide_output(bytes) {
        Some(Advice::Unsafe { reason }) => assert_eq!(reason, "rm -rf /"),
        other => panic!("expected Unsafe, got {other:?}"),
    }
}

#[test]
fn parse_decide_output_unsure() {
    let bytes = br#"{"verdict":"unsure"}"#;
    assert!(matches!(parse_decide_output(bytes), Some(Advice::Unsure)));
}

#[test]
fn parse_decide_output_garbage_returns_none() {
    assert!(parse_decide_output(b"not json").is_none());
    assert!(parse_decide_output(b"{}").is_none());
    assert!(parse_decide_output(br#"{"verdict":"maybe"}"#).is_none());
}

#[test]
fn mock_advice_safe() {
    assert!(matches!(
        mock_advice_from_str("safe"),
        Some(Advice::Safe { .. })
    ));
    assert!(matches!(
        mock_advice_from_str("SAFE"),
        Some(Advice::Safe { .. })
    ));
    assert!(matches!(
        mock_advice_from_str("  Safe  "),
        Some(Advice::Safe { .. })
    ));
}

#[test]
fn mock_advice_unsafe() {
    assert!(matches!(
        mock_advice_from_str("unsafe"),
        Some(Advice::Unsafe { .. })
    ));
    assert!(matches!(
        mock_advice_from_str("UNSAFE"),
        Some(Advice::Unsafe { .. })
    ));
}

#[test]
fn mock_advice_unsure() {
    assert!(matches!(
        mock_advice_from_str("unsure"),
        Some(Advice::Unsure)
    ));
}

#[test]
fn mock_advice_unknown_is_none() {
    assert!(mock_advice_from_str("").is_none());
    assert!(mock_advice_from_str("foo").is_none());
    assert!(mock_advice_from_str("yes").is_none());
}

#[test]
fn rule_target_bash() {
    let i = input(&[("command", "ls -la")]);
    assert_eq!(rule_target("Bash", &i).as_deref(), Some("ls -la"));
}

#[test]
fn rule_target_edit() {
    let i = input(&[("file_path", "/tmp/x.txt")]);
    assert_eq!(rule_target("Edit", &i).as_deref(), Some("/tmp/x.txt"));
}

#[test]
fn rule_target_unknown_tool() {
    let i = input(&[("foo", "bar")]);
    assert_eq!(rule_target("Mystery", &i), None);
}

#[test]
fn decide_safe_emits_session_rule() {
    let params = ApprovalInput {
        tool_name: "Bash".into(),
        input: input(&[("command", "ls")]),
        tool_use_id: None,
        permission_suggestions: None,
        blocked_path: None,
        cwd: None,
    };
    let d = ApprovalServer::decide_safe(&params, "read-only".into());
    let Decision::Allow {
        updated_permissions,
        ..
    } = d;

    assert_eq!(updated_permissions.len(), 1);
    assert_eq!(updated_permissions[0].rules[0].tool_name, "Bash");
    assert_eq!(
        updated_permissions[0].rules[0].rule_content.as_deref(),
        Some("ls")
    );
}

#[test]
fn toml_encode_prefers_literal() {
    assert_eq!(config_writer::toml_encode("ls -la"), "'ls -la'");
    assert_eq!(
        config_writer::toml_encode("/tmp/path with spaces"),
        "'/tmp/path with spaces'"
    );
}

#[test]
fn toml_encode_falls_back_to_basic_when_literal_unsafe() {
    // Single quote forces basic string with escaping.
    assert_eq!(config_writer::toml_encode("it's"), r#""it's""#);
    // Double quotes and backslashes must be escaped.
    assert_eq!(
        config_writer::toml_encode("say \"hi\"\nback\\slash"),
        r#""say \"hi\"\nback\\slash""#
    );
}

#[test]
fn config_writer_creates_file_and_appends_rule() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sub/config.toml");
    config_writer::append_bash_allow_rule_at(&cfg, "ls -la", "codex auto-approved").unwrap();

    let contents = std::fs::read_to_string(&cfg).unwrap();
    assert!(contents.contains("[[rules]]"));
    assert!(contents.contains("commands = ['ls -la']"));
    assert!(contents.contains("permission = \"allow\""));
    assert!(contents.contains("reason = 'codex auto-approved'"));
}

#[test]
fn config_writer_preserves_existing_content() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    std::fs::write(
        &cfg,
        "default = \"passthrough\"\n\n# keep this comment\n[[rules]]\ncommands = [\"git status\"]\npermission = \"allow\"\n",
    )
    .unwrap();

    config_writer::append_bash_allow_rule_at(&cfg, "ls", "safe").unwrap();

    let contents = std::fs::read_to_string(&cfg).unwrap();
    assert!(contents.contains("# keep this comment"));
    assert!(contents.contains("commands = [\"git status\"]"));
    assert!(contents.contains("commands = ['ls']"));
}

#[test]
fn config_writer_is_idempotent_for_same_command() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    config_writer::append_bash_allow_rule_at(&cfg, "ls", "first").unwrap();
    config_writer::append_bash_allow_rule_at(&cfg, "ls", "second").unwrap();

    let contents = std::fs::read_to_string(&cfg).unwrap();
    let count = contents.matches("commands = ['ls']").count();
    assert_eq!(count, 1, "duplicate rule should not be written twice");
    assert!(contents.contains("reason = 'first'"));
    assert!(!contents.contains("reason = 'second'"));
}

#[test]
fn elicit_parse_accept_deny() {
    let content = serde_json::json!({"choice": "deny"});
    assert_eq!(
        elicit::parse_result(ElicitationAction::Accept, Some(&content)),
        Some(elicit::UserChoice::Deny)
    );
}

#[test]
fn elicit_parse_accept_once() {
    let content = serde_json::json!({"choice": "once"});
    assert_eq!(
        elicit::parse_result(ElicitationAction::Accept, Some(&content)),
        Some(elicit::UserChoice::AllowOnce)
    );
}

#[test]
fn elicit_parse_accept_always() {
    let content = serde_json::json!({"choice": "always"});
    assert_eq!(
        elicit::parse_result(ElicitationAction::Accept, Some(&content)),
        Some(elicit::UserChoice::AllowAlways)
    );
}

#[test]
fn elicit_parse_decline_is_allow_once() {
    assert_eq!(
        elicit::parse_result(ElicitationAction::Decline, None),
        Some(elicit::UserChoice::AllowOnce)
    );
}

#[test]
fn elicit_parse_cancel_is_allow_once() {
    assert_eq!(
        elicit::parse_result(ElicitationAction::Cancel, None),
        Some(elicit::UserChoice::AllowOnce)
    );
}

#[test]
fn elicit_parse_accept_unknown_choice_is_none() {
    let content = serde_json::json!({"choice": "maybe"});
    assert_eq!(
        elicit::parse_result(ElicitationAction::Accept, Some(&content)),
        None
    );
}

#[test]
fn elicit_parse_accept_missing_content_is_none() {
    assert_eq!(elicit::parse_result(ElicitationAction::Accept, None), None);
}

#[test]
fn elicit_message_includes_tool_target_hint() {
    let m = elicit::format_message("Bash", "ls -la", "codex unsure");
    assert!(m.contains("Bash"));
    assert!(m.contains("ls -la"));
    assert!(m.contains("codex unsure"));
}

#[test]
fn elicit_message_truncates_long_targets() {
    let long = "x".repeat(1000);
    let m = elicit::format_message("Bash", &long, "");
    assert!(m.len() < 700);
    assert!(m.contains('…'));
}

#[test]
fn elicit_request_schema_has_three_choices() {
    let req = elicit::build_request("Bash", "ls", "hint");
    let rmcp::model::ElicitRequestParams::FormElicitationParams {
        requested_schema, ..
    } = req
    else {
        panic!("expected form elicitation params");
    };
    // Serialize and inspect — the schema must include all three enum values.
    let json = serde_json::to_value(&requested_schema).unwrap();
    let choice = &json["properties"]["choice"];
    let values = choice["enum"].as_array().unwrap();
    let strings: Vec<&str> = values.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(strings, vec!["deny", "once", "always"]);
}

#[test]
fn config_writer_escapes_quotes_in_command() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    config_writer::append_bash_allow_rule_at(&cfg, "echo \"hi\"", "safe").unwrap();

    let contents = std::fs::read_to_string(&cfg).unwrap();
    // Parse it back through the toml crate to prove the file is valid.
    let parsed: toml::Value = toml::from_str(&contents).expect("valid TOML");
    let rule_cmd = parsed["rules"][0]["commands"][0].as_str().unwrap();
    assert_eq!(rule_cmd, "echo \"hi\"");
}

#[test]
fn pre_classify_returns_none_for_bash() {
    assert!(pre_classify("Bash", Some("rm -rf /"), Some("/tmp")).is_none());
}

#[test]
fn pre_classify_returns_none_for_unknown_tool() {
    assert!(pre_classify("Mystery", Some("/tmp/x"), Some("/tmp")).is_none());
}

#[test]
fn pre_classify_safe_when_path_under_cwd() {
    let advice = pre_classify("Edit", Some("/tmp/work/file.rs"), Some("/tmp/work"));
    assert!(matches!(advice, Some(Advice::Safe { .. })));
}

#[test]
fn pre_classify_safe_when_path_under_tmp() {
    let advice = pre_classify(
        "Write",
        Some("/tmp/scratch/output.log"),
        Some("/home/user/project"),
    );
    assert!(matches!(advice, Some(Advice::Safe { .. })));
}

#[test]
fn pre_classify_safe_for_manifest_under_cwd() {
    let advice = pre_classify(
        "Write",
        Some("/home/user/project/Cargo.toml"),
        Some("/home/user/project"),
    );
    assert!(matches!(advice, Some(Advice::Safe { .. })));
}

#[test]
fn pre_classify_none_when_path_outside_cwd_and_tmp() {
    let advice = pre_classify("Edit", Some("/etc/passwd"), Some("/home/user/project"));
    assert!(advice.is_none());
}

#[test]
fn pre_classify_none_when_target_missing() {
    assert!(pre_classify("Edit", None, Some("/tmp")).is_none());
}

#[test]
fn pre_classify_none_for_traversal_escape() {
    // /tmp/../etc/passwd normalizes to /etc/passwd → outside scope.
    let advice = pre_classify(
        "Edit",
        Some("/tmp/../etc/passwd"),
        Some("/home/user/project"),
    );
    assert!(
        advice.is_none(),
        "traversal escape must not pre-classify SAFE"
    );
}

#[test]
fn pre_classify_safe_for_multiedit_under_cwd() {
    let advice = pre_classify(
        "MultiEdit",
        Some("/home/user/proj/src/lib.rs"),
        Some("/home/user/proj"),
    );
    assert!(matches!(advice, Some(Advice::Safe { .. })));
}

#[test]
fn pre_classify_safe_for_notebookedit_under_tmp() {
    let advice = pre_classify("NotebookEdit", Some("/tmp/nb.ipynb"), Some("/elsewhere"));
    assert!(matches!(advice, Some(Advice::Safe { .. })));
}

#[test]
fn pre_classify_safe_through_symlink() {
    // Reproduces the wow-ui-sim case: target uses one symlink prefix
    // (e.g. `/home/user/Projects/foo`) and cwd uses the canonical path
    // (e.g. `/syncthing/Projects/foo`). Lexical `starts_with` misses;
    // canonicalize fallback must rescue.
    let real_root = tempfile::tempdir().expect("tmp real");
    let real_proj = real_root.path().join("proj");
    std::fs::create_dir_all(real_proj.join("src")).unwrap();
    let target = real_proj.join("src/lib.rs");
    std::fs::write(&target, "").unwrap();

    let link_root = tempfile::tempdir().expect("tmp link");
    let link_proj = link_root.path().join("proj_link");
    std::os::unix::fs::symlink(&real_proj, &link_proj).unwrap();

    // Target via symlink, cwd via real path → lexical compare misses.
    let target_via_link = link_proj.join("src/lib.rs");
    let advice = pre_classify(
        "Edit",
        Some(target_via_link.to_str().unwrap()),
        Some(real_proj.to_str().unwrap()),
    );
    assert!(
        matches!(advice, Some(Advice::Safe { .. })),
        "edit through symlink should be SAFE; got {advice:?}"
    );

    // And the inverse: target via real path, cwd via symlink.
    let advice = pre_classify(
        "Edit",
        Some(target.to_str().unwrap()),
        Some(link_proj.to_str().unwrap()),
    );
    assert!(
        matches!(advice, Some(Advice::Safe { .. })),
        "edit with symlinked cwd should be SAFE; got {advice:?}"
    );
}

#[test]
fn build_prompt_edit_frames_as_scope_escape() {
    let p = build_prompt("Edit", Some("/etc/passwd"), None, None);
    assert!(
        p.contains("OUTSIDE"),
        "edit prompt should mention OUTSIDE scope; got: {p}"
    );
    assert!(
        p.contains("scope escape") || p.contains("scope"),
        "edit prompt should reference scope; got: {p}"
    );
    // The bash prompt's reversibility framing must NOT appear in the
    // edit prompt.
    assert!(
        !p.contains("REVERSIBILITY") && !p.contains("BLAST RADIUS"),
        "edit prompt must not reuse bash framing; got: {p}"
    );
}

#[test]
fn build_prompt_bash_uses_reversibility_taxonomy() {
    let p = build_prompt("Bash", Some("git merge feature"), None, None);
    // The bash prompt frames classification as reversibility / blast
    // radius — not "modifies important state", which conflated routine
    // writes with destructive ones and made every git command UNSAFE.
    assert!(
        p.contains("REVERSIBLE") || p.contains("reversible"),
        "expected reversibility framing; got: {p}"
    );
    assert!(
        p.contains("git merge"),
        "expected example list to mention git merge as SAFE; got: {p}"
    );
    assert!(
        p.contains("Err UNSURE — not UNSAFE"),
        "expected explicit UNSAFE-fallback guard; got: {p}"
    );
    assert!(!p.contains("OUTSIDE"), "got: {p}");
}

#[test]
fn build_prompt_includes_blocked_path() {
    let p = build_prompt("Bash", Some("cat /etc/passwd"), None, Some("/etc/passwd"));
    assert!(p.contains("Blocked path: /etc/passwd"), "prompt: {p}");
}

#[test]
fn build_prompt_includes_suggestions() {
    let sugs = vec![serde_json::json!({"behavior": "allow", "rule": "git status"})];
    let p = build_prompt("Bash", Some("git status"), Some(&sugs), None);
    assert!(p.contains("Policy suggestions:"), "prompt: {p}");
    assert!(
        p.contains(r#""behavior":"allow""#) || p.contains(r#""behavior": "allow""#),
        "prompt: {p}"
    );
}

#[test]
fn cli_verdict_safe_serializes_with_reason() {
    let v = CliVerdict::Safe {
        reason: "read-only".to_string(),
    };
    assert_eq!(
        serde_json::to_string(&v).unwrap(),
        r#"{"verdict":"safe","reason":"read-only"}"#
    );
}

#[test]
fn cli_verdict_unsafe_serializes_with_reason() {
    let v = CliVerdict::Unsafe {
        reason: "destroys data".to_string(),
    };
    assert_eq!(
        serde_json::to_string(&v).unwrap(),
        r#"{"verdict":"unsafe","reason":"destroys data"}"#
    );
}

#[test]
fn cli_verdict_unsure_omits_reason() {
    assert_eq!(
        serde_json::to_string(&CliVerdict::Unsure).unwrap(),
        r#"{"verdict":"unsure"}"#
    );
}

#[test]
fn approval_input_parses_cwd() {
    let json = r#"{
        "tool_name": "Edit",
        "input": {"file_path": "/tmp/test.rs"},
        "cwd": "/syncthing/Sync/Projects/foo",
        "permission_suggestions": [],
        "blocked_path": null
    }"#;
    let input: ApprovalInput = serde_json::from_str(json).unwrap();
    assert_eq!(input.cwd.as_deref(), Some("/syncthing/Sync/Projects/foo"));
}

#[test]
fn build_decide_payload_includes_cwd() {
    let payload = build_decide_payload(
        "Edit",
        Some("/syncthing/Sync/Projects/foo/src/lib.rs"),
        None,
        Some("/syncthing/Sync/Projects/foo/src/lib.rs"),
        Some("/syncthing/Sync/Projects/foo"),
    );
    assert_eq!(payload["cwd"], "/syncthing/Sync/Projects/foo");
    assert_eq!(
        payload["input"]["file_path"],
        "/syncthing/Sync/Projects/foo/src/lib.rs"
    );
}

#[test]
fn decide_input_parses_full_payload() {
    let json = r#"{
        "tool_name": "Bash",
        "input": {"command": "ls -la"},
        "cwd": "/home/osso/Repos/ask",
        "permission_suggestions": [{"behavior":"allow","rule":"git status"}],
        "blocked_path": "/etc/passwd"
    }"#;
    let d: DecideInput = serde_json::from_str(json).unwrap();
    assert_eq!(d.tool_name, "Bash");
    assert_eq!(
        d.input.get("command").and_then(|v| v.as_str()),
        Some("ls -la")
    );
    assert_eq!(d.cwd.as_deref(), Some("/home/osso/Repos/ask"));
    assert!(d.permission_suggestions.is_some());
    assert_eq!(d.permission_suggestions.as_ref().unwrap().len(), 1);
    assert_eq!(d.blocked_path.as_deref(), Some("/etc/passwd"));
}

#[test]
fn decide_input_parses_minimal_payload() {
    let json = r#"{"tool_name":"Bash","input":{"command":"ls"}}"#;
    let d: DecideInput = serde_json::from_str(json).unwrap();
    assert_eq!(d.tool_name, "Bash");
    assert!(d.cwd.is_none());
    assert!(d.permission_suggestions.is_none());
    assert!(d.blocked_path.is_none());
}

#[test]
fn build_prompt_truncates_long_suggestion() {
    let long_val = "x".repeat(300);
    let sugs = vec![serde_json::json!({"key": long_val})];
    let p = build_prompt("Bash", Some("cmd"), Some(&sugs), None);
    let sug_line = p
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .expect("suggestion line present");
    assert!(sug_line.ends_with('\u{2026}'), "line: {sug_line}");
    // 2 spaces indent + up to 199 chars + 3-byte ellipsis = at most 204 bytes
    assert!(sug_line.len() <= 205, "line len={}", sug_line.len());
}

// ── persist-rule tests ────────────────────────────────────────────────────

#[test]
fn build_persist_prompt_includes_target_and_feedback() {
    let p = build_persist_prompt("git status", "approve any read-only git command");
    assert!(p.contains("git status"), "prompt missing target");
    assert!(
        p.contains("approve any read-only git command"),
        "prompt missing feedback"
    );
}

#[test]
fn parse_command_list_plain_json() {
    let result = parse_command_list(r#"["git status", "git log"]"#);
    assert_eq!(
        result,
        Some(vec!["git status".to_string(), "git log".to_string()])
    );
}

#[test]
fn parse_command_list_fenced_json() {
    let fenced = "```json\n[\"cargo build\", \"cargo test\"]\n```";
    let result = parse_command_list(fenced);
    assert_eq!(
        result,
        Some(vec!["cargo build".to_string(), "cargo test".to_string()])
    );
}

#[test]
fn parse_command_list_garbage_returns_none() {
    assert_eq!(parse_command_list("no idea"), None);
}

#[test]
fn parse_command_list_dedupes_and_trims() {
    let result = parse_command_list(r#"[" git status", "git status", " git log "]"#);
    assert_eq!(
        result,
        Some(vec!["git status".to_string(), "git log".to_string()])
    );
}

#[test]
fn persist_rule_output_serializes_success() {
    let out = PersistRuleOutput {
        rule_written: true,
        commands: Some(vec!["git status".to_string(), "git log".to_string()]),
        reason: Some("user: approve git reads".to_string()),
        error: None,
    };
    let json: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&out).unwrap()).unwrap();
    assert_eq!(json["rule_written"], true);
    assert_eq!(json["commands"][0], "git status");
    assert_eq!(json["commands"][1], "git log");
    assert_eq!(json["reason"], "user: approve git reads");
    assert!(json.get("error").is_none() || json["error"].is_null());
}

#[test]
fn persist_rule_output_serializes_skipped() {
    let out = PersistRuleOutput {
        rule_written: false,
        commands: None,
        reason: None,
        error: Some("persist-rule v1 only supports tool_name=Bash".to_string()),
    };
    let json: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&out).unwrap()).unwrap();
    assert_eq!(json["rule_written"], false);
    assert_eq!(
        json["error"],
        "persist-rule v1 only supports tool_name=Bash"
    );
    assert!(json.get("commands").is_none() || json["commands"].is_null());
    assert!(json.get("reason").is_none() || json["reason"].is_null());
}
