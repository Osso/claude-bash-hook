use super::*;

#[test]
fn test_pyrun_eval_parent_dir_paths_ask() {
    let config: Config = toml::from_str(r#"default = "allow""#).expect("config");
    for code in [
        "fs.read(\"../result.txt\")",
        "fs.write(\"../result.txt\", \"x\")",
        "fs.remove(\"../result.txt\")",
        "cli.git(\"diff\").output(\"../result.txt\")",
        "cli.git(\"diff\").cwd(\"..\").run()",
    ] {
        let result = pyrun_result_at(code, &config, "/home/project", ExecContext::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_tilde_remove_asks() {
    let config: Config = toml::from_str(r#"default = "allow""#).expect("config");
    let result = pyrun_result_at(
        "fs.remove(\"~/.config/file\")",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[cfg(unix)]
#[test]
fn test_pyrun_eval_broken_symlink_paths_ask_without_mutation() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().expect("tempdir");
    let project = root.path().join("project");
    std::fs::create_dir(&project).expect("project");
    let broken = project.join("broken");
    symlink("missing-target", &broken).expect("broken symlink");

    let child = broken.join("result.txt");
    let child_text = child.to_string_lossy();
    let broken_text = broken.to_string_lossy();
    let codes = [
        format!("fs.read({child_text:?})"),
        format!("fs.write({child_text:?}, \"x\")"),
        format!("fs.remove({child_text:?})"),
        format!("cli.git(\"diff\").output({child_text:?})"),
        format!("cli.git(\"diff\").cwd({broken_text:?}).run()"),
    ];
    for code in codes {
        let result = pyrun_result_at(
            &code,
            &Config::default(),
            project.to_str().expect("project path"),
            ExecContext::default(),
        );
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
    assert!(!project.join("result.txt").exists());
    assert!(!project.join("missing-target").join("result.txt").exists());
}

#[test]
fn test_pyrun_eval_dynamic_reserved_helper_access_asks() {
    for code in [
        "getattr(run, \"rm\")",
        "setattr(run, \"rm\", None)",
        "delattr(run, \"rm\")",
        "alias = run",
        "alias = run.rm",
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_command_result_assignment_stays_allowed() {
    let result = pyrun_result("result = run.git(\"diff\")", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_reserved_helper_method_allowlist() {
    for code in [
        "rg(\"TODO\", \".\")",
        "rg.search(\"TODO\", \".\")",
        "rg.files(\"TODO\", \".\")",
        "rg.matches(\"TODO\", \".\")",
        "fd.find(\"*.rs\", \".\")",
        "fd.files(\".\")",
        "fd.dirs(\".\")",
        "text.replace_text(\"a\", \"a\", \"b\")",
        "seq.map([1, 2], lambda value: value)",
        "obj.get({}, \"key\")",
        "hr()",
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Allow, "{code}");
    }

    for code in ["rg.remove(\"TODO\")", "fd.remove(\"*.rs\")", "hr.now()"] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_normalizes_relative_write_paths() {
    let result = pyrun_result_at(
        "fs.write(\"../../etc/passwd\", \"x\")",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_output_uses_session_cwd_not_builder_cwd() {
    let config: Config = toml::from_str(
        r#"
        default = "allow"
        ask_write_paths = ["/home/project/*"]
        "#,
    )
    .expect("config");
    let result = pyrun_result_at(
        "cli.echo(\"x\").cwd(\"/tmp\").output(\"result.txt\").run()",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_tmp_parent_escape_is_not_auto_allowed() {
    let result = pyrun_result(
        "fs.write(\"/tmp/../home/outside.txt\", \"x\")",
        &Config::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_nonexistent_project_write_stays_allowed() {
    let result = pyrun_result_at(
        "fs.write(\"new/result.txt\", \"x\")",
        &Config::default(),
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_rebinding_reserved_helper_target_asks() {
    for code in [
        "rg = action; rg()",
        "fs.write = action",
        "obj = action; obj.get({}, \"key\")",
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_json_loaded_obj_shadow_allows_reported_read_only_shape() {
    let result = pyrun_result(
        r#"
import json
from pathlib import Path
root = Path("/tmp/example")
obj = json.loads(root.read_text())
args = obj.get("args", [])
output = obj.get("artifacts", {}).get("outputPath")
print(args, output)
"#,
        &Config::default(),
    );
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_reported_local_text_shadow_allows_read_only_scan() {
    let code = r#"
import json
from pathlib import Path
roots=[
Path('/home/osso/.config/pi/agent/detached-jobs/2026-08-15T19-25-34-015Z_01a006e2-fbbf-7ebf-9240-16bc85b4173a'),
Path('/home/osso/.config/pi/agent/sessions/--syncthing-Sync-Projects-globalcomix-cdc-mysql8--/detached-jobs/2026-08-15T19-25-34-015Z_01a006e2-fbbf-7ebf-9240-16bc85b4173a')]
for root in roots:
 if not root.exists(): continue
 for p in root.rglob('launch.json'):
  try: obj=json.loads(p.read_text())
  except: continue
  args=obj.get('args',[]); text=' '.join(map(str,args))
  if 'deploy.sh' in text and ('IMAGE_REPO' in text or text.strip().endswith('deploy.sh')):
   print(p); print(args); print(obj.get('cwd'))
"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_local_text_shadow_remains_fail_closed() {
    for code in [
        "text = build_text()\ntext.strip()",
        "text = ' '.join(['safe'])\ntext = action\ntext.strip()",
        "text = ' '.join(['safe'])\ntext.__class__.__subclasses__()",
        "text = other\ntext.endswith('safe')",
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_json_loaded_obj_shadow_is_scope_and_order_aware() {
    let safe_then_unsafe = pyrun_result(
        r#"
import json
obj = json.loads("{}")
obj = action
obj.get("args")
"#,
        &Config::default(),
    );
    assert_eq!(safe_then_unsafe.permission, Permission::Ask);

    let safe_in_function = pyrun_result(
        r#"
import json
obj = json.loads("{}")
def inspect():
    obj.get("args").get("value")
inspect()
"#,
        &Config::default(),
    );
    assert_eq!(safe_in_function.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_unshadowed_obj_namespace_stays_allowed() {
    let result = pyrun_result("obj.get({}, \"key\")", &Config::default());
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_pyrun_eval_tilde_paths_ask() {
    for code in [
        "fs.read(\"~/.config/file\")",
        "fs.read(\"~user/file\")",
        "fs.write(\"~/.config/file\", \"x\")",
        "fs.write(\"~user/file\", \"x\")",
        "cli.git(\"diff\").output(\"~/.config/file\")",
        "cli.rm(\"passwd\").cwd(\"~\").run()",
        "cli.rm(\"passwd\").cwd(\"~user\").run()",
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

#[cfg(unix)]
#[test]
fn test_pyrun_eval_project_symlink_to_outside_does_not_auto_allow_write() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir_in("/var/tmp").expect("tempdir");
    let project = root.path().join("project");
    let outside = root.path().join("outside");
    std::fs::create_dir_all(&project).expect("project");
    std::fs::create_dir_all(&outside).expect("outside");
    symlink(&outside, project.join("link")).expect("symlink");

    let target = project.join("link").join("result.txt");
    let code = format!("fs.write({:?}, \"x\")", target.to_string_lossy());
    let result = pyrun_result_at(
        &code,
        &Config::default(),
        project.to_str().expect("project path"),
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_fs_write_respects_touch_command_policy() {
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
        "fs.write(\"result.txt\", \"x\")",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Deny);
}

#[test]
fn test_pyrun_eval_output_path_respects_lexical_escape() {
    let config: Config = toml::from_str(r#"ask_write_paths = ["/etc/*"]"#).expect("config");
    let result = pyrun_result_at(
        "cli.git(\"diff\").output(\"../../etc/result.txt\")",
        &config,
        "/home/project",
        ExecContext::default(),
    );
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_run_command_honors_main_thread_default() {
    let config = config_with_main_thread_default("deny");
    let result = pyrun_result("run.git(\"diff\")", &config);
    assert_eq!(result.permission, Permission::Deny);
}
