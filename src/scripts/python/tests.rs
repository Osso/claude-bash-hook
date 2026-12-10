use super::*;
use crate::test_support::make_command;

fn make_cmd(name: &str, args: &[&str]) -> Command {
    make_command(name, args)
}

#[test]
fn test_print_allowed() {
    let cmd = make_cmd("python3", &["-c", "print('hello')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_json_loads_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import json; print(json.loads('{\"a\": 1}'))"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_sys_version_allowed() {
    let cmd = make_cmd("python", &["-c", "import sys; print(sys.version)"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_base64_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import base64; print(base64.b64decode('aGVsbG8='))"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_os_path_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import os.path; print(os.path.basename('/tmp/foo'))"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_read_file_allowed() {
    let cmd = make_cmd("python3", &["-c", "print(open('/etc/hosts').read())"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_read_file_explicit_mode_allowed() {
    let cmd = make_cmd("python3", &["-c", "print(open('/etc/hosts', 'r').read())"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_write_to_tmp_allowed() {
    // Writes to /tmp are allowed
    let cmd = make_cmd("python3", &["-c", "open('/tmp/test', 'w').write('data')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_append_to_tmp_allowed() {
    // Appends to /tmp are allowed
    let cmd = make_cmd("python3", &["-c", "open('/tmp/test', 'a').write('data')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_write_to_project_dir_allowed() {
    // Writes to project dir are allowed when cwd is set
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "open('/home/user/project/file.txt', 'w').write('data')",
        ],
    );
    let result = check_python_script(&cmd, None, Some("/home/user/project")).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_write_relative_path_allowed() {
    // Relative paths resolve within cwd, so they're allowed when cwd is set
    let cmd = make_cmd(
        "python3",
        &["-c", "open('phpstan-baseline.neon', 'w').write('data')"],
    );
    let result = check_python_script(&cmd, None, Some("/home/user/project")).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_write_relative_path_no_cwd_asks() {
    // Relative paths without cwd should ask
    let cmd = make_cmd(
        "python3",
        &["-c", "open('phpstan-baseline.neon', 'w').write('data')"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_write_outside_project_asks() {
    // Writes outside project dir should ask
    let cmd = make_cmd("python3", &["-c", "open('/etc/passwd', 'w').write('data')"]);
    let result = check_python_script(&cmd, None, Some("/home/user/project")).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_subprocess_asks() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import subprocess; subprocess.run(['ls'])"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_subprocess_git_diff_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import subprocess; subprocess.run(['git', 'diff'])"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_subprocess_git_log_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import subprocess; subprocess.run(['git', 'log'])"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_subprocess_git_show_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import subprocess; subprocess.run(['git', 'show'])"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_check_output_git_diff_allowed() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import subprocess; subprocess.check_output(['git', 'diff'])",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_check_output_git_log_allowed() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import subprocess; subprocess.check_output(['git', 'log'])",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_check_output_git_show_allowed() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import subprocess; subprocess.check_output(['git', 'show'])",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_safe_subprocess_plus_unsafe_subprocess_asks() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import subprocess; subprocess.run(['git', 'diff']); subprocess.run(['ls'])",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_import_only_subprocess_asks() {
    let cmd = make_cmd("python3", &["-c", "import subprocess; print('ready')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_os_system_asks() {
    let cmd = make_cmd("python3", &["-c", "import os; os.system('ls')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_os_remove_asks() {
    let cmd = make_cmd("python3", &["-c", "import os; os.remove('/tmp/test')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_eval_asks() {
    let cmd = make_cmd("python3", &["-c", "eval('print(1)')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_exec_asks() {
    let cmd = make_cmd("python3", &["-c", "exec('print(1)')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_shutil_asks() {
    let cmd = make_cmd("python3", &["-c", "import shutil; shutil.copy('a', 'b')"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_requests_asks() {
    let cmd = make_cmd(
        "python3",
        &["-c", "import requests; requests.get('http://example.com')"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_not_python_returns_none() {
    let cmd = Command {
        name: "ruby".to_string(),
        args: vec!["-e".to_string(), "puts 'hello'".to_string()],
    };
    let result = check_python_script(&cmd, None, None);
    assert!(result.is_none());
}

#[test]
fn test_python_without_c_returns_none() {
    let cmd = make_cmd("python3", &["script.py"]);
    let result = check_python_script(&cmd, None, None);
    assert!(result.is_none());
}

#[test]
fn test_complex_readonly_allowed() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import json, sys; data = json.loads(sys.stdin.read()); print(len(data))",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_heredoc_readonly_allowed() {
    let cmd = make_cmd("python3", &[]);
    let full_cmd = "python3 << 'EOF'\nprint('hello')\nEOF";
    let result = check_python_script(&cmd, Some(full_cmd), None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_heredoc_write_to_project_allowed() {
    let cmd = make_cmd("python3", &[]);
    let full_cmd =
        "python3 << 'EOF'\nwith open('/project/file.txt', 'w') as f:\n    f.write('data')\nEOF";
    let result = check_python_script(&cmd, Some(full_cmd), Some("/project")).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_heredoc_indented_delimiter_allowed() {
    let cmd = make_cmd("python3", &[]);
    let full_cmd = "python3 << 'PYEOF'\nimport csv\nprint('hello')\n      PYEOF";
    let result = check_python_script(&cmd, Some(full_cmd), None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_heredoc_tab_indented_delimiter_allowed() {
    let cmd = make_cmd("python3", &[]);
    let full_cmd = "python3 <<- 'EOF'\n\tprint('hello')\n\tEOF";
    let result = check_python_script(&cmd, Some(full_cmd), None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_heredoc_write_outside_project_asks() {
    let cmd = make_cmd("python3", &[]);
    let full_cmd =
        "python3 << 'EOF'\nwith open('/etc/passwd', 'w') as f:\n    f.write('data')\nEOF";
    let result = check_python_script(&cmd, Some(full_cmd), Some("/project")).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_dunder_import_safe_module_allowed() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "size = __import__('os').path.getsize('/tmp/foo'); print(size)",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_dunder_import_struct_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "__import__('struct').unpack('<I', data)"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_dunder_import_subprocess_asks() {
    let cmd = make_cmd("python3", &["-c", "__import__('subprocess').run(['ls'])"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_dunder_import_subprocess_git_diff_allowed() {
    let cmd = make_cmd(
        "python3",
        &["-c", "__import__('subprocess').run(['git', 'diff'])"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_dunder_import_unknown_module_asks() {
    let cmd = make_cmd("python3", &["-c", "__import__('ctypes').cdll"]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_re_compile_allowed() {
    // re.compile() should not be flagged as dangerous compile()
    let cmd = make_cmd(
        "python",
        &[
            "-u",
            "-c",
            "import sys,time,re; s=time.monotonic(); pat=re.compile(r'test'); [sys.stdout.write(f'{time.monotonic()-s:.3f} {l}') for l in sys.stdin if pat.search(l)]",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_bare_compile_still_asks() {
    let cmd = make_cmd(
        "python3",
        &["-c", "compile('print(1)', '<string>', 'exec')"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_sqlite3_select_allowed() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import sqlite3; c=sqlite3.connect('/tmp/db.sqlite'); print(c.execute('SELECT 1 FROM t WHERE x=?',(1,)).fetchone())",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_sqlite3_walk_and_select_allowed() {
    // Mirrors the real-world script: os.walk + read open() + sqlite3 SELECTs
    let code = "import hashlib, os, sqlite3; \
root='/tmp/x'; \
res=sqlite3.connect('/tmp/a.sqlite'); \
local=sqlite3.connect('/tmp/b.sqlite'); \
out=[]
for dirpath,_,files in os.walk(root):
    for name in files:
        p=os.path.join(dirpath,name); rel=os.path.relpath(p,root)
        if local.execute('select 1 from t where lower_path=?',(rel.lower(),)).fetchone(): continue
        h=hashlib.md5(open(p,'rb').read()).digest(); rows=res.execute('select fdid from resolution where content_key=? limit 1',(h,)).fetchall()
        if not rows: out.append(rel)
print('\\n'.join(out))";
    let cmd = make_cmd("python3", &["-c", code]);
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}

#[test]
fn test_sqlite3_insert_asks() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import sqlite3; c=sqlite3.connect('/tmp/db.sqlite'); c.execute('INSERT INTO t VALUES (1)')",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_sqlite3_executemany_update_asks() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import sqlite3; c=sqlite3.connect(':memory:'); c.executemany('UPDATE t SET x=? WHERE id=?', rows)",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_sqlite3_executescript_mixed_asks() {
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import sqlite3; sqlite3.connect(':memory:').executescript('SELECT 1; DROP TABLE t;')",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_sqlite3_execute_variable_query_asks() {
    // Non-literal query — can't verify it's read-only, fail closed
    let cmd = make_cmd(
        "python3",
        &[
            "-c",
            "import sqlite3, sys; sqlite3.connect(':memory:').execute(sys.argv[1])",
        ],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_ast_literal_eval_allowed() {
    // ast.literal_eval() should not be flagged as dangerous eval()
    let cmd = make_cmd(
        "python3",
        &["-c", "import ast; ast.literal_eval('[1,2,3]')"],
    );
    let result = check_python_script(&cmd, None, None).unwrap();
    assert_eq!(result.permission, Permission::Allow);
}
