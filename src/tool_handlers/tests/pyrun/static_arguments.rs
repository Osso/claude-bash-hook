use super::*;

#[test]
fn test_pyrun_eval_dynamic_argument_asks() {
    let result = pyrun_result("run.git(argument)", &Config::default());
    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_reported_static_mysql_query_variable_allows() {
    let code = r#"import json
job='mariadb-mysql-cdc-resync-stream-20260813'
r=cli.kubectl('get','job',job,'-n','ops','-o','json').capture().run(); d=json.loads(r.stdout); print(json.dumps({'active':d.get('status',{}).get('active',0),'succeeded':d.get('status',{}).get('succeeded',0),'failed':d.get('status',{}).get('failed',0),'conditions':d.get('status',{}).get('conditions',[])},indent=2))
q="SELECT status,COUNT(*) FROM cdc.table_sync_runs WHERE run_id LIKE 'resync-stream:globalcomix-prod-mariadb-resync-2026-08-13-%' GROUP BY status ORDER BY status; SELECT run_id,table_name,status,rows_scanned,total_rows,inserts_applied,updates_applied,extra_target_rows,last_primary_key_json,LEFT(last_error, 200),updated_at FROM cdc.table_sync_runs WHERE run_id LIKE 'resync-stream:globalcomix-prod-mariadb-resync-2026-08-13-%' AND status <> 'complete' ORDER BY updated_at DESC,table_name;"
r=cli.command('/home/osso/.cargo/bin/mysql-gc','-s','do-managed','-N','-B','-e',q).capture().run(); print(r.stdout); print(r.stderr)"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reported_kubectl_resource_name_flow_allows() {
    let code = r#"pod=cli.kubectl('get','pods','-n','ops','-l','job-name=mariadb-mysql-cdc-resync-stream-20260813','-o','jsonpath={.items[0].metadata.name}').capture().run().stdout.strip()
r=cli.kubectl('logs','-n','ops',pod,'--since=15m','--timestamps=true').capture().run(); print('\n'.join(r.stdout.splitlines()[-120:])); print(r.stderr)
r=cli.kubectl('top','pod','-n','ops',pod).capture().run(); print(r.stdout); print(r.stderr)"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reported_kubectl_wait_allows() {
    let code = "r=cli.kubectl('wait','--for=condition=complete','job/mariadb-mysql-cdc-resync-stream-20260813','-n','ops','--timeout=480s').capture().run()\nprint('exit',r.exit_code)\nprint(r.stdout)\nprint(r.stderr)";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reported_literal_loop_command_splat_allows() {
    let code = r#"for args in [
 ('describe','job','mariadb-mysql-cdc-resync-stream-20260813','-n','ops'),
 ('get','events','-n','ops','--field-selector','involvedObject.name=mariadb-mysql-cdc-resync-stream-20260813','--sort-by=.lastTimestamp'),
 ('get','pods','-n','ops','-l','job-name=mariadb-mysql-cdc-resync-stream-20260813','-o','json'),
]:
 r=cli.kubectl(*args).capture().run(); print('\n===',' '.join(args),'===\n',r.stdout,r.stderr)"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reported_string_escape_jsonpath_allows() {
    let code = r#"r=cli.kubectl('get','kustomization','infra-ops','-n','flux-system','-o','jsonpath={.status.lastAppliedRevision}{"\\n"}{range .status.conditions[*]}{.type}{"="}{.status}{":"}{.reason}{"\\n"}{end}').capture().run(); print(r.stdout); print(r.stderr); print('rc',r.returncode)"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_supported_string_escapes_preserve_policy() {
    let continuation = "\\\n";
    let safe_get = format!("cli.kubectl('g{continuation}et', 'pods').run()");
    let safe_result = pyrun_result(&safe_get, &Config::default());
    assert_eq!(
        safe_result.permission,
        Permission::Allow,
        "{}",
        safe_result.reason
    );

    for code in [
        format!("cli.kubectl('de{continuation}lete', 'pod', 'target').run()"),
        format!("cli.command('r{continuation}m', '-rf', '/etc').run()"),
        format!("fs.write('/et{continuation}c/passwd', 'x')"),
    ] {
        let result = pyrun_result(&code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_unsupported_string_escape_forms_fail_closed() {
    for code in [
        r#"cli.kubectl(r'get', 'pods').run()"#,
        r#"cli.kubectl(b'get', 'pods').run()"#,
        r#"cli.kubectl(f'get', 'pods').run()"#,
        r#"cli.kubectl(f'{verb}', 'pods').run()"#,
        r#"cli.kubectl('''get''', 'pods').run()"#,
        r#"cli.kubectl('g' 'et', 'pods').run()"#,
        r#"cli.kubectl('g' + 'et', 'pods').run()"#,
        r#"cli.kubectl('\x67et', 'pods').run()"#,
        r#"cli.kubectl('\q', 'pods').run()"#,
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_ne!(result.permission, Permission::Allow, "{code}");
    }
}

#[test]
fn test_pyrun_eval_reported_static_loop_collection_allows() {
    let code = r#"import json
cmds=[
 ('get','kustomization','infra-ops','-n','flux-system','-o','json'),
 ('get','deployment','mariadb-mysql-cdc-stream','-n','ops','-o','json'),
 ('get','job','mariadb-mysql-cdc-resync-stream-20260813','-n','ops','-o','json'),
 ('get','pods','-n','ops','-l','app in (mariadb-mysql-cdc-stream,mariadb-mysql-cdc-resync-stream)','-o','json'),
]
for args in cmds:
 r=cli.kubectl(*args).capture().run(); print('CMD',args,'RC',r.returncode); print(r.stdout[:12000]); print(r.stderr[:2000])"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_static_loop_collection_remains_fail_closed() {
    for code in [
        "cmds = command_arguments()\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\ncmds = command_arguments()\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\ncmds = [('get', 'deployments')]\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\ncmds += [('get', 'deployments')]\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\nalias = cmds\nfor args in alias:\n    cli.kubectl(*args).run()",
        "cmds = [('get', resource)]\nfor args in cmds:\n    cli.kubectl(*args).run()",
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_static_loop_collection_mutation_asks() {
    for code in [
        "cmds = [('get', 'pods')]\ncmds.append(('delete', 'pod', 'target'))\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\ncmds[0] = ('delete', 'pod', 'target')\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\nmutate(cmds)\nfor args in cmds:\n    cli.kubectl(*args).run()",
        "cmds = [('get', 'pods')]\nfor args in cmds:\n    cmds.append(('delete', 'pod', 'target'))\n    cli.kubectl(*args).run()",
    ] {
        let result = pyrun_result(code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_static_loop_collection_preserves_command_policy() {
    let code = "cmds = [('get', 'pods'), ('delete', 'pod', 'target')]\nfor args in cmds:\n    cli.kubectl(*args).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_static_loop_collection_limits_ask() {
    let commands = (0..33)
        .map(|index| format!("('get', 'pod', 'pod-{index}')"))
        .collect::<Vec<_>>()
        .join(",\n");
    let too_many_iterations =
        format!("cmds = [{commands}]\nfor args in cmds:\n    cli.kubectl(*args).run()");

    let mut arguments = vec!["'get'".to_string()];
    arguments.extend((0..64).map(|index| format!("'value-{index}'")));
    let arguments = arguments.join(", ");
    let too_many_arguments =
        format!("cmds = [({arguments})]\nfor args in cmds:\n    cli.kubectl(*args).run()");

    for code in [too_many_iterations, too_many_arguments] {
        let result = pyrun_result(&code, &Config::default());
        assert_eq!(result.permission, Permission::Ask, "{code}");
    }
}

#[test]
fn test_pyrun_eval_unknown_loop_command_splat_asks() {
    let code = "for args in command_arguments():\n    cli.kubectl(*args).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_reported_static_command_name_with_loop_splat_allows() {
    let config: Config = toml::from_str(
        r#"
        default = "ask"
        [[rules]]
        commands = ["groundcover-cli logs", "groundcover-cli events", "groundcover-cli issues"]
        permission = "allow"
        "#,
    )
    .expect("config");
    let code = r#"cmd='/home/osso/.cargo/bin/groundcover-cli'
for args in [
 ('logs','-s','30m','--namespace','ops','-w','mariadb-mysql-cdc-resync-stream-20260813','-n','200'),
 ('events','-s','30m','--namespace','ops','-n','100'),
 ('issues','-s','30m','-w','mariadb-mysql-cdc-resync-stream-20260813','-n','100')]:
 r=cli.command(cmd,*args).capture().run(); print('\n===',' '.join(args),'exit',r.exit_code,'===\n',r.stdout[-30000:],r.stderr[-2000:])"#;

    let result = pyrun_result(code, &config);

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reassigned_static_command_name_asks() {
    let code = "cmd = 'git'\ncmd = choose_command()\ncli.command(cmd, 'diff').run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_static_command_name_alias_asks() {
    let code = "cmd = 'git'\nalias = cmd\ncli.command(alias, 'diff').run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_static_command_name_preserves_command_policy() {
    let code = "cmd = 'rm'\ncli.command(cmd, '-rf', '/etc').run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_computed_literal_loop_member_asks() {
    let code = "for args in [('get', resource)]:\n    cli.kubectl(*args).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_literal_loop_splat_preserves_command_policy() {
    let code =
        "for args in [('get', 'pods'), ('delete', 'pod', 'target')]:\n    cli.kubectl(*args).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_mixed_literal_and_splat_arguments_ask() {
    let code = "for args in [('pods',)]:\n    cli.kubectl('get', *args).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_reassigned_literal_loop_splat_asks() {
    let code = "for args in [('get', 'pods')]:\n    args = command_arguments()\n    cli.kubectl(*args).run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_static_prod_rw_select_variable_allows() {
    let code =
        "q = 'SELECT 1'\nr = cli.command('mysql-gc', '-s', 'prod-rw', '-e', q).capture().run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Allow, "{}", result.reason);
}

#[test]
fn test_pyrun_eval_reassigned_static_prod_rw_query_asks() {
    let code = "q = 'SELECT 1'\nq = build_query()\nr = cli.command('mysql-gc', '-s', 'prod-rw', '-e', q).capture().run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_static_prod_rw_write_variable_asks() {
    let code = "q = 'DELETE FROM users'\nr = cli.command('mysql-gc', '-s', 'prod-rw', '-e', q).capture().run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_conditional_reassignment_invalidates_static_argument() {
    let code = "q = 'SELECT 1'\nif should_write:\n    q = 'DELETE FROM users'\nr = cli.command('mysql-gc', '-s', 'prod-rw', '-e', q).capture().run()";

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_untrusted_kubectl_resource_name_asks() {
    let result = pyrun_result("cli.kubectl('logs', pod).run()", &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_kubectl_resource_name_cannot_select_subcommand() {
    let code = r#"pod=cli.kubectl('get','pods','-o','jsonpath={.items[0].metadata.name}').capture().run().stdout.strip()
cli.kubectl(pod, 'pods').run()"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}

#[test]
fn test_pyrun_eval_reassigned_kubectl_resource_name_asks() {
    let code = r#"pod=cli.kubectl('get','pods','-o','jsonpath={.items[0].metadata.name}').capture().run().stdout.strip()
pod=choose_pod()
cli.kubectl('logs', pod).run()"#;

    let result = pyrun_result(code, &Config::default());

    assert_eq!(result.permission, Permission::Ask);
}
