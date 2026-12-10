//! Python inline script analysis for `python -c` and heredoc commands

use crate::analyzer::Command;
use crate::config::{Permission, PermissionResult};
use crate::sql::check_piped_query;
use regex::Regex;

/// Safe modules for __import__() calls. Anything not listed here triggers "ask".
const SAFE_IMPORT_MODULES: &[&str] = &[
    "os",
    "sys",
    "json",
    "struct",
    "re",
    "math",
    "collections",
    "itertools",
    "functools",
    "datetime",
    "time",
    "hashlib",
    "base64",
    "binascii",
    "codecs",
    "csv",
    "string",
    "textwrap",
    "difflib",
    "pathlib",
    "glob",
    "fnmatch",
    "stat",
    "posixpath",
    "ntpath",
    "io",
    "abc",
    "copy",
    "pprint",
    "decimal",
    "fractions",
    "random",
    "bisect",
    "heapq",
    "enum",
    "dataclasses",
    "typing",
    "operator",
    "contextlib",
];

/// Dangerous Python functions/modules that have side effects
const DANGEROUS_PATTERNS: &[&str] = &[
    // Command execution
    "subprocess",
    "os.system",
    "os.popen",
    "os.spawn",
    "os.exec",
    "commands.",
    // Code execution
    "eval(",
    "exec(",
    "compile(",
    // File writing
    "open(", // We'll check for write modes separately
    "file(",
    // File operations
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.mkdir",
    "os.makedirs",
    "os.rename",
    "os.replace",
    "os.truncate",
    "os.write",
    "shutil.",
    "pathlib.Path.write",
    "pathlib.Path.mkdir",
    "pathlib.Path.rmdir",
    "pathlib.Path.unlink",
    "pathlib.Path.rename",
    "pathlib.Path.touch",
    // Network
    "socket.",
    "urllib.request.urlopen",
    "http.client",
    "ftplib",
    "smtplib",
    "requests.",
    "httpx.",
    "aiohttp.",
    // Database (sqlite3.connect is checked separately — allowed if all execute() calls are read-only)
    "psycopg",
    "pymysql",
    "mysql.connector",
    // Process control
    "signal.",
    "os.kill",
    "os.killpg",
    // Environment modification
    "os.putenv",
    "os.unsetenv",
    "os.environ[",
    "os.chdir",
    "os.fchdir",
];

/// Extract Python code from python -c command
fn extract_python_code(cmd: &Command) -> Option<&str> {
    let mut iter = cmd.args.iter();

    while let Some(arg) = iter.next() {
        if arg == "-c" {
            // Next arg is the code
            return iter.next().map(|s| s.as_str());
        }
        // Handle -c"code" (no space)
        if let Some(code) = arg.strip_prefix("-c") {
            if !code.is_empty() {
                return Some(code);
            }
        }
    }

    None
}

/// Check if open() is used in read-only mode
fn has_write_open(code: &str) -> bool {
    // Look for open() calls and check if they have write modes
    let code_lower = code.to_lowercase();

    // Find all open( occurrences
    let mut pos = 0;
    while let Some(idx) = code_lower[pos..].find("open(") {
        let start = pos + idx;
        // Look at the content after open(
        let after_open = &code[start + 5..];

        // Find the closing paren (simple heuristic)
        if let Some(close) = after_open.find(')') {
            let args = &after_open[..close];
            // Check for write modes: 'w', 'a', 'x', 'r+', 'w+', 'a+'
            // But not just 'r' or 'rb'
            if args.contains("'w")
                || args.contains("\"w")
                || args.contains("'a")
                || args.contains("\"a")
                || args.contains("'x")
                || args.contains("\"x")
                || args.contains("'+")
                || args.contains("\"+")
                || args.contains("mode='w")
                || args.contains("mode=\"w")
                || args.contains("mode='a")
                || args.contains("mode=\"a")
            {
                return true;
            }
        }
        pos = start + 5;
    }

    false
}

/// Check if every subprocess reference is a read-only git invocation.
fn subprocess_calls_are_safe_git_readonly(code: &str) -> bool {
    let safe_call = Regex::new(
        r#"(?s)(?:subprocess|__import__\(\s*['"]subprocess['"]\s*\))\s*\.\s*(?:run|check_output|call)\s*\(\s*\[\s*['"]git['"]\s*,\s*['"](?:diff|log|show)['"]\s*\]"#,
    )
    .expect("valid subprocess safe-call regex");
    let import_subprocess = Regex::new(r#"(?m)\bimport\s+subprocess\s*(?:;|$)?"#)
        .expect("valid subprocess import regex");

    if !safe_call.is_match(code) {
        return false;
    }

    let without_safe_calls = safe_call.replace_all(code, "");
    let without_imports = import_subprocess.replace_all(&without_safe_calls, "");

    !without_imports.to_lowercase().contains("subprocess")
}

fn is_safe_import_module(module: &str, allow_subprocess: bool) -> bool {
    (module == "subprocess" && allow_subprocess) || SAFE_IMPORT_MODULES.contains(&module)
}

fn extract_import_module(rest: &str) -> Option<String> {
    let paren = rest.find('(')?;
    extract_string_arg(&rest[paren + 1..])
}

/// Check if all __import__() calls use safe modules
fn has_safe_imports_only(code: &str, allow_subprocess: bool) -> bool {
    let mut pos = 0;
    while let Some(idx) = code[pos..].find("__import__") {
        let start = pos + idx + "__import__".len();
        let rest = &code[start..];

        let Some(module) = extract_import_module(rest) else {
            return false;
        };

        if !is_safe_import_module(&module, allow_subprocess) {
            return false;
        }

        pos = start;
    }
    true
}

fn is_readonly_python(code: &str) -> bool {
    let code_lower = code.to_lowercase();
    let has_subprocess = code_lower.contains("subprocess");
    let has_safe_subprocess = has_subprocess && subprocess_calls_are_safe_git_readonly(code);

    if has_subprocess && !has_safe_subprocess {
        return false;
    }

    for pattern in DANGEROUS_PATTERNS {
        if *pattern == "subprocess" && has_safe_subprocess {
            continue;
        }

        if contains_dangerous_python_pattern(code, &code_lower, pattern) {
            return false;
        }
    }

    // Check __import__() calls against safe module whitelist
    if code.contains("__import__") && !has_safe_imports_only(code, has_safe_subprocess) {
        return false;
    }

    // sqlite3 is allowed only if all execute*() calls run read-only SQL
    if code.contains("sqlite3") && !sqlite_calls_are_readonly(code) {
        return false;
    }

    true
}

/// Verify every .execute(), .executemany(), .executescript() call passes a
/// literal read-only SQL string as its first argument. Unrecognized callers or
/// non-literal queries fail closed.
fn sqlite_calls_are_readonly(code: &str) -> bool {
    for method in [".execute(", ".executemany(", ".executescript("] {
        let mut pos = 0;
        while let Some(idx) = code[pos..].find(method) {
            let start = pos + idx + method.len();
            let Some(query) = extract_string_arg(&code[start..]) else {
                return false;
            };
            if check_piped_query(&query).permission != Permission::Allow {
                return false;
            }
            pos = start;
        }
    }
    true
}

fn contains_dangerous_python_pattern(code: &str, code_lower: &str, pattern: &str) -> bool {
    if pattern == "open(" {
        return code_lower.contains("open(") && has_write_open(code);
    }

    let pattern_lower = pattern.to_lowercase();
    if pattern.ends_with('(') {
        return contains_bare_python_call(code_lower, &pattern_lower);
    }

    code_lower.contains(&pattern_lower)
}

fn contains_bare_python_call(code_lower: &str, pattern_lower: &str) -> bool {
    let mut search_from = 0;

    while let Some(idx) = code_lower[search_from..].find(pattern_lower) {
        let abs_idx = search_from + idx;
        if is_bare_python_call(code_lower.as_bytes(), abs_idx) {
            return true;
        }
        search_from = abs_idx + pattern_lower.len();
    }

    false
}

fn is_bare_python_call(bytes: &[u8], index: usize) -> bool {
    if index == 0 {
        return true;
    }

    let prev = bytes[index - 1];
    !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'.'
}

/// Extract Python code from a heredoc in the full command
fn extract_heredoc_code(full_command: &str) -> Option<String> {
    // Match heredoc patterns: << 'EOF', << "EOF", <<EOF, <<-EOF, etc.
    // First find the delimiter
    let delim_re = Regex::new(r#"<<-?\s*['"]?(\w+)['"]?\s*\n"#).ok()?;

    let caps = delim_re.captures(full_command)?;
    let delimiter = caps.get(1)?.as_str();
    let delim_end = caps.get(0)?.end();

    // Find where the delimiter appears on its own line (possibly indented)
    let rest = &full_command[delim_end..];
    let end_re = Regex::new(&format!(r"\n[ \t]*{}", regex::escape(delimiter))).ok()?;
    let m = end_re.find(rest)?;
    Some(rest[..m.start()].to_string())
}

/// Extract file paths from open() calls with write modes
fn extract_write_paths(code: &str) -> Vec<String> {
    let mut paths = Vec::new();

    // Find all open() calls with write modes
    let mut pos = 0;
    while let Some(idx) = code[pos..].find("open(") {
        let start = pos + idx + 5;
        if let Some(close) = code[start..].find(')') {
            let args = &code[start..start + close];

            // Check if this is a write mode
            if args.contains("'w")
                || args.contains("\"w")
                || args.contains("'a")
                || args.contains("\"a")
                || args.contains("'x")
                || args.contains("\"x")
                || args.contains("'+")
                || args.contains("\"+")
                || args.contains("mode='w")
                || args.contains("mode=\"w")
                || args.contains("mode='a")
                || args.contains("mode=\"a")
            {
                // Extract the file path (first argument)
                if let Some(path) = extract_string_arg(args) {
                    paths.push(path);
                }
            }
        }
        pos = start;
    }

    paths
}

/// Extract a string argument from function args
fn extract_string_arg(args: &str) -> Option<String> {
    // Find first string literal (single or double quoted)
    let args = args.trim();

    // Try single quotes first
    if let Some(start) = args.find('\'') {
        if let Some(end) = args[start + 1..].find('\'') {
            return Some(args[start + 1..start + 1 + end].to_string());
        }
    }

    // Try double quotes
    if let Some(start) = args.find('"') {
        if let Some(end) = args[start + 1..].find('"') {
            return Some(args[start + 1..start + 1 + end].to_string());
        }
    }

    None
}

/// Check if all write paths are within allowed directories
fn all_writes_allowed(paths: &[String], cwd: Option<&str>) -> bool {
    for path in paths {
        let is_tmp = path.starts_with("/tmp/") || path == "/tmp";
        let is_in_project = cwd.is_some_and(|c| path.starts_with(c));
        // Relative paths resolve within cwd (the project directory)
        let is_relative = !path.starts_with('/') && cwd.is_some();

        if !is_tmp && !is_in_project && !is_relative {
            return false;
        }
    }
    true
}

pub fn check_python_code(code: &str, cwd: Option<&str>) -> PermissionResult {
    if is_readonly_python(code) {
        return PermissionResult {
            permission: Permission::Allow,
            reason: "read-only Python script".to_string(),
            suggestion: None,
        };
    }

    // Check if writes are only to allowed paths (project dir or /tmp)
    let write_paths = extract_write_paths(code);
    if !write_paths.is_empty() && all_writes_allowed(&write_paths, cwd) {
        return PermissionResult {
            permission: Permission::Allow,
            reason: "Python script writes to project dir or /tmp".to_string(),
            suggestion: None,
        };
    }

    PermissionResult {
        permission: Permission::Ask,
        reason: "Python script may have side effects".to_string(),
        suggestion: None,
    }
}

/// Check if a python command is read-only or writes only to allowed paths
pub fn check_python_script(
    cmd: &Command,
    full_command: Option<&str>,
    cwd: Option<&str>,
) -> Option<PermissionResult> {
    // Match python, python3, python3.x
    if !cmd.name.starts_with("python") {
        return None;
    }

    // Try -c flag first
    let code = if let Some(code) = extract_python_code(cmd) {
        code.to_string()
    } else if let Some(full_cmd) = full_command {
        // Try heredoc extraction
        extract_heredoc_code(full_cmd)?
    } else {
        return None;
    };

    Some(check_python_code(&code, cwd))
}

#[cfg(test)]
mod tests;
