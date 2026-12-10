use crate::config::{Permission, PermissionResult};
use std::path::Path;

pub(crate) fn absolute_path(path: &str, virtual_cwd: Option<&str>) -> Option<String> {
    if path.is_empty() || path.contains('\0') || path.contains('\n') {
        return None;
    }
    if Path::new(path).is_absolute() {
        return Some(path.to_string());
    }
    virtual_cwd.map(|cwd| format!("{}/{}", cwd.trim_end_matches('/'), path))
}

pub(crate) fn ask(reason: &str) -> PermissionResult {
    PermissionResult {
        permission: Permission::Ask,
        reason: reason.to_string(),
        suggestion: None,
    }
}

#[cfg(test)]
pub(crate) fn make_cmd(name: &str, args: &[&str]) -> crate::analyzer::Command {
    crate::analyzer::Command {
        name: name.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
    }
}
