//! Host-based rule matching for `Config`

use glob_match::glob_match;

use super::{Config, ExecContext, Permission, PermissionResult};

impl Config {
    /// Match a rule with host checking
    pub(super) fn match_rule_with_host(
        &self,
        rule: &super::super::Rule,
        name: &str,
        args: &[String],
        host: Option<&str>,
        suggestion: Option<String>,
        ctx: ExecContext,
    ) -> Option<PermissionResult> {
        let main_thread_overriding = self.rule_main_thread_override(rule, ctx);
        let effective_perm = self.effective_rule_permission(rule, ctx);

        for pattern in &rule.commands {
            if !self.rule_matches_host_pattern(rule, pattern, name, args) {
                continue;
            }
            if main_thread_overriding {
                return Some(self.main_thread_override_result(effective_perm));
            }
            if effective_perm == "check_host" {
                return Some(self.host_checked_result(rule, host, suggestion));
            }
            return Some(self.rule_match_result(rule, effective_perm, suggestion, false));
        }
        None
    }

    pub(super) fn rule_matches_host_pattern(
        &self,
        rule: &super::super::Rule,
        pattern: &str,
        name: &str,
        args: &[String],
    ) -> bool {
        self.matches_pattern(pattern, name, args, &rule.opts_with_args, rule.exact)
            && rule
                .cwd
                .as_deref()
                .is_none_or(|cwd_pattern| self.matches_cwd(cwd_pattern, None))
    }

    pub(super) fn host_checked_result(
        &self,
        rule: &super::super::Rule,
        host: Option<&str>,
        suggestion: Option<String>,
    ) -> PermissionResult {
        let Some(host) = host else {
            return PermissionResult {
                permission: Permission::Ask,
                reason: format!("{} (unknown host)", rule.reason),
                suggestion,
            };
        };

        for host_rule in &rule.host_rules {
            if glob_match(&host_rule.pattern, host) {
                return PermissionResult {
                    permission: self.parse_permission(&host_rule.permission),
                    reason: format!("{} (host: {})", rule.reason, host),
                    suggestion,
                };
            }
        }

        PermissionResult {
            permission: Permission::Ask,
            reason: format!("{} (unknown host)", rule.reason),
            suggestion,
        }
    }

    /// Check a host against a rule's host_rules, returning (result, matched_wildcard).
    /// `matched_wildcard` is true when the host matched only the `*` pattern.
    pub(super) fn host_checked_result_flagged(
        &self,
        rule: &super::super::Rule,
        host: &str,
        suggestion: Option<String>,
    ) -> (PermissionResult, bool) {
        for host_rule in &rule.host_rules {
            if glob_match(&host_rule.pattern, host) {
                let is_wildcard = host_rule.pattern == "*";
                return (
                    PermissionResult {
                        permission: self.parse_permission(&host_rule.permission),
                        reason: format!("{} (host: {})", rule.reason, host),
                        suggestion,
                    },
                    is_wildcard,
                );
            }
        }
        (
            PermissionResult {
                permission: Permission::Ask,
                reason: format!("{} (unknown host)", rule.reason),
                suggestion,
            },
            false,
        )
    }

    pub(super) fn unknown_host_result(
        &self,
        rule: &super::super::Rule,
        suggestion: Option<String>,
    ) -> PermissionResult {
        PermissionResult {
            permission: Permission::Ask,
            reason: format!("{} (unknown host)", rule.reason),
            suggestion,
        }
    }

    pub(super) fn first_host_matching_rule<'a>(
        &'a self,
        name: &str,
        args: &[String],
    ) -> Option<&'a super::super::Rule> {
        self.rules.iter().find(|rule| {
            rule.commands
                .iter()
                .any(|pattern| self.rule_matches_host_pattern(rule, pattern, name, args))
        })
    }

    pub(super) fn evaluate_host_rule_flagged(
        &self,
        rule: &super::super::Rule,
        host: Option<&str>,
        ctx: ExecContext,
        suggestion: Option<String>,
    ) -> (PermissionResult, bool) {
        let main_thread_overriding = self.rule_main_thread_override(rule, ctx);
        let effective_perm = self.effective_rule_permission(rule, ctx);

        if main_thread_overriding {
            return (self.main_thread_override_result(effective_perm), false);
        }
        if effective_perm != "check_host" {
            return (
                self.rule_match_result(rule, effective_perm, suggestion, false),
                false,
            );
        }
        let Some(host) = host else {
            return (self.unknown_host_result(rule, suggestion), false);
        };
        self.host_checked_result_flagged(rule, host, suggestion)
    }

    /// Like `check_command_with_host` but also returns whether the matched host
    /// rule was the `*` wildcard (so callers like `curl` can trigger LLM fallback).
    pub fn check_command_with_host_flagged(
        &self,
        name: &str,
        args: &[String],
        host: Option<&str>,
        ctx: ExecContext,
    ) -> (PermissionResult, bool) {
        let suggestion = self.find_suggestion(name, args);
        if let Some(rule) = self.first_host_matching_rule(name, args) {
            return self.evaluate_host_rule_flagged(rule, host, ctx, suggestion);
        }

        let (default_perm, reason, suggestion) = self.resolve_default(ctx, suggestion);
        (
            PermissionResult {
                permission: self.parse_permission(default_perm),
                reason,
                suggestion,
            },
            false,
        )
    }

    pub(super) fn relative_name_from_cwd(
        &self,
        name: &str,
        pattern: &str,
        cwd: Option<&str>,
    ) -> Option<String> {
        let cwd = cwd?;
        if !name.starts_with('/') || pattern.starts_with('/') {
            return None;
        }
        let relative = name.strip_prefix(&self.path_prefix(cwd))?;
        Some(relative.to_string())
    }

    pub(super) fn default_subcommand_flags(&self, cmd_name: &str) -> &[&str] {
        match cmd_name {
            "git" => &["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
            "docker" => &[
                "-H",
                "--host",
                "--config",
                "--context",
                "-c",
                "-l",
                "--log-level",
            ],
            "kubectl" => &[
                "-n",
                "--namespace",
                "--context",
                "--cluster",
                "-s",
                "--server",
            ],
            "sentry" => &["-s", "--slug"],
            "npm" => &["--prefix", "-C", "--workspace", "-w"],
            _ => &[],
        }
    }

    pub(super) fn subcommand_flag<'a>(&self, arg: &'a str) -> Option<&'a str> {
        if arg.contains('=') { None } else { Some(arg) }
    }
}
