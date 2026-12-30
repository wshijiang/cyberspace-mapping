//! Role, permission, and group-membership synchronization for non-admin SCIM users.
use std::collections::BTreeSet;

use deadpool_postgres::Transaction;
use serde_json::Value;
use tokio_postgres::Row;

use super::config::RoleMapping;
use super::patch::FieldChange;
use crate::access::{ADMIN, AUDITOR, Permission, Policy, READ_ONLY, USER, apply_scim_access};
use crate::audit::AuditContext;

pub(super) fn role_label(role: i32) -> &'static str {
    match role {
        ADMIN => "admin",
        USER => "user",
        READ_ONLY => "read_only",
        AUDITOR => "auditor",
        _ => "unknown",
    }
}

pub(super) fn permission_label(permission: Permission) -> &'static str {
    match permission {
        Permission::ReadResults => "read_results",
        Permission::ReadWebDetection => "read_web_detection",
        Permission::ReadServiceIdentification => "read_service_identification",
        Permission::AccessAnalysis => "access_analysis",
        Permission::CreateScan => "create_scan",
        Permission::CancelScan => "cancel_scan",
        Permission::RetryScan => "retry_scan",
        Permission::ExportResults => "export_results",
        Permission::ReadAudit => "read_audit",
        Permission::ExportAudit => "export_audit",
    }
}

/// Maps built-in role identifiers to non-admin roles. Never returns `ADMIN`.
pub(super) fn parse_builtin_role(value: &str) -> Option<i32> {
    match value.trim().to_ascii_lowercase().as_str() {
        "user" | "standard" | "member" => Some(USER),
        "read_only" | "read-only" | "readonly" | "reader" => Some(READ_ONLY),
        "auditor" | "audit" => Some(AUDITOR),
        _ => None,
    }
}

pub(super) fn parse_permission(value: &str) -> Result<Option<Permission>, &'static str> {
    let normalized = value.trim().to_ascii_lowercase();
    let key = normalized
        .strip_prefix("permission:")
        .unwrap_or(&normalized);
    match key {
        "read_results" => Ok(Some(Permission::ReadResults)),
        "read_web_detection" => Ok(Some(Permission::ReadWebDetection)),
        "read_service_identification" => Ok(Some(Permission::ReadServiceIdentification)),
        // Retired global scope permissions are ignored so existing IdP mappings keep syncing.
        "search_all_data" | "read_all_assets" => Ok(None),
        "access_analysis" => Ok(Some(Permission::AccessAnalysis)),
        "create_scan" => Ok(Some(Permission::CreateScan)),
        "cancel_scan" => Ok(Some(Permission::CancelScan)),
        "retry_scan" => Ok(Some(Permission::RetryScan)),
        "export_results" => Ok(Some(Permission::ExportResults)),
        "read_audit" => Ok(Some(Permission::ReadAudit)),
        "export_audit" => Ok(Some(Permission::ExportAudit)),
        _ => Err("Unsupported permission in SCIM entitlements"),
    }
}

pub(super) fn extract_string_values(value: &Value) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    match value {
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_owned());
                        }
                    }
                    Value::Object(obj) => {
                        if let Some(val) = obj
                            .get("value")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                        {
                            out.push(val.to_owned());
                        } else if let Some(display) = obj
                            .get("display")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                        {
                            out.push(display.to_owned());
                        }
                    }
                    _ => return Err("Each SCIM role/entitlement entry must be a string or object"),
                }
            }
        }
        Value::Object(obj) => {
            if let Some(val) = obj
                .get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                out.push(val.to_owned());
            } else if let Some(display) = obj
                .get("display")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                out.push(display.to_owned());
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        Value::Null => {}
        _ => return Err("Invalid SCIM roles/entitlements value"),
    }
    Ok(out)
}

fn default_policy_with_permissions(role: i32, permissions: Vec<Permission>) -> Policy {
    let mut policy = Policy::for_new_user(role).unwrap_or_default();
    policy.permissions = permissions;
    policy
}

fn policy_for_role(
    current_role: i32,
    current_policy: Option<&Policy>,
    target_role: i32,
    permissions: Vec<Permission>,
) -> Policy {
    let mut policy = if current_role == target_role
        && let Some(existing) = current_policy
    {
        existing.clone()
    } else {
        Policy::for_new_user(target_role).unwrap_or_default()
    };
    policy.permissions = permissions;
    policy
}

/// Resolves role and permissions from external SCIM role/group names.
/// Custom mappings take priority in configured order; otherwise built-in role names apply
/// with deterministic precedence `USER > AUDITOR > READ_ONLY`. Never grants `ADMIN`.
pub(super) fn resolve_from_names(
    names: &[String],
    mappings: &[RoleMapping],
) -> Option<(i32, Vec<Permission>)> {
    if names.is_empty() {
        return None;
    }
    for rule in mappings {
        if names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&rule.external_value))
        {
            return Some((rule.role, rule.permissions.clone()));
        }
    }
    let mut matched = None;
    for name in names {
        let Some(role) = parse_builtin_role(name) else {
            continue;
        };
        matched = match (matched, role) {
            (_, USER) => Some(USER),
            (Some(USER), _) => Some(USER),
            (_, AUDITOR) => Some(AUDITOR),
            (Some(AUDITOR), _) => Some(AUDITOR),
            (None, READ_ONLY) => Some(READ_ONLY),
            (existing, _) => existing,
        };
    }
    matched.map(|role| {
        let perms = Policy::for_new_user(role)
            .map(|p| p.permissions)
            .unwrap_or_default();
        (role, perms)
    })
}

fn parse_unique_permissions(raw_perms: &[String]) -> Result<Vec<Permission>, &'static str> {
    let mut out = Vec::new();
    for raw in raw_perms {
        if let Some(perm) = parse_permission(raw)?
            && !out.contains(&perm)
        {
            out.push(perm);
        }
    }
    Ok(out)
}

/// Computes target `(role, Policy)` for a non-admin SCIM user update or creation.
/// Returns `Ok(None)` when no access change should be applied.
pub(super) fn resolve_user_access(
    current_role: i32,
    current_policy: Option<&Policy>,
    roles_change: &FieldChange<Vec<String>>,
    entitlements_change: &FieldChange<Vec<String>>,
    mappings: &[RoleMapping],
) -> Result<Option<(i32, Policy)>, &'static str> {
    if matches!(roles_change, FieldChange::Unchanged)
        && matches!(entitlements_change, FieldChange::Unchanged)
    {
        return Ok(None);
    }
    let (target_role, mut policy) = match roles_change {
        FieldChange::Set(names) => {
            if let Some((role, perms)) = resolve_from_names(names, mappings) {
                (
                    role,
                    policy_for_role(current_role, current_policy, role, perms),
                )
            } else if matches!(entitlements_change, FieldChange::Unchanged) {
                return Ok(None);
            } else {
                let fallback = current_policy
                    .cloned()
                    .or_else(|| Policy::for_new_user(current_role))
                    .unwrap_or_default();
                (current_role, fallback)
            }
        }
        FieldChange::Clear => (
            READ_ONLY,
            Policy::for_new_user(READ_ONLY).unwrap_or_default(),
        ),
        FieldChange::Unchanged => {
            let fallback = current_policy
                .cloned()
                .or_else(|| Policy::for_new_user(current_role))
                .unwrap_or_default();
            (current_role, fallback)
        }
    };
    match entitlements_change {
        FieldChange::Set(raw_perms) => {
            policy.permissions = parse_unique_permissions(raw_perms)?;
        }
        FieldChange::Clear => {
            policy.permissions = Vec::new();
        }
        FieldChange::Unchanged => {}
    }
    policy.validate(target_role)?;
    Ok(Some((target_role, policy)))
}

/// Resolves initial `(role, Policy)` for a newly provisioned SCIM user.
/// Always falls back to `READ_ONLY` with default read-only permissions and never returns `ADMIN`.
pub(super) fn resolve_new_user_access(
    allow_access_sync: bool,
    roles: Option<&[String]>,
    entitlements: Option<&[String]>,
    mappings: &[RoleMapping],
) -> Result<(i32, Policy), &'static str> {
    if !allow_access_sync {
        return Ok((
            READ_ONLY,
            Policy::for_new_user(READ_ONLY).unwrap_or_default(),
        ));
    }
    let roles_change = match roles {
        Some(list) if !list.is_empty() => FieldChange::Set(list.to_vec()),
        _ => FieldChange::Unchanged,
    };
    let entitlements_change = match entitlements {
        Some(list) => FieldChange::Set(list.to_vec()),
        None => FieldChange::Unchanged,
    };
    match resolve_user_access(
        READ_ONLY,
        None,
        &roles_change,
        &entitlements_change,
        mappings,
    )? {
        Some(resolved) => Ok(resolved),
        None => Ok((
            READ_ONLY,
            Policy::for_new_user(READ_ONLY).unwrap_or_default(),
        )),
    }
}

/// Reconciles non-admin users' roles and permissions from their current SCIM group memberships.
/// Users are locked in ascending `user_id` order to prevent deadlocks. Admin users are ignored.
pub(super) async fn reconcile_group_access(
    tx: &Transaction<'_>,
    issuer: &str,
    user_ids: &[i32],
    mappings: &[RoleMapping],
    audit_ctx: &AuditContext,
) -> Result<(), super::ScimError> {
    let sorted: BTreeSet<i32> = user_ids.iter().copied().collect();
    for user_id in sorted {
        let row = tx
            .query_opt(
                "SELECT id, role, access_policy FROM users
                 WHERE id = $1 AND role BETWEEN 1 AND 4 AND deleted_at IS NULL
                 FOR UPDATE",
                &[&user_id],
            )
            .await?;
        let Some(row) = row else {
            continue;
        };
        let current_role: i32 = row.get("role");
        if current_role == ADMIN {
            super::write_admin_ignored_audit(
                tx,
                audit_ctx,
                user_id,
                "scim_admin_access_ignored",
                "group_access_sync",
            )
            .await?;
            continue;
        }
        let current_policy: Option<Policy> = row
            .get::<_, Option<Value>>("access_policy")
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| super::ScimError::unavailable("Invalid stored access policy"))?;
        let group_rows: Vec<Row> = tx
            .query(
                "SELECT g.display_name, g.external_id
                 FROM scim_group_member m
                 JOIN scim_group g ON g.id = m.group_id
                 WHERE m.user_id = $1 AND g.issuer = $2
                 ORDER BY g.display_name ASC",
                &[&user_id, &issuer],
            )
            .await?;
        let mut names = Vec::with_capacity(group_rows.len() * 2);
        for gr in group_rows {
            names.push(gr.get::<_, String>("display_name"));
            if let Some(ext) = gr.get::<_, Option<String>>("external_id")
                && !ext.is_empty()
            {
                names.push(ext);
            }
        }
        let (target_role, target_policy) = match resolve_from_names(&names, mappings) {
            Some((role, perms)) => (
                role,
                policy_for_role(current_role, current_policy.as_ref(), role, perms),
            ),
            None => (
                READ_ONLY,
                default_policy_with_permissions(
                    READ_ONLY,
                    Policy::for_new_user(READ_ONLY)
                        .map(|p| p.permissions)
                        .unwrap_or_default(),
                ),
            ),
        };
        apply_scim_access(
            tx,
            user_id,
            target_role,
            target_policy,
            "SCIM 组权限同步",
            audit_ctx,
        )
        .await
        .map_err(|error| {
            tracing::warn!(event = "ScimGroupAccessSyncFailed", user_id, error = %error);
            super::ScimError::bad(error.to_string())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mappings() -> Vec<RoleMapping> {
        vec![
            RoleMapping {
                external_value: "SecOps-Scanners".into(),
                role: USER,
                permissions: vec![
                    Permission::ReadResults,
                    Permission::CreateScan,
                    Permission::CancelScan,
                ],
            },
            RoleMapping {
                external_value: "Compliance-Audit".into(),
                role: AUDITOR,
                permissions: vec![Permission::ReadAudit, Permission::ExportAudit],
            },
        ]
    }

    #[test]
    fn custom_mappings_take_priority_and_admin_is_never_granted() {
        let rules = mappings();
        assert_eq!(
            resolve_from_names(&["secops-scanners".into()], &rules),
            Some((
                USER,
                vec![
                    Permission::ReadResults,
                    Permission::CreateScan,
                    Permission::CancelScan,
                ]
            ))
        );
        // Built-in fallback precedence: USER > AUDITOR > READ_ONLY
        assert_eq!(
            resolve_from_names(&["read_only".into(), "auditor".into()], &rules).map(|(r, _)| r),
            Some(AUDITOR)
        );
        assert_eq!(
            resolve_from_names(&["admin".into(), "administrator".into()], &rules),
            None
        );
    }

    #[test]
    fn resolves_entitlement_overrides_and_preserves_scope_on_same_role() {
        let rules = mappings();
        let existing = Policy {
            permissions: vec![Permission::ReadResults],
            max_targets: 128,
            max_priority: 2,
            ..Policy::default()
        };
        let (role, policy) = resolve_user_access(
            USER,
            Some(&existing),
            &FieldChange::Set(vec!["SecOps-Scanners".into()]),
            &FieldChange::Unchanged,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert_eq!(role, USER);
        assert_eq!(policy.max_targets, 128);
        assert_eq!(policy.max_priority, 2);
        assert_eq!(
            policy.permissions,
            vec![
                Permission::ReadResults,
                Permission::CreateScan,
                Permission::CancelScan
            ]
        );

        // Entitlement override validates dependencies
        assert!(
            resolve_user_access(
                READ_ONLY,
                None,
                &FieldChange::Unchanged,
                &FieldChange::Set(vec!["export_results".into()]),
                &rules,
            )
            .is_err()
        );
        assert!(
            resolve_user_access(
                READ_ONLY,
                None,
                &FieldChange::Unchanged,
                &FieldChange::Set(vec!["unknown_perm".into()]),
                &rules,
            )
            .is_err()
        );
        let (role, policy) = resolve_user_access(
            READ_ONLY,
            None,
            &FieldChange::Set(vec!["auditor".into()]),
            &FieldChange::Set(vec!["read_audit".into()]),
            &rules,
        )
        .unwrap()
        .unwrap();
        assert_eq!(role, AUDITOR);
        assert_eq!(policy.permissions, vec![Permission::ReadAudit]);

        // Clearing roles resets to read-only default
        let (role, policy) = resolve_user_access(
            USER,
            Some(&existing),
            &FieldChange::Clear,
            &FieldChange::Unchanged,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert_eq!(role, READ_ONLY);
        assert_eq!(
            policy.permissions,
            vec![
                Permission::ReadResults,
                Permission::ReadWebDetection,
                Permission::ReadServiceIdentification,
                Permission::ExportResults,
            ]
        );
    }

    #[test]
    fn new_user_ignores_admin_role_and_defaults_to_read_only() {
        let rules = mappings();
        let (role, policy) =
            resolve_new_user_access(true, Some(&["admin".into()]), None, &rules).unwrap();
        assert_eq!(role, READ_ONLY);
        assert_eq!(
            policy.permissions,
            vec![
                Permission::ReadResults,
                Permission::ReadWebDetection,
                Permission::ReadServiceIdentification,
                Permission::ExportResults,
            ]
        );

        let (role, _) =
            resolve_new_user_access(false, Some(&["user".into()]), None, &rules).unwrap();
        assert_eq!(role, READ_ONLY);
    }
}
