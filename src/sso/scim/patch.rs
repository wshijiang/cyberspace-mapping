use serde::Deserialize;
use serde_json::Value;

pub(super) const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum FieldChange<T> {
    #[default]
    Unchanged,
    Set(T),
    Clear,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct PatchChanges {
    pub username: FieldChange<String>,
    pub email: FieldChange<String>,
    pub external_id: FieldChange<String>,
    pub active: FieldChange<bool>,
    pub roles: FieldChange<Vec<String>>,
    pub entitlements: FieldChange<Vec<String>>,
}

#[derive(Deserialize)]
struct PatchRequest {
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(rename = "Operations")]
    operations: Vec<PatchOperation>,
}

#[derive(Deserialize)]
struct PatchOperation {
    op: String,
    path: Option<String>,
    value: Option<Value>,
}

pub(super) fn parse_bool(value: &Value) -> Result<bool, &'static str> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err("Invalid boolean value for active"),
    }
}

pub(super) fn extract_email(value: &Value) -> Result<Option<String>, &'static str> {
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Ok(None);
            }
            let mut primary = None;
            let mut fallback = None;
            for item in items {
                let obj = item
                    .as_object()
                    .ok_or("Each emails entry must be an object")?;
                let Some(val) = obj.get("value").and_then(Value::as_str) else {
                    continue;
                };
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if obj.get("primary").and_then(Value::as_bool) == Some(true) {
                    primary = Some(trimmed.to_owned());
                    break;
                }
                if fallback.is_none() {
                    fallback = Some(trimmed.to_owned());
                }
            }
            Ok(primary.or(fallback))
        }
        Value::Object(obj) => Ok(obj
            .get("value")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)),
        Value::String(s) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Value::Null => Ok(None),
        _ => Err("Invalid emails value"),
    }
}

fn is_email_path(path_lower: &str) -> bool {
    if path_lower == "emails" || path_lower == "emails.value" {
        return true;
    }
    if let Some(rest) = path_lower.strip_prefix("emails[")
        && let Some(end) = rest.find(']')
    {
        let after = &rest[end + 1..];
        return after.is_empty() || after == ".value";
    }
    false
}

fn apply_string_field(
    target: &mut FieldChange<String>,
    op: &str,
    value: Option<&Value>,
    allow_clear: bool,
) -> Result<(), &'static str> {
    if op == "remove" {
        if !allow_clear {
            return Err("Attribute cannot be removed");
        }
        *target = FieldChange::Clear;
        return Ok(());
    }
    match value {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                if allow_clear {
                    *target = FieldChange::Clear;
                } else {
                    return Err("Attribute value cannot be empty");
                }
            } else {
                *target = FieldChange::Set(trimmed.to_owned());
            }
            Ok(())
        }
        Some(Value::Null) if allow_clear => {
            *target = FieldChange::Clear;
            Ok(())
        }
        _ => Err("Expected string value for SCIM patch operation"),
    }
}

fn apply_object(
    changes: &mut PatchChanges,
    op: &str,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), &'static str> {
    for (key, val) in obj {
        let lower = key.to_ascii_lowercase();
        match lower.as_str() {
            "username" => apply_string_field(&mut changes.username, op, Some(val), false)?,
            "externalid" => apply_string_field(&mut changes.external_id, op, Some(val), true)?,
            "active" => {
                changes.active = FieldChange::Set(parse_bool(val)?);
            }
            "emails" => match extract_email(val)? {
                Some(email) => changes.email = FieldChange::Set(email),
                None => changes.email = FieldChange::Clear,
            },
            "roles" => apply_roles(&mut changes.roles, op, Some(val))?,
            "entitlements" => {
                if op == "remove" {
                    changes.entitlements = FieldChange::Clear;
                } else {
                    changes.entitlements =
                        FieldChange::Set(super::access::extract_string_values(val)?);
                }
            }
            // Ignore unmapped standard SCIM attributes (name, displayName, title, extensions, etc.).
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn replace_roles(value: &Value) -> Result<FieldChange<Vec<String>>, &'static str> {
    let roles = super::access::extract_string_values(value)?;
    if roles.is_empty() {
        Ok(FieldChange::Clear)
    } else {
        Ok(FieldChange::Set(roles))
    }
}

fn apply_roles(
    target: &mut FieldChange<Vec<String>>,
    op: &str,
    value: Option<&Value>,
) -> Result<(), &'static str> {
    if op == "remove" {
        *target = FieldChange::Clear;
    } else {
        let change = replace_roles(value.ok_or("Missing value for roles patch operation")?)?;
        if op != "add" || change != FieldChange::Clear {
            *target = change;
        }
    }
    Ok(())
}

pub(super) fn parse(body: &[u8]) -> Result<PatchChanges, &'static str> {
    let request: PatchRequest =
        serde_json::from_slice(body).map_err(|_| "Invalid SCIM PatchOp request body")?;
    if !request.schemas.is_empty() && !request.schemas.iter().any(|s| s == PATCH_SCHEMA) {
        return Err("Missing SCIM PatchOp schema URI");
    }
    if request.operations.is_empty() {
        return Err("PatchOp Operations must not be empty");
    }
    if request.operations.len() > 64 {
        return Err("Too many PatchOp Operations");
    }
    let mut changes = PatchChanges::default();
    for operation in &request.operations {
        let op = operation.op.to_ascii_lowercase();
        if !matches!(op.as_str(), "add" | "replace" | "remove") {
            return Err("Unsupported SCIM patch operation");
        }
        match operation.path.as_deref().map(str::trim) {
            None | Some("") => {
                if op == "remove" {
                    return Err("SCIM remove operation requires a path");
                }
                let obj = operation
                    .value
                    .as_ref()
                    .and_then(Value::as_object)
                    .ok_or("Pathless SCIM patch operation requires an object value")?;
                apply_object(&mut changes, &op, obj)?;
            }
            Some(path) => {
                let lower = path.to_ascii_lowercase();
                if lower == "username" {
                    apply_string_field(
                        &mut changes.username,
                        &op,
                        operation.value.as_ref(),
                        false,
                    )?;
                } else if lower == "externalid" {
                    apply_string_field(
                        &mut changes.external_id,
                        &op,
                        operation.value.as_ref(),
                        true,
                    )?;
                } else if lower == "active" {
                    if op == "remove" {
                        return Err("active cannot be removed");
                    }
                    let val = operation
                        .value
                        .as_ref()
                        .ok_or("Missing value for active patch operation")?;
                    changes.active = FieldChange::Set(parse_bool(val)?);
                } else if is_email_path(&lower) {
                    if op == "remove" {
                        changes.email = FieldChange::Clear;
                    } else {
                        let val = operation
                            .value
                            .as_ref()
                            .ok_or("Missing value for emails patch operation")?;
                        match extract_email(val)? {
                            Some(email) => changes.email = FieldChange::Set(email),
                            None => changes.email = FieldChange::Clear,
                        }
                    }
                } else if lower == "roles" || lower == "roles.value" {
                    apply_roles(&mut changes.roles, &op, operation.value.as_ref())?;
                } else if lower == "entitlements" || lower == "entitlements.value" {
                    if op == "remove" {
                        changes.entitlements = FieldChange::Clear;
                    } else {
                        let val = operation
                            .value
                            .as_ref()
                            .ok_or("Missing value for entitlements patch operation")?;
                        changes.entitlements =
                            FieldChange::Set(super::access::extract_string_values(val)?);
                    }
                }
                // Unmapped paths (e.g. name.givenName, title, phoneNumbers) are safely ignored.
            }
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_case_insensitive_patch_ops_and_ignores_unmapped_attrs() {
        let payload = json!({
            "schemas": [PATCH_SCHEMA],
            "Operations": [
                { "op": "Replace", "path": "userName", "value": "alice.new" },
                { "op": "ADD", "path": "emails[type eq \"work\"].value", "value": "alice@example.com" },
                { "op": "replace", "path": "active", "value": "False" },
                { "op": "replace", "path": "name.givenName", "value": "Alice" },
                { "op": "replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "Sec" }
            ]
        });
        let changes = parse(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(changes.username, FieldChange::Set("alice.new".into()));
        assert_eq!(changes.email, FieldChange::Set("alice@example.com".into()));
        assert_eq!(changes.active, FieldChange::Set(false));
        assert_eq!(changes.external_id, FieldChange::Unchanged);
    }

    #[test]
    fn parses_pathless_replace_and_remove() {
        let payload = json!({
            "Operations": [
                { "op": "replace", "value": { "active": true, "externalId": "ext-42", "displayName": "Ignored" } },
                { "op": "remove", "path": "emails" }
            ]
        });
        let changes = parse(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(changes.active, FieldChange::Set(true));
        assert_eq!(changes.external_id, FieldChange::Set("ext-42".into()));
        assert_eq!(changes.email, FieldChange::Clear);
    }

    #[test]
    fn parses_roles_and_entitlements_patch_operations() {
        let payload = json!({
            "Operations": [
                { "op": "replace", "path": "roles", "value": [{ "value": "SecOps" }] },
                { "op": "add", "path": "entitlements", "value": [{ "value": "read_results" }, { "value": "create_scan" }] }
            ]
        });
        let changes = parse(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(changes.roles, FieldChange::Set(vec!["SecOps".into()]));
        assert_eq!(
            changes.entitlements,
            FieldChange::Set(vec!["read_results".into(), "create_scan".into()])
        );
    }

    #[test]
    fn empty_role_replacements_clear_roles_but_empty_additions_do_not() {
        for operation in [
            json!({ "op": "replace", "path": "roles", "value": [] }),
            json!({ "op": "replace", "value": { "roles": [] } }),
        ] {
            let payload =
                json!({ "Operations": [operation, { "op": "add", "path": "roles", "value": [] }] });
            let changes = parse(&serde_json::to_vec(&payload).unwrap()).unwrap();
            assert_eq!(changes.roles, FieldChange::Clear);
        }
    }

    #[test]
    fn rejects_invalid_patch_requests() {
        for payload in [
            json!({ "schemas": ["urn:wrong"], "Operations": [{ "op": "replace", "path": "active", "value": true }] }),
            json!({ "Operations": [] }),
            json!({ "Operations": [{ "op": "merge", "path": "active", "value": true }] }),
            json!({ "Operations": [{ "op": "remove" }] }),
            json!({ "Operations": [{ "op": "remove", "path": "userName" }] }),
            json!({ "Operations": [{ "op": "replace", "path": "active", "value": "maybe" }] }),
        ] {
            assert!(
                parse(&serde_json::to_vec(&payload).unwrap()).is_err(),
                "{payload}"
            );
        }
    }
}
