use serde_json::{json, Value};

pub const TOOL_NAMES: &[&str] = &[
    "aditus_search",
    "aditus_inspect",
    "aditus_list",
    "aditus_add",
    "aditus_scan",
    "aditus_enable",
    "aditus_disable",
    "aditus_revoke",
    "aditus_skill_get",
    "aditus_call",
];

pub fn all_tool_schemas() -> Vec<Value> {
    TOOL_NAMES.iter().map(|n| schema(n)).collect()
}

fn schema(name: &str) -> Value {
    match name {
        "aditus_search" => json!({
            "name": "aditus_search",
            "description": "Full-text search the local Aditus catalog of third-party MCP/OpenAPI/skills. Does not fetch the network.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "q": { "type": "string", "description": "FTS5 query" },
                    "kind": { "type": "string", "enum": ["http_mcp", "openapi", "skill"] },
                    "trust": { "type": "string" },
                    "enabled_only": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "default": 20, "maximum": 50 }
                },
                "required": ["q"]
            }
        }),
        "aditus_inspect" => json!({
            "name": "aditus_inspect",
            "description": "Inspect a catalog card, scan report, and pins. Descriptions are sanitized. No secret heads.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry_id": { "type": "string" },
                    "slug": { "type": "string" }
                }
            }
        }),
        "aditus_list" => json!({
            "name": "aditus_list",
            "description": "List catalog entries filtered by trust/enabled/frozen/kind.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "trust": { "type": "string" },
                    "enabled": { "type": "boolean" },
                    "frozen": { "type": "boolean" },
                    "kind": { "type": "string", "enum": ["http_mcp", "openapi", "skill"] },
                    "limit": { "type": "integer", "default": 50 }
                }
            }
        }),
        "aditus_add" => json!({
            "name": "aditus_add",
            "description": "Enqueue a third-party origin (HTTPS URL only). Returns immediately with ingest:queued. No file://.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "HTTPS URL. No file://." },
                    "kind": { "type": "string", "enum": ["http_mcp", "openapi", "skill", "auto"] },
                    "git_ref": { "type": "string" },
                    "note": { "type": "string" },
                    "refresh": { "type": "boolean", "default": false }
                },
                "required": ["url"]
            }
        }),
        "aditus_scan" => json!({
            "name": "aditus_scan",
            "description": "Enqueue a rescan. Refused on allowed+enabled (already_enabled). LLM spend-gated.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry_id": { "type": "string" },
                    "llm": { "type": "boolean", "default": false }
                },
                "required": ["entry_id"]
            }
        }),
        "aditus_enable" => json!({
            "name": "aditus_enable",
            "description": "Enable an allowed catalog entry. Requires trust=allowed and secrets if configured.",
            "inputSchema": {
                "type": "object",
                "properties": { "entry_id": { "type": "string" } },
                "required": ["entry_id"]
            }
        }),
        "aditus_disable" => json!({
            "name": "aditus_disable",
            "description": "Disable a catalog entry. Trust is unchanged.",
            "inputSchema": {
                "type": "object",
                "properties": { "entry_id": { "type": "string" } },
                "required": ["entry_id"]
            }
        }),
        "aditus_revoke" => json!({
            "name": "aditus_revoke",
            "description": "Revoke a catalog entry. It leaves the live set.",
            "inputSchema": {
                "type": "object",
                "properties": { "entry_id": { "type": "string" } },
                "required": ["entry_id"]
            }
        }),
        "aditus_skill_get" => json!({
            "name": "aditus_skill_get",
            "description": "Return sanitized SKILL.md for an allowed+enabled+unfrozen skill.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry_id": { "type": "string" },
                    "max_chars": { "type": "integer", "default": 20000, "maximum": 80000 }
                },
                "required": ["entry_id"]
            }
        }),
        "aditus_call" => json!({
            "name": "aditus_call",
            "description": "Invoke a proxied tool on an already enabled catalog entry. The agent does not speak to the origin.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry_id": { "type": "string" },
                    "tool_name": { "type": "string" },
                    "arguments": { "type": "object" }
                },
                "required": ["entry_id", "tool_name"]
            }
        }),
        _ => json!({ "name": name, "inputSchema": { "type": "object" } }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_tools_no_allow() {
        let s = all_tool_schemas();
        assert_eq!(s.len(), 10);
        let names: Vec<_> = s.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names.len(), 10);
        assert!(!names.iter().any(|n| n.contains("allow")));
        assert!(!names.iter().any(|n| n.contains("writes")));
        assert!(!names.iter().any(|n| *n == "aditus_force_allow"));
        assert!(!names.iter().any(|n| n.contains("index")));
    }
}
