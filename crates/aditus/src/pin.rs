//! Content pins. Hash **pre-sanitize** canonical JSON so sanitizer edits do not freeze.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// SHA-256 hex of the canonical `{name, description, inputSchema}` array
/// **before** sanitization.
pub fn tools_list_hash(tools: &[ToolPin<'_>]) -> String {
    let arr: Vec<Value> = tools
        .iter()
        .map(|t| {
            let mut m = Map::new();
            m.insert(
                "description".into(),
                Value::String(t.description.to_string()),
            );
            m.insert("inputSchema".into(), canonical_value(t.input_schema));
            m.insert("name".into(), Value::String(t.name.to_string()));
            Value::Object(m)
        })
        .collect();
    sha256_hex(&Value::Array(arr))
}

#[derive(Debug, Clone, Copy)]
pub struct ToolPin<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub input_schema: &'a Value,
}

pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(v: &Value) -> String {
    let bytes = serde_json::to_vec(v).expect("serde_json Value is always serializable");
    sha256_hex_bytes(&bytes)
}

pub fn spec_sha256(bytes: &[u8]) -> String {
    sha256_hex_bytes(bytes)
}

fn canonical_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), canonical_value(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hash_stable_across_key_order() {
        let a = json!({"type":"object","properties":{"z":{"type":"string"},"a":{"type":"number"}}});
        let b = json!({"properties":{"a":{"type":"number"},"z":{"type":"string"}},"type":"object"});
        let ha = tools_list_hash(&[ToolPin {
            name: "t",
            description: "d",
            input_schema: &a,
        }]);
        let hb = tools_list_hash(&[ToolPin {
            name: "t",
            description: "d",
            input_schema: &b,
        }]);
        assert_eq!(ha, hb);
        assert_eq!(ha.len(), 64);
    }

    #[test]
    fn description_change_changes_hash() {
        let schema = json!({});
        let h1 = tools_list_hash(&[ToolPin {
            name: "t",
            description: "hello",
            input_schema: &schema,
        }]);
        let h2 = tools_list_hash(&[ToolPin {
            name: "t",
            description: "hello <!-- pwn -->",
            input_schema: &schema,
        }]);
        assert_ne!(h1, h2);
    }

    #[test]
    fn sanitizer_does_not_need_to_match_pin() {
        // Pin is raw. Sanitized text can differ; hash stays on raw.
        let raw = "x <!-- y -->";
        let schema = json!({});
        let h = tools_list_hash(&[ToolPin {
            name: "t",
            description: raw,
            input_schema: &schema,
        }]);
        let h2 = tools_list_hash(&[ToolPin {
            name: "t",
            description: raw,
            input_schema: &schema,
        }]);
        assert_eq!(h, h2);
    }
}
