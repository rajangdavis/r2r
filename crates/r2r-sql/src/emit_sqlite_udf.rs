//! Emit the Rails 7 compatible action_text_attachable_ids SQLite scalar UDF.

use crate::ir::SqlIr;

/// Return true when any emitted SQL statement calls action_text_attachable_ids(.
pub fn uses_action_text_attachable_ids(ir: &SqlIr) -> bool {
    if ir
        .queries
        .iter()
        .any(|q| sql_mentions_attachable_ids(&q.sql))
        || ir
            .executes
            .iter()
            .any(|e| sql_mentions_attachable_ids(&e.sql))
        || ir.exprs.iter().any(|e| sql_mentions_attachable_ids(&e.sql))
        || ir.concerns.iter().any(|c| c.exprs.iter().any(|e| sql_mentions_attachable_ids(&e.sql)))
        || ir.models.iter().any(|m| m.exprs.iter().any(|e| sql_mentions_attachable_ids(&e.sql)))
    {
        return true;
    }
    crate::emit_model_sql::synthesize_model_queries(ir)
        .iter()
        .any(|plan| {
            std::iter::once(&plan.primary_sql)
                .chain(plan.secondary_sql.iter())
                .chain(plan.extra_sqls.iter())
                .any(|statement| sql_mentions_attachable_ids(&statement.sql))
        })
}

/// Return true when sql contains an action_text_attachable_ids( call.
pub fn sql_mentions_attachable_ids(sql: &str) -> bool {
    sql.contains("action_text_attachable_ids(")
}

const PURE_FNS: &str = r##"/// Decode an RFC 4648 base64 string, accepting standard or URL-safe alphabets.
fn r2r_b64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for ch in input.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            other if other.is_whitespace() => continue,
            _ => return None,
        };
        acc = (acc << 6) | value;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
            acc &= (1 << nbits) - 1;
        }
    }
    Some(out)
}

/// Locate the first gid://app/model/id triple and return its model name and id.
fn r2r_find_gid(text: &str) -> Option<(String, i64)> {
    let marker = "gid://";
    let mut cursor = text;
    loop {
        let found = cursor.find(marker)?;
        let after = &cursor[found + marker.len()..];
        let mut parts = after.splitn(3, '/');
        let _app = parts.next().unwrap_or("");
        let model = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !model.is_empty() {
            if let Ok(id) = digits.parse::<i64>() {
                return Some((model.to_string(), id));
            }
        }
        cursor = after;
    }
}

/// Decode a signed or unsigned global id envelope into its model name and id.
fn r2r_attachable_gid(sgid: &str) -> Option<(String, i64)> {
    let unsigned = sgid.split("--").next().unwrap_or("");
    let bytes = r2r_b64_decode(unsigned)?;
    let envelope = String::from_utf8_lossy(&bytes).replace("\\/", "/");
    if let Some(found) = r2r_find_gid(&envelope) {
        return Some(found);
    }
    let key = "\"message\":\"";
    let start = envelope.find(key)? + key.len();
    let rest = &envelope[start..];
    let end = rest.find('"')?;
    let message_bytes = r2r_b64_decode(&rest[..end])?;
    let message = String::from_utf8_lossy(&message_bytes).replace("\\/", "/");
    r2r_find_gid(&message)
}

/// Extract the sgid attribute value from a single attachment tag slice.
fn r2r_extract_sgid(tag: &str) -> Option<&str> {
    let bytes = tag.as_bytes();
    let needle = b"sgid=";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            let rest = &tag[i + needle.len()..];
            let quote = rest.chars().next()?;
            if quote == '"' || quote == '\'' {
                let value_start = i + needle.len() + quote.len_utf8();
                let value_end = tag[value_start..].find(quote)? + value_start;
                return Some(&tag[value_start..value_end]);
            }
        }
        i += 1;
    }
    None
}

/// Collect the Rails action_text_attachable_ids(html, model) JSON array.
fn r2r_attachable_ids_json(html: &str, model: &str) -> String {
    let lowered = html.to_ascii_lowercase();
    let open = "<action-text-attachment";
    let mut ids: Vec<i64> = Vec::new();
    let mut cursor = 0usize;
    while let Some(found) = lowered[cursor..].find(open) {
        let start = cursor + found;
        let after_tag = start + open.len();
        let end = match lowered[start..].find('>') {
            Some(offset) => start + offset,
            None => break,
        };
        let valid_boundary = lowered
            .as_bytes()
            .get(after_tag)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
        if valid_boundary {
            if let Some(sgid) = r2r_extract_sgid(&html[start..end]) {
                if let Some((found_model, id)) = r2r_attachable_gid(sgid) {
                    if found_model == model && !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
        }
        cursor = end + 1;
    }
    let mut out = String::from("[");
    for (index, id) in ids.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&id.to_string());
    }
    out.push(']');
    out
}
"##;

const REGISTER_FN: &str = r##"/// Register the action_text_attachable_ids scalar UDF on a SQLite connection.
fn register_sqlite_udfs(conn: &::rusqlite::Connection) -> Result<(), String> {
    conn.create_scalar_function(
        "action_text_attachable_ids",
        2,
        ::rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | ::rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let html = ctx.get_raw(0).as_str().unwrap_or("");
            let model = ctx.get_raw(1).as_str().unwrap_or("");
            Ok(r2r_attachable_ids_json(html, model))
        },
    )
    .map_err(|e| format!("sqlite register udf action_text_attachable_ids: {e}"))
}
"##;

/// Append the pure, dependency-free attachable-id helper functions.
pub fn emit_attachable_pure_fns(out: &mut String) {
    out.push_str(PURE_FNS);
}

/// Append the pure helper functions plus the rusqlite scalar UDF registration.
pub fn emit_attachable_udf_runtime(out: &mut String) {
    out.push_str(PURE_FNS);
    out.push_str(REGISTER_FN);
}
