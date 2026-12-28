// SPDX-License-Identifier: Apache-2.0

use super::ansi::strip_ansi;
use super::snippet::{SnippetCache, cap_diagnostic_fields, cap_utf8_bytes};
use super::{AstContext, DistilledDiagnostic, MAX_DIAG_MESSAGE_BYTES};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub(super) const MAX_SARIF_RENDERED_MESSAGE_BYTES: usize = MAX_DIAG_MESSAGE_BYTES;
/// Returns `true` when either stdout or stderr carries an OASIS SARIF 2.1.0 JSON payload.
pub fn is_sarif_payload(raw_stdout: &[u8], raw_stderr: &[u8]) -> bool {
    for raw in [raw_stdout, raw_stderr] {
        if raw.is_empty() {
            continue;
        }
        let clean = strip_ansi(&String::from_utf8_lossy(raw));
        if clean.contains("2.1.0")
            && clean.contains("\"runs\"")
            && extract_sarif_value(&clean).is_some()
        {
            return true;
        }
    }
    false
}

/// Parses an OASIS SARIF 2.1.0 JSON payload into distilled diagnostics.
pub fn parse_sarif_json(raw: &str) -> Vec<DistilledDiagnostic> {
    let clean = strip_ansi(raw);
    parse_sarif_json_in_workspace(&clean, None).unwrap_or_default()
}

pub(super) fn is_sarif_2_1_0_obj(val: &serde_json::Value) -> bool {
    val.as_object().is_some_and(|obj| {
        obj.get("version").and_then(|v| v.as_str()) == Some("2.1.0")
            && obj.get("runs").and_then(|r| r.as_array()).is_some()
    })
}

pub(super) fn extract_sarif_value(raw: &str) -> Option<serde_json::Value> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && is_sarif_2_1_0_obj(&val)
        {
            return Some(val);
        }
        if let Some(Ok(val)) = serde_json::Deserializer::from_str(trimmed)
            .into_iter::<serde_json::Value>()
            .next()
            && is_sarif_2_1_0_obj(&val)
        {
            return Some(val);
        }
    }

    let mut offset = 0usize;
    let mut candidates = 0usize;
    for line in raw.split_inclusive('\n') {
        let trimmed_line = line.trim_start();
        let leading_ws = line.len() - trimmed_line.len();
        if trimmed_line.starts_with('{') {
            candidates += 1;
            if candidates > 32 {
                break;
            }
            if let Some(Ok(val)) = serde_json::Deserializer::from_str(
                raw.get(offset + leading_ws..).unwrap_or_default(),
            )
            .into_iter::<serde_json::Value>()
            .next()
                && is_sarif_2_1_0_obj(&val)
            {
                return Some(val);
            }
        }
        offset += line.len();
    }
    None
}

pub(super) fn parse_sarif_json_in_workspace(
    raw: &str,
    workspace_root: Option<&Path>,
) -> Option<Vec<DistilledDiagnostic>> {
    parse_sarif_json_in_workspace_limited(raw, workspace_root, None)
}

pub(super) fn parse_sarif_json_in_workspace_limited(
    raw: &str,
    workspace_root: Option<&Path>,
    max_enrich: Option<usize>,
) -> Option<Vec<DistilledDiagnostic>> {
    let root = extract_sarif_value(raw)?;
    let runs = root.get("runs")?.as_array()?;
    let mut diags = Vec::new();

    for run in runs {
        let driver_rules = run
            .pointer("/tool/driver/rules")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let extensions = run
            .pointer("/tool/extensions")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let rule_index = SarifRuleIndex::new(driver_rules, extensions);
        let global_msgs = run.pointer("/tool/driver/globalMessageStrings");
        let taxonomies = run
            .get("taxonomies")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let uri_bases = collect_sarif_uri_bases(run);

        let Some(results) = run.get("results").and_then(|v| v.as_array()) else {
            continue;
        };

        for result in results {
            let kind = result
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("fail");
            if matches!(kind, "pass" | "notApplicable") || is_sarif_result_suppressed(result) {
                continue;
            }

            let rule = rule_index.resolve(result);
            let code = result
                .get("ruleId")
                .and_then(|v| v.as_str())
                .or_else(|| result.pointer("/rule/id").and_then(|v| v.as_str()))
                .or_else(|| rule.and_then(|r| r.get("id")).and_then(|v| v.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);

            let severity = map_sarif_severity(result, rule, kind);
            let message = extract_sarif_message(result, rule, global_msgs, code.as_deref());
            let loc = extract_sarif_location(result, &uri_bases, workspace_root);
            let enclosing = loc.symbol_signature.clone();
            let ast_context = loc.snippet.map(|snip| AstContext {
                enclosing_symbol: enclosing.clone(),
                snippet: snip,
            });

            let (hint, is_security) = extract_sarif_hint_and_security(result, rule, taxonomies);
            let clean_stack_trace = extract_sarif_code_flow(result, &uri_bases, workspace_root);

            diags.push(DistilledDiagnostic {
                id: String::new(),
                severity: severity.to_string(),
                category: if is_security {
                    "security".to_string()
                } else {
                    "sarif".to_string()
                },
                code,
                file: loc.file,
                line: loc.line,
                column: loc.column,
                end_line: loc.end_line,
                symbol_signature: enclosing,
                ast_context,
                message,
                clean_stack_trace,
                hint,
            });
        }
    }

    diags.sort_by_key(|d| match d.severity.as_str() {
        "error" => 0u8,
        "warning" => 1u8,
        _ => 2u8,
    });
    let mut snippet_cache = SnippetCache::new(workspace_root);
    let enrich_limit = max_enrich.unwrap_or(diags.len()).min(diags.len());
    for (idx, d) in diags.iter_mut().enumerate() {
        if idx < enrich_limit
            && (d.ast_context.is_none() || d.symbol_signature.is_none())
            && let Some(mut ctx) = snippet_cache.extract_snippet(d.file.as_deref(), d.line)
        {
            if d.symbol_signature.is_none() {
                d.symbol_signature = ctx.enclosing_symbol.clone();
            }
            if d.ast_context.is_none() {
                if ctx.enclosing_symbol.is_none() {
                    ctx.enclosing_symbol = d.symbol_signature.clone();
                }
                d.ast_context = Some(ctx);
            }
        }
        d.id = format!("diag_{}", idx + 1);
        cap_diagnostic_fields(d);
    }

    Some(diags)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SarifUriBase {
    pub(super) uri: Option<String>,
    pub(super) uri_base_id: Option<String>,
}

pub(super) fn collect_sarif_uri_bases(run: &serde_json::Value) -> HashMap<String, SarifUriBase> {
    let mut bases = HashMap::new();
    if let Some(obj) = run.get("originalUriBaseIds").and_then(|v| v.as_object()) {
        for (key, val) in obj {
            let uri = val
                .get("uri")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let uri_base_id = val
                .get("uriBaseId")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            bases.insert(key.clone(), SarifUriBase { uri, uri_base_id });
        }
    }
    bases
}

pub(super) fn is_sarif_result_suppressed(result: &serde_json::Value) -> bool {
    result
        .get("suppressions")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|s| s.get("status").and_then(|v| v.as_str()) != Some("rejected"))
        })
}

struct SarifRuleIndex<'a> {
    driver_rules: &'a [serde_json::Value],
    extensions: &'a [serde_json::Value],
    driver_by_id: HashMap<&'a str, &'a serde_json::Value>,
    extension_by_id: HashMap<&'a str, &'a serde_json::Value>,
}

impl<'a> SarifRuleIndex<'a> {
    fn new(driver_rules: &'a [serde_json::Value], extensions: &'a [serde_json::Value]) -> Self {
        let mut driver_by_id = HashMap::with_capacity(driver_rules.len());
        for rule in driver_rules {
            if let Some(id) = rule.get("id").and_then(|v| v.as_str()) {
                driver_by_id.entry(id).or_insert(rule);
            }
        }
        let mut extension_by_id = HashMap::new();
        for ext in extensions {
            if let Some(rules) = ext.get("rules").and_then(|v| v.as_array()) {
                for rule in rules {
                    if let Some(id) = rule.get("id").and_then(|v| v.as_str()) {
                        extension_by_id.entry(id).or_insert(rule);
                    }
                }
            }
        }
        Self {
            driver_rules,
            extensions,
            driver_by_id,
            extension_by_id,
        }
    }

    fn resolve(&self, result: &serde_json::Value) -> Option<&'a serde_json::Value> {
        let tc_idx = result
            .pointer("/rule/toolComponent/index")
            .and_then(|v| v.as_i64());
        let rule_idx = result
            .pointer("/rule/index")
            .and_then(|v| v.as_u64())
            .or_else(|| result.get("ruleIndex").and_then(|v| v.as_u64()));

        if let Some(idx) = rule_idx {
            let idx = idx as usize;
            if let Some(tc) = tc_idx
                && tc >= 0
            {
                if let Some(found) = self
                    .extensions
                    .get(tc as usize)
                    .and_then(|e| e.get("rules"))
                    .and_then(|r| r.as_array())
                    .and_then(|arr| arr.get(idx))
                {
                    return Some(found);
                }
            } else if let Some(found) = self.driver_rules.get(idx) {
                return Some(found);
            }
        }

        let rule_id = result
            .get("ruleId")
            .and_then(|v| v.as_str())
            .or_else(|| result.pointer("/rule/id").and_then(|v| v.as_str()))?;

        self.driver_by_id
            .get(rule_id)
            .copied()
            .or_else(|| self.extension_by_id.get(rule_id).copied())
    }
}

pub(super) fn map_sarif_severity(
    result: &serde_json::Value,
    rule: Option<&serde_json::Value>,
    kind: &str,
) -> &'static str {
    let raw_level = result
        .get("level")
        .and_then(|v| v.as_str())
        .or_else(|| {
            rule.and_then(|r| r.pointer("/defaultConfiguration/level"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or(if kind == "fail" { "warning" } else { "note" });

    match raw_level.trim().to_ascii_lowercase().as_str() {
        "error" => "error",
        "note" | "none" | "info" => "notice",
        _ => "warning",
    }
}

pub(super) fn extract_sarif_message(
    result: &serde_json::Value,
    rule: Option<&serde_json::Value>,
    global_msgs: Option<&serde_json::Value>,
    rule_id: Option<&str>,
) -> String {
    if let Some(msg) = result.get("message") {
        if let Some(text) = msg
            .get("text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return text.to_string();
        }
        if let Some(md) = msg
            .get("markdown")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return md.to_string();
        }
        if let Some(msg_id) = msg.get("id").and_then(|v| v.as_str()) {
            let tmpl = rule
                .and_then(|r| r.get("messageStrings"))
                .and_then(|ms| ms.get(msg_id))
                .or_else(|| global_msgs.and_then(|gm| gm.get(msg_id)))
                .and_then(|entry| {
                    entry
                        .get("text")
                        .and_then(|v| v.as_str())
                        .or_else(|| entry.get("markdown").and_then(|v| v.as_str()))
                });
            if let Some(template) = tmpl {
                let rendered = match msg.get("arguments").and_then(|v| v.as_array()) {
                    Some(args) => render_sarif_message(template, args),
                    None => template.to_string(),
                };
                let trimmed = rendered.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }

    rule.and_then(|r| r.pointer("/shortDescription/text"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            rule.and_then(|r| r.pointer("/fullDescription/text"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| rule.and_then(|r| r.get("name")).and_then(|v| v.as_str()))
        .or(rule_id)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SARIF finding")
        .to_string()
}

pub(super) fn push_capped_fragment(out: &mut String, s: &str, max_bytes: usize) -> bool {
    if out.len() >= max_bytes {
        return true;
    }
    let remaining = max_bytes - out.len();
    if s.len() <= remaining {
        out.push_str(s);
        false
    } else {
        let end = s.floor_char_boundary(remaining);
        out.push_str(s.get(..end).unwrap_or(""));
        true
    }
}

pub(super) fn render_sarif_message(template: &str, args: &[serde_json::Value]) -> String {
    let mut out = String::with_capacity(template.len().min(MAX_SARIF_RENDERED_MESSAGE_BYTES));
    let mut rest = template;
    let mut truncated = false;
    while let Some((before, after_open)) = rest.split_once('{') {
        if push_capped_fragment(&mut out, before, MAX_SARIF_RENDERED_MESSAGE_BYTES) {
            truncated = true;
            break;
        }
        if let Some((inside, after_close)) = after_open.split_once('}')
            && !inside.is_empty()
            && inside.bytes().all(|b| b.is_ascii_digit())
            && let Ok(idx) = inside.parse::<usize>()
            && let Some(arg_s) = args.get(idx).and_then(|v| v.as_str())
        {
            if push_capped_fragment(&mut out, arg_s, MAX_SARIF_RENDERED_MESSAGE_BYTES) {
                truncated = true;
                break;
            }
            rest = after_close;
        } else {
            if push_capped_fragment(&mut out, "{", MAX_SARIF_RENDERED_MESSAGE_BYTES) {
                truncated = true;
                break;
            }
            rest = after_open;
        }
    }
    if !truncated && push_capped_fragment(&mut out, rest, MAX_SARIF_RENDERED_MESSAGE_BYTES) {
        truncated = true;
    }
    if truncated {
        cap_utf8_bytes(&format!("{out}..."), MAX_SARIF_RENDERED_MESSAGE_BYTES)
    } else {
        out
    }
}

pub(super) struct SarifLocation {
    file: Option<String>,
    line: Option<usize>,
    column: Option<usize>,
    end_line: Option<usize>,
    symbol_signature: Option<String>,
    snippet: Option<String>,
}

pub(super) fn extract_sarif_location(
    result: &serde_json::Value,
    uri_bases: &HashMap<String, SarifUriBase>,
    workspace_root: Option<&Path>,
) -> SarifLocation {
    let locations = result.get("locations").and_then(|v| v.as_array());
    let primary = locations.and_then(|arr| {
        arr.iter()
            .find(|l| l.get("physicalLocation").is_some())
            .or_else(|| arr.first())
    });

    let symbol_signature = primary
        .and_then(|l| l.get("logicalLocations"))
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|ll| {
            ll.get("fullyQualifiedName")
                .and_then(|v| v.as_str())
                .or_else(|| ll.get("decoratedName").and_then(|v| v.as_str()))
                .or_else(|| ll.get("name").and_then(|v| v.as_str()))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let Some(phys) = primary.and_then(|l| l.get("physicalLocation")) else {
        return SarifLocation {
            file: None,
            line: None,
            column: None,
            end_line: None,
            symbol_signature,
            snippet: None,
        };
    };

    let artifact = phys.get("artifactLocation");
    let raw_uri = artifact.and_then(|a| a.get("uri")).and_then(|v| v.as_str());
    let uri_base_id = artifact
        .and_then(|a| a.get("uriBaseId"))
        .and_then(|v| v.as_str());
    let file = raw_uri.and_then(|u| normalize_sarif_uri(u, uri_base_id, uri_bases, workspace_root));

    let region = phys.get("region");
    let line = region
        .and_then(|r| r.get("startLine"))
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| n as usize);
    let column = region
        .and_then(|r| r.get("startColumn"))
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| n as usize);
    let end_line = region
        .and_then(|r| r.get("endLine"))
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| {
            let e = n as usize;
            line.map_or(e, |s| e.max(s))
        })
        .or(line);

    let snippet = region
        .and_then(|r| r.pointer("/snippet/text"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            phys.pointer("/contextRegion/snippet/text")
                .and_then(|v| v.as_str())
        })
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .filter(|s| !s.trim().is_empty());

    SarifLocation {
        file,
        line,
        column,
        end_line,
        symbol_signature,
        snippet,
    }
}

pub(super) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn percent_decode_path(input: &str) -> Option<String> {
    let mut rest = input.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some((&cur, tail)) = rest.split_first() {
        if cur == b'%'
            && let [b1, b2, after @ ..] = tail
            && let (Some(hi), Some(lo)) = (hex_val(*b1), hex_val(*b2))
        {
            let b = hi * 16 + lo;
            if b == 0 {
                return None;
            }
            out.push(b);
            rest = after;
            continue;
        }
        if cur == 0 {
            return None;
        }
        out.push(cur);
        rest = tail;
    }
    String::from_utf8(out).ok()
}

pub(super) fn strip_file_scheme(raw: &str) -> (&str, bool) {
    if let Some(prefix) = raw.get(..7)
        && prefix.eq_ignore_ascii_case("file://")
    {
        let rest = raw.get(7..).unwrap_or_default();
        if let Some(host) = rest.get(..9)
            && host.eq_ignore_ascii_case("localhost")
        {
            let after_host = rest.get(9..).unwrap_or_default();
            if after_host.is_empty() || after_host.starts_with('/') {
                return (after_host, true);
            }
        }
        (rest, true)
    } else {
        (raw, false)
    }
}

use sumex_diff::has_windows_drive_prefix;

pub(super) struct ResolvedUriBase<'a> {
    root_id: &'a str,
    abs_base: Option<String>,
    rel_prefix: Vec<String>,
}

fn strip_workspace_prefix(path_str: &str, workspace_root: Option<&Path>) -> Option<String> {
    let root = workspace_root?;
    let p = Path::new(path_str);
    if let Ok(rel) = p.strip_prefix(root) {
        return Some(rel.to_string_lossy().into_owned());
    }
    if let Ok(canon_root) = std::fs::canonicalize(root)
        && let Ok(rel) = p.strip_prefix(&canon_root)
    {
        return Some(rel.to_string_lossy().into_owned());
    }
    None
}

pub(super) fn resolve_sarif_base_chain<'a>(
    start_id: &'a str,
    uri_bases: &'a HashMap<String, SarifUriBase>,
) -> Option<ResolvedUriBase<'a>> {
    let mut visited = HashSet::new();
    let mut rev_prefixes: Vec<String> = Vec::new();
    let mut cur_id = start_id;
    for _ in 0..16 {
        if !visited.insert(cur_id) {
            return None;
        }
        let Some(entry) = uri_bases.get(cur_id) else {
            return Some(ResolvedUriBase {
                root_id: cur_id,
                abs_base: None,
                rel_prefix: rev_prefixes.into_iter().rev().collect(),
            });
        };
        if let Some(raw_uri) = entry
            .uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if raw_uri.contains('\0') {
                return None;
            }
            let (after_scheme, had_file_scheme) = strip_file_scheme(raw_uri);
            if raw_uri.contains("://") && !had_file_scheme {
                return None;
            }
            let decoded = percent_decode_path(after_scheme)?;
            if decoded.starts_with('\\')
                || has_windows_drive_prefix(&decoded)
                || decoded.split(['/', '\\']).any(|seg| seg == "..")
            {
                return None;
            }
            if decoded.starts_with('/') || had_file_scheme {
                if !decoded.starts_with('/') {
                    return None;
                }
                return Some(ResolvedUriBase {
                    root_id: cur_id,
                    abs_base: Some(decoded),
                    rel_prefix: rev_prefixes.into_iter().rev().collect(),
                });
            }
            rev_prefixes.push(decoded);
        }
        if let Some(parent_id) = entry
            .uri_base_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cur_id = parent_id;
        } else {
            return Some(ResolvedUriBase {
                root_id: cur_id,
                abs_base: None,
                rel_prefix: rev_prefixes.into_iter().rev().collect(),
            });
        }
    }
    None
}

pub(super) fn normalize_sarif_uri(
    raw: &str,
    uri_base_id: Option<&str>,
    uri_bases: &HashMap<String, SarifUriBase>,
    workspace_root: Option<&Path>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") && !strip_file_scheme(trimmed).1 {
        return None;
    }

    let (after_scheme, had_file_scheme) = strip_file_scheme(trimmed);
    let mut decoded = percent_decode_path(after_scheme)?;
    if decoded.is_empty() {
        return None;
    }

    if let Some(rel) = strip_workspace_prefix(&decoded, workspace_root) {
        decoded = rel;
    }

    if decoded.starts_with('/') {
        if let Some(bid) = uri_base_id
            && uri_bases.contains_key(bid)
            && let Some(resolved) = resolve_sarif_base_chain(bid, uri_bases)
            && let Some(abs) = resolved.abs_base
        {
            let mut base_clean = abs.trim_end_matches('/').to_string();
            for p in &resolved.rel_prefix {
                let seg = p.trim_matches(['/', '\\']);
                if !seg.is_empty() {
                    base_clean.push('/');
                    base_clean.push_str(seg);
                }
            }
            if !base_clean.is_empty()
                && let Some(rest) = decoded.strip_prefix(&base_clean)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                decoded = rest.trim_start_matches('/').to_string();
            }
        }
    } else if !had_file_scheme
        && let Some(bid) = uri_base_id
        && uri_bases.contains_key(bid)
    {
        let resolved = resolve_sarif_base_chain(bid, uri_bases)?;
        let mut combined = String::new();
        if let Some(abs) = resolved.abs_base {
            if let Some(ws_rel) = strip_workspace_prefix(&abs, workspace_root) {
                let trimmed_rel = ws_rel.trim_matches('/');
                if !trimmed_rel.is_empty() {
                    combined.push_str(trimmed_rel);
                    combined.push('/');
                }
            } else if workspace_root.is_some()
                && resolved.root_id != "%SRCROOT%"
                && resolved.root_id != "SRCROOT"
            {
                return None;
            }
        }
        for p in resolved.rel_prefix {
            let trimmed_p = p.trim_matches(['/', '\\']);
            if !trimmed_p.is_empty() {
                combined.push_str(trimmed_p);
                combined.push('/');
            }
        }
        combined.push_str(&decoded);
        decoded = combined;
    }

    let candidate = if decoded.starts_with('/') {
        return None;
    } else {
        decoded.as_str()
    };

    if candidate.starts_with('\\') || has_windows_drive_prefix(candidate) {
        return None;
    }

    let mut segments = Vec::new();
    for seg in candidate.split(['/', '\\']) {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

pub(super) fn normalize_cwe_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find("cwe-") {
        let digits: String = trimmed
            .get(idx + 4..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return Some(format!("CWE-{digits}"));
        }
    }
    if lower.starts_with("cwe:") {
        let digits: String = trimmed
            .get(4..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return Some(format!("CWE-{digits}"));
        }
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("CWE-{trimmed}"));
    }
    None
}

pub(super) fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

pub(super) struct SarifSecurityMetadata {
    cwes: Vec<String>,
    ssvc: Option<String>,
    reachability: Option<String>,
    epss: Option<String>,
    kev: bool,
    security_severity: Option<String>,
    has_security_tag: bool,
}

impl SarifSecurityMetadata {
    fn new() -> Self {
        Self {
            cwes: Vec::new(),
            ssvc: None,
            reachability: None,
            epss: None,
            kev: false,
            security_severity: None,
            has_security_tag: false,
        }
    }

    fn is_security(&self) -> bool {
        !self.cwes.is_empty()
            || self.ssvc.is_some()
            || self.reachability.is_some()
            || self.epss.is_some()
            || self.kev
            || self.security_severity.is_some()
            || self.has_security_tag
    }

    fn inspect_properties(&mut self, props: &serde_json::Value) {
        if let Some(cwe_val) = props.get("cwe").or_else(|| props.get("cwes")) {
            match cwe_val {
                serde_json::Value::String(s) => {
                    if let Some(c) = normalize_cwe_token(s) {
                        push_unique(&mut self.cwes, c);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str()
                            && let Some(c) = normalize_cwe_token(s)
                        {
                            push_unique(&mut self.cwes, c);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(tags) = props.get("tags").and_then(|v| v.as_array()) {
            for t in tags.iter().filter_map(|v| v.as_str()) {
                let lt = t.trim().to_ascii_lowercase();
                if lt.contains("security") {
                    self.has_security_tag = true;
                }
                if lt == "kev" || lt == "cisa-kev" || lt.ends_with("/kev") {
                    self.kev = true;
                }
                if let Some(c) = normalize_cwe_token(t) {
                    push_unique(&mut self.cwes, c);
                }
                if self.reachability.is_none()
                    && let Some(val) = lt.strip_prefix("reachability:")
                    && !val.is_empty()
                {
                    self.reachability = Some(val.to_string());
                }
                if self.ssvc.is_none()
                    && let Some(val) = lt.strip_prefix("ssvc:").map(str::trim)
                    && !val.is_empty()
                {
                    self.ssvc = Some(val.to_ascii_uppercase());
                }
            }
        }
        if self.ssvc.is_none()
            && let Some(s_val) = props
                .get("ssvc")
                .or_else(|| props.get("ssvc_decision"))
                .or_else(|| props.get("ssvcDecision"))
        {
            self.ssvc = match s_val {
                serde_json::Value::String(s) if !s.trim().is_empty() => {
                    Some(s.trim().to_ascii_uppercase())
                }
                serde_json::Value::Object(obj) => obj
                    .get("decision")
                    .or_else(|| obj.get("action"))
                    .or_else(|| obj.get("priority"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_uppercase()),
                _ => None,
            };
        }
        if self.reachability.is_none()
            && let Some(r_val) = props
                .get("reachability")
                .or_else(|| props.get("reachability_status"))
                .or_else(|| props.get("reachable"))
                .or_else(|| props.get("is_reachable"))
        {
            self.reachability = match r_val {
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                serde_json::Value::Bool(b) => {
                    Some(if *b { "reachable" } else { "unreachable" }.into())
                }
                serde_json::Value::Object(obj) => obj
                    .get("status")
                    .or_else(|| obj.get("state"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                _ => None,
            };
        }
        if self.epss.is_none()
            && let Some(e_val) = props
                .get("epss")
                .or_else(|| props.get("epss_score"))
                .or_else(|| props.get("epssScore"))
        {
            self.epss = match e_val {
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                serde_json::Value::Object(obj) => obj.get("score").and_then(|score| {
                    if let Some(n) = score.as_f64() {
                        Some(format!("{n}"))
                    } else {
                        score
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                    }
                }),
                _ => None,
            };
        }
        if !self.kev
            && let Some(k_val) = props
                .get("kev")
                .or_else(|| props.get("in_kev"))
                .or_else(|| props.get("inKev"))
                .or_else(|| props.get("cisa_kev"))
                .or_else(|| props.get("known_exploited"))
        {
            self.kev = match k_val {
                serde_json::Value::Bool(b) => *b,
                serde_json::Value::String(s) => {
                    let ls = s.trim().to_ascii_lowercase();
                    !ls.is_empty() && !matches!(ls.as_str(), "false" | "no" | "0" | "none")
                }
                serde_json::Value::Object(obj) => obj
                    .get("listed")
                    .or_else(|| obj.get("known_exploited"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                _ => false,
            };
        }
        if self.security_severity.is_none()
            && let Some(ss) = props
                .get("security-severity")
                .or_else(|| props.get("cvss"))
                .or_else(|| props.get("cvss_score"))
        {
            self.security_severity = match ss {
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
        }
    }

    fn inspect_taxon_ref(&mut self, tref: &serde_json::Value, taxonomies: &[serde_json::Value]) {
        let target = tref.get("target").unwrap_or(tref);
        let tc_name = target
            .pointer("/toolComponent/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some(id) = target.get("id").and_then(|v| v.as_str()) {
            if (tc_name.eq_ignore_ascii_case("CWE") || id.to_ascii_lowercase().contains("cwe"))
                && let Some(c) = normalize_cwe_token(id)
            {
                push_unique(&mut self.cwes, c);
            }
            return;
        }
        if let Some(idx) = target.get("index").and_then(|v| v.as_u64()) {
            let tc_idx = target
                .pointer("/toolComponent/index")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            if let Some(tax) = taxonomies.get(tc_idx) {
                let tax_name = tax.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(tid) = tax
                    .get("taxa")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.get(idx as usize))
                    .and_then(|t| t.get("id"))
                    .and_then(|v| v.as_str())
                    && (tax_name.eq_ignore_ascii_case("CWE")
                        || tid.to_ascii_lowercase().contains("cwe"))
                    && let Some(c) = normalize_cwe_token(tid)
                {
                    push_unique(&mut self.cwes, c);
                }
            }
        }
    }
}

pub(super) fn extract_sarif_hint_and_security(
    result: &serde_json::Value,
    rule: Option<&serde_json::Value>,
    taxonomies: &[serde_json::Value],
) -> (Option<String>, bool) {
    let mut meta = SarifSecurityMetadata::new();

    if let Some(rp) = rule.and_then(|r| r.get("properties")) {
        meta.inspect_properties(rp);
    }
    if let Some(p) = result.get("properties") {
        meta.inspect_properties(p);
    }
    if let Some(taxa) = result.get("taxa").and_then(|v| v.as_array()) {
        for tref in taxa {
            meta.inspect_taxon_ref(tref, taxonomies);
        }
    }
    if let Some(rels) = rule
        .and_then(|r| r.get("relationships"))
        .and_then(|v| v.as_array())
    {
        for rel in rels {
            meta.inspect_taxon_ref(rel, taxonomies);
        }
    }

    let is_security = meta.is_security();

    let remediation = rule
        .and_then(|r| r.pointer("/help/text"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            rule.and_then(|r| r.pointer("/help/markdown"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            result
                .pointer("/fixes/0/description/text")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let help_uri = rule
        .and_then(|r| r.get("helpUri"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut meta_parts = Vec::new();
    if !meta.cwes.is_empty() {
        meta_parts.push(meta.cwes.join(", "));
    }
    if let Some(s) = meta.ssvc {
        meta_parts.push(format!("SSVC: {s}"));
    }
    if let Some(r) = meta.reachability {
        meta_parts.push(format!("reachability: {r}"));
    }
    if let Some(e) = meta.epss {
        meta_parts.push(format!("EPSS: {e}"));
    }
    if meta.kev {
        meta_parts.push("KEV: known exploited".to_string());
    }
    if let Some(ss) = meta.security_severity {
        meta_parts.push(format!("security-severity: {ss}"));
    }

    let hint = match (remediation, meta_parts.is_empty(), help_uri) {
        (Some(rem), false, _) => Some(format!("{rem} [{}]", meta_parts.join(" | "))),
        (Some(rem), true, _) => Some(rem.to_string()),
        (None, false, Some(uri)) => Some(format!("{} | Docs: {uri}", meta_parts.join(" | "))),
        (None, false, None) => Some(meta_parts.join(" | ")),
        (None, true, Some(uri)) => Some(format!("Docs: {uri}")),
        (None, true, None) => None,
    };

    (hint, is_security)
}

pub(super) fn extract_sarif_code_flow(
    result: &serde_json::Value,
    uri_bases: &HashMap<String, SarifUriBase>,
    workspace_root: Option<&Path>,
) -> Vec<String> {
    let mut trace = Vec::new();
    let Some(tfl) = result
        .pointer("/codeFlows/0/threadFlows/0/locations")
        .and_then(|v| v.as_array())
    else {
        return trace;
    };
    for step in tfl.iter().take(5) {
        let loc = step.get("location").unwrap_or(step);
        let phys = loc.get("physicalLocation");
        let file = phys
            .and_then(|p| p.pointer("/artifactLocation/uri"))
            .and_then(|v| v.as_str())
            .and_then(|u| {
                let bid = phys
                    .and_then(|p| p.pointer("/artifactLocation/uriBaseId"))
                    .and_then(|v| v.as_str());
                normalize_sarif_uri(u, bid, uri_bases, workspace_root)
            });
        let line = phys
            .and_then(|p| p.pointer("/region/startLine"))
            .and_then(|v| v.as_u64())
            .filter(|&n| n > 0);
        let msg = loc
            .pointer("/message/text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (file, line, msg) {
            (Some(f), Some(l), Some(m)) => trace.push(format!("{f}:{l} ({m})")),
            (Some(f), Some(l), None) => trace.push(format!("{f}:{l}")),
            (Some(f), None, Some(m)) => trace.push(format!("{f} ({m})")),
            (_, _, Some(m)) => trace.push(m.to_string()),
            _ => {}
        }
    }
    trace
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn issue_319_sarif_payload_and_obj_detection() {
        assert!(!is_sarif_payload(
            br#"{"version":"2.1.0","runs":"bad"}"#,
            b""
        ));
        assert!(!is_sarif_2_1_0_obj(&json!(["not-an-object"])));
        assert!(!is_sarif_2_1_0_obj(&json!({"version":"2.1.0","runs":{}})));
        assert!(!is_sarif_2_1_0_obj(&json!({"version":"2.0.0","runs":[]})));
        assert!(is_sarif_2_1_0_obj(&json!({"version":"2.1.0","runs":[]})));
    }

    #[test]
    fn issue_319_extract_sarif_value_candidate_limit_and_indented_offset() {
        let mut exact_32 = "{}\n".repeat(31);
        exact_32.push_str(r#"{"version":"2.1.0","runs":[]}"#);
        assert!(extract_sarif_value(&exact_32).is_some());

        let mut over_32 = "{}\n".repeat(32);
        over_32.push_str(r#"{"version":"2.1.0","runs":[]}"#);
        assert!(extract_sarif_value(&over_32).is_none());

        let indented = "prefix\n  {\"version\":\"2.1.0\",\"runs\":[]}\n";
        assert!(extract_sarif_value(indented).is_some());
    }

    #[test]
    fn issue_319_extract_sarif_message_and_push_capped_fragment() {
        let blank_md = json!({"message": {"markdown": "   "}});
        assert_eq!(
            extract_sarif_message(&blank_md, None, None, Some("R1")),
            "R1"
        );

        let valid_md = json!({"message": {"markdown": " *md* "}});
        assert_eq!(
            extract_sarif_message(&valid_md, None, None, Some("R1")),
            "*md*"
        );

        let blank_desc_rule = json!({"shortDescription": {"text": "   "}});
        assert_eq!(
            extract_sarif_message(&json!({}), Some(&blank_desc_rule), None, None),
            "SARIF finding"
        );
        let valid_desc_rule = json!({"shortDescription": {"text": " desc "}});
        assert_eq!(
            extract_sarif_message(&json!({}), Some(&valid_desc_rule), None, None),
            "desc"
        );

        let mut out = "abcd".to_string();
        assert!(push_capped_fragment(&mut out, "0123456789", 8));
        assert_eq!(out, "abcd0123");
    }

    #[test]
    fn issue_319_extract_sarif_location_zero_region_and_hex_val() {
        let bases = HashMap::new();
        let res = json!({
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/main.rs"},
                    "region": {"startLine": 0, "startColumn": 0, "endLine": 0}
                }
            }]
        });
        let loc = extract_sarif_location(&res, &bases, None);
        assert_eq!(loc.file.as_deref(), Some("src/main.rs"));
        assert_eq!(loc.line, None);
        assert_eq!(loc.column, None);
        assert_eq!(loc.end_line, None);

        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'9'), Some(9));
        assert_eq!(hex_val(b'a'), Some(10));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'A'), Some(10));
        assert_eq!(hex_val(b'C'), Some(12));
        assert_eq!(hex_val(b'F'), Some(15));
        assert_eq!(hex_val(b'G'), None);
    }

    #[test]
    fn issue_319_normalize_sarif_uri_cwe_token_and_push_unique() {
        let bases = HashMap::new();
        assert_eq!(
            normalize_sarif_uri("\\etc\\passwd", None, &bases, None),
            None
        );
        assert_eq!(
            normalize_sarif_uri("C:/foo/bar.rs", None, &bases, None),
            None
        );
        assert_eq!(normalize_sarif_uri("src/a\0b.rs", None, &bases, None), None);
        assert_eq!(
            normalize_sarif_uri("src/a%00b.rs", None, &bases, None),
            None
        );

        assert_eq!(normalize_cwe_token("CWE:79"), Some("CWE-79".into()));
        assert_eq!(normalize_cwe_token("CWE:abc"), None);

        let mut vec = Vec::new();
        push_unique(&mut vec, String::new());
        assert!(vec.is_empty());
        push_unique(&mut vec, "CWE-79".into());
        push_unique(&mut vec, "CWE-79".into());
        assert_eq!(vec, vec!["CWE-79".to_string()]);
    }

    #[test]
    fn issue_319_sarif_security_metadata_is_security_all_fields() {
        assert!(!SarifSecurityMetadata::new().is_security());

        let mut m = SarifSecurityMetadata::new();
        m.cwes.push("CWE-79".into());
        assert!(m.is_security());

        let mut m = SarifSecurityMetadata::new();
        m.ssvc = Some("ACT".into());
        assert!(m.is_security());

        let mut m = SarifSecurityMetadata::new();
        m.reachability = Some("reachable".into());
        assert!(m.is_security());

        let mut m = SarifSecurityMetadata::new();
        m.epss = Some("0.5".into());
        assert!(m.is_security());

        let mut m = SarifSecurityMetadata::new();
        m.kev = true;
        assert!(m.is_security());

        let mut m = SarifSecurityMetadata::new();
        m.security_severity = Some("9.0".into());
        assert!(m.is_security());

        let mut m = SarifSecurityMetadata::new();
        m.has_security_tag = true;
        assert!(m.is_security());
    }

    #[test]
    fn issue_319_sarif_security_metadata_inspect_properties() {
        let mut m = SarifSecurityMetadata::new();
        m.inspect_properties(&json!({"cwe": "CWE-79"}));
        assert_eq!(m.cwes, vec!["CWE-79".to_string()]);

        let mut m = SarifSecurityMetadata::new();
        m.inspect_properties(&json!({"cwes": ["CWE-89", "CWE-22"]}));
        assert_eq!(m.cwes, vec!["CWE-89".to_string(), "CWE-22".to_string()]);

        for tag in ["kev", "cisa-kev", "external/kev"] {
            let mut m = SarifSecurityMetadata::new();
            m.inspect_properties(&json!({"tags": [tag]}));
            assert!(m.kev, "expected tag {tag} to set kev=true");
        }
        let mut m_style = SarifSecurityMetadata::new();
        m_style.inspect_properties(&json!({"tags": ["style", "reachability:"]}));
        assert!(!m_style.kev);
        assert_eq!(m_style.reachability, None);

        let mut m_tag_reach = SarifSecurityMetadata::new();
        m_tag_reach.inspect_properties(&json!({"tags": ["reachability:reachable"]}));
        assert_eq!(m_tag_reach.reachability.as_deref(), Some("reachable"));

        let mut m_reach = SarifSecurityMetadata::new();
        m_reach.inspect_properties(&json!({"reachability": "   "}));
        assert_eq!(m_reach.reachability, None);
        m_reach.inspect_properties(&json!({"reachability": " reachable "}));
        assert_eq!(m_reach.reachability.as_deref(), Some("reachable"));

        let mut m_reach_obj = SarifSecurityMetadata::new();
        m_reach_obj.inspect_properties(&json!({"reachability": {"status": "   "}}));
        assert_eq!(m_reach_obj.reachability, None);
        m_reach_obj.inspect_properties(&json!({"reachability": {"status": "reachable"}}));
        assert_eq!(m_reach_obj.reachability.as_deref(), Some("reachable"));

        let mut m_reach_state = SarifSecurityMetadata::new();
        m_reach_state.inspect_properties(&json!({"reachability": {"state": "unknown"}}));
        assert_eq!(m_reach_state.reachability.as_deref(), Some("unknown"));

        let mut m_epss = SarifSecurityMetadata::new();
        m_epss.inspect_properties(&json!({"epss": "   "}));
        assert_eq!(m_epss.epss, None);
        m_epss.inspect_properties(&json!({"epss": "0.91"}));
        assert_eq!(m_epss.epss.as_deref(), Some("0.91"));

        let mut m_epss_obj = SarifSecurityMetadata::new();
        m_epss_obj.inspect_properties(&json!({"epss": {"score": "   "}}));
        assert_eq!(m_epss_obj.epss, None);
        m_epss_obj.inspect_properties(&json!({"epss": {"score": "0.55"}}));
        assert_eq!(m_epss_obj.epss.as_deref(), Some("0.55"));

        for falsy in ["", "   ", "false", "no", "0", "none"] {
            let mut m = SarifSecurityMetadata::new();
            m.inspect_properties(&json!({"kev": falsy}));
            assert!(!m.kev, "expected kev={falsy:?} to be false");
        }
        for truthy in ["true", "yes"] {
            let mut m = SarifSecurityMetadata::new();
            m.inspect_properties(&json!({"kev": truthy}));
            assert!(m.kev, "expected kev={truthy:?} to be true");
        }
        let mut m_kev_obj = SarifSecurityMetadata::new();
        m_kev_obj.inspect_properties(&json!({"kev": {"listed": false}}));
        assert!(!m_kev_obj.kev);
        m_kev_obj.inspect_properties(&json!({"kev": {"listed": true}}));
        assert!(m_kev_obj.kev);
        let mut m_kev_obj2 = SarifSecurityMetadata::new();
        m_kev_obj2.inspect_properties(&json!({"kev": {"known_exploited": true}}));
        assert!(m_kev_obj2.kev);

        let mut m_ss = SarifSecurityMetadata::new();
        m_ss.inspect_properties(&json!({"security-severity": "   "}));
        assert_eq!(m_ss.security_severity, None);
        m_ss.inspect_properties(&json!({"security-severity": "8.8"}));
        assert_eq!(m_ss.security_severity.as_deref(), Some("8.8"));
        let mut m_ss_num = SarifSecurityMetadata::new();
        m_ss_num.inspect_properties(&json!({"security-severity": 7.5}));
        assert_eq!(m_ss_num.security_severity.as_deref(), Some("7.5"));
    }

    #[test]
    fn issue_319_taxon_ref_hint_fix_and_code_flow_variants() {
        let mut m_direct = SarifSecurityMetadata::new();
        m_direct.inspect_taxon_ref(&json!({"id": "79", "toolComponent": {"name": "CWE"}}), &[]);
        m_direct.inspect_taxon_ref(
            &json!({"id": "CWE-89", "toolComponent": {"name": "Other"}}),
            &[],
        );
        assert_eq!(
            m_direct.cwes,
            vec!["CWE-79".to_string(), "CWE-89".to_string()]
        );

        let taxonomies = vec![
            json!({"name": "CWE", "taxa": [{"id": "22"}]}),
            json!({"name": "Custom", "taxa": [{"id": "CWE-502"}]}),
        ];
        let mut m_idx = SarifSecurityMetadata::new();
        m_idx.inspect_taxon_ref(
            &json!({"index": 0, "toolComponent": {"index": 0}}),
            &taxonomies,
        );
        m_idx.inspect_taxon_ref(
            &json!({"index": 0, "toolComponent": {"index": 1}}),
            &taxonomies,
        );
        assert_eq!(
            m_idx.cwes,
            vec!["CWE-22".to_string(), "CWE-502".to_string()]
        );

        assert_eq!(
            extract_sarif_hint_and_security(
                &json!({"fixes": [{"description": {"text": "   "}}]}),
                None,
                &[],
            )
            .0,
            None
        );
        assert_eq!(
            extract_sarif_hint_and_security(
                &json!({"fixes": [{"description": {"text": "Use params"}}]}),
                None,
                &[],
            )
            .0
            .as_deref(),
            Some("Use params")
        );

        let bases = HashMap::new();
        let cf_res = json!({
            "codeFlows": [{
                "threadFlows": [{
                    "locations": [
                        {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/z.rs"}, "region": {"startLine": 0}}, "message": {"text": "zero"}}},
                        {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/a.rs"}, "region": {"startLine": 10}}}},
                        {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/b.rs"}}, "message": {"text": "taint"}}},
                        {"location": {"message": {"text": "sink"}}}
                    ]
                }]
            }]
        });
        assert_eq!(
            extract_sarif_code_flow(&cf_res, &bases, None),
            vec![
                "src/z.rs (zero)".to_string(),
                "src/a.rs:10".to_string(),
                "src/b.rs (taint)".to_string(),
                "sink".to_string(),
            ]
        );
    }
}
