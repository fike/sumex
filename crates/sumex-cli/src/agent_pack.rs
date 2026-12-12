use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::path::Path;

pub const DEFAULT_MCP_URL: &str = "http://127.0.0.1:8080/mcp";

const EMBEDDED_SKILLS: &[(&str, &str)] = &[
    (
        "sumex-migrate-gha",
        include_str!("../../../integrations/agent-pack/skills/sumex-migrate-gha/SKILL.md"),
    ),
    (
        "sumex-ops-and-runners",
        include_str!("../../../integrations/agent-pack/skills/sumex-ops-and-runners/SKILL.md"),
    ),
    (
        "sumex-pipeline-author",
        include_str!("../../../integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md"),
    ),
    (
        "sumex-precommit-verify",
        include_str!("../../../integrations/agent-pack/skills/sumex-precommit-verify/SKILL.md"),
    ),
    (
        "sumex-triage-diagnostics",
        include_str!("../../../integrations/agent-pack/skills/sumex-triage-diagnostics/SKILL.md"),
    ),
];

const EMBEDDED_ARCHITECT_SUBAGENT: &str =
    include_str!("../../../integrations/agent-pack/subagents/sumex-ci-architect.md");

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AgentPackReport {
    pub written: usize,
    pub skipped: usize,
}

impl AgentPackReport {
    fn record(&mut self, wrote: bool) {
        if wrote {
            self.written += 1;
        } else {
            self.skipped += 1;
        }
    }
}

struct ParsedSubagent<'a> {
    name: &'a str,
    description: &'a str,
    claude_tools: &'a str,
    copilot_tools: &'a str,
    body: &'a str,
}

fn parse_subagent(raw: &str) -> Result<ParsedSubagent<'_>> {
    let rest = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))
        .context("subagent spec missing opening YAML frontmatter")?;
    let (fm, body) = rest
        .split_once("\n---\n")
        .or_else(|| rest.split_once("\r\n---\r\n"))
        .context("subagent spec missing closing YAML frontmatter")?;

    let mut name = "";
    let mut description = "";
    let mut claude_tools = "";
    let mut copilot_tools = "";

    for line in fm.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match k.trim() {
                "name" => name = val,
                "description" => description = val,
                "claude_tools" => claude_tools = val,
                "copilot_tools" => copilot_tools = val,
                _ => {}
            }
        }
    }

    if name.is_empty() || description.is_empty() {
        anyhow::bail!("subagent frontmatter missing name or description");
    }

    Ok(ParsedSubagent {
        name,
        description,
        claude_tools,
        copilot_tools,
        body: body.trim_start_matches(['\r', '\n']),
    })
}

fn write_text_file(path: &Path, contents: &str, force: bool) -> Result<bool> {
    if path.exists() && !force {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating directory {}", parent.display()))?;
    }
    std::fs::write(path, contents).with_context(|| format!("failed writing {}", path.display()))?;
    Ok(true)
}

fn ensure_skills_manifest(path: &Path) -> Result<bool> {
    if !path.exists() {
        let doc = json!({
            "entries": [
                { "path": ".agents/skills" }
            ]
        });
        let text = format!("{}\n", serde_json::to_string_pretty(&doc)?);
        return write_text_file(path, &text, true);
    }

    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading {}", path.display()))?;
    let mut doc: Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let obj = doc
        .as_object_mut()
        .with_context(|| format!("expected JSON object in {}", path.display()))?;
    let entries = obj
        .entry("entries")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .with_context(|| format!("expected 'entries' array in {}", path.display()))?;

    let already_present = entries.iter().any(|item| {
        item.get("path")
            .and_then(Value::as_str)
            .is_some_and(|p| p == ".agents/skills")
    });
    if already_present {
        return Ok(false);
    }

    entries.push(json!({ "path": ".agents/skills" }));
    let text = format!("{}\n", serde_json::to_string_pretty(&doc)?);
    std::fs::write(path, text).with_context(|| format!("failed writing {}", path.display()))?;
    Ok(true)
}

fn ensure_mcp_entry(path: &Path, top_key: &str, entry_val: Value, force: bool) -> Result<bool> {
    if !path.exists() {
        let mut servers = Map::new();
        servers.insert("sumex".to_string(), entry_val);
        let mut root = Map::new();
        root.insert(top_key.to_string(), Value::Object(servers));
        let text = format!("{}\n", serde_json::to_string_pretty(&Value::Object(root))?);
        return write_text_file(path, &text, true);
    }

    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading {}", path.display()))?;
    let mut doc: Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let obj = doc
        .as_object_mut()
        .with_context(|| format!("expected JSON object in {}", path.display()))?;
    let servers = obj
        .entry(top_key)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .with_context(|| format!("expected '{top_key}' object in {}", path.display()))?;

    if servers.get("sumex") == Some(&entry_val) || (servers.contains_key("sumex") && !force) {
        return Ok(false);
    }

    servers.insert("sumex".to_string(), entry_val);
    let text = format!("{}\n", serde_json::to_string_pretty(&doc)?);
    std::fs::write(path, text).with_context(|| format!("failed writing {}", path.display()))?;
    Ok(true)
}

pub fn install_agent_pack(base_dir: &Path, mcp_url: &str, force: bool) -> Result<AgentPackReport> {
    let mut report = AgentPackReport::default();

    for (name, content) in EMBEDDED_SKILLS {
        for root_dir in [".agents/skills", ".claude/skills"] {
            let target = base_dir.join(root_dir).join(name).join("SKILL.md");
            report.record(write_text_file(&target, content, force)?);
        }
    }

    report.record(ensure_skills_manifest(
        &base_dir.join(".agents/skills.json"),
    )?);

    let sub = parse_subagent(EMBEDDED_ARCHITECT_SUBAGENT)?;
    report.record(write_text_file(
        &base_dir.join(format!(".agents/subagents/{}.md", sub.name)),
        EMBEDDED_ARCHITECT_SUBAGENT,
        force,
    )?);

    let claude_agent = format!(
        "---\nname: {}\ndescription: \"{}\"\ntools: {}\n---\n\n{}",
        sub.name, sub.description, sub.claude_tools, sub.body
    );
    report.record(write_text_file(
        &base_dir.join(format!(".claude/agents/{}.md", sub.name)),
        &claude_agent,
        force,
    )?);

    let cursor_agent = format!(
        "---\nname: {}\ndescription: \"{}\"\n---\n\n{}",
        sub.name, sub.description, sub.body
    );
    report.record(write_text_file(
        &base_dir.join(format!(".cursor/agents/{}.md", sub.name)),
        &cursor_agent,
        force,
    )?);

    let copilot_agent = format!(
        "---\nname: {}\ndescription: \"{}\"\ntools: {}\n---\n\n{}",
        sub.name, sub.description, sub.copilot_tools, sub.body
    );
    report.record(write_text_file(
        &base_dir.join(format!(".github/agents/{}.agent.md", sub.name)),
        &copilot_agent,
        force,
    )?);

    let std_mcp_entry = json!({ "url": mcp_url });
    for rel in [".agents/mcp_config.json", ".mcp.json", ".cursor/mcp.json"] {
        report.record(ensure_mcp_entry(
            &base_dir.join(rel),
            "mcpServers",
            std_mcp_entry.clone(),
            force,
        )?);
    }

    let vscode_entry = json!({
        "type": "http",
        "url": mcp_url,
    });
    report.record(ensure_mcp_entry(
        &base_dir.join(".vscode/mcp.json"),
        "servers",
        vscode_entry,
        force,
    )?);

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_merges_skips_and_force_updates_agent_pack() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".agents")).unwrap();
        std::fs::write(
            dir.path().join(".agents/skills.json"),
            "{\n  \"entries\": [\n    { \"path\": \"custom/skills\" }\n  ]\n}\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join(".vscode")).unwrap();
        std::fs::write(
            dir.path().join(".vscode/mcp.json"),
            "{\n  \"servers\": {\n    \"other\": { \"type\": \"stdio\", \"command\": \"other\" },\n    \"sumex\": { \"type\": \"http\", \"url\": \"http://custom:9090/mcp\" }\n  }\n}\n",
        )
        .unwrap();

        let first = install_agent_pack(dir.path(), DEFAULT_MCP_URL, false).unwrap();
        assert_eq!(first.written, 18);
        assert_eq!(first.skipped, 1);

        let skills_manifest =
            std::fs::read_to_string(dir.path().join(".agents/skills.json")).unwrap();
        assert!(skills_manifest.contains("custom/skills"));
        assert!(skills_manifest.contains(".agents/skills"));

        let vscode_before_force =
            std::fs::read_to_string(dir.path().join(".vscode/mcp.json")).unwrap();
        assert!(vscode_before_force.contains("http://custom:9090/mcp"));
        assert!(vscode_before_force.contains("\"other\""));

        let second = install_agent_pack(dir.path(), DEFAULT_MCP_URL, false).unwrap();
        assert_eq!(second.written, 0);
        assert_eq!(second.skipped, 19);

        let forced = install_agent_pack(dir.path(), DEFAULT_MCP_URL, true).unwrap();
        assert_eq!(forced.written, 15);
        assert_eq!(forced.skipped, 4); // skills.json + 3 already-identical MCP files

        let vscode_after_force =
            std::fs::read_to_string(dir.path().join(".vscode/mcp.json")).unwrap();
        assert!(vscode_after_force.contains(DEFAULT_MCP_URL));
        assert!(vscode_after_force.contains("\"other\""));
    }
}
