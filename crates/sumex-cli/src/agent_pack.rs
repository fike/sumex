// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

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

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating directory {}", parent.display()))?;
    }
    Ok(())
}

fn ensure_base_dir(base_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let effective = if base_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base_dir
    };
    std::fs::create_dir_all(effective)
        .with_context(|| format!("failed creating base directory {}", effective.display()))?;
    let canon = std::fs::canonicalize(effective)
        .with_context(|| format!("failed canonicalizing {}", effective.display()))?;
    Ok((effective.to_path_buf(), canon))
}

fn resolve_contained_target(base_dir: &Path, canon_base: &Path, rel: &Path) -> Result<PathBuf> {
    let comps: Vec<_> = rel
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    if comps.is_empty() {
        anyhow::bail!("refusing empty relative path under {}", base_dir.display());
    }
    let mut cur = base_dir.to_path_buf();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Normal(seg) => cur.push(seg),
            _ => anyhow::bail!("refusing non-relative path component in {}", rel.display()),
        }
        let is_last = idx + 1 == comps.len();
        match std::fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => {
                return Err(e).with_context(|| format!("failed inspecting {}", cur.display()));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canon_cur = std::fs::canonicalize(&cur)
                        .with_context(|| format!("refusing broken symlink at {}", cur.display()))?;
                    if !canon_cur.starts_with(canon_base) {
                        anyhow::bail!(
                            "refusing symlink escaping {}: {} -> {}",
                            canon_base.display(),
                            cur.display(),
                            canon_cur.display()
                        );
                    }
                    if is_last {
                        anyhow::bail!("refusing symlink at target path {}", cur.display());
                    }
                }
            }
        }
    }
    Ok(base_dir.join(rel))
}

fn path_exists_no_follow(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("failed inspecting {}", path.display())),
    }
}

fn write_text_file(
    base_dir: &Path,
    canon_base: &Path,
    rel: &Path,
    contents: &str,
    force: bool,
) -> Result<bool> {
    let path = resolve_contained_target(base_dir, canon_base, rel)?;
    if path_exists_no_follow(&path)? && !force {
        return Ok(false);
    }
    ensure_parent_dir(&path)?;
    std::fs::write(&path, contents)
        .with_context(|| format!("failed writing {}", path.display()))?;
    Ok(true)
}

fn ensure_skills_manifest(base_dir: &Path, canon_base: &Path, rel: &Path) -> Result<bool> {
    let path = resolve_contained_target(base_dir, canon_base, rel)?;
    if !path_exists_no_follow(&path)? {
        let doc = json!({
            "entries": [
                { "path": ".agents/skills" }
            ]
        });
        let text = format!("{}\n", serde_json::to_string_pretty(&doc)?);
        return write_text_file(base_dir, canon_base, rel, &text, true);
    }

    let raw = std::fs::read_to_string(&path)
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
    std::fs::write(&path, text).with_context(|| format!("failed writing {}", path.display()))?;
    Ok(true)
}

fn ensure_mcp_entry(
    base_dir: &Path,
    canon_base: &Path,
    rel: &Path,
    top_key: &str,
    entry_val: Value,
    force: bool,
) -> Result<bool> {
    let path = resolve_contained_target(base_dir, canon_base, rel)?;
    if !path_exists_no_follow(&path)? {
        let mut servers = Map::new();
        servers.insert("sumex".to_string(), entry_val);
        let mut root = Map::new();
        root.insert(top_key.to_string(), Value::Object(servers));
        let text = format!("{}\n", serde_json::to_string_pretty(&Value::Object(root))?);
        return write_text_file(base_dir, canon_base, rel, &text, true);
    }

    let raw = std::fs::read_to_string(&path)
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
    std::fs::write(&path, text).with_context(|| format!("failed writing {}", path.display()))?;
    Ok(true)
}

pub fn install_agent_pack(base_dir: &Path, mcp_url: &str, force: bool) -> Result<AgentPackReport> {
    let (eff_base, canon_base) = ensure_base_dir(base_dir)?;
    let mut report = AgentPackReport::default();

    for (name, content) in EMBEDDED_SKILLS {
        for root_dir in [".agents/skills", ".claude/skills"] {
            let rel = Path::new(root_dir).join(name).join("SKILL.md");
            report.record(write_text_file(
                &eff_base,
                &canon_base,
                &rel,
                content,
                force,
            )?);
        }
    }

    report.record(ensure_skills_manifest(
        &eff_base,
        &canon_base,
        Path::new(".agents/skills.json"),
    )?);

    let sub = parse_subagent(EMBEDDED_ARCHITECT_SUBAGENT)?;
    report.record(write_text_file(
        &eff_base,
        &canon_base,
        Path::new(&format!(".agents/subagents/{}.md", sub.name)),
        EMBEDDED_ARCHITECT_SUBAGENT,
        force,
    )?);

    let claude_agent = format!(
        "---\nname: {}\ndescription: \"{}\"\ntools: {}\n---\n\n{}",
        sub.name, sub.description, sub.claude_tools, sub.body
    );
    report.record(write_text_file(
        &eff_base,
        &canon_base,
        Path::new(&format!(".claude/agents/{}.md", sub.name)),
        &claude_agent,
        force,
    )?);

    let cursor_agent = format!(
        "---\nname: {}\ndescription: \"{}\"\n---\n\n{}",
        sub.name, sub.description, sub.body
    );
    report.record(write_text_file(
        &eff_base,
        &canon_base,
        Path::new(&format!(".cursor/agents/{}.md", sub.name)),
        &cursor_agent,
        force,
    )?);

    let copilot_agent = format!(
        "---\nname: {}\ndescription: \"{}\"\ntools: {}\n---\n\n{}",
        sub.name, sub.description, sub.copilot_tools, sub.body
    );
    report.record(write_text_file(
        &eff_base,
        &canon_base,
        Path::new(&format!(".github/agents/{}.agent.md", sub.name)),
        &copilot_agent,
        force,
    )?);

    let std_mcp_entry = json!({
        "type": "http",
        "url": mcp_url,
    });
    for rel in [".agents/mcp_config.json", ".mcp.json", ".cursor/mcp.json"] {
        report.record(ensure_mcp_entry(
            &eff_base,
            &canon_base,
            Path::new(rel),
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
        &eff_base,
        &canon_base,
        Path::new(".vscode/mcp.json"),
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
        assert!(vscode_after_force.contains("\"type\": \"http\""));
        for rel in [".agents/mcp_config.json", ".mcp.json", ".cursor/mcp.json"] {
            let body = std::fs::read_to_string(dir.path().join(rel)).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["mcpServers"]["sumex"]["type"], "http", "{rel}");
            assert_eq!(
                parsed["mcpServers"]["sumex"]["url"], DEFAULT_MCP_URL,
                "{rel}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_broken_and_escaping_symlinks_and_handles_empty_parent() {
        // 1. Broken symlink at target must NOT bypass `--force=false` or create file outside base_dir
        let base_broken = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let broken_outside = outside.path().join("created_via_broken_link.json");
        std::os::unix::fs::symlink(&broken_outside, base_broken.path().join(".mcp.json")).unwrap();
        let res_broken = install_agent_pack(base_broken.path(), DEFAULT_MCP_URL, false);
        assert!(
            res_broken.is_err(),
            "expected broken symlink to be rejected, got: {res_broken:?}"
        );
        assert!(
            !broken_outside.exists(),
            "broken symlink created target file outside base_dir!"
        );

        // 2. Existing symlink escaping base_dir must NOT be overwritten even with `--force=true`
        let base_escape = tempfile::tempdir().unwrap();
        let outside_existing = outside.path().join("secret.md");
        std::fs::write(&outside_existing, "KEEP_ME").unwrap();
        std::fs::create_dir_all(
            base_escape
                .path()
                .join(".agents/skills/sumex-precommit-verify"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &outside_existing,
            base_escape
                .path()
                .join(".agents/skills/sumex-precommit-verify/SKILL.md"),
        )
        .unwrap();
        let res_escape = install_agent_pack(base_escape.path(), DEFAULT_MCP_URL, true);
        assert!(
            res_escape.is_err(),
            "expected escaping symlink to be rejected with --force"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_existing).unwrap(),
            "KEEP_ME"
        );

        // 3. Ancestor directory symlink escaping base_dir must be rejected before creating subdirs
        let base_anc = tempfile::tempdir().unwrap();
        let outside_dir = outside.path().join("dir_escape");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, base_anc.path().join(".agents")).unwrap();
        let res_anc = install_agent_pack(base_anc.path(), DEFAULT_MCP_URL, false);
        assert!(
            res_anc.is_err(),
            "expected escaping ancestor symlink to be rejected"
        );
        assert!(!outside_dir.join("skills").exists());

        // 4. Empty `parent` guard and `write_text_file` containment
        let rel_dir = tempfile::tempdir().unwrap();
        let (_, canon_rel) = ensure_base_dir(rel_dir.path()).unwrap();
        assert!(
            write_text_file(
                rel_dir.path(),
                &canon_rel,
                Path::new("plain.txt"),
                "ok",
                false
            )
            .unwrap()
        );
        assert!(
            ensure_parent_dir(Path::new("file_without_dir.txt")).is_ok(),
            "empty parent path should be a clean no-op"
        );
        // Broken ancestor symlink must also be rejected
        let base_broken_anc = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("nonexistent_dir"),
            base_broken_anc.path().join(".claude"),
        )
        .unwrap();
        assert!(install_agent_pack(base_broken_anc.path(), DEFAULT_MCP_URL, false).is_err());
    }
}
