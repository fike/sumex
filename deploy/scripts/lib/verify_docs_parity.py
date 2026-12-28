#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify Sumex documentation parity against live sources and check scannability density."""

from __future__ import annotations

import argparse
import html
import os
import re
import sys
from pathlib import Path

ROOT_LINK_DOCS = (
    "README.md",
    "ROADMAP.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "GOVERNANCE.md",
)

STYLE_EXCLUDED_ROOT_DOCS = {
    "CLAUDE.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
    "SECURITY.md",
}

STYLE_EXCLUDED_PREFIXES = (
    ".claude/",
    ".cursor/",
    ".github/",
    "docs/RFC-",
)

REQUIRED_PIPELINE_SKILL_CONCEPTS = (
    "command",
    "commands",
    "inputs",
    "interface_inputs",
    "ast_early_cutoff",
    "env_allowlist",
    "env",
    "cache_policy",
    "resources",
    "distiller",
    "isolation",
    "concurrency_group",
    "concurrency",
    "priority",
    "cancel_on_wave_failure",
    "blocking",
    "on_demand",
    "schedule",
    "services",
    "evalStep",
)


def read_text(root: Path, rel: str, errors: list[str], check: str) -> str | None:
    path = root / rel
    if not path.is_file():
        errors.append(f"error [{check}]: required file missing: {rel}")
        return None
    return path.read_text(encoding="utf-8")


def iter_markdown_files(root: Path, include_root_governance: bool = True) -> list[str]:
    results: list[str] = []
    candidates = list(ROOT_LINK_DOCS) if include_root_governance else ["README.md", "ROADMAP.md"]
    for rel in candidates:
        if (root / rel).is_file():
            results.append(rel)
    for base in ("docs", "integrations/agent-pack"):
        base_dir = root / base
        if not base_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames.sort()
            for fn in sorted(filenames):
                if fn.endswith(".md"):
                    results.append((Path(dirpath) / fn).relative_to(root).as_posix())
    sdk_readme = "sdks/typescript/README.md"
    if (root / sdk_readme).is_file():
        results.append(sdk_readme)
    return sorted(set(results))


def parse_clap_struct_flags(src: str, struct_name: str) -> list[str]:
    match = re.search(rf"struct\s+{re.escape(struct_name)}\s*\{{(.*?)\n\}}", src, re.S)
    if not match:
        return []
    body = match.group(1)
    flags: set[str] = set()
    pending_arg: list[str] = []
    in_arg = False
    buf: list[str] = []
    for line in body.splitlines():
        st = line.strip()
        if st.startswith("#[arg("):
            in_arg = True
            buf = [st]
            if st.endswith(")]"):
                pending_arg.append(" ".join(buf))
                in_arg = False
        elif in_arg:
            buf.append(st)
            if st.endswith(")]"):
                pending_arg.append(" ".join(buf))
                in_arg = False
        elif pending_arg and re.match(r"^(?:pub(?:\([^)]*\))?\s+)?([a-zA-Z0-9_]+)\s*:", st):
            field = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?([a-zA-Z0-9_]+)\s*:", st).group(1)  # type: ignore[union-attr]
            attr = " ".join(pending_arg)
            pending_arg = []
            if "command(subcommand)" in attr:
                continue
            m_long = re.search(r'long\s*=\s*"([^"]+)"', attr)
            if m_long:
                flags.add("--" + m_long.group(1))
            elif re.search(r"\blong\b", attr):
                flags.add("--" + field.replace("_", "-"))
        elif st.startswith("#[command(subcommand)]"):
            pending_arg = []
    return sorted(flags)


def parse_cli_subcommands(src: str) -> dict[str, list[str]]:
    match = re.search(r"enum\s+Commands\s*\{(.*?)\n\}", src, re.S)
    if not match:
        return {}
    body = match.group(1)
    subs: dict[str, set[str]] = {}
    cur: str | None = None
    pending_arg: list[str] = []
    in_arg = False
    buf: list[str] = []
    for line in body.splitlines():
        st = line.strip()
        vm = re.match(r"^([A-Z][A-Za-z0-9]*)\s*\{", st)
        if vm:
            name = re.sub(r"(?<!^)(?=[A-Z])", "-", vm.group(1)).lower()
            cur = name
            subs[cur] = set()
            pending_arg = []
            continue
        if cur is None:
            continue
        if st.startswith("#[arg("):
            in_arg = True
            buf = [st]
            if st.endswith(")]"):
                pending_arg.append(" ".join(buf))
                in_arg = False
        elif in_arg:
            buf.append(st)
            if st.endswith(")]"):
                pending_arg.append(" ".join(buf))
                in_arg = False
        elif pending_arg and re.match(r"^([a-zA-Z0-9_]+)\s*:", st):
            field = re.match(r"^([a-zA-Z0-9_]+)\s*:", st).group(1)  # type: ignore[union-attr]
            attr = " ".join(pending_arg)
            pending_arg = []
            m_long = re.search(r'long\s*=\s*"([^"]+)"', attr)
            if m_long:
                subs[cur].add("--" + m_long.group(1))
            elif re.search(r"\blong\b", attr):
                subs[cur].add("--" + field.replace("_", "-"))
    return {k: sorted(v) for k, v in sorted(subs.items())}


def mdbook_slug(heading: str) -> str:
    parts = re.split(r"(`[^`]*`)", heading)
    cleaned: list[str] = []
    for part in parts:
        if part.startswith("`") and part.endswith("`"):
            cleaned.append(part[1:-1])
        else:
            text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", part)
            text = text.replace("*", "")
            cleaned.append(text)
    s = "".join(cleaned).strip().lower()
    out: list[str] = []
    for ch in s:
        if ch.isalnum() or ch in ("-", "_"):
            out.append(ch)
        elif ch.isspace():
            out.append("-")
    return "".join(out)


def extract_anchors(text: str) -> set[str]:
    counts: dict[str, int] = {}
    anchors: set[str] = set()
    in_code = False
    for line in text.splitlines():
        st = line.strip()
        if st.startswith("```") or st.startswith("~~~"):
            in_code = not in_code
            continue
        if in_code:
            continue
        m = re.match(r"^#{1,6}\s+(.*)$", st)
        if m:
            base = mdbook_slug(m.group(1))
            if base in counts:
                counts[base] += 1
                anchors.add(f"{base}-{counts[base]}")
            else:
                counts[base] = 0
                anchors.add(base)
    return anchors


def extract_cli_section(cli_doc: str) -> str:
    m = re.search(r"^## 1\..*?(?=^## 2\.)", cli_doc, re.S | re.M)
    return m.group(0) if m else ""


def check_cli_server_worker(root: Path, errors: list[str], stats: dict[str, int]) -> None:
    cli_src = read_text(root, "crates/sumex-cli/src/main.rs", errors, "cli")
    srv_src = read_text(root, "crates/sumex-server/src/main.rs", errors, "server")
    wrk_src = read_text(root, "crates/sumex-server/src/bin/sumex_worker.rs", errors, "worker")
    cli_doc = read_text(root, "docs/reference/cli-server-api.md", errors, "cli-doc")
    site_html = read_text(root, "site/index.html", errors, "site")
    if None in (cli_src, srv_src, wrk_src, cli_doc, site_html):
        return
    assert cli_src and srv_src and wrk_src and cli_doc and site_html

    cli_global = parse_clap_struct_flags(cli_src, "Cli")
    cli_subs = parse_cli_subcommands(cli_src)
    srv_flags = parse_clap_struct_flags(srv_src, "Args")
    wrk_flags = parse_clap_struct_flags(wrk_src, "Args")

    if not cli_global or not cli_subs:
        errors.append("error [cli]: parser found no Cli flags or Commands variants")
        return
    if not srv_flags:
        errors.append("error [server]: parser found no Args flags in sumex-server")
        return
    if not wrk_flags:
        errors.append("error [worker]: parser found no Args flags in sumex_worker")
        return

    stats["cli_subcommands"] = len(cli_subs)
    stats["server_flags"] = len(srv_flags)
    stats["worker_flags"] = len(wrk_flags)

    for flag in cli_global:
        if flag not in cli_doc:
            errors.append(
                f"error [cli-parity]: global CLI flag {flag} missing in docs/reference/cli-server-api.md"
            )
    for sub, flags in cli_subs.items():
        if f"sumex {sub}" not in cli_doc:
            errors.append(
                f"error [cli-parity]: subcommand `sumex {sub}` missing in docs/reference/cli-server-api.md"
            )
        for flag in flags:
            if flag not in cli_doc:
                errors.append(
                    f"error [cli-parity]: `sumex {sub}` flag {flag} missing in docs/reference/cli-server-api.md"
                )
    for flag in srv_flags:
        if flag not in cli_doc:
            errors.append(
                f"error [server-parity]: sumex-server flag {flag} missing in docs/reference/cli-server-api.md"
            )
    for flag in wrk_flags:
        if flag not in cli_doc:
            errors.append(
                f"error [worker-parity]: sumex-worker flag {flag} missing in docs/reference/cli-server-api.md"
            )

    # Check site/index.html <code> blocks for unknown `sumex <subcommand>` or `sumex-server --<flag>`.
    srv_flag_set = set(srv_flags)
    for match in re.finditer(r"<code(?:\s[^>]*)?>(.*?)</code>", site_html, re.S):
        snippet = html.unescape(re.sub(r"<[^>]+>", "", match.group(1)))
        # Join shell backslash line continuations and drop comment-only lines and URLs.
        joined = re.sub(r"\\\r?\n\s*", " ", snippet)
        for raw_line in joined.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            line_no_comment = re.split(r"\s+#", line, maxsplit=1)[0]
            line_clean = re.sub(r"https?://\S+", "", line_no_comment)
            for sub_match in re.finditer(r"(?:^|[;&|]\s*)sumex\s+([a-z][a-z0-9-]*)\b", line_clean):
                sub = sub_match.group(1)
                if sub not in cli_subs:
                    errors.append(
                        f"error [site-parity]: unknown CLI subcommand `sumex {sub}` in site/index.html"
                    )
            if re.match(r"^(?:\S+\s+)?sumex-server\b", line_clean):
                for flag_match in re.finditer(r"(?<![A-Za-z0-9-])(--[a-z][a-z0-9-]*)", line_clean):
                    flag = flag_match.group(1)
                    if flag not in srv_flag_set:
                        errors.append(
                            f"error [site-parity]: unknown sumex-server flag `{flag}` in site/index.html"
                        )

    # Regression guard: server/poller flag is --github-speculative-queue, never --speculative-queue.
    bad_flag_re = re.compile(r"(?<![A-Za-z0-9-])--speculative-queue\b")
    cli_section = extract_cli_section(cli_doc)
    outside_cli = cli_doc.replace(cli_section, "") if cli_section else cli_doc
    if bad_flag_re.search(outside_cli):
        errors.append(
            "error [flag-regression]: `--speculative-queue` appears in docs/reference/cli-server-api.md outside Section 1 (`sumex` CLI); use `--github-speculative-queue` for server/poller"
        )

    guard_files = [
        rel
        for rel in iter_markdown_files(root, include_root_governance=True)
        if not rel.startswith("docs/RFC-")
    ] + ["site/index.html"]
    for rel in guard_files:
        text = (root / rel).read_text(encoding="utf-8")
        for ln, line in enumerate(text.splitlines(), 1):
            if ("sumex-server" in line or "GitHubPoller" in line) and bad_flag_re.search(line):
                errors.append(
                    f"error [flag-regression]: {rel}:{ln} pairs `--speculative-queue` with sumex-server/GitHubPoller (expected `--github-speculative-queue`)"
                )


def check_mcp_http_sdk(root: Path, errors: list[str], stats: dict[str, int]) -> None:
    tools_src = read_text(root, "crates/sumex-server/src/mcp/tools.rs", errors, "mcp-tools")
    mcp_src = read_text(root, "crates/sumex-server/src/mcp.rs", errors, "http-routes")
    sdk_src = read_text(root, "sdks/typescript/src/index.ts", errors, "sdk")
    cli_doc = read_text(root, "docs/reference/cli-server-api.md", errors, "cli-doc")
    pipe_doc = read_text(root, "docs/reference/pipeline-sdk.md", errors, "pipeline-doc")
    pipe_skill = read_text(
        root,
        "integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md",
        errors,
        "pipeline-skill",
    )
    if None in (tools_src, mcp_src, sdk_src, cli_doc, pipe_doc, pipe_skill):
        return
    assert tools_src and mcp_src and sdk_src and cli_doc and pipe_doc and pipe_skill

    tools_non_test = tools_src.split("#[cfg(test)]")[0]
    tools = re.findall(r'"name"\s*:\s*"([a-z_][a-z0-9_]*)"', tools_non_test)
    if not tools:
        errors.append("error [mcp-parity]: parser found no MCP tools in mcp/tools.rs")
        return
    stats["mcp_tools"] = len(tools)

    agent_pack_dir = root / "integrations/agent-pack"
    agent_pack_text = ""
    if agent_pack_dir.is_dir():
        parts = []
        for path in sorted(agent_pack_dir.rglob("*.md")):
            parts.append(path.read_text(encoding="utf-8"))
        agent_pack_text = "\n".join(parts)

    for tool in tools:
        if tool not in cli_doc:
            errors.append(
                f"error [mcp-parity]: MCP tool `{tool}` missing in docs/reference/cli-server-api.md"
            )
        if tool not in agent_pack_text:
            errors.append(
                f"error [mcp-parity]: MCP tool `{tool}` missing in integrations/agent-pack/"
            )

    mcp_non_test = mcp_src.split("#[cfg(test)]")[0]
    routes = re.findall(r'\.route\(\s*"([^"]+)"', mcp_non_test)
    if not routes:
        errors.append("error [http-parity]: parser found no HTTP routes in mcp.rs")
        return
    stats["http_routes"] = len(routes)
    for route in routes:
        if route not in cli_doc:
            errors.append(
                f"error [http-parity]: HTTP route `{route}` missing in docs/reference/cli-server-api.md"
            )

    total_sdk_fields = 0
    for iface in ("StepBaseInput", "EvalInput", "PipelineSpec", "ServiceSpec"):
        match = re.search(rf"export interface {iface}\s*\{{(.*?)\n\}}", sdk_src, re.S)
        if not match:
            errors.append(f"error [sdk-parity]: interface `{iface}` not found in sdks/typescript/src/index.ts")
            continue
        fields = re.findall(r"^\s+([a-zA-Z0-9_]+)\??\s*:", match.group(1), re.M)
        if not fields:
            errors.append(f"error [sdk-parity]: no fields extracted from `{iface}`")
            continue
        total_sdk_fields += len(fields)
        for field in fields:
            if field not in pipe_doc:
                errors.append(
                    f"error [sdk-parity]: `{iface}.{field}` missing in docs/reference/pipeline-sdk.md"
                )
    stats["sdk_fields"] = total_sdk_fields

    for concept in REQUIRED_PIPELINE_SKILL_CONCEPTS:
        if concept not in pipe_skill:
            errors.append(
                f"error [sdk-skill-parity]: `{concept}` missing in integrations/agent-pack/skills/sumex-pipeline-author/SKILL.md"
            )


def check_denied_env_examples(root: Path, errors: list[str], stats: dict[str, int]) -> None:
    env_src = read_text(root, "crates/sumex-runner/src/env.rs", errors, "env-denylist")
    if env_src is None:
        return
    m_vars = re.search(r"DENIED_ALLOWLIST_ENV_VARS[^=]*=\s*&\[(.*?)\];", env_src, re.S)
    m_pref = re.search(r"DENIED_ALLOWLIST_ENV_PREFIXES[^=]*=\s*&\[(.*?)\];", env_src, re.S)
    if not m_vars or not m_pref:
        errors.append("error [env-denylist]: failed to parse DENIED_ALLOWLIST_ENV_VARS/PREFIXES")
        return
    denied_vars = set(re.findall(r'"([^"]+)"', m_vars.group(1)))
    denied_prefs = set(re.findall(r'"([^"]+)"', m_pref.group(1)))
    stats["denied_env_rules"] = len(denied_vars) + len(denied_prefs)

    def is_denied(name: str) -> bool:
        return name in denied_vars or any(name.startswith(p) for p in denied_prefs)

    def scan_snippet(rel: str, line_base: int, block: str) -> None:
        for am in re.finditer(r"env_allowlist\s*:\s*\[([^\]]*)\]", block, re.S):
            for var in re.findall(r'["\']([A-Z0-9_]+)["\']', am.group(1)):
                if is_denied(var):
                    errors.append(
                        f"error [env-example]: {rel}:{line_base} recommends denied env_allowlist var `{var}`"
                    )
        for em in re.finditer(r"\benv\s*:\s*\{([^}]*)\}", block, re.S):
            for key in re.findall(r'["\']?([A-Z][A-Z0-9_]+)["\']?\s*:', em.group(1)):
                if is_denied(key):
                    errors.append(
                        f"error [env-example]: {rel}:{line_base} recommends denied static step.env var `{key}`"
                    )

    md_files = [
        rel
        for rel in iter_markdown_files(root, include_root_governance=False)
        if not rel.startswith("docs/RFC-")
    ]
    for rel in md_files:
        txt = (root / rel).read_text(encoding="utf-8")
        for m in re.finditer(r"```(?:ts|typescript|js)\n(.*?)```", txt, re.S):
            line_base = txt[: m.start()].count("\n") + 1
            scan_snippet(rel, line_base, m.group(1))

    site_path = root / "site/index.html"
    if site_path.is_file():
        site_txt = site_path.read_text(encoding="utf-8")
        for m in re.finditer(r"<code(?:\s[^>]*)?>(.*?)</code>", site_txt, re.S):
            line_base = site_txt[: m.start()].count("\n") + 1
            snippet = html.unescape(re.sub(r"<[^>]+>", "", m.group(1)))
            scan_snippet("site/index.html", line_base, snippet)


def check_links_orphans_and_manifests(root: Path, errors: list[str], stats: dict[str, int]) -> None:
    md_files = iter_markdown_files(root, include_root_governance=True)
    anchors_by_file: dict[str, set[str]] = {}
    for rel in md_files:
        anchors_by_file[rel] = extract_anchors((root / rel).read_text(encoding="utf-8"))

    link_re = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
    checked_links = 0
    for rel in md_files:
        txt = (root / rel).read_text(encoding="utf-8")
        in_code = False
        rel_dir = os.path.dirname(rel)
        for ln, line in enumerate(txt.splitlines(), 1):
            st = line.strip()
            if st.startswith("```") or st.startswith("~~~"):
                in_code = not in_code
                continue
            if in_code:
                continue
            line_nc = re.sub(r"`[^`]*`", "", line)
            for m in link_re.finditer(line_nc):
                raw = m.group(1).strip()
                if raw.startswith(("http://", "https://", "mailto:", "tel:")):
                    continue
                checked_links += 1
                target, _, frag = raw.partition("#")
                if not target:
                    resolved = rel
                else:
                    resolved = os.path.normpath(os.path.join(rel_dir, target)).replace("\\", "/")
                target_path = root / resolved
                if not target_path.exists():
                    errors.append(
                        f"error [link]: {rel}:{ln} broken relative link `{raw}` -> `{resolved}`"
                    )
                    continue
                if frag and resolved.endswith(".md"):
                    anc = anchors_by_file.get(resolved)
                    if anc is None and target_path.is_file():
                        anc = extract_anchors(target_path.read_text(encoding="utf-8"))
                        anchors_by_file[resolved] = anc
                    if anc is not None and frag not in anc:
                        errors.append(
                            f"error [anchor]: {rel}:{ln} broken fragment `#{frag}` in `{resolved}`"
                        )

    # Check site/index.html ./docs/... links.
    site_html = read_text(root, "site/index.html", errors, "site")
    if site_html is not None:
        for match in re.finditer(r'href="(\./docs/[^"]+)"', site_html):
            href = match.group(1)
            checked_links += 1
            path_part, _, frag = href.partition("#")
            md_path = path_part[2:]
            if md_path.endswith(".html"):
                md_path = md_path[:-5] + ".md"
            target_path = root / md_path
            if not target_path.is_file():
                errors.append(
                    f"error [site-link]: site/index.html broken doc link `{href}` -> `{md_path}`"
                )
                continue
            if frag:
                anc = anchors_by_file.get(md_path)
                if anc is None:
                    anc = extract_anchors(target_path.read_text(encoding="utf-8"))
                    anchors_by_file[md_path] = anc
                if frag not in anc:
                    errors.append(
                        f"error [site-anchor]: site/index.html broken fragment `#{frag}` in `{md_path}`"
                    )
    stats["checked_links"] = checked_links

    # Orphan docs & RFC listing.
    summary = read_text(root, "docs/SUMMARY.md", errors, "summary")
    docs_readme = read_text(root, "docs/README.md", errors, "docs-readme")
    root_readme = read_text(root, "README.md", errors, "readme")
    if summary is not None and docs_readme is not None and root_readme is not None:
        doc_md = sorted(
            rel
            for rel in md_files
            if rel.startswith("docs/") and rel not in ("docs/SUMMARY.md", "docs/README.md")
        )
        for rel in doc_md:
            sub = rel[len("docs/") :]
            if f"({sub})" not in summary and f"(./{sub})" not in summary:
                errors.append(f"error [orphan-doc]: `{rel}` missing from docs/SUMMARY.md")
            if f"({sub})" not in docs_readme and f"(./{sub})" not in docs_readme:
                errors.append(f"error [orphan-doc]: `{rel}` missing from docs/README.md")
        for rel in sorted(rel for rel in doc_md if re.match(r"^docs/RFC-.*\.md$", rel)):
            if rel not in root_readme:
                errors.append(f"error [rfc-discovery]: `{rel}` missing from root README.md")

    # Helm kubeVersion parity.
    chart = read_text(root, "deploy/helm/sumex/Chart.yaml", errors, "chart")
    dist_k8s = read_text(root, "docs/how-to/distributed-kubernetes.md", errors, "dist-k8s")
    if chart is not None and dist_k8s is not None:
        km = re.search(r'^kubeVersion:\s*"?>=\s*([0-9]+\.[0-9]+)', chart, re.M)
        if not km:
            errors.append("error [chart-kubeversion]: kubeVersion not found in Chart.yaml")
        else:
            kver = km.group(1)
            if not re.search(rf">=\s*{re.escape(kver)}\b", dist_k8s):
                errors.append(
                    f"error [chart-kubeversion]: Chart.yaml kubeVersion `>= {kver}` missing in docs/how-to/distributed-kubernetes.md"
                )

    # Fuzz target count parity.
    fuzz_toml = read_text(root, "fuzz/Cargo.toml", errors, "fuzz-toml")
    if fuzz_toml is not None:
        fuzz_count = len(re.findall(r"^\[\[bin\]\]", fuzz_toml, re.M))
        if fuzz_count == 0:
            errors.append("error [fuzz-count]: found 0 [[bin]] targets in fuzz/Cargo.toml")
        else:
            stats["fuzz_targets"] = fuzz_count
            fuzz_files = [
                rel
                for rel in iter_markdown_files(root, include_root_governance=False)
                if not rel.startswith("docs/RFC-")
            ]
            if site_html is not None:
                fuzz_files.append("site/index.html")
            fuzz_re = re.compile(r"\b(\d+)\s+`?(?:cargo-fuzz|fuzz)`?\s+targets?\b", re.I)
            for rel in fuzz_files:
                txt = (root / rel).read_text(encoding="utf-8")
                for ln, line in enumerate(txt.splitlines(), 1):
                    for m in fuzz_re.finditer(line):
                        claimed = int(m.group(1))
                        if claimed != fuzz_count:
                            errors.append(
                                f"error [fuzz-count]: {rel}:{ln} claims {claimed} fuzz targets, but fuzz/Cargo.toml defines {fuzz_count}"
                            )


def split_md_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    cells: list[str] = []
    cur: list[str] = []
    in_bt = False
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "`":
            in_bt = not in_bt
            cur.append(ch)
        elif ch == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            cur.append("|")
            i += 1
        elif ch == "|" and not in_bt:
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur).strip())
    return cells


def count_words(text: str) -> int:
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return len(re.findall(r"\S+", text))


def scan_style_file(rel: str, text: str, max_words: int) -> list[str]:
    findings: list[str] = []
    in_code = False
    para_lines: list[str] = []
    para_start = 0

    def flush() -> None:
        nonlocal para_lines, para_start
        if not para_lines:
            return
        joined = " ".join(part.strip() for part in para_lines)
        wc = count_words(joined)
        if wc >= max_words:
            preview = joined[:110] + ("..." if len(joined) > 110 else "")
            findings.append(f"{rel}:{para_start} (block, {wc}w): {preview}")
        para_lines = []

    for idx, line in enumerate(text.splitlines(), 1):
        st = line.strip()
        if st.startswith("```") or st.startswith("~~~"):
            flush()
            in_code = not in_code
            continue
        if in_code:
            continue
        if not st or st.startswith("#"):
            flush()
            continue
        if st.startswith("|") and st.endswith("|"):
            flush()
            if re.match(r"^\|[\s:|-]+\|$", st):
                continue
            for ci, cell in enumerate(split_md_row(st)):
                wc = count_words(cell)
                if wc >= max_words:
                    preview = cell[:110] + ("..." if len(cell) > 110 else "")
                    findings.append(f"{rel}:{idx} (table-cell[{ci}], {wc}w): {preview}")
            continue
        if re.match(r"^(?:>\s*)?(?:[-*+]|\d+\.)\s+", st):
            flush()
            para_start = idx
            para_lines = [st]
            continue
        if st.startswith(">"):
            if not para_lines or not para_lines[0].startswith(">"):
                flush()
                para_start = idx
                para_lines = [st]
            else:
                para_lines.append(st.lstrip(">").strip())
            continue
        if not para_lines:
            para_start = idx
        para_lines.append(st)
    flush()
    return findings


def run_style_check(root: Path, max_words: int) -> tuple[list[str], int]:
    findings: list[str] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == ".git" or rel_dir.startswith(".git/"):
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in (".git", "target", ".site-dist", ".sumex-data", "node_modules")
        )
        for fn in sorted(filenames):
            if not fn.endswith(".md"):
                continue
            rel = os.path.normpath(os.path.join(rel_dir, fn)).replace("\\", "/")
            if rel in STYLE_EXCLUDED_ROOT_DOCS or rel.startswith(STYLE_EXCLUDED_PREFIXES):
                continue
            scanned += 1
            text = (root / rel).read_text(encoding="utf-8")
            findings.extend(scan_style_file(rel, text, max_words))
    return findings, scanned


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Sumex docs parity and scannability.")
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument("--mode", choices=("parity", "style", "all"), default="parity")
    parser.add_argument("--max-words", type=int, default=85)
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: root directory does not exist: {root}", file=sys.stderr)
        return 1
    if args.max_words < 1:
        print(f"error: --max-words must be >= 1, got {args.max_words}", file=sys.stderr)
        return 1

    failed = False
    if args.mode in ("parity", "all"):
        errors: list[str] = []
        stats: dict[str, int] = {}
        check_cli_server_worker(root, errors, stats)
        check_mcp_http_sdk(root, errors, stats)
        check_denied_env_examples(root, errors, stats)
        check_links_orphans_and_manifests(root, errors, stats)
        if errors:
            for err in errors:
                print(err, file=sys.stderr)
            print(
                f"Documentation parity failed: {len(errors)} issue(s) detected.",
                file=sys.stderr,
            )
            failed = True
        else:
            print(
                "Documentation parity passed: "
                f"{stats.get('cli_subcommands', 0)} CLI subcommands, "
                f"{stats.get('server_flags', 0)} server flags, "
                f"{stats.get('worker_flags', 0)} worker flags, "
                f"{stats.get('mcp_tools', 0)} MCP tools, "
                f"{stats.get('http_routes', 0)} HTTP routes, "
                f"{stats.get('sdk_fields', 0)} SDK fields, "
                f"{stats.get('denied_env_rules', 0)} denied env rules, "
                f"{stats.get('checked_links', 0)} links/anchors, "
                f"{stats.get('fuzz_targets', 0)} fuzz targets."
            )

    if args.mode in ("style", "all"):
        findings, scanned = run_style_check(root, args.max_words)
        if findings:
            for item in findings:
                print(f"warning [docs-style >= {args.max_words}w]: {item}", file=sys.stderr)
            print(
                f"Documentation style check flagged {len(findings)} dense block(s)/cell(s) "
                f"(>= {args.max_words} words) across {scanned} Markdown file(s).",
                file=sys.stderr,
            )
            failed = True
        else:
            print(
                f"Documentation style check passed: 0 blocks/cells >= {args.max_words} words "
                f"across {scanned} Markdown file(s)."
            )

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
