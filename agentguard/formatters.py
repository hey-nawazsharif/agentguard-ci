"""Output formatters: Terminal text, JSON, Markdown, SARIF 2.1.0, and self-contained HTML."""

from __future__ import annotations

import html
import json
from typing import Any

from .models import ScanResult
from .rules import RULES


def format_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def format_text(result: ScanResult) -> str:
    counts = result.counts_by_severity
    lines = [
        f"agentguard-ci Security Scorecard — {result.root}",
        "=" * 68,
        f"Score  : {result.score}/100  (Grade {result.grade})",
        f"Files  : {result.files_scanned} scanned | Suppressed: {result.suppressed_count} inline, {result.baselined_count} baseline",
        (
            f"Summary: {counts['CRITICAL']} CRITICAL · {counts['HIGH']} HIGH · "
            f"{counts['MEDIUM']} MEDIUM · {counts['LOW']} LOW · {counts['INFO']} INFO"
        ),
        "",
    ]

    if not result.findings:
        lines.append("Result : PASS — No AI coding-agent security risks detected.")
    else:
        for f in result.findings:
            lines.append(
                f"[{f.severity.value:<8}] {f.rule_id} ({f.owasp}) — {f.title}"
            )
            lines.append(f"           location : {f.file}:{f.line}")
            lines.append(f"           evidence : {f.excerpt}")
            lines.append(f"           fix      : {f.remediation}")
            lines.append("")

    if result.warnings:
        lines.append("Warnings:")
        for w in result.warnings:
            lines.append(f"  - {w}")

    return "\n".join(lines).rstrip()


def format_markdown(result: ScanResult) -> str:
    counts = result.counts_by_severity
    lines = [
        "## agentguard-ci Security Report",
        "",
        f"**Score:** `{result.score}/100` (**Grade {result.grade}**) · **Files scanned:** `{result.files_scanned}`",
        "",
        "| Critical | High | Medium | Low | Inline Suppressed | Baseline |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {result.suppressed_count} | {result.baselined_count} |",
        "",
    ]

    if not result.findings:
        lines.append("No AI coding-agent security risks detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "### Findings",
            "",
            "| Severity | Rule | OWASP | Location | Issue | Evidence |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for f in result.findings:
        ev = f.excerpt.replace("|", "\\|").replace("`", "'")
        lines.append(
            f"| **{f.severity.value}** | `{f.rule_id}` | `{f.owasp}` | `{f.file}:{f.line}` | {f.title} | `{ev}` |"
        )

    lines.extend(["", "> Generated offline by [agentguard-ci](https://github.com/hey-nawazsharif/agentguard-ci) — zero dependencies, zero external API calls."])
    return "\n".join(lines) + "\n"


def format_sarif(result: ScanResult, *, tool_version: str = "0.1.0") -> str:
    """Emit SARIF 2.1.0 JSON compatible with GitHub Code Scanning / Security tab."""
    used_rule_ids = sorted({f.rule_id for f in result.findings})
    sarif_rules: list[dict[str, Any]] = []
    for rid in used_rule_ids:
        spec = RULES.get(rid)
        if spec is None:
            continue
        sarif_rules.append(
            {
                "id": spec.rule_id,
                "name": spec.title.replace(" ", ""),
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": spec.severity.sarif_level},
                "properties": {
                    "tags": ["security", "ai-agent", spec.category, spec.owasp],
                    "problem.severity": spec.severity.sarif_level,
                    "security-severity": {
                        "CRITICAL": "9.5",
                        "HIGH": "8.0",
                        "MEDIUM": "5.5",
                        "LOW": "3.0",
                        "INFO": "1.0",
                    }[spec.severity.value],
                },
            }
        )

    sarif_results = [
        {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {"text": f"{f.message} Evidence: {f.excerpt}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "partialFingerprints": {"agentguardFingerprint/v1": f.fingerprint},
        }
        for f in result.findings
    ]

    doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentguard-ci",
                        "version": tool_version,
                        "informationUri": "https://github.com/hey-nawazsharif/agentguard-ci",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def format_html(result: ScanResult) -> str:
    """Emit a self-contained, zero-JS, zero-CDN HTML security scorecard."""
    e = html.escape
    counts = result.counts_by_severity
    grade_color = {
        "A": "#1F5C43",
        "B": "#1F5C43",
        "C": "#8A5A00",
        "D": "#A3311F",
        "F": "#8E1D13",
    }.get(result.grade, "#161614")

    rows = []
    for f in result.findings:
        sev = f.severity.value
        rows.append(
            f"<tr>"
            f'<td><span class="sev sev-{e(sev.lower())}">{e(sev)}</span></td>'
            f"<td><code>{e(f.rule_id)}</code><br><small>{e(f.owasp)}</small></td>"
            f"<td><code>{e(f.file)}:{f.line}</code></td>"
            f"<td><strong>{e(f.title)}</strong><div class='msg'>{e(f.message)}</div><div class='fix'>Fix: {e(f.remediation)}</div></td>"
            f"<td><code class='ev'>{e(f.excerpt)}</code></td>"
            f"</tr>"
        )

    body_table = (
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding &amp; Remediation</th><th>Evidence</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        if rows
        else '<p class="clean">No AI coding-agent security risks detected across scanned configuration files.</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agentguard-ci Security Scorecard — {e(result.root)}</title>
<style>
:root {{ --bg:#F7F5F0; --card:#FFFFFF; --ink:#161614; --muted:#52504B; --rule:#D6D2C7; --accent:#1B4B8A; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:2.5rem 1.25rem; font-family:system-ui,-apple-system,Segoe UI,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }}
.wrap {{ max-width:1080px; margin:0 auto; }}
header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:1rem; padding-bottom:1.25rem; border-bottom:2px solid var(--ink); }}
h1 {{ margin:0; font-family:Georgia,serif; font-size:1.85rem; letter-spacing:-0.02em; }}
.sub {{ margin:0.25rem 0 0; font-family:ui-monospace,monospace; font-size:0.82rem; color:var(--muted); overflow-wrap:anywhere; }}
.grade-box {{ border:2px solid {grade_color}; padding:0.55rem 1rem; background:var(--card); text-align:right; }}
.grade-box .g {{ font-family:Georgia,serif; font-size:1.8rem; font-weight:700; color:{grade_color}; line-height:1; }}
.grade-box .s {{ font-family:ui-monospace,monospace; font-size:0.8rem; color:var(--muted); }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:0.75rem; margin:1.5rem 0; }}
.stat {{ background:var(--card); border:1px solid var(--rule); padding:0.75rem 0.9rem; }}
.stat span {{ display:block; font-family:ui-monospace,monospace; font-size:0.72rem; color:var(--muted); text-transform:uppercase; }}
.stat strong {{ font-family:ui-monospace,monospace; font-size:1.35rem; }}
.table-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--rule); }}
table {{ width:100%; border-collapse:collapse; font-size:0.88rem; }}
th, td {{ padding:0.75rem 0.85rem; border-bottom:1px solid var(--rule); vertical-align:top; text-align:left; }}
thead th {{ background:#EFEDE7; font-family:ui-monospace,monospace; font-size:0.74rem; text-transform:uppercase; color:var(--muted); }}
tbody tr:last-child td {{ border-bottom:none; }}
.sev {{ display:inline-block; padding:0.15rem 0.45rem; font-family:ui-monospace,monospace; font-size:0.72rem; font-weight:700; border:1px solid currentColor; }}
.sev-critical {{ color:#8E1D13; background:#FBEAE8; }}
.sev-high {{ color:#A3311F; background:#FBF1EE; }}
.sev-medium {{ color:#8A5A00; background:#FDF6E7; }}
.sev-low, .sev-info {{ color:#1B4B8A; background:#EEF3FA; }}
.msg {{ margin-top:0.2rem; color:var(--muted); font-size:0.84rem; }}
.fix {{ margin-top:0.25rem; color:#1F5C43; font-size:0.82rem; }}
code {{ font-family:ui-monospace,monospace; font-size:0.8rem; overflow-wrap:anywhere; }}
.ev {{ display:block; max-width:260px; background:#F7F5F0; padding:0.3rem 0.45rem; border:1px solid var(--rule); }}
.clean {{ padding:1.5rem; background:#EEF5F1; border:1px solid #9BC0AE; color:#1F5C43; font-weight:600; }}
footer {{ margin-top:1.5rem; font-family:ui-monospace,monospace; font-size:0.76rem; color:var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>agentguard-ci Security Scorecard</h1>
      <p class="sub">{e(result.root)}</p>
    </div>
    <div class="grade-box">
      <div class="g">Grade {e(result.grade)}</div>
      <div class="s">Score {result.score}/100</div>
    </div>
  </header>
  <section class="stats">
    <div class="stat"><span>Files</span><strong>{result.files_scanned}</strong></div>
    <div class="stat"><span>Critical</span><strong>{counts['CRITICAL']}</strong></div>
    <div class="stat"><span>High</span><strong>{counts['HIGH']}</strong></div>
    <div class="stat"><span>Medium</span><strong>{counts['MEDIUM']}</strong></div>
    <div class="stat"><span>Low</span><strong>{counts['LOW']}</strong></div>
    <div class="stat"><span>Suppressed</span><strong>{result.suppressed_count + result.baselined_count}</strong></div>
  </section>
  <div class="table-wrap">{body_table}</div>
  <footer>Offline static analysis by agentguard-ci (zero external deps, zero telemetry). Excerpts are HTML-escaped and credentials are redacted.</footer>
</div>
</body>
</html>
"""
