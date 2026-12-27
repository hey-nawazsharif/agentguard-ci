"""Repository discovery, inline suppression, baseline handling, and scan orchestration."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable

from .models import Finding, ScanResult
from .scanners import (
    _extract_inline_ignores,
    scan_github_workflow,
    scan_hooks_and_ide_config,
    scan_instructions,
    scan_mcp_config,
    scan_secrets,
    scan_unicode_and_ansi,
)

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per config file
MAX_FILES = 2000

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".mypy_cache",
    ".pytest_cache",
    "target",
}

INSTRUCTION_FILENAMES = {
    "agents.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    "skill.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

MCP_FILENAMES = {
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
}

HOOK_FILENAMES = {
    "tasks.json",
}


def classify_file(rel_posix: str) -> set[str]:
    """Return scanner surface tags matching a repo-relative POSIX path."""
    lower = rel_posix.lower()
    name = Path(lower).name
    parts = Path(lower).parts
    tags: set[str] = set()

    if name in INSTRUCTION_FILENAMES:
        tags.add("instruction")
    if ".cursor/rules/" in lower or ".github/instructions/" in lower:
        if lower.endswith((".md", ".mdc", ".txt")):
            tags.add("instruction")
    if ".claude/commands/" in lower or ".claude/skills/" in lower or ".codex/" in lower or ".antigravity/" in lower:
        if lower.endswith((".md", ".txt", ".mdc")):
            tags.add("instruction")

    if name in MCP_FILENAMES:
        tags.add("mcp")
    if ".cursor/mcp.json" in lower or ".vscode/mcp.json" in lower or ".claude/mcp.json" in lower or ".gemini/settings.json" in lower:
        tags.add("mcp")

    if ".claude/" in lower and name in {"settings.json", "settings.local.json"}:
        tags.add("hook")
    if ".vscode/" in lower and (name in HOOK_FILENAMES or name == "settings.json"):
        tags.add("hook")

    if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows" and lower.endswith((".yml", ".yaml")):
        tags.add("workflow")

    # Always scan nested `.github/workflows` inside fixture sub-repos too if explicitly scanned as root.
    if lower.endswith((".yml", ".yaml")) and ".github/workflows/" in lower:
        tags.add("workflow")

    return tags


def _is_excluded(rel_posix: str, excludes: list[str]) -> bool:
    for ex in excludes:
        norm = ex.replace("\\", "/").strip("/")
        if not norm:
            continue
        if rel_posix == norm or rel_posix.startswith(norm + "/"):
            return True
    return False


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline finding fingerprints from JSON file."""
    p = Path(path)
    if not p.is_file():
        return set()
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    return set()


def write_baseline(result: ScanResult, path: str | Path) -> Path:
    """Persist current finding fingerprints as a reproducible baseline JSON file."""
    p = Path(path)
    payload = {
        "schema_version": "1.0",
        "root": result.root,
        "fingerprints": sorted({f.fingerprint for f in result.findings}),
        "count": len(result.findings),
    }
    p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return p


def _filter_inline_suppressions(findings: list[Finding], ignores: dict[int, set[str]]) -> tuple[list[Finding], int]:
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        line_rules = ignores.get(f.line, set())
        prev_rules = ignores.get(f.line - 1, set())
        combined = line_rules | prev_rules
        if "ALL" in combined or f.rule_id in combined:
            suppressed += 1
            continue
        kept.append(f)
    return kept, suppressed


def scan_repository(
    target: str | Path = ".",
    *,
    excludes: Iterable[str] | None = None,
    baseline_path: str | Path | None = None,
) -> ScanResult:
    """Scan a repository directory or single file for AI coding-agent security risks."""
    root_path = Path(target).expanduser().resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root_path}")

    exclude_list = list(excludes or [])
    baseline = load_baseline(baseline_path) if baseline_path else set()

    candidates: list[tuple[Path, str, set[str]]] = []
    warnings: list[str] = []

    if root_path.is_file():
        rel = root_path.name
        tags = classify_file(rel) or {"instruction"}
        candidates.append((root_path, rel, tags))
        display_root = str(root_path)
    else:
        display_root = str(root_path)
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if full.is_symlink():
                    try:
                        resolved = full.resolve()
                        resolved.relative_to(root_path)
                    except ValueError:
                        warnings.append(f"Skipped symlink escaping root: {full}")
                        continue
                try:
                    rel_posix = full.relative_to(root_path).as_posix()
                except ValueError:
                    continue
                if _is_excluded(rel_posix, exclude_list):
                    continue
                tags = classify_file(rel_posix)
                if not tags:
                    continue
                candidates.append((full, rel_posix, tags))
                if len(candidates) >= MAX_FILES:
                    warnings.append(f"File discovery capped at {MAX_FILES} matching files.")
                    break
            if len(candidates) >= MAX_FILES:
                break

    all_findings: list[Finding] = []
    scanned_paths: list[str] = []
    suppressed_inline = 0
    suppressed_baseline = 0

    for full, rel_posix, tags in candidates:
        try:
            size = full.stat().st_size
        except OSError as exc:
            warnings.append(f"Could not stat {rel_posix}: {exc}")
            continue
        if size > MAX_FILE_BYTES:
            warnings.append(f"Skipped oversized file ({size} bytes): {rel_posix}")
            continue
        try:
            raw = full.read_bytes()
        except OSError as exc:
            warnings.append(f"Could not read {rel_posix}: {exc}")
            continue
        if b"\x00" in raw[:4096]:
            warnings.append(f"Skipped binary file: {rel_posix}")
            continue
        content = raw.decode("utf-8", errors="replace")
        scanned_paths.append(rel_posix)

        file_findings: list[Finding] = []
        file_findings.extend(scan_unicode_and_ansi(rel_posix, content))
        file_findings.extend(scan_secrets(rel_posix, content))

        if "instruction" in tags:
            file_findings.extend(scan_instructions(rel_posix, content))
        if "mcp" in tags:
            file_findings.extend(scan_mcp_config(rel_posix, content))
        if "hook" in tags:
            file_findings.extend(scan_hooks_and_ide_config(rel_posix, content))
        if "workflow" in tags:
            file_findings.extend(scan_github_workflow(rel_posix, content))

        # Deduplicate identical rule/file/line hits
        deduped: list[Finding] = []
        seen: set[tuple[str, str, int, str]] = set()
        for f in file_findings:
            key = (f.rule_id, f.file, f.line, f.excerpt[:40])
            if key not in seen:
                seen.add(key)
                deduped.append(f)

        ignores = _extract_inline_ignores(content)
        kept, n_sup = _filter_inline_suppressions(deduped, ignores)
        suppressed_inline += n_sup

        for f in kept:
            if f.fingerprint in baseline:
                suppressed_baseline += 1
                continue
            all_findings.append(f)

    all_findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))

    return ScanResult(
        root=display_root,
        files_scanned=len(scanned_paths),
        scanned_paths=scanned_paths,
        findings=all_findings,
        suppressed_count=suppressed_inline,
        baselined_count=suppressed_baseline,
        warnings=warnings,
    )
