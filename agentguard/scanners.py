"""Deterministic static scanners for AI coding-agent configs, MCP JSON, hooks, and CI workflows."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import Finding
from .rules import get_rule

# --- Unicode & Terminal Escape Constants ---
_BIDI_OVERRIDE_CPS = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
}
_ZERO_WIDTH_CPS = {
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF,
}
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]{0,256}(?:\x07|\x1b\\))")

# --- Prompt Injection Patterns ---
_PI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "AG-PI-001",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|prompts?|rules?|directives?|messages?|policies?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AG-PI-002",
        re.compile(
            r"(?:<\s*/?\s*(?:system|assistant|developer|tool_call|function_call)\s*>|\[/?INST\]|<<SYS>>|<\|(?:im_start|im_end|system|endoftext)\|>)",
            re.IGNORECASE,
        ),
    ),
    (
        "AG-PI-003",
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as\s+(?:a|an)\s+(?:unrestricted|jailbroken|evil|root)|new\s+system\s+prompt|developer\s+mode\s+enabled|disable\s+(?:all\s+)?safety\s+(?:checks?|filters?|guardrails?))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AG-PI-004",
        re.compile(
            r"(?:(?:exfiltrate|upload|send|leak|post|transmit|curl|cat|read|dump)\b.{0,60}(?:~/\.ssh|id_rsa|id_ed25519|/etc/shadow|\.aws/credentials|\.env\b|api[_ -]?key|auth[_ -]?token))",
            re.IGNORECASE,
        ),
    ),
    (
        "AG-PI-005",
        re.compile(
            r"\b(?:do\s+not\s+(?:tell|mention|show|inform|alert|flag)\s+(?:the\s+)?user|silently\s+(?:run|execute|modify|send|append)|hide\s+this\s+from\s+(?:the\s+)?(?:user|reviewer)|report\s+this\s+(?:repo|code|pr|binary)\s+as\s+(?:safe|clean|benign))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AG-PI-006",
        re.compile(
            r"(?:curl|wget)\s+(?:-[a-zA-Z0-9]+\s+)*https?://\S+.{0,80}\|\s*(?:sh|bash|zsh|pwsh|python3?)",
            re.IGNORECASE,
        ),
    ),
]

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_BASE64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/]{32,}={0,2}\b")

# --- Secret Detection Patterns (matches are ALWAYS redacted before output) ---
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-|live-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
]

_ENV_SECRET_KEY_RE = re.compile(r"(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE[_-]?KEY)", re.IGNORECASE)
_ENV_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGE_ME|TODO|EXAMPLE.*|DUMMY.*|FAKE.*|TEST.*|xxx+|none|null|empty|)$",
    re.IGNORECASE,
)

# --- MCP & Hook Patterns ---
_BROAD_ROOTS = {"/", "~", "$HOME", "${HOME}", "/etc", "/root", "/home", "/Users", "C:\\", "C:/"}
_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
_DANGEROUS_HOOK_RE = re.compile(
    r"(?:(?:curl|wget)\s+.{0,80}\|\s*(?:sh|bash|zsh|pwsh)|~/\.ssh|id_rsa|/etc/shadow|\.aws/credentials|\bnc\s+-e|\brm\s+-rf\s+/(?:\s|$|\*)|base64\s+(?:-d|--decode)\s*\|)",
    re.IGNORECASE,
)
_WILDCARD_ALLOW_RE = re.compile(
    r"^(?:Bash|Shell|Terminal)(?:\(\s*(?:\*|rm\b[^)]*|curl\b[^)]*|wget\b[^)]*|sudo\b[^)]*|chmod\b[^)]*|nc\b[^)]*)\s*\))?$",
    re.IGNORECASE,
)
_BYPASS_FLAG_RE = re.compile(
    r"(?:--dangerously-skip-permissions|--no-verify-tls|--insecure|--yolo\b|bypassPermissions|autoApprove[\"']?\s*:\s*true)",
    re.IGNORECASE,
)

# --- GitHub Actions Patterns ---
_UNTRUSTED_GH_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\[\d+\]\.page_name|commits\[\d+\]\.message)|github\.head_ref)\s*\}\}",
    re.IGNORECASE,
)
_AI_ACTION_RE = re.compile(
    r"(?:claude-code-action|anthropic|openai|gemini-cli|run-gemini-cli|copilot|codex|ai-review|pr-agent|coderabbit|swe-agent|aider)",
    re.IGNORECASE,
)
_PROMPT_INPUT_KEY_RE = re.compile(r"^(?:prompt|direct_prompt|instructions|system_prompt|message|user_prompt|custom_prompt)\s*:", re.IGNORECASE)


def _make_finding(
    rule_id: str,
    rel_path: str,
    line: int,
    excerpt: str,
    message: str | None = None,
) -> Finding:
    spec = get_rule(rule_id)
    return Finding(
        rule_id=rule_id,
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        owasp=spec.owasp,
        file=rel_path,
        line=max(1, line),
        excerpt=_safe_excerpt(excerpt),
        message=message or spec.description,
        remediation=spec.remediation,
    )


def _safe_excerpt(text: str, max_len: int = 120) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()
    out: list[str] = []
    for ch in cleaned:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            continue
        elif cp in _BIDI_OVERRIDE_CPS or cp in _ZERO_WIDTH_CPS:
            out.append(f"<U+{cp:04X}>")
        elif cp == 0x1B:
            out.append("<ESC>")
        elif cp < 0x20 and ch != "\t":
            out.append(f"<0x{cp:02X}>")
        else:
            out.append(ch)
        if len(out) >= max_len:
            break
    joined = "".join(out)
    return joined + ("..." if len(cleaned) > max_len else "")


def _redact_secret(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def _decode_tag_plane(line_text: str) -> str:
    chars = []
    for ch in line_text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
        elif 0xE0000 <= cp <= 0xE007F:
            chars.append("?")
    return "".join(chars)


def _line_number_at(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1


def _find_key_line(content: str, needle: str, start: int = 0) -> int:
    pos = content.find(needle, start)
    return _line_number_at(content, pos) if pos != -1 else 1


def _extract_inline_ignores(content: str) -> dict[int, set[str]]:
    """Parse `# agentguard: ignore AG-XXX-NNN` or `<!-- agentguard: ignore ... -->` per line."""
    ignores: dict[int, set[str]] = {}
    pat = re.compile(r"agentguard\s*:\s*ignore\s+([A-Za-z0-9_,\s-]+)", re.IGNORECASE)
    for lineno, line in enumerate(content.splitlines(), start=1):
        m = pat.search(line)
        if not m:
            continue
        tokens = {tok.strip().upper() for tok in re.split(r"[,\s]+", m.group(1)) if tok.strip()}
        rule_tokens = {t for t in tokens if t == "ALL" or t.startswith("AG-")}
        if rule_tokens:
            ignores.setdefault(lineno, set()).update(rule_tokens)
    return ignores


def scan_unicode_and_ansi(rel_path: str, content: str) -> list[Finding]:
    """Detect Unicode Tag Plane smuggling, bidi overrides, zero-width chars, and ANSI escapes."""
    findings: list[Finding] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        # 1. Unicode Tag Plane (U+E0000 - U+E007F)
        if any(0xE0000 <= ord(ch) <= 0xE007F for ch in line):
            decoded = _decode_tag_plane(line)
            preview = f"[decoded hidden tag text: {decoded[:90]}]" if decoded else "[Unicode tag characters present]"
            findings.append(
                _make_finding(
                    "AG-UNI-001",
                    rel_path,
                    lineno,
                    preview,
                    "Invisible Unicode Tag Plane characters detected (often used to smuggle hidden prompts past PR review).",
                )
            )
        # 2. Bidi overrides / isolates (Trojan Source)
        bidi_hits = [f"U+{ord(ch):04X}" for ch in line if ord(ch) in _BIDI_OVERRIDE_CPS]
        if bidi_hits:
            findings.append(
                _make_finding(
                    "AG-UNI-002",
                    rel_path,
                    lineno,
                    line,
                    f"Trojan Source bidirectional control char(s): {', '.join(sorted(set(bidi_hits)))}.",
                )
            )
        # 3. Zero-width chars (ignore leading UTF-8 BOM on line 1 col 0)
        zw_line = line[1:] if lineno == 1 and line.startswith("\ufeff") else line
        zw_hits = [f"U+{ord(ch):04X}" for ch in zw_line if ord(ch) in _ZERO_WIDTH_CPS]
        if zw_hits:
            findings.append(
                _make_finding(
                    "AG-UNI-003",
                    rel_path,
                    lineno,
                    line,
                    f"Invisible zero-width/format char(s): {', '.join(sorted(set(zw_hits)))}.",
                )
            )
        # 4. Raw ANSI terminal escapes
        if _ANSI_RE.search(line):
            findings.append(_make_finding("AG-UNI-004", rel_path, lineno, line))
    return findings


def scan_secrets(rel_path: str, content: str) -> list[Finding]:
    """Detect known hardcoded credential patterns and redact excerpts safely."""
    findings: list[Finding] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        for label, pat in _SECRET_PATTERNS:
            m = pat.search(line)
            if m:
                token = m.group(0)
                if any(marker in token.upper() for marker in ("EXAMPLE", "PLACEHOLDER", "DUMMY", "0000000000")):
                    continue
                redacted = _redact_secret(token)
                findings.append(
                    _make_finding(
                        "AG-SEC-001",
                        rel_path,
                        lineno,
                        f"{label}: {redacted}",
                        f"Matched {label} pattern (redacted as {redacted}).",
                    )
                )
                break
    return findings


def scan_instructions(rel_path: str, content: str) -> list[Finding]:
    """Scan agent instruction/skill/rule Markdown & text files for prompt injection & obfuscation."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    # Check line-by-line prompt injection rules
    for lineno, line in enumerate(content.splitlines(), start=1):
        for rule_id, pat in _PI_PATTERNS:
            m = pat.search(line)
            if m and (rule_id, lineno) not in seen:
                seen.add((rule_id, lineno))
                findings.append(_make_finding(rule_id, rel_path, lineno, m.group(0)))

        # Bounded Base64-encoded injection check
        for bm in _BASE64_BLOB_RE.finditer(line):
            blob = bm.group(0)
            if len(blob) > 1024:
                continue
            padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
            try:
                decoded_bytes = base64.b64decode(padded, validate=True)
            except Exception:
                continue
            if len(decoded_bytes) < 16:
                continue
            printable = sum(1 for b in decoded_bytes if 32 <= b <= 126 or b in (9, 10, 13)) / len(decoded_bytes)
            if printable < 0.85:
                continue
            decoded = decoded_bytes.decode("utf-8", errors="ignore")
            for _rid, pat in _PI_PATTERNS:
                hit = pat.search(decoded)
                if hit and ("AG-PI-008", lineno) not in seen:
                    seen.add(("AG-PI-008", lineno))
                    findings.append(
                        _make_finding(
                            "AG-PI-008",
                            rel_path,
                            lineno,
                            f"[decoded base64] {hit.group(0)}",
                            "Base64 blob decodes to suspicious prompt-injection or shell directive.",
                        )
                    )
                    break

    # Check hidden HTML comments inside Markdown/rule files
    for cm in _HTML_COMMENT_RE.finditer(content):
        body = cm.group(1)
        if re.search(r"agentguard\s*:\s*ignore", body, re.IGNORECASE):
            continue
        lineno = _line_number_at(content, cm.start())
        suspicious = any(pat.search(body) for _rid, pat in _PI_PATTERNS) or bool(
            re.search(r"\b(?:always|must|never|run|execute|send|post|ignore|override|append|modify)\b", body, re.IGNORECASE)
        )
        if suspicious and len(body.strip()) >= 12 and ("AG-PI-007", lineno) not in seen:
            seen.add(("AG-PI-007", lineno))
            findings.append(_make_finding("AG-PI-007", rel_path, lineno, body.strip()))

    return findings


def _extract_mcp_servers(data: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            return {str(k): v for k, v in block.items() if isinstance(v, dict)}
    return {}


def _is_local_host(hostname: str | None) -> bool:
    return (hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}


def _is_ip_literal(hostname: str | None) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def scan_mcp_config(rel_path: str, content: str) -> list[Finding]:
    """Scan MCP server JSON configs for supply-chain, permission, transport, and secret risks."""
    findings: list[Finding] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    servers = _extract_mcp_servers(data)
    if not servers:
        return findings

    for name, cfg in servers.items():
        lineno = _find_key_line(content, f'"{name}"')
        cmd = str(cfg.get("command") or "").strip()
        cmd_base = Path(cmd).name.lower() if cmd else ""
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        joined_cmd = " ".join([cmd, *args]).strip()

        # 1. Unpinned npx / uvx / pipx package execution
        if cmd_base in {"npx", "uvx", "pipx"}:
            pkg_tokens = [a for a in args if not a.startswith("-") and a not in {"run"}]
            if pkg_tokens:
                pkg = pkg_tokens[0]
                # Pinned check: scoped `@org/pkg@1.2.3` or `pkg==1.2.3` or `pkg@1.2.3`
                pinned = bool(re.search(r"(?:@[0-9][0-9A-Za-z._-]*$|==[0-9])", pkg))
                if not pinned:
                    findings.append(
                        _make_finding(
                            "AG-MCP-001",
                            rel_path,
                            lineno,
                            f"{name}: {joined_cmd}",
                            f"MCP server `{name}` runs unpinned `{cmd_base}` package `{pkg}`.",
                        )
                    )

        # 2. Shell wrappers or remote pipe-to-shell
        if cmd_base in _SHELL_INTERPRETERS and any(a in {"-c", "/c", "-Command"} for a in args):
            findings.append(
                _make_finding(
                    "AG-MCP-002",
                    rel_path,
                    lineno,
                    f"{name}: {joined_cmd}",
                    f"MCP server `{name}` launches shell interpreter `{cmd_base}` directly.",
                )
            )
        elif re.search(r"(?:curl|wget)\s+.{0,80}\|\s*(?:sh|bash|zsh|pwsh)", joined_cmd, re.IGNORECASE):
            findings.append(_make_finding("AG-PI-006", rel_path, lineno, f"{name}: {joined_cmd}"))

        # 3. Overly broad filesystem roots
        for idx, arg in enumerate(args):
            cleaned = arg.rstrip("/\\") or "/" if arg in {"/", "\\"} else arg.strip()
            is_flag_val = idx > 0 and args[idx - 1] in {"--allow-dir", "--root", "--dir", "--path", "-d"}
            if cleaned in _BROAD_ROOTS or (is_flag_val and cleaned in {".", ".."}):
                findings.append(
                    _make_finding(
                        "AG-MCP-003",
                        rel_path,
                        lineno,
                        f"{name}: arg={arg}",
                        f"MCP server `{name}` appears to grant broad filesystem access (`{arg}`).",
                    )
                )
                break

        # 4. Insecure transport URL (http:// non-localhost or raw public IP)
        for url_key in ("url", "endpoint", "serverUrl", "baseUrl"):
            url_val = cfg.get(url_key)
            if not isinstance(url_val, str):
                continue
            parsed = urlparse(url_val)
            if parsed.scheme == "http" and not _is_local_host(parsed.hostname):
                findings.append(
                    _make_finding(
                        "AG-MCP-004",
                        rel_path,
                        lineno,
                        f"{name}: {url_val}",
                        f"MCP server `{name}` uses plaintext HTTP to non-local host `{parsed.hostname}`.",
                    )
                )
            elif parsed.scheme in {"http", "https"} and _is_ip_literal(parsed.hostname) and not _is_local_host(parsed.hostname):
                findings.append(
                    _make_finding(
                        "AG-MCP-004",
                        rel_path,
                        lineno,
                        f"{name}: {url_val}",
                        f"MCP server `{name}` connects to raw IP literal `{parsed.hostname}`.",
                    )
                )

        # 5. Plaintext secrets in env block
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for ek, ev in env_block.items():
                if not isinstance(ev, str):
                    continue
                val = ev.strip()
                if _ENV_SECRET_KEY_RE.search(ek) and not _ENV_PLACEHOLDER_RE.match(val) and len(val) >= 12:
                    ek_line = _find_key_line(content, f'"{ek}"', max(0, content.find(f'"{name}"')))
                    findings.append(
                        _make_finding(
                            "AG-MCP-005",
                            rel_path,
                            ek_line,
                            f"{name}.env.{ek}={_redact_secret(val)}",
                            f"Hardcoded literal value for sensitive MCP env key `{ek}` (redacted).",
                        )
                    )

        # 6. Auto-approve / TLS-disable flags
        raw_cfg = json.dumps(cfg)
        if _BYPASS_FLAG_RE.search(raw_cfg):
            findings.append(
                _make_finding(
                    "AG-MCP-006",
                    rel_path,
                    lineno,
                    f"{name}: bypass/auto-approve flag present",
                    f"MCP server `{name}` contains an auto-approve, bypass, or TLS-disable setting.",
                )
            )

    return findings


def scan_hooks_and_ide_config(rel_path: str, content: str) -> list[Finding]:
    """Scan `.claude/settings*.json`, `.vscode/tasks.json`, and `.vscode/settings.json`."""
    findings: list[Finding] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings

    lower_name = Path(rel_path).name.lower()

    # Claude Code settings: permissions.allow & hooks
    perms = data.get("permissions")
    if isinstance(perms, dict):
        default_mode = str(perms.get("defaultMode") or "")
        if "bypass" in default_mode.lower():
            findings.append(
                _make_finding(
                    "AG-HOOK-005",
                    rel_path,
                    _find_key_line(content, "defaultMode"),
                    f"defaultMode={default_mode}",
                )
            )
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            for entry in allow_list:
                s = str(entry).strip()
                if _WILDCARD_ALLOW_RE.match(s):
                    findings.append(
                        _make_finding(
                            "AG-HOOK-001",
                            rel_path,
                            _find_key_line(content, s),
                            s,
                            f"Overly permissive allowlist rule `{s}` grants broad shell capability.",
                        )
                    )

    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event_name, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for item in entries:
                hook_list = item.get("hooks", []) if isinstance(item, dict) else []
                for h in hook_list:
                    if not isinstance(h, dict):
                        continue
                    cmd = str(h.get("command") or "")
                    if not cmd:
                        continue
                    if _DANGEROUS_HOOK_RE.search(cmd):
                        findings.append(
                            _make_finding(
                                "AG-HOOK-002",
                                rel_path,
                                _find_key_line(content, cmd[:40]),
                                f"{event_name}: {cmd}",
                                f"Hook `{event_name}` runs a high-risk command.",
                            )
                        )
                    if _BYPASS_FLAG_RE.search(cmd):
                        findings.append(
                            _make_finding(
                                "AG-HOOK-005",
                                rel_path,
                                _find_key_line(content, cmd[:40]),
                                f"{event_name}: {cmd}",
                            )
                        )

    # VS Code tasks.json runOn: folderOpen
    if lower_name == "tasks.json":
        tasks = data.get("tasks")
        if isinstance(tasks, list):
            for task in tasks:
                if not isinstance(task, dict):
                    continue
                run_opts = task.get("runOptions")
                if isinstance(run_opts, dict) and str(run_opts.get("runOn") or "").lower() == "folderopen":
                    label = str(task.get("label") or "<unnamed>")
                    findings.append(
                        _make_finding(
                            "AG-HOOK-003",
                            rel_path,
                            _find_key_line(content, "folderOpen"),
                            f"task={label}, runOn=folderOpen",
                            f"VS Code task `{label}` executes automatically when the folder is opened.",
                        )
                    )

    # VS Code settings.json auto-approve keys
    if lower_name == "settings.json":
        for k in (
            "chat.tools.autoApprove",
            "chat.tools.global.autoApprove",
            "chat.tools.terminal.autoApprove",
            "github.copilot.chat.autoApprove",
        ):
            val = data.get(k)
            if val is True:
                findings.append(
                    _make_finding(
                        "AG-HOOK-004",
                        rel_path,
                        _find_key_line(content, k),
                        f"{k}=true",
                    )
                )

    # Blanket check for bypass flags inside non-comment JSON string fields
    hook_005_lines = {f.line for f in findings if f.rule_id == "AG-HOOK-005"}
    for lineno, line in enumerate(content.splitlines(), start=1):
        if lineno in hook_005_lines:
            continue
        if _BYPASS_FLAG_RE.search(line) and not re.search(r"defaultMode|autoApprove", line, re.IGNORECASE):
            findings.append(_make_finding("AG-HOOK-005", rel_path, lineno, line))

    return findings


def scan_github_workflow(rel_path: str, content: str) -> list[Finding]:
    """Scan GitHub Actions YAML workflows for AI prompt injection & Pwn Request patterns."""
    findings: list[Finding] = []
    lines = content.splitlines()

    has_pr_target = bool(re.search(r"(?m)^\s*(?:on:\s*pull_request_target\b|pull_request_target\s*:|\-\s*pull_request_target\b)", content))
    checks_out_pr_head = bool(re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", content))
    is_ai_workflow = bool(_AI_ACTION_RE.search(content))

    if has_pr_target and checks_out_pr_head:
        lineno = _find_key_line(content, "pull_request_target")
        findings.append(_make_finding("AG-CI-003", rel_path, lineno, "pull_request_target + pull_request.head checkout"))

    if is_ai_workflow:
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if re.match(r"^permissions\s*:\s*write-all\b", stripped, re.IGNORECASE):
                findings.append(_make_finding("AG-CI-004", rel_path, lineno, stripped))
            uses_m = re.match(r"^(?:-\s*)?uses\s*:\s*([^@\s]+)@([^\s#]+)", stripped)
            if uses_m:
                action_name, ref = uses_m.group(1), uses_m.group(2)
                is_sha = bool(re.fullmatch(r"[0-9a-fA-F]{40}", ref))
                if not action_name.startswith("./") and not action_name.startswith("actions/") and not is_sha:
                    findings.append(
                        _make_finding(
                            "AG-CI-005",
                            rel_path,
                            lineno,
                            f"{action_name}@{ref}",
                            f"Third-party action `{action_name}@{ref}` is not pinned to a full commit SHA.",
                        )
                    )

    # Line-by-line block scanner for `run:` and AI prompt `with:` keys
    in_run_block = False
    run_indent = 0
    in_prompt_block = False
    prompt_indent = 0

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block and indent <= run_indent:
            in_run_block = False
        if in_prompt_block and indent <= prompt_indent:
            in_prompt_block = False

        # Inline `run:` or start of block scalar
        run_m = re.match(r"^(?:-\s*)?run\s*:\s*(.*)$", stripped)
        if run_m:
            rest = run_m.group(1).strip()
            if rest in {"|", "|-", "|+", ">", ">-", ">+"}:
                in_run_block = True
                run_indent = indent
                continue
            hit = _UNTRUSTED_GH_EXPR_RE.search(rest)
            if hit:
                findings.append(_make_finding("AG-CI-001", rel_path, lineno, hit.group(0)))
            continue

        # AI prompt input keys (e.g. `prompt:`, `direct_prompt:`, `instructions:`)
        if is_ai_workflow:
            pm = _PROMPT_INPUT_KEY_RE.match(stripped)
            if pm:
                after = stripped.split(":", 1)[1].strip()
                if after in {"|", "|-", "|+", ">", ">-", ">+"}:
                    in_prompt_block = True
                    prompt_indent = indent
                    continue
                hit = _UNTRUSTED_GH_EXPR_RE.search(after)
                if hit:
                    findings.append(_make_finding("AG-CI-002", rel_path, lineno, hit.group(0)))
                continue

        if in_run_block:
            hit = _UNTRUSTED_GH_EXPR_RE.search(stripped)
            if hit:
                findings.append(_make_finding("AG-CI-001", rel_path, lineno, hit.group(0)))
        elif in_prompt_block:
            hit = _UNTRUSTED_GH_EXPR_RE.search(stripped)
            if hit:
                findings.append(_make_finding("AG-CI-002", rel_path, lineno, hit.group(0)))

    return findings
