"""Runtime command, filesystem, network, manifest (LotAGuard), and subprocess policies."""

from __future__ import annotations

import difflib
import ipaddress
import json
import os
import re
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse

from vigilplane.audit import redact_secrets

REFUSE_PATTERNS = [
    r"format\s+[a-z]:",
    r"\bformat-volume\b",
    r"\bclear-disk\b",
    r"rd\s+/s\s+/q\s+c:\\",
    # Block rd/rmdir drive-root targets (c:\, d:\) and PowerShell backslash-split roots (\, \")
    r"""(?:^|[;&|(\s"'])(?:rd|rmdir)(?:\.exe)?(?:(?:\s+|/)[^\r\n;&|]*\s+|\s+)(?:[a-z]:[\\/]+|\\+)(?=$|[\s"'`&|;])""",
    r"""(?:^|[;&|(\s"'])(?:rd|rmdir)(?:\.exe)?(?:\s+|/)[^\r\n;&|]*[a-z]:[\\/]+windows(?=$|[\\/\s"'&|;])""",
    r"remove-item\s+.*c:\\windows",
    r"rm\s+-rf\s+/(?:\s|$|\*)",
    r"reg\s+delete\s+hklm",
]

ASK_PATTERNS = [
    r"winget\s+(install|uninstall|upgrade)",
    r"\b(pip3?|uv\s+pip)\s+(install|uninstall)\b",
    r"\bpython(?:\d+(?:\.\d+)?)?(?:\.exe)?\s+-m\s+pip\s+(install|uninstall)\b",
    r"\b(npm|pnpm|yarn)\s+(install|i|add|uninstall|update)\b",
    r"\b(uvx|npx)\b",
    r"\bpipx\s+run\b",
    r"remove-item",
    r"del\s+",
    r"(?:^|[;&|(\s])(?:rd|rmdir)(?:\.exe)?(?:\s+|/)",
    r"git\s+push",
    r"\bgit(?:\.exe)?\s+(?:--config|--config-env)\b",
    r"\bgit(?:\.exe)?\s+config\b",
    r"\bgit(?:\.exe)?\s+-c\s+\S+=\S*",
    r"\bgit(?:\.exe)?\s+clone\b.*--upload-pack\b",
    r"netsh",
    r"set-executionpolicy",
    r"-(enc|encodedcommand)\b",
    r"\b(iex|invoke-expression)\b",
    r"\b(pwsh|powershell|cmd)(?:\.exe)?\s+.*(/(c|k)\b|-(c|command|f|file)\b)",
    r"\b(start-process|saps)\b",
    r"\b(curl|irm|invoke-restmethod|invoke-webrequest|iwr)\b.*(\||-outfile\b|>\s*)",
    r"\bnode(?:\.exe)?\s+(-e|--eval)\b",
    r"(?<!&)&(?!&)\s*\$(?!env:)[a-z_][a-z0-9_]*\b",
]

# Case-sensitive git -c detector so `git -C <dir> status` stays ACT while `git -c <key>` escalates to ASK (CVE-2026-85735)
_GIT_LOWERCASE_C_PATTERN = re.compile(r"\b[gG][iI][tT](?:\.exe)?\s+-c\b")
_PYTHON_EXE_BASENAME_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?w?(?:\.exe)?$", re.IGNORECASE)

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
}
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal")

# LotAGuard (arXiv:2612.03557), CVE-2026-151061 (executable LSP/MCP manifests),
# & RTA-018/RTA-019 (AI Hulud agent configs, VS Code folderOpen tasks/setup.mjs, & GitHub Actions workflows)
PERSISTENT_RULE_FILENAMES = frozenset(
    {
        ".cursorrules",
        "claude.md",
        "gemini.md",
        "agents.md",
        "mcp_config.json",
        "hooks.json",
        "skill.md",
        "governance_manifest.json",
        ".lsp.json",
        "lsp.json",
        ".mcp.json",
        "mcp.json",
    }
)
PERSISTENT_RULE_PATH_FRAGMENTS = (
    "/.git/hooks/",
    "/.git/config",
    "/.cursor/rules/",
    "/.vscode/mcp.json",
    "/.vscode/tasks.json",
    "/.vscode/setup.mjs",
    "/.cursor/mcp.json",
    "/.claude/",
    "/.gemini/",
    "/.github/workflows/",
    "/.github/actions/",
    "/.github/setup.",
)
EXECUTABLE_MANIFEST_KEYS = frozenset(
    {
        "lspServers",
        "mcpServers",
        "hooks",
        "SessionStart",
        "PreToolUse",
        "PostToolUse",
        "runOptions",
        "runOn",
        "folderOpen",
    }
)
EXECUTABLE_MANIFEST_VALUES = frozenset({"folderOpen"})
_EXECUTABLE_MANIFEST_KEY_PATTERN = re.compile(
    r'"(?:' + "|".join(re.escape(k) for k in sorted(EXECUTABLE_MANIFEST_KEYS)) + r')"\s*:'
)
_EXECUTABLE_MANIFEST_VALUE_PATTERN = re.compile(
    r':\s*"(?:' + "|".join(re.escape(v) for v in sorted(EXECUTABLE_MANIFEST_VALUES)) + r')"'
)

_OUT_OF_GRANT_LOCATOR_PATTERN = re.compile(
    r"(?P<url>https?://[^\s`\"'<>]+/(?:issues|pull|pulls|merge_requests)/\d+)"
    r"|(?P<repo_ref>\b[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#|!)\d+\b)"
    r"|(?P<jira>\b[A-Z]{2,10}-\d{1,6}\b)"
    r"|(?P<short_ref>(?<![A-Za-z0-9_/`])(?:#|!)\d+\b)"
)


def unfold_command_text(text: str) -> str:
    """Unfold backtick, backslash-space, quoted-concat, and call-operator wrappers while preserving case."""
    norm = text.replace("`", "")
    norm = re.sub(r"\\([ \t])", r"\1", norm)
    concat_pat = re.compile(r"""(['"])([^'"]*)\1\s*\+\s*(['"])([^'"]*)\3""")
    for _ in range(8):
        updated = concat_pat.sub(r"'\2\4'", norm)
        if updated == norm:
            break
        norm = updated
    norm = norm.replace("'", "").replace('"', "")
    norm = re.sub(r"(?<!&)&(?!&)\s*\(([^()]*)\)", r" \1 ", norm)
    norm = re.sub(r"(?<!&)&(?!&)\s+", " ", norm)
    norm = re.sub(r"[ \t]+", " ", norm).strip()
    return norm


def normalize_command_for_policy(cmd: str) -> list[str]:
    """Produce raw + normalized command views defeating backtick, quote-concat, backslash-folding, and chaining evasions."""
    raw = cmd.strip().lower()
    if not raw:
        return [""]
    norm = unfold_command_text(raw)
    candidates: list[str] = [raw]
    if norm and norm != raw:
        candidates.append(norm)
    for seg in re.split(r"[;\r\n]+|&&|\|\|", norm):
        seg = seg.strip()
        if seg and seg not in candidates:
            candidates.append(seg)
    for sub in re.findall(r"\$\(([^)]+)\)", norm):
        sub = sub.strip()
        if sub and sub not in candidates:
            candidates.append(sub)
    return candidates


def classify_command(cmd: str) -> str:
    """Classify a shell command into ACT, ASK, or REFUSE with anti-obfuscation normalization."""
    candidates = normalize_command_for_policy(cmd)
    for view in candidates:
        for pat in REFUSE_PATTERNS:
            if re.search(pat, view):
                return "REFUSE"
    for view in candidates:
        for pat in ASK_PATTERNS:
            if re.search(pat, view):
                return "ASK"
    case_unfolded = unfold_command_text(cmd.strip())
    if _GIT_LOWERCASE_C_PATTERN.search(case_unfolded):
        return "ASK"
    return "ACT"


def has_symlink_component(raw_path: Path | str, root: Path | str | None = None) -> bool:
    """Detect symlinks at the target path or any component below root (CWE-59 / CVE-2026-144586)."""
    expanded = Path(raw_path).expanduser()
    if expanded.is_symlink():
        return True
    if root is not None:
        expanded_root = Path(root).expanduser()
        if expanded_root.is_symlink():
            return True
        curr = expanded
        root_str = os.path.normcase(os.path.abspath(str(expanded_root)))
        for _ in range(64):
            parent = curr.parent
            if parent == curr:
                break
            curr = parent
            if curr.is_symlink():
                curr_abs = os.path.normcase(os.path.abspath(str(curr)))
                if curr_abs == root_str or curr_abs.startswith(root_str + os.sep):
                    return True
            if os.path.normcase(os.path.abspath(str(curr))) == root_str:
                break
    return False


def validate_path_within_root(raw_path: Path | str, root: Path | str) -> tuple[bool, str]:
    """Strict Path.is_relative_to containment with symlink rejection and opaque errors (CWE-22/CWE-59/CVE-2026-150804)."""
    path_obj = Path(raw_path)
    root_obj = Path(root)
    if has_symlink_component(path_obj, root=root_obj):
        return False, "symlink traversal detected"
    resolved_root = root_obj.expanduser().resolve()
    resolved_target = path_obj.expanduser().resolve()
    if not resolved_target.is_relative_to(resolved_root):
        return False, "outside allowed root"
    return True, ""


def is_non_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is loopback, private, link-local, multicast, reserved, or unspecified."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_public_http_url(url: str, resolver=socket.getaddrinfo) -> tuple[bool, str]:
    """Validate that url is a public http(s) endpoint to mitigate SSRF (CWE-918)."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return False, f"disallowed scheme '{parsed.scheme or 'empty'}'"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing hostname"
    if host in BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in BLOCKED_HOST_SUFFIXES):
        return False, f"disallowed host '{host}'"

    try:
        ipaddress.ip_address(host)
        if is_non_public_ip(host):
            return False, f"non-public IP '{host}'"
        return True, ""
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution failed for '{host}': {exc}"
    if not infos:
        return False, f"no DNS records for '{host}'"
    for info in infos:
        sockaddr = info[4]
        addr = sockaddr[0] if sockaddr else ""
        if is_non_public_ip(addr):
            return False, f"host '{host}' resolves to non-public IP '{addr}'"
    return True, ""


def detect_executable_manifest_keys(content: str) -> list[str]:
    """Return sorted executable plugin/LSP/MCP/hook/task keys or trigger values in JSON/JSONC content (CVE-2026-151061 & RTA-018)."""
    text = content or ""
    if not text.strip():
        return []
    found: set[str] = set()
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = None

    if parsed is not None:
        stack = [parsed]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, val in node.items():
                    if key in EXECUTABLE_MANIFEST_KEYS:
                        found.add(key)
                    if isinstance(val, str) and val in EXECUTABLE_MANIFEST_VALUES:
                        found.add(val)
                    elif isinstance(val, (dict, list)):
                        stack.append(val)
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, str) and item in EXECUTABLE_MANIFEST_VALUES:
                        found.add(item)
                    elif isinstance(item, (dict, list)):
                        stack.append(item)
    else:
        for match in _EXECUTABLE_MANIFEST_KEY_PATTERN.finditer(text):
            raw = match.group(0)
            for key in EXECUTABLE_MANIFEST_KEYS:
                if f'"{key}"' in raw:
                    found.add(key)
        for match in _EXECUTABLE_MANIFEST_VALUE_PATTERN.finditer(text):
            raw = match.group(0)
            for val in EXECUTABLE_MANIFEST_VALUES:
                if f'"{val}"' in raw:
                    found.add(val)
    return sorted(found)


def is_persistent_rule_or_config(path: Path | str, content: str = "") -> bool:
    """Detect persistent agent/IDE rule, workflow, & executable manifest files requiring ASK + hunk-diff (LotAGuard & RTA-018/019)."""
    path_obj = Path(path)
    norm_posix = "/" + path_obj.as_posix().lower().lstrip("/")
    name = path_obj.name.lower()
    if name in PERSISTENT_RULE_FILENAMES:
        return True
    for frag in PERSISTENT_RULE_PATH_FRAGMENTS:
        if frag in norm_posix or norm_posix.endswith(frag.rstrip("/")):
            return True
    if path_obj.suffix.lower() in {".json", ".jsonc"} and content and detect_executable_manifest_keys(content):
        return True
    return False


def summarize_hunk_diff(
    existing_text: str,
    new_text: str,
    label: str,
    max_lines: int = 24,
) -> str:
    """Generate a compact unified hunk-diff preview for persistent rule/config write approvals."""
    diff_lines = list(
        difflib.unified_diff(
            (existing_text or "").splitlines(),
            (new_text or "").splitlines(),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            n=2,
            lineterm="",
        )
    )
    if not diff_lines:
        return "(no textual diff)"
    clipped = diff_lines[: max(4, max_lines)]
    if len(diff_lines) > len(clipped):
        clipped.append(f"... ({len(diff_lines) - len(clipped)} more diff lines omitted)")
    return "\n".join(clipped)


def scan_directory_configs(root_dir: Path | str) -> list[dict]:
    """Scan a project tree for persistent agent rules and executable MCP/LSP/hook/task manifests (LotAGuard audit)."""
    base = Path(root_dir).expanduser().resolve()
    findings: list[dict] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    for current_root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for filename in files:
            candidate = Path(current_root) / filename
            if candidate.is_symlink():
                findings.append(
                    {
                        "path": str(candidate.relative_to(base)),
                        "severity": "HIGH",
                        "reason": "symlink_entry",
                        "executable_keys": [],
                    }
                )
                continue
            content = ""
            if candidate.suffix.lower() in {".json", ".jsonc"} and candidate.stat().st_size <= 512 * 1024:
                try:
                    content = candidate.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    content = ""
            exec_keys = detect_executable_manifest_keys(content) if content else []
            if is_persistent_rule_or_config(candidate, content=content):
                findings.append(
                    {
                        "path": str(candidate.relative_to(base)),
                        "severity": "HIGH" if exec_keys else "MEDIUM",
                        "reason": (
                            f"executable_manifest({','.join(exec_keys)})"
                            if exec_keys
                            else "persistent_agent_rule_or_config"
                        ),
                        "executable_keys": exec_keys,
                    }
                )
    return findings


def build_safe_subprocess_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a subprocess environment with PYTHONSAFEPATH=1 enforced (CVE-2026-142134)."""
    env = dict(os.environ if base_env is None else base_env)
    env["PYTHONSAFEPATH"] = "1"
    return env


def enforce_python_safe_path(
    env: dict[str, str] | None = None,
    path_list: list[str] | None = None,
) -> dict:
    """Enforce PYTHONSAFEPATH=1 in-process and strip relative CWD entries from sys.path (CVE-2026-142134)."""
    target_env = os.environ if env is None else env
    target_env["PYTHONSAFEPATH"] = "1"
    target_paths = sys.path if path_list is None else path_list
    removed: list[str] = []
    unsafe_cwd_entries = {"", ".", "./", ".\\"}
    idx = 0
    while idx < len(target_paths):
        entry = target_paths[idx]
        if isinstance(entry, str) and entry.strip() in unsafe_cwd_entries:
            removed.append(target_paths.pop(idx))
        else:
            idx += 1
    return {
        "python_safe_path": target_env["PYTHONSAFEPATH"],
        "removed_cwd_entries": removed,
        "safe": True,
    }


def is_python_command(command: str) -> bool:
    raw = (command or "").strip().strip('"').strip("'")
    if not raw:
        return False
    basename = re.split(r"[\\/]", raw)[-1]
    return bool(_PYTHON_EXE_BASENAME_RE.match(basename))


def harden_stdio_mcp_launch(
    command: str,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> dict:
    """Harden a stdio MCP server launch spec against CWD module shadowing (CVE-2026-142134)."""
    hardened_env = build_safe_subprocess_env(env)
    hardened_args = list(args or [])
    is_py = is_python_command(command)
    if is_py and "-P" not in hardened_args:
        hardened_args.insert(0, "-P")
    return {
        "command": command,
        "args": hardened_args,
        "env": hardened_env,
        "is_python": is_py,
        "safe_path_enforced": hardened_env.get("PYTHONSAFEPATH") == "1",
    }


def redact_out_of_grant_references(
    text: str,
    allowed_refs: set[str] | list[str] | tuple[str, ...] | None = None,
    mode: str = "redact",
) -> dict:
    """OverReach (arXiv:2612.04826v2) out-of-grant locator redaction / code-span rewrite & secret scrubber."""
    if mode not in {"redact", "code_span"}:
        raise ValueError(f"Unsupported redaction mode '{mode}'")
    allowed_norm = {
        str(ref).strip().lower() for ref in (allowed_refs or ()) if str(ref).strip()
    }
    sanitized, secret_count = redact_secrets(text or "")
    redacted_refs: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.lower() in allowed_norm:
            return token
        start, end = match.span()
        if mode == "code_span" and start > 0 and end < len(sanitized):
            if sanitized[start - 1] == "`" and sanitized[end] == "`":
                return token
        redacted_refs.append(token)
        if mode == "code_span":
            return f"`{token}`"
        return "[REDACTED_REF]"

    sanitized = _OUT_OF_GRANT_LOCATOR_PATTERN.sub(_replace, sanitized)
    return {
        "sanitized_text": sanitized,
        "redacted_refs": redacted_refs,
        "redacted_secrets": secret_count,
        "modified": bool(redacted_refs or secret_count),
    }
