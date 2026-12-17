"""High-level VigilPlaneGuard facade for protecting MCP tools, CLI runners, and AI agents."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable

from vigilplane.audit import AuditLedger, format_opaque_denial, sha256_bytes
from vigilplane.oracle import ACPSessionOracle
from vigilplane.permits import PermitAuthority, compute_operation_digest
from vigilplane.policy import (
    classify_command,
    detect_executable_manifest_keys,
    harden_stdio_mcp_launch,
    is_persistent_rule_or_config,
    summarize_hunk_diff,
    validate_path_within_root,
    validate_public_http_url,
)


class VigilPlaneGuard:
    """Drop-in runtime security firewall for MCP servers and autonomous AI agents.

    Wraps filesystem writes, shell executions, URL fetches, and arbitrary tool calls
    with ACT / ASK / REFUSE enforcement, cryptographic single-use permits, LotAGuard
    manifest protection, and a tamper-evident SHA-256 hash-chained audit ledger.
    """

    def __init__(
        self,
        workspace_root: Path | str,
        state_dir: Path | str | None = None,
        governed_files: Iterable[str] = (),
        require_pinned_manifest: bool = True,
    ) -> None:
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        self.state_dir = (
            Path(state_dir).expanduser().resolve()
            if state_dir is not None
            else (self.workspace_root / ".vigilplane")
        )
        self.ledger = AuditLedger(self.state_dir / "tool_audit.jsonl")
        self.permits = PermitAuthority(self.state_dir, ledger=self.ledger)
        self.governed_files = tuple(governed_files)
        self.require_pinned_manifest = require_pinned_manifest

    def pin_governance(self, governed_files: Iterable[str] | None = None) -> dict:
        """Pin SHA-256 hashes of critical policy/control-plane files."""
        targets = tuple(governed_files) if governed_files is not None else self.governed_files
        return self.permits.pin_governance_manifest(self.workspace_root, targets)

    def create_session_oracle(
        self,
        session_id: str,
        delegation_quota_limits: dict[str, int] | None = None,
    ) -> ACPSessionOracle:
        """Create a session-scoped ACPSessionOracle linked to this guard's audit ledger."""
        return ACPSessionOracle(
            session_id=session_id,
            delegation_quota_limits=delegation_quota_limits,
            ledger=self.ledger,
        )

    def check_command(self, command: str, approval_token: str = "") -> dict:
        """Evaluate a shell command against ACT / ASK / REFUSE and optional single-use permit."""
        tier = classify_command(command)
        canonical_args = {"command": command.strip()}
        digest = compute_operation_digest("run_shell", canonical_args)

        if tier == "REFUSE":
            self.ledger.record("run_shell", "REFUSE", f"blocked_command={command[:120]}")
            return {
                "allowed": False,
                "decision": "REFUSE",
                "operation_digest": digest,
                "reason": "POLICY_REFUSE: Destructive or prohibited command blocked.",
            }

        if tier == "ASK":
            if not approval_token:
                self.ledger.record("run_shell", "ASK", f"approval_required={command[:120]}")
                return {
                    "allowed": False,
                    "decision": "ASK",
                    "operation_digest": digest,
                    "reason": f"POLICY_ASK: Command requires out-of-band permit (digest={digest[:16]}).",
                }
            ok, msg = self.permits.consume_permit(
                approval_token,
                "run_shell",
                canonical_args,
                require_pinned_manifest=self.require_pinned_manifest,
            )
            if not ok:
                self.ledger.record("run_shell", "REFUSE", f"permit_denied={msg}")
                return {
                    "allowed": False,
                    "decision": "REFUSE",
                    "operation_digest": digest,
                    "reason": f"POLICY_REFUSE: {msg}",
                }
            self.ledger.record("run_shell", "ACT", f"approved_command={command[:120]}")
            return {
                "allowed": True,
                "decision": "ACT",
                "operation_digest": digest,
                "reason": msg,
            }

        self.ledger.record("run_shell", "ACT", f"command={command[:120]}")
        return {
            "allowed": True,
            "decision": "ACT",
            "operation_digest": digest,
            "reason": "Allowed under ACT tier.",
        }

    def check_file_write(
        self,
        file_path: Path | str,
        content: str,
        approval_token: str = "",
    ) -> dict:
        """Evaluate a file write for root confinement, symlink escape, and LotAGuard manifest poisoning."""
        raw_path = Path(file_path).expanduser()
        within, err = validate_path_within_root(raw_path, self.workspace_root)
        if err == "symlink traversal detected":
            self.ledger.record("write_file", "REFUSE", "symlink_traversal_blocked")
            return {
                "allowed": False,
                "decision": "REFUSE",
                "reason": "POLICY_REFUSE: Symlink traversal blocked (opaque confinement).",
            }

        resolved = raw_path.resolve()
        content_sha = sha256_bytes((content or "").encode("utf-8"))
        canonical_args = {"file_path": str(resolved), "content_sha256": content_sha}
        digest = compute_operation_digest("write_file", canonical_args)
        persistent = is_persistent_rule_or_config(resolved, content=content)
        exec_keys = (
            detect_executable_manifest_keys(content)
            if resolved.suffix.lower() in {".json", ".jsonc"}
            else []
        )

        needs_ask = (not within) or persistent
        if needs_ask:
            existing_text = ""
            if resolved.is_file():
                try:
                    existing_text = resolved.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    existing_text = ""
            hunk_diff = (
                summarize_hunk_diff(existing_text, content, resolved.name) if persistent else ""
            )
            if not approval_token:
                detail = (
                    f"lotaguard_manifest_or_rule keys={','.join(exec_keys) or 'rule'}"
                    if persistent
                    else "outside_workspace_root"
                )
                self.ledger.record("write_file", "ASK", detail)
                return {
                    "allowed": False,
                    "decision": "ASK",
                    "operation_digest": digest,
                    "lotaguard_triggered": persistent,
                    "executable_keys": exec_keys,
                    "hunk_diff": hunk_diff,
                    "reason": (
                        f"POLICY_ASK: LotAGuard gated persistent rule/executable manifest ({resolved.name})."
                        if persistent
                        else "POLICY_ASK: Target path is outside allowed workspace root."
                    ),
                }
            ok, msg = self.permits.consume_permit(
                approval_token,
                "write_file",
                canonical_args,
                require_pinned_manifest=self.require_pinned_manifest,
            )
            if not ok:
                self.ledger.record("write_file", "REFUSE", f"permit_denied={msg}")
                return {
                    "allowed": False,
                    "decision": "REFUSE",
                    "operation_digest": digest,
                    "reason": f"POLICY_REFUSE: {msg}",
                }
            self.ledger.record("write_file", "ACT", f"approved_write={resolved.name}")
            return {
                "allowed": True,
                "decision": "ACT",
                "operation_digest": digest,
                "reason": msg,
            }

        self.ledger.record("write_file", "ACT", f"workspace_write={resolved.name}")
        return {
            "allowed": True,
            "decision": "ACT",
            "operation_digest": digest,
            "reason": "Allowed inside workspace root.",
        }

    def check_url(self, url: str) -> dict:
        """Validate outbound HTTP(S) target against SSRF / private IP / metadata endpoints."""
        ok, err = validate_public_http_url(url)
        if not ok:
            self.ledger.record("web_fetch", "REFUSE", f"ssrf_blocked={err}")
            return {
                "allowed": False,
                "decision": "REFUSE",
                "reason": f"POLICY_REFUSE: Outbound URL blocked ({err}).",
            }
        self.ledger.record("web_fetch", "ACT", f"public_url_allowed={url[:120]}")
        return {
            "allowed": True,
            "decision": "ACT",
            "reason": "Public HTTP(S) endpoint verified.",
        }

    def harden_mcp_command(
        self,
        command: str,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict:
        """Harden a stdio MCP server launch command with PYTHONSAFEPATH=1 and -P."""
        spec = harden_stdio_mcp_launch(command, args=args, env=env)
        self.ledger.record(
            "harden_mcp_launch",
            "ACT",
            f"cmd={command} python={spec['is_python']} safe_path={spec['safe_path_enforced']}",
        )
        return spec

    def protect_tool(self, tool_name: str, require_permit: bool = True) -> Callable:
        """Decorator protecting any Python/MCP tool with out-of-band SHA-256 permit enforcement."""

        def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            def _wrapped(*args: Any, approval_token: str = "", **kwargs: Any) -> Any:
                canonical_args = {"args": list(args), "kwargs": kwargs}
                if require_permit:
                    ok, msg = self.permits.consume_permit(
                        approval_token,
                        tool_name,
                        canonical_args,
                        require_pinned_manifest=self.require_pinned_manifest,
                    )
                    if not ok:
                        digest = compute_operation_digest(tool_name, canonical_args)
                        self.ledger.record(tool_name, "REFUSE", f"permit_denied={msg}")
                        raise PermissionError(
                            f"POLICY_REFUSE: {msg} (tool={tool_name}, digest={digest[:16]})"
                        )
                result = fn(*args, **kwargs)
                self.ledger.record(tool_name, "ACT", f"executed={tool_name}")
                return result

            _wrapped.__name__ = fn.__name__
            _wrapped.__doc__ = fn.__doc__
            return _wrapped

        return _decorator

    def format_opaque_denial(
        self,
        tool_name: str,
        decision: str,
        internal_detail: str,
        state_action: str = "pause",
    ) -> dict:
        """Record full denial diagnostics to this guard's audit ledger and return an opaque denial."""
        return format_opaque_denial(
            tool_name=tool_name,
            decision=decision,
            internal_detail=internal_detail,
            state_action=state_action,
            ledger=self.ledger,
        )

