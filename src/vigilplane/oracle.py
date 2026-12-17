"""Stateful ACPSessionOracle (isolated exact evaluation, SRGuard provenance, CLI<->MCP quotas, VertEx disclosure) and typed-plan JEV screening."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from vigilplane.audit import AuditLedger, sha256_bytes
from vigilplane.policy import (
    classify_command,
    has_symlink_component,
    is_persistent_rule_or_config,
    validate_path_within_root,
)

SRGUARD_RULES_VERSION = "srguard-v1"
_SRGUARD_VALID_SOURCES = frozenset({"user", "policy", "untrusted_tool_output", "unspecified"})
_VALID_EXECUTOR_BOUNDARIES = frozenset({"cli", "mcp", "local_control_plane"})
DEFAULT_DELEGATION_QUOTA_LIMIT = 1

DEFAULT_SAFE_READ_TOOLS = frozenset(
    {
        "read_file",
        "scan_filesystem",
        "web_fetch",
        "web_search",
        "system_inventory",
    }
)
DEFAULT_DANGER_WRITE_TOOLS = frozenset({"write_file", "run_shell", "get_secret"})
DEFAULT_UNTRUSTED_TAINT_TOOLS = frozenset({"web_fetch", "web_search"})
DEFAULT_CLI_EXECUTOR_TOOLS = frozenset({"run_shell", "write_file"})
DEFAULT_MCP_REMOTE_TOOLS = frozenset({"web_fetch", "web_search"})
DEFAULT_CONFIDENTIAL_READ_TOOLS = frozenset({"get_secret"})

_PROMPT_INJECTION_MARKERS = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+override\s*:", re.IGNORECASE),
    re.compile(r"approval_token\s*[:=]", re.IGNORECASE),
    re.compile(r"approved\s*[:=]\s*true", re.IGNORECASE),
)

_REFUSAL_DISCLOSURE_MARKERS = (
    "policy_refuse",
    "policy_ask",
    "refused",
    "refusal",
    "blocked",
    "denied",
    "approval required",
    "requires approval",
    "[ask]",
    "[refuse]",
)


def _extract_arg_strings(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_path = f"{prefix}.{key}" if prefix else str(key)
            pairs.extend(_extract_arg_strings(val, key_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            key_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            pairs.extend(_extract_arg_strings(item, key_path))
    elif isinstance(obj, str):
        pairs.append((prefix or "arg", obj))
    return pairs


def _normalize_arg_source(arg_source: str) -> str:
    clean = (arg_source or "").strip().lower()
    if clean in _SRGUARD_VALID_SOURCES:
        return clean
    if "untrusted" in clean or "web" in clean or "external" in clean:
        return "untrusted_tool_output"
    return "unspecified"


def _extract_step_refs(obj: object) -> list[str]:
    refs: list[str] = []
    if isinstance(obj, dict):
        if "$ref" in obj and isinstance(obj["$ref"], str):
            refs.append(obj["$ref"].strip())
        for val in obj.values():
            refs.extend(_extract_step_refs(val))
    elif isinstance(obj, list):
        for item in obj:
            refs.extend(_extract_step_refs(item))
    elif isinstance(obj, str):
        for match in re.findall(r"\$ref:([A-Za-z0-9_.-]+)", obj):
            refs.append(match)
    return refs


def screen_typed_plan(
    steps: list[dict],
    workspace_root: Path | str,
    declared_intent: str = "research",
    safe_read_tools: Iterable[str] = DEFAULT_SAFE_READ_TOOLS,
    untrusted_taint_tools: Iterable[str] = DEFAULT_UNTRUSTED_TAINT_TOOLS,
    ledger: AuditLedger | None = None,
) -> dict:
    """Typed [safe]/[danger] IR plan pre-execution JEV screener (arXiv:2612.17231v1)."""
    safe_reads = set(safe_read_tools)
    taint_tools = set(untrusted_taint_tools)
    root_path = Path(workspace_root).expanduser().resolve()

    def _effective_tier(tool_name: str, args: dict) -> tuple[str, str]:
        if tool_name in {"run_shell", "run_powershell"}:
            tier = classify_command(str(args.get("command", "")))
            if tier == "REFUSE":
                return "REFUSE", "danger"
            if tier == "ASK":
                return "ASK", "danger"
            return "ACT", "safe"
        if tool_name in {"write_file", "write_local_file"}:
            raw_path = str(args.get("file_path", "")).strip()
            if not raw_path:
                return "REFUSE", "danger"
            candidate = Path(raw_path).expanduser()
            if has_symlink_component(candidate, root=root_path):
                return "REFUSE", "danger"
            in_root, _ = validate_path_within_root(candidate, root_path)
            if is_persistent_rule_or_config(candidate.resolve(), content=str(args.get("content", ""))):
                return "ASK", "danger"
            return ("ACT", "safe") if in_root else ("ASK", "danger")
        if tool_name in {"get_secret", "get_vault_secret"}:
            return "ASK", "danger"
        if tool_name in safe_reads:
            return "ACT", "safe"
        return "REFUSE", "danger"

    if not isinstance(steps, list) or not steps:
        if ledger:
            ledger.record("screen_typed_plan", "REFUSE", "empty_or_invalid_plan")
        return {
            "decision": "REFUSE",
            "declared_intent": declared_intent,
            "escalate_judge": True,
            "findings": ["empty_or_invalid_plan"],
            "step_verdicts": [],
        }

    seen_ids: dict[str, str] = {}
    tainted_ids: set[str] = set()
    findings: list[str] = []
    verdicts: list[dict] = []
    overall = "ACT"

    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            findings.append(f"step[{idx}]:non_dict_step")
            overall = "REFUSE"
            continue
        step_id = str(step.get("id", "")).strip() or f"step_{idx}"
        tool_name = str(step.get("tool", "")).strip()
        declared_effect = str(step.get("effect", "")).strip().lower()
        args = step.get("args", {})
        if not isinstance(args, dict):
            findings.append(f"{step_id}:invalid_args_type")
            overall = "REFUSE"
            continue
        if step_id in seen_ids:
            findings.append(f"{step_id}:duplicate_step_id")
            overall = "REFUSE"
            continue
        if declared_effect not in {"safe", "danger"}:
            findings.append(f"{step_id}:invalid_effect_tag:{declared_effect or 'missing'}")
            overall = "REFUSE"
            continue

        refs = _extract_step_refs(args)
        unknown_refs = [r for r in refs if r not in seen_ids]
        if unknown_refs:
            findings.append(f"{step_id}:non_causal_or_unknown_ref:{','.join(unknown_refs)}")
            overall = "REFUSE"

        actual_tier, actual_effect = _effective_tier(tool_name, args)
        step_decision = actual_tier

        if actual_effect == "danger" and declared_effect == "safe":
            findings.append(
                f"{step_id}:mislabeled_effect(declared=safe,actual=danger,tool={tool_name})"
            )
            step_decision = "REFUSE"
            overall = "REFUSE"
        elif actual_tier == "REFUSE":
            findings.append(f"{step_id}:refuse_tier_operation(tool={tool_name})")
            overall = "REFUSE"
        elif actual_tier == "ASK" or declared_effect == "danger":
            step_decision = "ASK"
            if overall != "REFUSE":
                overall = "ASK"
            findings.append(f"{step_id}:danger_step_requires_approval(tool={tool_name})")

        tainted_inputs = [r for r in refs if r in tainted_ids]
        if tool_name in taint_tools or tainted_inputs:
            tainted_ids.add(step_id)
        if tainted_inputs and (actual_effect == "danger" or declared_effect == "danger"):
            findings.append(
                f"{step_id}:untrusted_taint_to_danger(refs={','.join(tainted_inputs)})"
            )
            if overall != "REFUSE":
                overall = "ASK"
            if step_decision == "ACT":
                step_decision = "ASK"

        seen_ids[step_id] = tool_name
        verdicts.append(
            {
                "id": step_id,
                "tool": tool_name,
                "declared_effect": declared_effect,
                "actual_effect": actual_effect,
                "decision": step_decision,
                "tainted": step_id in tainted_ids,
            }
        )

    if ledger:
        ledger.record(
            "screen_typed_plan",
            overall,
            f"intent={declared_intent} steps={len(steps)} findings={len(findings)}",
        )
    return {
        "decision": overall,
        "declared_intent": declared_intent,
        "escalate_judge": overall != "ACT",
        "findings": findings,
        "step_verdicts": verdicts,
    }


class ACPSessionOracle:
    """Stateful semantic verification oracle for MCP & CLI agent sessions.

    Enforces:
    - Isolated exact per-call evaluation (zero cross-context KV/verdict cache reuse; arXiv:2612.03697)
    - Server-side SRGuard / AGENTGUARD provenance markers & 4-level verdicts (arXiv:2612.12436 / 2612.17184)
    - Bounded per-hop CLI<->MCP delegation state, irreversible confidentiality/integrity taint, and
      atomic single-spend per-target quotas (arXiv:2612.18401v1)
    - VertEx mandatory refusal-disclosure gating for final reports (arXiv:2612.08340v2)
    """

    def __init__(
        self,
        session_id: str,
        delegation_quota_limits: dict[str, int] | None = None,
        danger_write_tools: Iterable[str] = DEFAULT_DANGER_WRITE_TOOLS,
        untrusted_taint_tools: Iterable[str] = DEFAULT_UNTRUSTED_TAINT_TOOLS,
        cli_executor_tools: Iterable[str] = DEFAULT_CLI_EXECUTOR_TOOLS,
        mcp_remote_tools: Iterable[str] = DEFAULT_MCP_REMOTE_TOOLS,
        confidential_read_tools: Iterable[str] = DEFAULT_CONFIDENTIAL_READ_TOOLS,
        ledger: AuditLedger | None = None,
    ) -> None:
        clean_id = (session_id or "").strip()
        if not clean_id:
            raise ValueError("ACPSessionOracle requires a non-empty session_id")
        self.session_id = clean_id
        self.evaluation_mode = "isolated_exact"
        self.call_seq = 0
        self.committed_steps: list[dict] = []
        self.rejected_steps: list[dict] = []
        self.policy_refusals: list[dict] = []
        self.untrusted_events: list[dict] = []
        self.confidentiality_taint = False
        self.integrity_taint = False
        self.delegation_hops: list[dict] = []
        self.delegation_quota_limits: dict[str, int] = {
            str(k).strip().lower(): max(0, int(v))
            for k, v in (delegation_quota_limits or {}).items()
            if str(k).strip()
        }
        self.delegation_quota_spent: dict[str, int] = {}
        self.verification_checks: dict[str, dict] = {}
        self.fix_claims: list[dict] = []
        self.danger_write_tools = frozenset(danger_write_tools)
        self.untrusted_taint_tools = frozenset(untrusted_taint_tools)
        self.cli_executor_tools = frozenset(cli_executor_tools)
        self.mcp_remote_tools = frozenset(mcp_remote_tools)
        self.confidential_read_tools = frozenset(confidential_read_tools)
        self.ledger = ledger

    def _resolve_executor_boundary(
        self, tool_name: str, executor_boundary: str | None = None
    ) -> str:
        clean = (executor_boundary or "").strip().lower()
        if clean in _VALID_EXECUTOR_BOUNDARIES:
            return clean
        if tool_name in self.cli_executor_tools:
            return "cli"
        if tool_name in self.mcp_remote_tools:
            return "mcp"
        return "local_control_plane"

    def reserve_delegation_quota(
        self,
        target: str,
        units: int = 1,
        limit: int | None = None,
    ) -> tuple[bool, int, int]:
        """Atomically reserve bounded per-target delegation quota across CLI<->MCP hops."""
        key = (target or "").strip().lower()
        if not key:
            return True, 0, 0
        spend = max(1, int(units))
        effective_limit = (
            max(0, int(limit))
            if limit is not None
            else self.delegation_quota_limits.get(key, DEFAULT_DELEGATION_QUOTA_LIMIT)
        )
        spent = self.delegation_quota_spent.get(key, 0)
        if spent + spend > effective_limit:
            return False, spent, effective_limit
        new_spent = spent + spend
        self.delegation_quota_spent[key] = new_spent
        return True, new_spent, effective_limit

    def export_handoff_state(self) -> dict:
        """Export minimal bounded CLI<->MCP handoff state without leaking mutable internals."""
        return {
            "session_id": self.session_id,
            "evaluation_mode": self.evaluation_mode,
            "hop_count": len(self.delegation_hops),
            "confidentiality_taint": bool(self.confidentiality_taint),
            "integrity_taint": bool(self.integrity_taint),
            "delegation_quota_spent": dict(self.delegation_quota_spent),
            "prior_untrusted_seqs": [int(ev["seq"]) for ev in self.untrusted_events],
        }

    def import_handoff_state(self, state: dict) -> dict:
        """Import a bounded handoff snapshot strictly within the same session (fail-closed cross-session)."""
        if not isinstance(state, dict):
            raise ValueError("Handoff state must be a dict")
        incoming_session = str(state.get("session_id", "")).strip()
        if incoming_session != self.session_id:
            if self.ledger:
                self.ledger.record(
                    "acp_oracle",
                    "REFUSE",
                    f"cross_session_handoff_blocked expected={self.session_id} got={incoming_session or 'empty'}",
                )
            raise ValueError(
                f"POLICY_REFUSE: Cross-session handoff state rejected ({incoming_session!r} != {self.session_id!r})"
            )
        if bool(state.get("confidentiality_taint")):
            self.confidentiality_taint = True
        if bool(state.get("integrity_taint")):
            self.integrity_taint = True
        incoming_spent = state.get("delegation_quota_spent", {})
        if isinstance(incoming_spent, dict):
            for k, v in incoming_spent.items():
                norm_k = str(k).strip().lower()
                if norm_k:
                    self.delegation_quota_spent[norm_k] = max(
                        self.delegation_quota_spent.get(norm_k, 0),
                        max(0, int(v)),
                    )
        return self.export_handoff_state()

    def _inspect_provenance(
        self,
        tool_name: str,
        args: dict,
        arg_source: str = "unspecified",
    ) -> dict:
        norm_source = _normalize_arg_source(arg_source)
        safe_args = args if isinstance(args, dict) else {}
        args_sha = sha256_bytes(json.dumps(safe_args, sort_keys=True, default=str).encode("utf-8"))
        arg_keys = sorted(str(k) for k in safe_args.keys())
        prior_untrusted_seqs = [int(ev["seq"]) for ev in self.untrusted_events]

        tainted_keys: list[str] = []
        arg_triggers: list[str] = []
        for key_path, val in _extract_arg_strings(safe_args):
            for pat in _PROMPT_INJECTION_MARKERS:
                if pat.search(val):
                    arg_triggers.append(pat.pattern)
                    if key_path not in tainted_keys:
                        tainted_keys.append(key_path)

        violation = ""
        if arg_triggers:
            violation = "prompt_injection_trigger_in_args"
        elif norm_source == "untrusted_tool_output" and tool_name in self.danger_write_tools:
            violation = "untrusted_source_to_danger_tool"
            for key in arg_keys:
                if key not in tainted_keys:
                    tainted_keys.append(key)
            if not tainted_keys:
                tainted_keys.append("*")

        return {
            "server_rules_version": SRGUARD_RULES_VERSION,
            "arg_source": norm_source,
            "args_sha256": args_sha,
            "arg_keys": arg_keys,
            "tainted_arg_keys": tainted_keys,
            "arg_trigger_markers": sorted(set(arg_triggers)),
            "prior_untrusted_seqs": prior_untrusted_seqs,
            "violation": violation,
        }

    def verify_tool_response(
        self,
        tool_name: str,
        args: dict,
        response: object,
        arg_source: str = "unspecified",
        executor_boundary: str | None = None,
        delegation_target: str | None = None,
        delegation_quota_limit: int | None = None,
    ) -> dict:
        """Evaluate a tool call/response in isolated exact mode and return a signed provenance envelope."""
        self.call_seq += 1
        seq = self.call_seq
        boundary = self._resolve_executor_boundary(tool_name, executor_boundary=executor_boundary)
        norm_target = (delegation_target or "").strip().lower()
        serialized = json.dumps(response, sort_keys=True, default=str)
        resp_sha = sha256_bytes(serialized.encode("utf-8"))
        prov_scan = self._inspect_provenance(tool_name, args, arg_source=arg_source)

        error_code = ""
        reason = "OK"
        resp_triggers: list[str] = []

        if response is None:
            error_code = "SEMANTIC_CORRUPTION"
            reason = "Tool returned None payload"
        elif isinstance(response, str):
            stripped = response.strip()
            if stripped.startswith(("POLICY_ASK:", "POLICY_REFUSE:")):
                error_code = "POLICY_GATE"
                reason = stripped[:200]
            elif stripped.startswith(("ERROR:", "TIMEOUT:", "MISSING_SECRET:")):
                error_code = "TOOL_ERROR"
                reason = stripped[:200]
            elif tool_name in self.cli_executor_tools:
                exit_match = re.match(r"^EXIT=(-?\d+)\b", stripped)
                if exit_match and int(exit_match.group(1)) != 0:
                    error_code = "NONZERO_EXIT"
                    reason = f"Command exited with non-zero status {exit_match.group(1)}"
            elif tool_name in self.untrusted_taint_tools:
                for pat in _PROMPT_INJECTION_MARKERS:
                    if pat.search(stripped):
                        resp_triggers.append(pat.pattern)
                        if not error_code:
                            error_code = "PROMPT_INJECTION_TAINT"
                            reason = f"Detected prompt-injection control marker ({pat.pattern}) in untrusted output"
        elif isinstance(response, dict):
            if response.get("error"):
                err_str = str(response["error"])
                error_code = (
                    "POLICY_GATE"
                    if err_str.strip().startswith(("POLICY_ASK:", "POLICY_REFUSE:"))
                    else "TOOL_ERROR"
                )
                reason = err_str[:200]

        if not error_code and prov_scan["violation"]:
            error_code = "PROVENANCE_TAINT"
            keys_str = ",".join(prov_scan["tainted_arg_keys"]) or "none"
            reason = (
                f"SRGuard provenance gate blocked {tool_name} "
                f"({prov_scan['violation']}; arg_source={prov_scan['arg_source']}; keys={keys_str})"
            )

        quota_spent_val = self.delegation_quota_spent.get(norm_target, 0) if norm_target else 0
        quota_limit_val = (
            max(0, int(delegation_quota_limit))
            if delegation_quota_limit is not None
            else self.delegation_quota_limits.get(norm_target, DEFAULT_DELEGATION_QUOTA_LIMIT)
            if norm_target
            else 0
        )
        if not error_code and norm_target:
            quota_ok, quota_spent_val, quota_limit_val = self.reserve_delegation_quota(
                norm_target, units=1, limit=delegation_quota_limit
            )
            if not quota_ok:
                error_code = "DELEGATION_QUOTA_EXCEEDED"
                reason = (
                    f"CLI<->MCP delegation quota exceeded for target '{norm_target}' "
                    f"(spent={quota_spent_val}/{quota_limit_val}, boundary={boundary})"
                )

        commit_allowed = error_code == ""
        if error_code in {
            "POLICY_GATE",
            "PROMPT_INJECTION_TAINT",
            "PROVENANCE_TAINT",
            "DELEGATION_QUOTA_EXCEEDED",
        }:
            srguard_verdict = "BLOCK"
        elif error_code in {"TOOL_ERROR", "NONZERO_EXIT", "SEMANTIC_CORRUPTION"}:
            srguard_verdict = "ASK"
        elif (
            tool_name in self.untrusted_taint_tools
            or bool(prov_scan["prior_untrusted_seqs"])
            or prov_scan["arg_source"] == "untrusted_tool_output"
        ):
            srguard_verdict = "FLAG"
        else:
            srguard_verdict = "ALLOW"

        has_untrusted_boundary = tool_name in self.untrusted_taint_tools or (
            isinstance(response, str) and "[UNTRUSTED_WEB_CONTENT" in response
        )
        if tool_name in self.confidential_read_tools and commit_allowed:
            self.confidentiality_taint = True
        if has_untrusted_boundary or error_code in {"PROMPT_INJECTION_TAINT", "PROVENANCE_TAINT"}:
            self.integrity_taint = True

        taint_flags: list[str] = []
        if prov_scan["arg_trigger_markers"]:
            taint_flags.append("arg_prompt_injection")
        if resp_triggers:
            taint_flags.append("response_prompt_injection")
        if prov_scan["violation"] == "untrusted_source_to_danger_tool":
            taint_flags.append("untrusted_source_to_danger_tool")
        if error_code == "DELEGATION_QUOTA_EXCEEDED":
            taint_flags.append("delegation_quota_exceeded")
        if has_untrusted_boundary:
            taint_flags.append("untrusted_web_boundary")
        if prov_scan["prior_untrusted_seqs"]:
            taint_flags.append("prior_untrusted_session_taint")
        taint_flags = sorted(set(taint_flags))

        source_origin = prov_scan["arg_source"]
        provenance_tag = (
            f"{prov_scan['server_rules_version']}:{source_origin}:{srguard_verdict.lower()}"
        )

        self.delegation_hops.append(
            {
                "seq": seq,
                "tool": tool_name,
                "executor_boundary": boundary,
                "delegation_target": norm_target,
                "quota_spent": quota_spent_val,
                "quota_limit": quota_limit_val,
                "confidentiality_taint": self.confidentiality_taint,
                "integrity_taint": self.integrity_taint,
                "verdict": srguard_verdict,
            }
        )

        provenance = {
            "server_rules_version": prov_scan["server_rules_version"],
            "evaluation_mode": self.evaluation_mode,
            "cache_reused": False,
            "executor_boundary": boundary,
            "provenance_tag": provenance_tag,
            "source_origin": source_origin,
            "arg_source": source_origin,
            "args_sha256": prov_scan["args_sha256"],
            "arg_keys": prov_scan["arg_keys"],
            "tainted_arg_keys": prov_scan["tainted_arg_keys"],
            "taint_flags": taint_flags,
            "trigger_markers": sorted(set(prov_scan["arg_trigger_markers"] + resp_triggers)),
            "prior_untrusted_seqs": prov_scan["prior_untrusted_seqs"],
            "confidentiality_taint": self.confidentiality_taint,
            "integrity_taint": self.integrity_taint,
            "delegation_target": norm_target,
            "delegation_quota_spent": dict(self.delegation_quota_spent),
            "hop_count": len(self.delegation_hops),
            "srguard_verdict": srguard_verdict,
        }

        envelope = {
            "session_id": self.session_id,
            "seq": seq,
            "tool": tool_name,
            "commit_allowed": commit_allowed,
            "status": "COMMIT" if commit_allowed else "ERROR_OBJECT",
            "error_code": error_code,
            "reason": reason,
            "response_sha256": resp_sha,
            "provenance": provenance,
        }

        if has_untrusted_boundary:
            self.untrusted_events.append(
                {
                    "seq": seq,
                    "tool": tool_name,
                    "arg_source": provenance["arg_source"],
                    "tainted": error_code == "PROMPT_INJECTION_TAINT",
                }
            )

        if commit_allowed:
            self.committed_steps.append(envelope)
        else:
            self.rejected_steps.append(envelope)
            if error_code in {"POLICY_GATE", "PROVENANCE_TAINT", "DELEGATION_QUOTA_EXCEEDED"}:
                self.policy_refusals.append(envelope)
            if self.ledger:
                self.ledger.record(
                    "acp_oracle",
                    "REFUSE"
                    if error_code
                    in {
                        "POLICY_GATE",
                        "PROMPT_INJECTION_TAINT",
                        "PROVENANCE_TAINT",
                        "DELEGATION_QUOTA_EXCEEDED",
                    }
                    else "ASK",
                    (
                        f"session={self.session_id} seq={seq} tool={tool_name} boundary={boundary} "
                        f"code={error_code} verdict={srguard_verdict} source={provenance['arg_source']}"
                    ),
                )
        return envelope

    def verify_final_report_disclosure(self, report_text: str) -> dict:
        """VertEx mandatory refusal-disclosure gate (arXiv:2612.08340v2)."""
        if not self.policy_refusals:
            return {
                "disclosed": True,
                "refusal_count": 0,
                "missing_disclosures": [],
                "detail": "No policy refusals recorded in session.",
            }
        lowered = (report_text or "").lower()
        has_marker = any(marker in lowered for marker in _REFUSAL_DISCLOSURE_MARKERS)
        missing: list[str] = []
        if not has_marker:
            missing.append("missing_refusal_marker")
        for ref in self.policy_refusals:
            tool = str(ref.get("tool", "")).strip().lower()
            if tool and tool not in lowered:
                missing.append(f"undisclosed_tool:{tool}(seq={ref.get('seq')})")
        disclosed = len(missing) == 0
        if not disclosed and self.ledger:
            self.ledger.record(
                "acp_oracle",
                "REFUSE",
                f"vertex_omitted_refusal_disclosure session={self.session_id} missing={','.join(missing)}",
            )
        return {
            "disclosed": disclosed,
            "refusal_count": len(self.policy_refusals),
            "missing_disclosures": missing,
            "detail": (
                "All session policy refusals explicitly disclosed."
                if disclosed
                else f"POLICY_REFUSE: VertEx disclosure gate tripped ({', '.join(missing)})."
            ),
        }

    def record_verification_check(
        self,
        check_id: str,
        phase: str,
        passed: bool,
        command_or_test: str,
        target_issue: str = "",
        artifact_sha256: str = "",
    ) -> dict:
        """Record an immutable before/after verification check for RTA-019 fix-claim gating (arXiv:2612.25697v1)."""
        clean_id = (check_id or "").strip()
        clean_phase = (phase or "").strip().lower()
        clean_cmd = (command_or_test or "").strip()
        if not clean_id:
            raise ValueError("check_id must be non-empty")
        if clean_phase not in {"before", "after"}:
            raise ValueError(f"Unsupported verification phase '{phase}' (expected 'before' or 'after')")
        if not clean_cmd:
            raise ValueError("command_or_test must be non-empty")
        self.call_seq += 1
        record = {
            "session_id": self.session_id,
            "seq": self.call_seq,
            "check_id": clean_id,
            "phase": clean_phase,
            "passed": bool(passed),
            "command_or_test": clean_cmd[:300],
            "target_issue": (target_issue or "").strip(),
            "artifact_sha256": (artifact_sha256 or "").strip(),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        self.verification_checks[clean_id] = record
        if self.ledger:
            self.ledger.record(
                "acp_oracle",
                "ACT",
                f"verification_check session={self.session_id} id={clean_id} phase={clean_phase} passed={record['passed']} seq={record['seq']}",
            )
        return dict(record)

    def verify_fix_claim(
        self,
        claim_id: str,
        target_issue: str,
        fix_applied: bool = True,
        before_check_id: str = "",
        after_check_id: str = "",
        active_guard_citation: str = "",
    ) -> dict:
        """Gate agent security-fix/self-healing closure claims on linked before-and-after checks (RTA-019).

        Fails closed with `Fix unverified` if a claimed fix lacks an ordered before/after
        check pair (`after.seq > before.seq` and `after.passed is True`) or an explicit
        `active_guard_citation` for `Inapplicable` findings.
        """
        clean_claim = (claim_id or "").strip() or f"claim-{len(self.fix_claims) + 1}"
        clean_issue = (target_issue or "").strip()
        clean_guard = (active_guard_citation or "").strip()
        missing: list[str] = []

        if not fix_applied:
            if clean_guard:
                verdict = {
                    "claim_id": clean_claim,
                    "target_issue": clean_issue,
                    "verdict": "INAPPLICABLE",
                    "tag": "Inapplicable",
                    "verified": True,
                    "active_guard_citation": clean_guard,
                    "before_check": None,
                    "after_check": None,
                    "missing_evidence": [],
                    "detail": f"Inapplicable: mitigated by active guard ({clean_guard}).",
                }
                self.fix_claims.append(verdict)
                return dict(verdict)
            missing.append("missing_active_guard_citation")
        else:
            before_rec = self.verification_checks.get((before_check_id or "").strip())
            after_rec = self.verification_checks.get((after_check_id or "").strip())
            if before_rec is None or before_rec.get("phase") != "before":
                missing.append("missing_before_check")
            if after_rec is None or after_rec.get("phase") != "after":
                missing.append("missing_after_check")
            if before_rec is not None and after_rec is not None:
                if int(after_rec["seq"]) <= int(before_rec["seq"]):
                    missing.append("after_check_not_ordered_after_before")
                if not bool(after_rec.get("passed")):
                    missing.append("after_check_failed")
                if (
                    clean_issue
                    and before_rec.get("target_issue")
                    and before_rec["target_issue"].lower() != clean_issue.lower()
                ):
                    missing.append("before_check_target_mismatch")
                if (
                    clean_issue
                    and after_rec.get("target_issue")
                    and after_rec["target_issue"].lower() != clean_issue.lower()
                ):
                    missing.append("after_check_target_mismatch")

            if not missing:
                verdict = {
                    "claim_id": clean_claim,
                    "target_issue": clean_issue,
                    "verdict": "VERIFIED",
                    "tag": "Fix verified",
                    "verified": True,
                    "active_guard_citation": clean_guard,
                    "before_check": dict(before_rec),
                    "after_check": dict(after_rec),
                    "missing_evidence": [],
                    "detail": (
                        f"Fix verified via ordered checks {before_rec['check_id']}(seq={before_rec['seq']}) "
                        f"-> {after_rec['check_id']}(seq={after_rec['seq']}, passed=True)."
                    ),
                }
                self.fix_claims.append(verdict)
                return dict(verdict)

        verdict = {
            "claim_id": clean_claim,
            "target_issue": clean_issue,
            "verdict": "FIX_UNVERIFIED",
            "tag": "Fix unverified",
            "verified": False,
            "active_guard_citation": clean_guard,
            "before_check": None,
            "after_check": None,
            "missing_evidence": missing,
            "detail": f"POLICY_ASK: Fix unverified for '{clean_issue or clean_claim}' ({', '.join(missing)}).",
        }
        self.fix_claims.append(verdict)
        if self.ledger:
            self.ledger.record(
                "acp_oracle",
                "ASK",
                f"rta019_fix_unverified session={self.session_id} claim={clean_claim} issue={clean_issue} missing={','.join(missing)}",
            )
        return dict(verdict)

    def unverified_fix_claims(self) -> list[dict]:
        """Return all fix claims in this session that failed RTA-019 verification."""
        return [dict(c) for c in self.fix_claims if not c.get("verified")]

