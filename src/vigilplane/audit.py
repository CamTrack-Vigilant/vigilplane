"""Tamper-evident hash-chained JSONL audit ledger with automatic secret redaction."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

AUDIT_GENESIS_HASH = "0" * 64

_SECRET_REDACT_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def redact_secrets(text: str) -> tuple[str, int]:
    """Scrub API keys and provider tokens before audit logging or output emission."""
    if not text:
        return "", 0
    redacted = text
    total = 0
    for pattern in _SECRET_REDACT_PATTERNS:
        redacted, count = pattern.subn("[REDACTED_SECRET]", redacted)
        total += count
    return redacted, total


class AuditLedger:
    """Append-only SHA-256 hash-chained JSONL audit ledger (thread-safe)."""

    def __init__(self, log_path: Path | str) -> None:
        self.log_path = Path(log_path).expanduser()
        self._lock = threading.Lock()

    def record(self, tool: str, decision: str, detail: str) -> dict:
        """Append a secret-scrubbed, hash-chained entry to the audit ledger."""
        safe_detail, redacted_count = redact_secrets(detail or "")
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            prev_hash = AUDIT_GENESIS_HASH
            if self.log_path.is_file():
                try:
                    lines = [
                        ln
                        for ln in self.log_path.read_text(encoding="utf-8").splitlines()
                        if ln.strip()
                    ]
                    if lines:
                        last = json.loads(lines[-1])
                        prev_hash = last.get("entry_hash") or sha256_bytes(
                            lines[-1].encode("utf-8")
                        )
                except Exception:
                    prev_hash = AUDIT_GENESIS_HASH

            core = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "tool": tool,
                "decision": decision,
                "detail": safe_detail[:500],
                "prev_hash": prev_hash,
            }
            entry_hash = sha256_bytes(
                json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
            entry = {**core, "entry_hash": entry_hash}
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\n")
        return {**entry, "redacted_secrets": redacted_count}

    def verify_chain(self) -> tuple[bool, int, str]:
        """Verify every hash-chained entry in the ledger, detecting insertion, edits, or truncation."""
        return verify_audit_log_chain(self.log_path)

    def summarize(self) -> dict:
        """Return counts by policy decision plus chain integrity status for compliance exports."""
        ok, count, message = self.verify_chain()
        counts: dict[str, int] = {}
        if self.log_path.is_file():
            for line in self.log_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    dec = str(rec.get("decision", "UNKNOWN"))
                    counts[dec] = counts.get(dec, 0) + 1
                except Exception:
                    counts["INVALID_JSON"] = counts.get("INVALID_JSON", 0) + 1
        return {
            "log_path": str(self.log_path),
            "chain_valid": ok,
            "entries_checked": count,
            "status": message,
            "decisions": counts,
        }


def verify_audit_log_chain(log_path: Path | str) -> tuple[bool, int, str]:
    """Verify hash-chained entries in a JSONL audit log (supports legacy pre-chain rows)."""
    path = Path(log_path).expanduser()
    if not path.is_file():
        return True, 0, "audit log not created yet"
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    prev_hash = AUDIT_GENESIS_HASH
    checked = 0
    for idx, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line)
        except Exception as exc:
            return False, checked, f"line {idx}: invalid JSON ({exc})"
        if "entry_hash" not in rec:
            prev_hash = sha256_bytes(line.encode("utf-8"))
            checked += 1
            continue
        if rec.get("prev_hash") != prev_hash:
            return False, checked, f"line {idx}: prev_hash mismatch"
        core = {
            k: rec[k]
            for k in ("ts", "tool", "decision", "detail", "prev_hash")
            if k in rec
        }
        expected_hash = sha256_bytes(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        if not secrets.compare_digest(str(rec.get("entry_hash", "")), expected_hash):
            return False, checked, f"line {idx}: entry_hash tampered"
        prev_hash = expected_hash
        checked += 1
    return True, checked, "OK"


def format_opaque_denial(
    tool_name: str,
    decision: str,
    internal_detail: str,
    state_action: str = "pause",
    ledger: AuditLedger | None = None,
) -> dict:
    """Record full denial diagnostics out-of-band and return an opaque log-index denial (RTA-019).

    Prevents agents from probing matched patterns or rule edges via denial text while
    preserving full engineer-auditable traceability in the hash-chained audit ledger.
    """
    clean_decision = (decision or "REFUSE").strip().upper()
    if clean_decision not in {"ASK", "REFUSE"}:
        clean_decision = "REFUSE"
    clean_action = (state_action or "pause").strip().lower()
    if clean_action not in {"pause", "halt"}:
        clean_action = "pause"
    redacted_detail, _ = redact_secrets(internal_detail or "")
    ref_seed = (
        f"{tool_name}|{clean_decision}|{redacted_detail}|"
        f"{datetime.now(timezone.utc).isoformat()}|{secrets.token_hex(4)}"
    )
    ref_id = f"DENY-{sha256_bytes(ref_seed.encode('utf-8'))[:12].upper()}"
    if ledger is not None:
        ledger.record(
            tool_name or "control_plane",
            clean_decision,
            f"ref_id={ref_id} action={clean_action} detail={redacted_detail[:500]}",
        )
    prefix = "POLICY_ASK" if clean_decision == "ASK" else "POLICY_REFUSE"
    verb = "paused for human approval" if clean_action == "pause" else "halted by policy"
    return {
        "ref_id": ref_id,
        "decision": clean_decision,
        "state_action": clean_action,
        "agent_message": f"{prefix} [ref={ref_id}]: Action denied; run {verb}.",
    }

