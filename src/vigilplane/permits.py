"""Cryptographic single-use approval permits and SHA-256 governance manifest pinning."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from vigilplane.audit import AuditLedger, sha256_bytes, sha256_file
from vigilplane.policy import has_symlink_component

DEFAULT_PERMIT_TTL_SEC = 300


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def compute_operation_digest(tool_name: str, canonical_args: dict) -> str:
    """Compute canonical SHA-256 operation digest binding a permit to exact tool + arguments."""
    canonical = json.dumps(
        {"tool": tool_name, "args": canonical_args},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return sha256_bytes(canonical.encode("utf-8"))


class PermitAuthority:
    """Out-of-band human permit store with fail-closed SHA-256 governance manifest pinning."""

    def __init__(
        self,
        state_dir: Path | str,
        ledger: AuditLedger | None = None,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.permit_store_path = self.state_dir / "approval_permits.json"
        self.manifest_path = self.state_dir / "governance_manifest.json"
        self.ledger = ledger or AuditLedger(self.state_dir / "tool_audit.jsonl")
        self._lock = threading.Lock()

    def pin_governance_manifest(
        self,
        root: Path | str,
        governed_relative_paths: Iterable[str],
    ) -> dict:
        """Pin SHA-256 digests of governed control-plane/policy files (SEP-2640)."""
        base = Path(root).expanduser().resolve()
        files: dict[str, str] = {}
        for rel in governed_relative_paths:
            candidate = base / rel
            if candidate.is_file() and not has_symlink_component(candidate, root=base):
                files[rel] = sha256_file(candidate)
        manifest_digest = sha256_bytes(
            json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        manifest = {
            "pinned_at": datetime.now(timezone.utc).isoformat(),
            "root": str(base),
            "manifest_sha256": manifest_digest,
            "files": files,
        }
        _atomic_write_json(self.manifest_path, manifest)
        self.ledger.record(
            "pin_governance_manifest",
            "ACT",
            f"pinned={len(files)} sha256={manifest_digest[:16]}",
        )
        return manifest

    def _revoke_all_permits_unlocked(self, reason: str) -> int:
        if not self.permit_store_path.is_file():
            return 0
        try:
            data = json.loads(self.permit_store_path.read_text(encoding="utf-8"))
        except Exception:
            return 0
        permits = data.get("permits", [])
        revoked = 0
        now_iso = datetime.now(timezone.utc).isoformat()
        for permit in permits:
            if not permit.get("consumed") and not permit.get("revoked"):
                permit["revoked"] = True
                permit["revoked_at"] = now_iso
                permit["revoked_reason"] = reason
                revoked += 1
        if revoked:
            _atomic_write_json(self.permit_store_path, {"permits": permits})
        return revoked

    def verify_governance_manifest(
        self,
        root: Path | str | None = None,
        revoke_on_mismatch: bool = True,
        require_pinned: bool = False,
    ) -> tuple[bool, list[str]]:
        """Verify pinned SHA-256 digests of governed files; fails closed on unpinned/drifted manifests."""
        if not self.manifest_path.is_file():
            if require_pinned:
                if revoke_on_mismatch:
                    self._revoke_all_permits_unlocked("unpinned_governance_manifest")
                self.ledger.record("verify_governance_manifest", "REFUSE", "governance_manifest:unpinned")
                return False, ["governance_manifest:unpinned"]
            return True, []
        try:
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            if revoke_on_mismatch:
                self._revoke_all_permits_unlocked("corrupt_governance_manifest")
            return False, [f"corrupt manifest: {exc}"]

        base = Path(root or manifest.get("root", str(self.state_dir))).expanduser().resolve()
        expected = manifest.get("files", {})
        if require_pinned and (not isinstance(expected, dict) or len(expected) == 0):
            if revoke_on_mismatch:
                self._revoke_all_permits_unlocked("empty_governance_manifest")
            self.ledger.record("verify_governance_manifest", "REFUSE", "governance_manifest:empty")
            return False, ["governance_manifest:empty"]
        if not isinstance(expected, dict):
            expected = {}

        mismatches: list[str] = []
        for rel, expected_hash in expected.items():
            candidate = base / rel
            if not candidate.is_file() or has_symlink_component(candidate, root=base):
                mismatches.append(f"{rel}:missing_or_symlink")
                continue
            if sha256_file(candidate) != expected_hash:
                mismatches.append(f"{rel}:digest_mismatch")

        if mismatches and revoke_on_mismatch:
            self._revoke_all_permits_unlocked("governance_manifest_drift")
            self.ledger.record("verify_governance_manifest", "REFUSE", ",".join(mismatches))
        return len(mismatches) == 0, mismatches

    def issue_permit(
        self,
        tool_name: str,
        canonical_args: dict,
        ttl_sec: int = DEFAULT_PERMIT_TTL_SEC,
        issued_by: str = "human-approver",
    ) -> dict:
        """Issue a single-use, digest-bound, time-limited approval permit out-of-band."""
        if ttl_sec <= 0:
            raise ValueError("ttl_sec must be > 0")
        op_digest = compute_operation_digest(tool_name, canonical_args)
        token = secrets.token_urlsafe(24)
        token_hash = sha256_bytes(token.encode("utf-8"))
        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(seconds=ttl_sec)).isoformat()

        gov_sha = ""
        if self.manifest_path.is_file():
            try:
                gov_sha = json.loads(self.manifest_path.read_text(encoding="utf-8")).get(
                    "manifest_sha256", ""
                )
            except Exception:
                gov_sha = ""

        record = {
            "token_sha256": token_hash,
            "tool_name": tool_name,
            "operation_digest": op_digest,
            "issued_by": issued_by,
            "issued_at": now.isoformat(),
            "expires_at": expires_at,
            "governance_sha256": gov_sha,
            "consumed": False,
            "revoked": False,
        }
        with self._lock:
            permits: list[dict] = []
            if self.permit_store_path.is_file():
                try:
                    permits = json.loads(self.permit_store_path.read_text(encoding="utf-8")).get(
                        "permits", []
                    )
                except Exception:
                    permits = []
            permits = permits[-199:]
            permits.append(record)
            _atomic_write_json(self.permit_store_path, {"permits": permits})

        self.ledger.record(
            "issue_permit",
            "ACT",
            f"tool={tool_name} digest={op_digest[:16]} by={issued_by}",
        )
        return {
            "approval_token": token,
            "tool_name": tool_name,
            "operation_digest": op_digest,
            "expires_at": expires_at,
        }

    def consume_permit(
        self,
        approval_token: str,
        tool_name: str,
        canonical_args: dict,
        require_pinned_manifest: bool = True,
    ) -> tuple[bool, str]:
        """Atomically verify and consume a single-use out-of-band permit bound to operation_digest."""
        token = (approval_token or "").strip()
        if not token:
            return False, "missing approval_token"

        op_digest = compute_operation_digest(tool_name, canonical_args)
        token_hash = sha256_bytes(token.encode("utf-8"))
        now = datetime.now(timezone.utc)

        with self._lock:
            gov_ok, gov_mismatches = self.verify_governance_manifest(
                revoke_on_mismatch=True,
                require_pinned=require_pinned_manifest,
            )
            if not gov_ok:
                return (
                    False,
                    f"governance manifest drift/unpinned detected ({', '.join(gov_mismatches)}); all permits revoked",
                )

            if not self.permit_store_path.is_file():
                return False, "no issued approval permits found"
            try:
                permits = json.loads(self.permit_store_path.read_text(encoding="utf-8")).get(
                    "permits", []
                )
            except Exception as exc:
                return False, f"corrupt permit store: {exc}"

            matched = None
            for permit in permits:
                if secrets.compare_digest(str(permit.get("token_sha256", "")), token_hash):
                    matched = permit
                    break

            if matched is None:
                return False, "invalid or unknown approval_token"
            if matched.get("revoked"):
                return False, f"permit revoked ({matched.get('revoked_reason', 'policy')})"
            if matched.get("consumed"):
                return False, "permit already consumed (replay rejected)"
            try:
                exp = datetime.fromisoformat(matched["expires_at"])
            except Exception:
                return False, "malformed permit expiry"
            if now > exp:
                return False, "permit expired"
            if matched.get("tool_name") != tool_name:
                return False, "permit tool mismatch"
            if not secrets.compare_digest(str(matched.get("operation_digest", "")), op_digest):
                return False, "operation_digest mismatch (argument/content substitution rejected)"

            matched["consumed"] = True
            matched["consumed_at"] = now.isoformat()
            _atomic_write_json(self.permit_store_path, {"permits": permits})
            self.ledger.record(
                "consume_permit",
                "ACT",
                f"tool={tool_name} digest={op_digest[:16]}",
            )
            return True, f"permit consumed (digest={op_digest[:16]})"
