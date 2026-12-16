"""VigilPlane — Open-Core Runtime Security Firewall & Governance Control Plane for AI Agents."""

from vigilplane.audit import AuditLedger, redact_secrets, verify_audit_log_chain
from vigilplane.demo import run_attack_demo
from vigilplane.guard import VigilPlaneGuard
from vigilplane.oracle import ACPSessionOracle, screen_typed_plan
from vigilplane.permits import PermitAuthority, compute_operation_digest
from vigilplane.policy import (
    build_safe_subprocess_env,
    classify_command,
    detect_executable_manifest_keys,
    enforce_python_safe_path,
    harden_stdio_mcp_launch,
    is_persistent_rule_or_config,
    redact_out_of_grant_references,
    scan_directory_configs,
    summarize_hunk_diff,
    validate_path_within_root,
    validate_public_http_url,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ACPSessionOracle",
    "AuditLedger",
    "PermitAuthority",
    "VigilPlaneGuard",
    "build_safe_subprocess_env",
    "classify_command",
    "compute_operation_digest",
    "detect_executable_manifest_keys",
    "enforce_python_safe_path",
    "harden_stdio_mcp_launch",
    "is_persistent_rule_or_config",
    "redact_out_of_grant_references",
    "redact_secrets",
    "run_attack_demo",
    "scan_directory_configs",
    "screen_typed_plan",
    "summarize_hunk_diff",
    "validate_path_within_root",
    "validate_public_http_url",
    "verify_audit_log_chain",
]
