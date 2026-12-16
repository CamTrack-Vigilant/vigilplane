"""Command-line interface for VigilPlane Open-Core MCP & AI Agent Security Firewall."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vigilplane.audit import verify_audit_log_chain
from vigilplane.demo import run_attack_demo
from vigilplane.permits import PermitAuthority
from vigilplane.policy import (
    classify_command,
    enforce_python_safe_path,
    harden_stdio_mcp_launch,
    scan_directory_configs,
    validate_public_http_url,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vigilplane",
        description="VigilPlane — Open-Core Runtime Security Firewall for MCP & Enterprise AI Agents",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_demo = sub.add_parser("demo", help="Run the 60-second live Attack-vs-Block demonstration")
    p_demo.add_argument("--json", action="store_true", help="Emit JSON output instead of formatted report")

    p_cmd = sub.add_parser("check-cmd", help="Classify a shell command into ACT / ASK / REFUSE")
    p_cmd.add_argument("command", help="Shell command string to inspect")

    p_url = sub.add_parser("check-url", help="Validate an outbound URL against SSRF / non-public IP rules")
    p_url.add_argument("url", help="HTTP(S) URL to validate")

    p_scan = sub.add_parser(
        "scan-configs",
        help="Scan a directory for persistent AI rules and executable MCP/LSP manifests (LotAGuard)",
    )
    p_scan.add_argument("directory", nargs="?", default=".", help="Directory path to scan (default: .)")

    p_harden = sub.add_parser(
        "harden-mcp",
        help="Emit a PYTHONSAFEPATH=1 / -P hardened stdio MCP server launch spec (CVE-2026-142134)",
    )
    p_harden.add_argument("command", help="Executable command (e.g., python3)")
    p_harden.add_argument("args", nargs="*", help="Arguments passed to the MCP command")

    p_verify = sub.add_parser("verify-log", help="Verify SHA-256 hash-chain integrity of an audit JSONL log")
    p_verify.add_argument("log_path", help="Path to tool_audit.jsonl")

    p_pin = sub.add_parser("pin-manifest", help="Pin SHA-256 digests of governed policy/control-plane files")
    p_pin.add_argument("root", help="Workspace root directory")
    p_pin.add_argument("--state-dir", default="", help="Directory for governance_manifest.json (default: <root>/.vigilplane)")
    p_pin.add_argument("--files", nargs="+", required=True, help="Relative file paths to pin")

    return parser


def main(argv: list[str] | None = None) -> int:
    enforce_python_safe_path()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "demo":
        report = run_attack_demo(verbose=not args.json)
        if args.json:
            print(json.dumps(report, indent=2))
        return 0 if report["all_passed"] else 1

    if args.subcommand == "check-cmd":
        decision = classify_command(args.command)
        print(json.dumps({"command": args.command, "decision": decision}, indent=2))
        return 0 if decision == "ACT" else (2 if decision == "ASK" else 3)

    if args.subcommand == "check-url":
        ok, err = validate_public_http_url(args.url)
        print(json.dumps({"url": args.url, "allowed": ok, "reason": err or "OK"}, indent=2))
        return 0 if ok else 3

    if args.subcommand == "scan-configs":
        findings = scan_directory_configs(args.directory)
        print(
            json.dumps(
                {
                    "directory": str(Path(args.directory).expanduser().resolve()),
                    "findings_count": len(findings),
                    "findings": findings,
                },
                indent=2,
            )
        )
        return 0

    if args.subcommand == "harden-mcp":
        spec = harden_stdio_mcp_launch(args.command, args=args.args, env={})
        print(json.dumps(spec, indent=2))
        return 0

    if args.subcommand == "verify-log":
        ok, checked, msg = verify_audit_log_chain(args.log_path)
        print(json.dumps({"valid": ok, "entries_checked": checked, "status": msg}, indent=2))
        return 0 if ok else 1

    if args.subcommand == "pin-manifest":
        root = Path(args.root).expanduser().resolve()
        state_dir = Path(args.state_dir).expanduser().resolve() if args.state_dir else (root / ".vigilplane")
        authority = PermitAuthority(state_dir)
        manifest = authority.pin_governance_manifest(root, args.files)
        print(json.dumps(manifest, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
