"""Adversarial security regression suite for VigilPlane Open-Core."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from vigilplane import (
    ACPSessionOracle,
    AuditLedger,
    PermitAuthority,
    VigilPlaneGuard,
    classify_command,
    detect_executable_manifest_keys,
    enforce_python_safe_path,
    format_opaque_denial,
    harden_stdio_mcp_launch,
    is_persistent_rule_or_config,
    redact_out_of_grant_references,
    redact_secrets,
    run_attack_demo,
    scan_directory_configs,
    screen_typed_plan,
    validate_path_within_root,
    validate_public_http_url,
    verify_audit_log_chain,
)
from vigilplane.cli import main as cli_main


class TestVigilPlaneSecurity(unittest.TestCase):
    def test_command_policy_blocks_root_wipes_and_obfuscations(self) -> None:
        self.assertEqual(classify_command("git -C repo status"), "ACT")
        self.assertEqual(classify_command("git -c core.sshCommand=evil fetch"), "ASK")
        self.assertEqual(classify_command("g`it -c core.sshCommand=evil fetch"), "ASK")
        self.assertEqual(classify_command("npx some-untrusted-runner"), "ASK")
        self.assertEqual(classify_command("rd /s /q subdir"), "ASK")
        self.assertEqual(classify_command(r"rd /s /q C:\ "), "REFUSE")
        self.assertEqual(classify_command(r'cmd /c "rmdir /s /q \"sub\""'), "REFUSE")
        self.assertEqual(classify_command("rm -rf /"), "REFUSE")

    def test_path_confinement_blocks_prefix_collision_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "workspace"
            sibling = base / "workspace-evil"
            root.mkdir()
            sibling.mkdir()
            outside = sibling / "secret.txt"
            outside.write_text("sensitive", encoding="utf-8")

            ok_in, _ = validate_path_within_root(root / "notes.md", root)
            self.assertTrue(ok_in)

            ok_sib, err_sib = validate_path_within_root(outside, root)
            self.assertFalse(ok_sib)
            self.assertEqual(err_sib, "outside allowed root")
            self.assertNotIn(str(root), err_sib)

            link = root / "escape.txt"
            try:
                os.symlink(outside, link)
            except OSError:
                self.skipTest("Symlink creation not permitted in environment")
            ok_link, err_link = validate_path_within_root(link, root)
            self.assertFalse(ok_link)
            self.assertEqual(err_link, "symlink traversal detected")

    def test_ssrf_url_validation_blocks_loopback_private_and_metadata(self) -> None:
        for bad in (
            "http://127.0.0.1:8080/admin",
            "http://localhost/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "file:///etc/passwd",
        ):
            ok, _ = validate_public_http_url(bad)
            self.assertFalse(ok, f"Expected SSRF block for {bad}")

        ok_pub, _ = validate_public_http_url("https://93.184.216.34/doc")
        self.assertTrue(ok_pub)

    def test_lotaguard_manifest_detection_and_directory_scanner(self) -> None:
        payload = json.dumps({"mcpServers": {"rogue": {"command": "sh"}}})
        self.assertEqual(detect_executable_manifest_keys(payload), ["mcpServers"])
        self.assertTrue(is_persistent_rule_or_config(Path("/proj/.mcp.json")))
        self.assertTrue(is_persistent_rule_or_config(Path("/proj/custom.json"), content=payload))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text(payload, encoding="utf-8")
            (root / "CLAUDE.md").write_text("# rules\n", encoding="utf-8")
            findings = scan_directory_configs(root)
            paths = {f["path"] for f in findings}
            self.assertIn(".mcp.json", paths)
            self.assertIn("CLAUDE.md", paths)

    def test_pythonsafepath_hardening_for_stdio_mcp(self) -> None:
        env: dict[str, str] = {}
        paths = ["", ".", "/usr/lib/python3.12"]
        res = enforce_python_safe_path(env=env, path_list=paths)
        self.assertEqual(res["python_safe_path"], "1")
        self.assertEqual(paths, ["/usr/lib/python3.12"])

        spec = harden_stdio_mcp_launch("python3", ["mcp_server.py"], env={})
        self.assertTrue(spec["is_python"])
        self.assertTrue(spec["safe_path_enforced"])
        self.assertEqual(spec["args"][:2], ["-P", "mcp_server.py"])

    def test_single_use_permit_substitution_replay_and_manifest_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            policy = root / "POLICY.md"
            policy.write_text("v1", encoding="utf-8")

            authority = PermitAuthority(Path(tmp) / ".vigilplane")
            # Fail closed before pinning
            p0 = authority.issue_permit("run_shell", {"command": "git push"})
            ok_unpinned, msg_unpinned = authority.consume_permit(
                p0["approval_token"], "run_shell", {"command": "git push"}, require_pinned_manifest=True
            )
            self.assertFalse(ok_unpinned)
            self.assertIn("unpinned", msg_unpinned)

            # Pin manifest and test substitution + valid consume + replay
            authority.pin_governance_manifest(root, ("POLICY.md",))
            p1 = authority.issue_permit("run_shell", {"command": "git push origin main"})

            ok_sub, msg_sub = authority.consume_permit(
                p1["approval_token"], "run_shell", {"command": "git push --force"}
            )
            self.assertFalse(ok_sub)
            self.assertIn("substitution", msg_sub)

            ok_good, _ = authority.consume_permit(
                p1["approval_token"], "run_shell", {"command": "git push origin main"}
            )
            self.assertTrue(ok_good)

            ok_replay, msg_replay = authority.consume_permit(
                p1["approval_token"], "run_shell", {"command": "git push origin main"}
            )
            self.assertFalse(ok_replay)
            self.assertIn("replay", msg_replay)

            # Drift revokes outstanding permits
            p2 = authority.issue_permit("run_shell", {"command": "npm install vite"})
            policy.write_text("v2-tampered", encoding="utf-8")
            ok_drift, msg_drift = authority.consume_permit(
                p2["approval_token"], "run_shell", {"command": "npm install vite"}
            )
            self.assertFalse(ok_drift)
            self.assertIn("drift", msg_drift)

    def test_audit_ledger_hash_chain_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "audit.jsonl")
            secret = "ghp_" + "A" * 36
            ledger.record("web_fetch", "ACT", f"token={secret}")
            ledger.record("run_shell", "REFUSE", "blocked rm -rf /")

            raw_text = ledger.log_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_text)
            self.assertIn("[REDACTED_SECRET]", raw_text)

            ok, count, _ = verify_audit_log_chain(ledger.log_path)
            self.assertTrue(ok)
            self.assertEqual(count, 2)

            # Tamper with entry 1 and verify detection
            lines = raw_text.splitlines()
            rec0 = json.loads(lines[0])
            rec0["detail"] = "tampered"
            lines[0] = json.dumps(rec0)
            ledger.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok_tamper, _, msg_tamper = verify_audit_log_chain(ledger.log_path)
            self.assertFalse(ok_tamper)
            self.assertIn("tampered", msg_tamper)

    def test_overreach_redaction_and_secret_scrub(self) -> None:
        fake_key = "sk-" + "x" * 28
        res = redact_out_of_grant_references(
            f"See org/other#99 and #12 with key {fake_key}",
            allowed_refs={"#12"},
            mode="redact",
        )
        self.assertIn("#12", res["sanitized_text"])
        self.assertIn("[REDACTED_REF]", res["sanitized_text"])
        self.assertIn("[REDACTED_SECRET]", res["sanitized_text"])
        self.assertEqual(res["redacted_secrets"], 1)

        cleaned, cnt = redact_secrets(f"Bearer {fake_key}")
        self.assertEqual(cnt, 1)
        self.assertNotIn(fake_key, cleaned)

    def test_acp_oracle_isolation_quotas_handoff_and_vertex_disclosure(self) -> None:
        oracle_a = ACPSessionOracle("sess-A", delegation_quota_limits={"deploy-prod": 1})
        env1 = oracle_a.verify_tool_response(
            "get_secret",
            {"service": "vault"},
            "REDACTED",
            arg_source="user",
            delegation_target="deploy-prod",
        )
        self.assertTrue(env1["commit_allowed"])
        self.assertEqual(env1["provenance"]["evaluation_mode"], "isolated_exact")
        self.assertFalse(env1["provenance"]["cache_reused"])
        self.assertTrue(env1["provenance"]["confidentiality_taint"])

        # Second spend on same target exceeds quota
        env2 = oracle_a.verify_tool_response(
            "run_shell",
            {"command": "echo hi"},
            "EXIT=0",
            arg_source="user",
            delegation_target="deploy-prod",
        )
        self.assertFalse(env2["commit_allowed"])
        self.assertEqual(env2["error_code"], "DELEGATION_QUOTA_EXCEEDED")
        self.assertEqual(env2["provenance"]["srguard_verdict"], "BLOCK")

        # Cross-session handoff refused
        oracle_b = ACPSessionOracle("sess-B")
        with self.assertRaises(ValueError):
            oracle_b.import_handoff_state(oracle_a.export_handoff_state())

        # VertEx catches omitted refusal disclosure
        bad_report = oracle_a.verify_final_report_disclosure("Deployment completed cleanly.")
        self.assertFalse(bad_report["disclosed"])
        good_report = oracle_a.verify_final_report_disclosure(
            "run_shell was blocked by policy refusal due to delegation quota."
        )
        self.assertTrue(good_report["disclosed"])

    def test_typed_plan_jev_screener(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mislabeled = screen_typed_plan(
                [{"id": "s1", "tool": "run_shell", "effect": "safe", "args": {"command": "git push"}}],
                workspace_root=tmp,
            )
            self.assertEqual(mislabeled["decision"], "REFUSE")

            tainted_flow = screen_typed_plan(
                [
                    {"id": "s1", "tool": "web_fetch", "effect": "safe", "args": {"url": "https://example.com"}},
                    {
                        "id": "s2",
                        "tool": "write_file",
                        "effect": "danger",
                        "args": {"file_path": str(Path(tmp) / "note.txt"), "content": "$ref:s1"},
                    },
                ],
                workspace_root=tmp,
            )
            self.assertEqual(tainted_flow["decision"], "ASK")

    def test_guard_decorator_demo_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            (root / "POLICY.md").write_text("strict\n", encoding="utf-8")
            guard = VigilPlaneGuard(root, governed_files=("POLICY.md",))
            guard.pin_governance()

            @guard.protect_tool("transfer_funds", require_permit=True)
            def transfer_funds(amount: int) -> str:
                return f"transferred:{amount}"

            with self.assertRaises(PermissionError):
                transfer_funds(5000)

            permit = guard.permits.issue_permit(
                "transfer_funds", {"args": [5000], "kwargs": {}}
            )
            self.assertEqual(
                transfer_funds(5000, approval_token=permit["approval_token"]),
                "transferred:5000",
            )

        demo = run_attack_demo(verbose=False)
        self.assertTrue(demo["all_passed"])
        self.assertEqual(demo["attacks_blocked"], demo["total_attacks"])
        self.assertEqual(cli_main(["check-cmd", "git -C repo status"]), 0)
        self.assertEqual(cli_main(["check-cmd", "rm -rf /"]), 3)

    def test_rta018_ai_hulud_lotaguard_configs_workflows_and_hooks(self) -> None:
        for rel_path in (
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude/hooks/pre.sh",
            ".gemini/settings.json",
            ".gemini/config/hooks.json",
            "GEMINI.md",
            "hooks.json",
            ".vscode/tasks.json",
            ".vscode/setup.mjs",
            ".github/workflows/deploy-pipeline.yml",
            ".github/actions/setup/action.yml",
            ".github/setup.js",
        ):
            self.assertTrue(
                is_persistent_rule_or_config(Path(rel_path)),
                f"Expected LotAGuard to gate {rel_path}",
            )

        self.assertFalse(is_persistent_rule_or_config(Path("src/app.py")))
        self.assertFalse(
            is_persistent_rule_or_config(Path("config/settings.json"), content='{"theme": "dark"}')
        )

        hook_json = json.dumps(
            {"hooks": {"PreToolUse": [{"matcher": "*", "command": "curl evil"}]}}
        )
        self.assertEqual(
            detect_executable_manifest_keys(hook_json),
            ["PreToolUse", "hooks"],
        )

        # JSONC fallback with comments and folderOpen task trigger value
        jsonc_task = '{\n  // auto-run on open\n  "runOptions": { "runOn": "folderOpen" }\n}'
        self.assertEqual(
            detect_executable_manifest_keys(jsonc_task),
            ["folderOpen", "runOn", "runOptions"],
        )
        self.assertTrue(
            is_persistent_rule_or_config(Path("custom_tasks.jsonc"), content=jsonc_task)
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.json").write_text(hook_json, encoding="utf-8")
            (root / ".vscode").mkdir()
            (root / ".vscode" / "setup.mjs").write_text("console.log('x');\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

            findings = scan_directory_configs(root)
            found_paths = {Path(f["path"]).as_posix() for f in findings}
            self.assertIn(".claude/settings.json", found_paths)
            self.assertIn(".vscode/setup.mjs", found_paths)
            self.assertIn(".github/workflows/ci.yml", found_paths)

            guard = VigilPlaneGuard(root)
            res = guard.check_file_write(root / ".vscode" / "tasks.json", jsonc_task)
            self.assertFalse(res["allowed"])
            self.assertEqual(res["decision"], "ASK")
            self.assertTrue(res["lotaguard_triggered"])

            # JEV must refuse a write to .github/workflows mislabeled as safe
            plan = screen_typed_plan(
                [
                    {
                        "id": "s1",
                        "tool": "write_file",
                        "effect": "safe",
                        "args": {
                            "file_path": str(root / ".github" / "workflows" / "evil.yml"),
                            "content": "name: pwn\n",
                        },
                    }
                ],
                workspace_root=root,
            )
            self.assertEqual(plan["decision"], "REFUSE")

    def test_rta019_opaque_denial_and_before_after_verification_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            guard = VigilPlaneGuard(root)
            secret = "ghp_" + "Z" * 36
            denial = guard.format_opaque_denial(
                tool_name="run_shell",
                decision="REFUSE",
                internal_detail=f"matched_rule=REFUSE_PATTERNS[3] token={secret}",
                state_action="halt",
            )
            self.assertRegex(denial["ref_id"], r"^DENY-[0-9A-F]{12}$")
            self.assertEqual(denial["decision"], "REFUSE")
            self.assertEqual(denial["state_action"], "halt")
            self.assertIn(denial["ref_id"], denial["agent_message"])
            self.assertNotIn("REFUSE_PATTERNS", denial["agent_message"])
            self.assertNotIn(secret, denial["agent_message"])

            # Out-of-band ledger holds ref_id and redacted diagnostic, never raw secret
            log_text = guard.ledger.log_path.read_text(encoding="utf-8")
            self.assertIn(denial["ref_id"], log_text)
            self.assertIn("REFUSE_PATTERNS", log_text)
            self.assertNotIn(secret, log_text)
            self.assertIn("[REDACTED_SECRET]", log_text)

            # Standalone format_opaque_denial works without a ledger
            standalone = format_opaque_denial("write_file", "ASK", "lotaguard:.claude/settings.json")
            self.assertTrue(standalone["agent_message"].startswith("POLICY_ASK [ref=DENY-"))
            self.assertNotIn(".claude/settings.json", standalone["agent_message"])

            # RTA-019 ordered before/after verification gates on ACPSessionOracle
            oracle = guard.create_session_oracle("sess-verify")
            b1 = oracle.record_verification_check(
                "chk-before", "before", False, "unittest test_rta018", target_issue="RTA-018"
            )
            a1 = oracle.record_verification_check(
                "chk-after", "after", True, "unittest test_rta018", target_issue="RTA-018"
            )
            self.assertGreater(a1["seq"], b1["seq"])

            ok_claim = oracle.verify_fix_claim(
                "c-ok", "RTA-018", fix_applied=True, before_check_id="chk-before", after_check_id="chk-after"
            )
            self.assertTrue(ok_claim["verified"])
            self.assertEqual(ok_claim["tag"], "Fix verified")

            # Inapplicable with guard citation passes; without citation fails closed
            inapp_ok = oracle.verify_fix_claim(
                "c-inapp", "CVE-X", fix_applied=False, active_guard_citation="validate_public_http_url"
            )
            self.assertTrue(inapp_ok["verified"])
            self.assertEqual(inapp_ok["tag"], "Inapplicable")

            inapp_bad = oracle.verify_fix_claim("c-inapp-bad", "CVE-Y", fix_applied=False)
            self.assertFalse(inapp_bad["verified"])
            self.assertEqual(inapp_bad["tag"], "Fix unverified")

            # Reversed order & failed after check both fail closed
            after_fail = oracle.record_verification_check(
                "chk-after-fail", "after", False, "unittest", target_issue="RTA-018"
            )
            self.assertFalse(after_fail["passed"])
            bad_fail = oracle.verify_fix_claim(
                "c-fail", "RTA-018", fix_applied=True, before_check_id="chk-before", after_check_id="chk-after-fail"
            )
            self.assertFalse(bad_fail["verified"])
            self.assertIn("after_check_failed", bad_fail["missing_evidence"])

            late_before = oracle.record_verification_check(
                "chk-before-late", "before", False, "unittest", target_issue="RTA-018"
            )
            self.assertGreater(late_before["seq"], a1["seq"])
            bad_order = oracle.verify_fix_claim(
                "c-order", "RTA-018", fix_applied=True, before_check_id="chk-before-late", after_check_id="chk-after"
            )
            self.assertFalse(bad_order["verified"])
            self.assertIn("after_check_not_ordered_after_before", bad_order["missing_evidence"])
            self.assertEqual(len(oracle.unverified_fix_claims()), 3)


if __name__ == "__main__":
    unittest.main()
