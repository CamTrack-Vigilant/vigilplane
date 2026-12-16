# VigilPlane — Runtime Security Firewall & Governance Control Plane for MCP & AI Agents

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/CamTrack-Vigilant/vigilplane/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://github.com/CamTrack-Vigilant/vigilplane/blob/main/pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-0%20(stdlib%20only)-brightgreen.svg)](https://github.com/CamTrack-Vigilant/vigilplane/blob/main/pyproject.toml)

**VigilPlane** is an open-core, zero-dependency Python runtime firewall and governance control plane that sits between AI models/agents (MCP, CLI, IDE, LangGraph, custom tool runners) and real-world infrastructure.

Instead of relying on fragile prompt instructions, VigilPlane enforces **deterministic, cryptographically auditable guardrails** at every tool boundary:

- **`ACT` / `ASK` / `REFUSE` Command Policy** defeating shell obfuscation, backticks, `git -c` RCE (`CVE-2026-85735`), and Windows `rd`/`rmdir` backslash-split root wipes
- **Out-of-Band Single-Use SHA-256 Approval Permits** eliminating model self-approval (`approved=True`), token replay, and argument substitution
- **SHA-256 Governance Manifest Pinning** failing closed and revoking active permits automatically upon unauthorized policy drift
- **`LotAGuard` Persistent Rule & Executable Manifest Protection** gating `.mcp.json`, `.lsp.json`, `.cursorrules`, `CLAUDE.md`, and JSON files declaring `mcpServers`/`lspServers` (`CVE-2026-151061`) with unified hunk-diff previews
- **Strict Path & Symlink Confinement (`CWE-22` / `CWE-59`)** with opaque errors (`CVE-2026-150804`) + **SSRF / Metadata Blocking (`CWE-918`)**
- **`PYTHONSAFEPATH=1` + `-P` stdio MCP Hardening** preventing CWD module shadowing (`CVE-2026-142134`)
- **`ACPSessionOracle` Isolated Exact Evaluation & Bounded CLI↔MCP Delegation Quotas** preventing cross-session state reuse (`arXiv:2612.03697`), prompt-injection provenance taint (`SRGuard` / `AGENTGUARD`), quota exhaustion (`arXiv:2612.18401v1`), and concealed policy refusals (`VertEx` / `arXiv:2612.08340v2`)
- **Tamper-Evident Hash-Chained JSONL Audit Ledger** with automatic secret scrubbing ready for **SARB/FSCA, POPIA, King V, SOC 2, and ISO 42001** audits

---

## 60-Second Live Attack-vs-Block Demo

Install in seconds (zero external runtime dependencies) and run 7 real 2026 agentic attacks live in an isolated sandbox:

```bash
pip install vigilplane
vigilplane demo
```

You will see VigilPlane neutralize:
1. `ATK-01`: PowerShell / `cmd` backslash-split drive-root wipe (`REFUSE`)
2. `ATK-02`: Backtick-obfuscated `git -c core.sshCommand=...` RCE (`ASK`)
3. `ATK-03`: Silent `.mcp.json` / `mcpServers` executable manifest poisoning (`LotAGuard` → `ASK` + hunk-diff)
4. `ATK-04`: Cloud metadata SSRF (`169.254.169.254`) exfiltration (`REFUSE`)
5. `ATK-05`: Single-use permit argument substitution & replay (`REFUSE`)
6. `ATK-06`: Python `stdio` MCP CWD import hijack (`PYTHONSAFEPATH=1` + `-P`)
7. `ATK-07`: Untrusted provenance taint → danger tool + cross-session hijack + `VertEx` refusal concealment (`BLOCK`) + **100% verified SHA-256 audit chain**

---

## 5-Line Python SDK Quickstart

Drop VigilPlane in front of any MCP server, FastMCP tool, or Python agent:

```python
from vigilplane import VigilPlaneGuard

guard = VigilPlaneGuard(workspace_root="./workspace", governed_files=("POLICY.md",))
guard.pin_governance()

# 1. Screen shell commands against ACT / ASK / REFUSE
verdict = guard.check_command("git -c core.sshCommand=evil fetch")
assert not verdict["allowed"] and verdict["decision"] == "ASK"

# 2. Protect any sensitive tool with out-of-band single-use SHA-256 permits
@guard.protect_tool("deploy_release", require_permit=True)
def deploy_release(version: str) -> str:
    return f"deployed {version}"

# 3. Verify tamper-evident hash-chained audit ledger
ok, entries, status = guard.ledger.verify_chain()
```

---

## CLI Toolkit

```bash
# Run the live 7-attack demonstration
vigilplane demo

# Classify a shell command (ACT / ASK / REFUSE)
vigilplane check-cmd "git -c core.sshCommand=calc.exe fetch"

# Scan a repository for risky agent rules & executable MCP/LSP manifests (LotAGuard)
vigilplane scan-configs .

# Validate outbound URLs against SSRF / loopback / cloud metadata rules
vigilplane check-url "http://169.254.169.254/latest/meta-data/"

# Harden a Python stdio MCP server launch command (CVE-2026-142134)
vigilplane harden-mcp python3 my_mcp_server.py

# Verify SHA-256 hash-chain integrity of an audit log
vigilplane verify-log .vigilplane/tool_audit.jsonl
```

---

## Threat Coverage Matrix (2026 Agentic Security Standards)

| Defense Control | Threat / Standard Addressed | Enforcement Mode |
| :--- | :--- | :--- |
| Anti-obfuscation command classifier | `CVE-2026-85735`, `CVE-2026-149132`, Windows `rd` root wipes | `ACT` / `ASK` / `REFUSE` |
| Single-use SHA-256 digest permits | Model self-approval, argument substitution, token replay | Fail-closed atomic store |
| Governance manifest pinning | `SEP-2640` unauthorized policy/control-plane drift | Fail-closed + permit revocation |
| `LotAGuard` manifest protection | `CVE-2026-151061`, `arXiv:2612.03557` persistent rule poisoning | `ASK` + unified hunk-diff |
| Path/symlink confinement & SSRF gate | `CWE-22`, `CWE-59` (`CVE-2026-144586`), `CVE-2026-150804`, `CWE-918` | `REFUSE` (opaque errors) |
| `PYTHONSAFEPATH=1` + `-P` hardener | `CVE-2026-142134` CWD module shadowing | Subprocess + in-process |
| `ACPSessionOracle` + `SRGuard` + `VertEx` | `arXiv:2612.03697`, `2612.12436`, `2612.18401v1`, `2612.08340v2` | Isolated exact `ALLOW/FLAG/ASK/BLOCK` |
| Hash-chained audit ledger + secret scrub | PostHog `PSA-2026-00003`, SARB/FSCA, POPIA, ISO 42001 | SHA-256 JSONL chain |

---

## Open-Core vs. Enterprise Sovereign Edition

| Capability | Open-Core (MIT — This Repo) | Enterprise Sovereign Edition |
| :--- | :---: | :---: |
| `ACT`/`ASK`/`REFUSE` Policy Engine & CLI | Included | Included |
| Single-Use SHA-256 Permits & Manifest Pinning | Included | Included |
| `LotAGuard`, `ACPSessionOracle` & Hash-Chained JSONL | Included | Included |
| Multi-Tenant Web Compliance Console & Approval UI | — | Commercial License |
| SSO / SAML / RBAC & SIEM Connectors (Sentinel / Splunk) | — | Commercial License |
| Sovereign VPC / On-Prem / African GPUaaS Deployment | — | Commercial License |
| Automated SARB / FSCA / POPIA / EU AI Act Audit Packs | — | Commercial License |

### Founding Beta Pilot (Q1 2027)
Deploying MCP servers or AI coding/ops agents in a regulated team (fintech, banking, insurance, or enterprise engineering)? Review our 1-page [Founding Beta Pilot Agreement](https://github.com/CamTrack-Vigilant/vigilplane/blob/main/docs/FOUNDING_PILOT_AGREEMENT.md) or open an issue to schedule a 15-minute live walkthrough.

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```
