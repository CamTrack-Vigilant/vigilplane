# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security bypass in VigilPlane's command normalizer, path confinement, SSRF validation, permit store, `LotAGuard`, or `ACPSessionOracle`:

1. **Do not open a public issue with a live exploit.**
2. Report privately via GitHub Security Advisories on `CamTrack-Vigilant/vigilplane` or email `security@vigilplane.dev`.
3. Include a minimal reproduction test case and expected vs. observed decision (`ACT` / `ASK` / `REFUSE` / `BLOCK`).

We aim to acknowledge reports within **24 hours** and publish a regression test + patch within **72 hours**.
