# verify-nextjs

In-band verifier framework for High-severity Next.js security advisories.
Each CVE lives in its own module under `modules/` and is auto-discovered
by the entry-point.

> ⚠️ For authorized security testing only. Several modules send active
> probes that simulate exploit traffic; you must have permission for
> every target you pass to this script.

## What this is

Each module exposes a `Verifier` class with metadata (`GHSA_ID`, `CVE`,
`AFFECTED`, `KIND`) and a `verify(target) -> Result` method. The result
includes a verdict and confidence:

| Verdict | When |
|---|---|
| `vulnerable` | active in-band probe confirmed the bug, or detected version is in affected range |
| `patched` | active probe disproved the bug, or version is outside the affected range |
| `front_end_intercepts` | a CDN/WAF blocked the probe before it reached Next — re-test direct |
| `inconclusive` | Next.js is present but version is hidden and no active signal — manual audit required |
| `error` | probe failed (connection error, malformed target, etc.) |

## Modules

| GHSA ID | CVE | Kind | Detection |
|---|---|---|---|
| GHSA-c4j6-fc7j-m34r | CVE-2026-44578 | SSRF | **Active in-band PoC** — WebSocket-upgrade absolute-URI probe + control. Definitive verdict. |
| GHSA-267c-6grr-h53f | CVE-2026-44575 | auth_bypass | Best-effort active probe (RSC transport variants) + version fallback |
| GHSA-26hh-7cqf-hhc6 | CVE-2026-45109 | auth_bypass | Same active probe as 267c (it's the incomplete-fix follow-up) + version fallback |
| GHSA-492v-c6pp-mqqv | CVE-2026-44574 | auth_bypass | Best-effort param-injection active probe + version fallback |
| GHSA-36qx-fr4f-26g5 | CVE-2026-44573 | auth_bypass | Pages Router + i18n: probes locale-less `/_next/data/<buildId>/<page>.json` for SSR data leak + version fallback |

### About the active probes for the middleware-bypass CVEs

The advisories describe the vectors at a high level
("`.rsc` and segment-prefetch URLs", "specially crafted query
parameters") but the exact exploit details have not been fully
published. The active probes in this repo try the most common variants
based on Next.js internals; they may **miss** real vulnerabilities if
the target's middleware matcher configuration differs from the
variants tested. When the active probe doesn't fire we fall back to
version fingerprinting.

### Why version-only modules were dropped

Two earlier modules (GHSA-mg66-mrh9-m8jx / CVE-2026-44579 — Cache
Components DoS, and GHSA-vfv6-92ff-j949 / CVE-2026-44582 — RSC cache
poisoning) shipped as version-only checks because their only known
active exploit is destructive (DoS) or requires interacting with a
shared cache layer that may belong to other users. Version-only
detection on production Next.js is too unreliable to be useful (version
is hidden by default; buildId doesn't map to a Next version without an
external hash database). They were removed; if you need coverage for
those CVEs, treat them as a follow-up audit item alongside the version
the customer reports internally.

### About version fingerprinting

External version detection on production Next.js is unreliable: Vercel
hides the version by default, the `X-Powered-By` header doesn't include
it, and the `buildId` exposed in `/_next/static/<id>/` cannot be mapped
to a Next version without a per-version hash database. As a result,
most prod targets will show `inconclusive` for the version-fallback
modules. The right operator response is "audit this internally" — the
script told you Next.js is in use, your job is to know which version
ships in the deployment.

## Usage

```bash
# list all modules
python3 verify.py --list

# verify all CVEs against one target
python3 verify.py --target https://app.example.com

# multiple targets
python3 verify.py --target https://a.com --target https://b.com

# restrict to specific modules (by GHSA or CVE)
python3 verify.py --target ... --module GHSA-c4j6-fc7j-m34r
python3 verify.py --target ... --module CVE-2026-44575

# tell the active probes about a known protected path
python3 verify.py --target ... --probe-path /admin/billing

# JSON Lines output
python3 verify.py --target ... --json
```

## Adding a new module

1. Create `modules/ghsa_<id>.py`.
2. Subclass `CVEVerifier` (custom logic) or `VersionBasedVerifier`
   (version-comparison fallback with optional `active_probe()`).
3. Set the class attributes: `GHSA_ID`, `CVE`, `TITLE`, `KIND`,
   `AFFECTED`, `PATCHED`.
4. Implement `verify()` (for `CVEVerifier`) or `active_probe()` (for
   `VersionBasedVerifier`).

Auto-discovery picks it up on next run; no registry to edit.

## Requirements

- Python 3.10+
- No third-party dependencies (stdlib only)

## License

MIT
