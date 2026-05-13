"""GHSA-mg66-mrh9-m8jx / CVE-2026-44579 — Next.js Cache Components
Denial of Service via connection exhaustion.

Affected: next >=15.0.0 <15.5.16, >=16.0.0 <16.2.5.
Patched:  15.5.16, 16.2.5.

Per advisory: "Applications using Partial Prerendering through the Cache
Components feature can be vulnerable to connection exhaustion through
crafted POST requests to a server action. In affected configurations, a
malicious request can trigger a request-body handling deadlock that
leaves connections open for an extended period, consuming file
descriptors and server capacity until legitimate users are denied
service."

The fix strips the `Next-Resume` header from untrusted incoming
requests; the workaround is to block requests with that header at the
edge.

CRITICAL — this verifier does NOT attempt to actively trigger the bug.
The DoS exploit holds open connections until file descriptors run out,
which is destructive and not acceptable for authorized testing without
extremely specific permission. Detection is **version-only**:

    - If Next.js is detected and the version is in the affected range,
      verdict = vulnerable (tentative, version-based).
    - If the version is hidden, verdict = inconclusive — operator must
      audit the upstream Next.js version internally.

This module deliberately overrides `active_probe` to return None.
"""
from __future__ import annotations

from .base import VersionBasedVerifier


class Verifier(VersionBasedVerifier):
    GHSA_ID = "GHSA-mg66-mrh9-m8jx"
    CVE = "CVE-2026-44579"
    TITLE = "Cache Components DoS via Next-Resume header connection exhaustion"
    KIND = "dos"
    AFFECTED = ">=15.0.0 <15.5.16, >=16.0.0 <16.2.5"
    PATCHED = "15.5.16, 16.2.5"

    def active_probe(self, target, host, port, is_tls, host_header):
        # Deliberately no active probe — exploit is destructive (DoS).
        return None
