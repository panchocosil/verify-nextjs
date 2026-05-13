"""GHSA-vfv6-92ff-j949 / CVE-2026-44582 — Cache poisoning via collisions in
React Server Component cache-busting.

NOTE: GitHub lists this advisory as severity **Low**, not High. Included
because it was in the requested integration set.

Affected: next >=13.4.6 <15.5.16, >=16.0.0 <16.2.5.
Patched:  15.5.16, 16.2.5.

Per advisory: "React Server Component responses can be vulnerable to
cache poisoning in deployments that rely on shared caches with
insufficient response partitioning. In affected conditions, collisions
in the `_rsc` cache-busting value can allow an attacker to poison cache
entries so users receive the wrong response variant for a given URL."

Active exploitation requires:
    1. A shared cache layer in front of Next (CDN / proxy / Varnish).
    2. Discovering collision-prone `_rsc` values.
    3. Timing and traffic conditions that let the attacker land their
       response into the cache before the legitimate response.

That's a complex, low-confidence active probe that may interact with
production cache state in ways the operator did not authorize. We do
version-based detection only and call out the prerequisite "shared
cache" in the evidence so the operator knows when this CVE actually
matters in their architecture.
"""
from __future__ import annotations

from .base import VersionBasedVerifier


class Verifier(VersionBasedVerifier):
    GHSA_ID = "GHSA-vfv6-92ff-j949"
    CVE = "CVE-2026-44582"
    TITLE = "RSC cache poisoning via _rsc cache-busting collisions"
    KIND = "cache_poisoning"
    AFFECTED = ">=13.4.6 <15.5.16, >=16.0.0 <16.2.5"
    PATCHED = "15.5.16, 16.2.5"
    # Note severity for the report writer
    SEVERITY_ADVISORY = "low"

    def active_probe(self, target, host, port, is_tls, host_header):
        # Active probe would require interacting with a shared cache —
        # potentially destructive to other users' sessions. Skip.
        return None
