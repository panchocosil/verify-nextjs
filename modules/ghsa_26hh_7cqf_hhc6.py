"""GHSA-26hh-7cqf-hhc6 / CVE-2026-45109 — Next.js segment-prefetch middleware
bypass (Incomplete Fix Follow-Up).

Affected: next >=15.2.0 <15.5.18, >=16.0.0 <16.2.6.
Patched:  15.5.18, 16.2.6.

This is a follow-up to GHSA-267c-6grr-h53f (CVE-2026-44575). The initial
fix in 15.5.16 / 16.2.5 left a residual code path through which an
attacker could still bypass the middleware matcher for RSC transport
variants. The 15.5.18 / 16.2.6 release tightens the matcher generation
further.

Practically: if a target is in the affected range for THIS CVE (i.e. on
15.5.16 or 15.5.17 — the "partially fixed" versions), it may still be
exploitable via more obscure transport variants. We share the same
active-probe surface as GHSA-267c-6grr-h53f because the variants are a
superset, but our affected-range check is broader so we catch the
partially-fixed window.
"""
from __future__ import annotations

from typing import Optional

from .base import Result, VersionBasedVerifier
from .ghsa_267c_6grr_h53f import Verifier as Verifier_267c


class Verifier(VersionBasedVerifier):
    GHSA_ID = "GHSA-26hh-7cqf-hhc6"
    CVE = "CVE-2026-45109"
    TITLE = ("App Router middleware bypass via segment-prefetch — "
             "incomplete fix follow-up")
    KIND = "auth_bypass"
    AFFECTED = ">=15.2.0 <15.5.18, >=16.0.0 <16.2.6"
    PATCHED = "15.5.18, 16.2.6"

    def __init__(self, *args, probe_path: Optional[str] = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.probe_path_override = probe_path

    def active_probe(self, target, host, port, is_tls, host_header):
        # Reuse the 267c active probe — variants are the same; if it
        # fires, both CVEs apply and we'll report both.
        delegate = Verifier_267c(timeout=self.timeout, insecure=self.insecure,
                                 probe_path=self.probe_path_override)
        r = delegate.active_probe(target, host, port, is_tls, host_header)
        if r is None or r.verdict != "vulnerable":
            return None
        # Re-stamp with our CVE / GHSA so the result attributes match
        # this module.
        return Result.vulnerable(
            self.GHSA_ID, self.CVE, target,
            evidence=r.evidence,
            impact_confirmed=r.impact_confirmed,
            confidence=r.confidence,
            extras=r.extras,
        )
