"""Base types shared by every CVE verifier module.

A verifier module exposes a single class `Verifier(CVEVerifier)`. The
entry-point (`verify.py`) discovers every `Verifier` in `modules/*` at
import time and calls `Verifier(...).verify(target, opts)` for each.

Each verifier is responsible for:
- Knowing the affected version range (string form, for reporting).
- Sending a small, non-destructive probe sequence that distinguishes
  the vulnerable code path from the patched one in-band.
- Returning a `Result` with verdict + evidence.

Hard rules:
- No DoS-style probes. If the only way to confirm is to crash the
  target, the module must `return Result.inconclusive(...)` and rely
  on the host advisory metadata, not actual exploitation.
- No external callbacks (interactsh / canaries). Detection must be
  in-band so it works against air-gapped / outbound-blocked targets.
- Probe count per verify() call should stay low (single-digit) — these
  modules run in bulk during a scan.
"""
from __future__ import annotations

import asyncio
import dataclasses
import ssl
import sys
from typing import Optional
from urllib.parse import urlsplit


DEFAULT_TIMEOUT = 8.0


@dataclasses.dataclass
class Result:
    """Outcome of one verifier against one target."""
    ghsa_id: str
    cve: str
    target: str
    verdict: str              # vulnerable, patched, inconclusive,
                              # front_end_intercepts, error
    confidence: str = "firm"  # certain, firm, tentative
    impact_confirmed: bool = False
    evidence: str = ""        # human-readable one-liner / snippet
    extras: dict = dataclasses.field(default_factory=dict)

    @classmethod
    def vulnerable(cls, ghsa_id, cve, target, evidence="",
                   impact_confirmed=False, confidence="firm", extras=None):
        return cls(ghsa_id=ghsa_id, cve=cve, target=target,
                   verdict="vulnerable", confidence=confidence,
                   impact_confirmed=impact_confirmed,
                   evidence=evidence, extras=extras or {})

    @classmethod
    def patched(cls, ghsa_id, cve, target, evidence="", extras=None):
        return cls(ghsa_id=ghsa_id, cve=cve, target=target,
                   verdict="patched", confidence="firm",
                   evidence=evidence, extras=extras or {})

    @classmethod
    def inconclusive(cls, ghsa_id, cve, target, evidence="", extras=None):
        return cls(ghsa_id=ghsa_id, cve=cve, target=target,
                   verdict="inconclusive", confidence="tentative",
                   evidence=evidence, extras=extras or {})

    @classmethod
    def front_end_intercepts(cls, ghsa_id, cve, target, evidence="",
                             extras=None):
        return cls(ghsa_id=ghsa_id, cve=cve, target=target,
                   verdict="front_end_intercepts", confidence="firm",
                   evidence=evidence, extras=extras or {})

    @classmethod
    def error(cls, ghsa_id, cve, target, evidence="", extras=None):
        return cls(ghsa_id=ghsa_id, cve=cve, target=target,
                   verdict="error", confidence="tentative",
                   evidence=evidence, extras=extras or {})


class CVEVerifier:
    """Override class attributes + implement `verify`."""

    GHSA_ID: str = ""
    CVE: str = ""
    TITLE: str = ""
    KIND: str = ""             # auth_bypass, ssrf, cache_poisoning, ...
    AFFECTED: str = ""         # human-readable version range string
    PATCHED: str = ""          # human-readable patched version(s)

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, insecure: bool = False):
        self.timeout = timeout
        self.insecure = insecure

    def verify(self, target: str) -> Result:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Helpers reused by multiple modules.
# ---------------------------------------------------------------------------

def parse_target(url: str) -> tuple[str, int, bool, str]:
    """Return (host, port, is_tls, host_header). Accepts host, host:port,
    or full URL."""
    if "://" not in url:
        url = "http://" + url
    p = urlsplit(url)
    if not p.hostname:
        raise ValueError(f"invalid target: {url}")
    is_tls = p.scheme == "https"
    port = p.port or (443 if is_tls else 80)
    host_header = p.hostname if port in (80, 443) else f"{p.hostname}:{port}"
    return p.hostname, port, is_tls, host_header


def make_ssl_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def raw_send(host: str, port: int, is_tls: bool, payload: bytes,
                   timeout: float, insecure: bool,
                   max_bytes: int = 16384) -> tuple[str, Optional[str]]:
    """Open a (TLS) socket, write `payload`, read until close or cap.
    Returns (response as latin-1 string, error or None)."""
    ssl_ctx = make_ssl_context(insecure) if is_tls else None
    try:
        if ssl_ctx is not None:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_ctx,
                                        server_hostname=host),
                timeout=timeout,
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
    except (asyncio.TimeoutError, OSError, ssl.SSLError) as e:
        return "", str(e)

    try:
        writer.write(payload)
        await writer.drain()
        data = b""
        try:
            while len(data) < max_bytes:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                data += chunk
        except asyncio.TimeoutError:
            pass
        return data.decode("latin-1", "replace"), None
    except OSError as e:
        return "", str(e)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


def build_http_request(method: str, path: str, host_header: str,
                       headers: Optional[dict] = None,
                       body: bytes = b"") -> bytes:
    """Construct a minimal HTTP/1.1 request payload."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}"]
    base_headers = {
        "User-Agent": "verify-nextjs/1.0 (+authorized-security-testing)",
        "Accept": "*/*",
        "Connection": "close",
    }
    if headers:
        base_headers.update(headers)
    if body:
        base_headers["Content-Length"] = str(len(body))
    for k, v in base_headers.items():
        lines.append(f"{k}: {v}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("latin-1") + body


def parse_status_line(resp_str: str) -> tuple[Optional[int], str]:
    """Return (status_code, first_line_text). status_code is None on parse fail."""
    if not resp_str:
        return None, ""
    first = resp_str.split("\r\n", 1)[0]
    parts = first.split(" ", 2)
    if len(parts) >= 2 and parts[0].startswith("HTTP/1.") and parts[1].isdigit():
        return int(parts[1]), first
    return None, first


def parse_headers(resp_str: str) -> dict:
    """Parse response headers into a case-insensitive dict (lowercased keys)."""
    out = {}
    if not resp_str or "\r\n" not in resp_str:
        return out
    head = resp_str.split("\r\n\r\n", 1)[0]
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def response_body(resp_str: str) -> str:
    """Return the body portion of an HTTP response (everything after \r\n\r\n)."""
    if "\r\n\r\n" in resp_str:
        return resp_str.split("\r\n\r\n", 1)[1]
    return ""


def looks_like_nextjs(resp_str: str) -> bool:
    """Quick fingerprint check — Next.js markers in headers or body."""
    if not resp_str:
        return False
    headers = parse_headers(resp_str)
    if "next.js" in headers.get("x-powered-by", "").lower():
        return True
    for k in headers:
        if k.startswith("x-nextjs-"):
            return True
    body = response_body(resp_str)
    return ("/_next/static/" in body or "__NEXT_DATA__" in body)


# --- Version detection -----------------------------------------------------

_NEXT_VERSION_RE_DATA = __import__("re").compile(
    r'"nextExport":\s*\w+\s*,\s*"autoExport":\s*\w+\s*,\s*"isFallback"[^}]*?'
    r'"buildId":"([^"]+)"'
)
_NEXT_VERSION_FROM_ERROR = __import__("re").compile(
    r"Next\.js v?(\d+\.\d+\.\d+(?:-[\w\.]+)?)"
)
_BUILD_ID_RE = __import__("re").compile(r'"buildId":"([^"]+)"')


async def fetch_root(host: str, port: int, is_tls: bool, host_header: str,
                     timeout: float, insecure: bool) -> str:
    """GET / from the target, return the raw response string."""
    payload = build_http_request("GET", "/", host_header)
    resp, _ = await raw_send(host, port, is_tls, payload, timeout,
                             insecure)
    return resp


def detect_next_version(resp_str: str) -> dict:
    """Best-effort Next.js version detection from a response.

    External version detection on Next is HARD: prod builds do not expose
    the version. Returns a dict with whatever we could find:
        {"next_detected": bool,
         "version": str or None,
         "build_id": str or None,
         "evidence": str}

    `version` is only set when we found a literal version string
    (typically only happens on dev-mode error pages, or when the operator
    didn't strip the build manifest). `build_id` is more often available
    but doesn't map back to a specific Next version without an external
    database.
    """
    out = {"next_detected": False, "version": None,
           "build_id": None, "evidence": ""}
    if not resp_str:
        return out
    out["next_detected"] = looks_like_nextjs(resp_str)
    if not out["next_detected"]:
        return out

    body = response_body(resp_str)

    m = _NEXT_VERSION_FROM_ERROR.search(body)
    if m:
        out["version"] = m.group(1)
        out["evidence"] = f"version literal in body: {m.group(0)!r}"

    m = _BUILD_ID_RE.search(body)
    if m and not out["build_id"]:
        out["build_id"] = m.group(1)
        if not out["evidence"]:
            out["evidence"] = f"buildId={m.group(1)!r}"

    headers = parse_headers(resp_str)
    if "x-powered-by" in headers and not out["evidence"]:
        out["evidence"] = f"X-Powered-By: {headers['x-powered-by']!r}"
    return out


def _parse_semver(v: str) -> Optional[tuple[int, int, int, str]]:
    """Parse 'X.Y.Z[-suffix]' into (X,Y,Z,suffix). None on failure.
    Suffix preserved for prerelease tags but treated as 'lower than' empty."""
    parts = v.strip().split("-", 1)
    suffix = parts[1] if len(parts) == 2 else ""
    nums = parts[0].split(".")
    if len(nums) < 3 or not all(n.isdigit() for n in nums[:3]):
        return None
    return (int(nums[0]), int(nums[1]), int(nums[2]), suffix)


def _cmp(a: tuple, b: tuple) -> int:
    """Compare semver tuples (X,Y,Z,suffix). Prerelease < release."""
    # Compare numeric portion first
    for i in range(3):
        if a[i] != b[i]:
            return -1 if a[i] < b[i] else 1
    sa, sb = a[3], b[3]
    if sa == sb:
        return 0
    # Empty suffix = stable release > any prerelease
    if not sa:
        return 1
    if not sb:
        return -1
    return -1 if sa < sb else 1


def version_in_range(version: str, range_str: str) -> Optional[bool]:
    """Check if `version` satisfies any clause of `range_str`.

    `range_str` is one or more comma-separated clauses; a version
    matches if ANY clause matches (clauses are OR'd because GitHub
    advisories list multiple version-line ranges).

    Each clause is a space-separated list of constraints like:
        ">=13.4.13 <15.5.16"

    Returns True / False / None (None = could not parse).
    """
    v = _parse_semver(version)
    if v is None:
        return None
    for clause in range_str.split(","):
        clause = clause.strip()
        if not clause:
            continue
        ok = True
        for token in clause.split():
            token = token.strip()
            if not token:
                continue
            for op in (">=", "<=", "==", ">", "<", "="):
                if token.startswith(op):
                    rhs = _parse_semver(token[len(op):])
                    if rhs is None:
                        ok = False
                        break
                    c = _cmp(v, rhs)
                    if op == ">=" and not c >= 0: ok = False
                    if op == "<=" and not c <= 0: ok = False
                    if op == ">"  and not c >  0: ok = False
                    if op == "<"  and not c <  0: ok = False
                    if op in ("==", "=") and c != 0: ok = False
                    break
            else:
                # No operator → bare version, treat as ==
                rhs = _parse_semver(token)
                if rhs is None or _cmp(v, rhs) != 0:
                    ok = False
            if not ok:
                break
        if ok:
            return True
    return False


class VersionBasedVerifier(CVEVerifier):
    """Base class for modules that lean on version fingerprinting.

    Subclasses set GHSA_ID, CVE, AFFECTED, etc. and may override
    `active_probe(target, host, port, is_tls, host_header)` to run a
    best-effort in-band probe; if `active_probe` returns a non-None
    Result, it wins. Otherwise the version comparison is used.

    When the version cannot be determined and there's no active probe
    hit, the result is `inconclusive` — operator should manually audit.
    """

    def active_probe(self, target, host, port, is_tls, host_header):
        """Override in subclasses for an in-band PoC. Return Result or None."""
        return None

    def verify(self, target: str) -> Result:
        try:
            host, port, is_tls, host_header = parse_target(target)
        except ValueError as e:
            return Result.error(self.GHSA_ID, self.CVE, target, evidence=str(e))

        try:
            active = self.active_probe(target, host, port, is_tls, host_header)
        except Exception as e:
            active = Result.error(self.GHSA_ID, self.CVE, target,
                                  evidence=f"active probe crashed: {e}")
        if active is not None and active.verdict in (
            "vulnerable", "front_end_intercepts",
        ):
            return active

        # Fall back to version fingerprinting
        try:
            resp = asyncio.run(fetch_root(host, port, is_tls, host_header,
                                          self.timeout, self.insecure))
        except Exception as e:
            return Result.error(self.GHSA_ID, self.CVE, target,
                                evidence=f"fetch failed: {e}")

        fp = detect_next_version(resp)
        if not fp["next_detected"]:
            return Result.inconclusive(
                self.GHSA_ID, self.CVE, target,
                evidence="no Next.js fingerprint on this host",
                extras=fp,
            )

        if not fp["version"]:
            return Result.inconclusive(
                self.GHSA_ID, self.CVE, target,
                evidence=("Next.js detected but version is hidden — manual "
                          "audit recommended. " + (fp["evidence"] or "")),
                extras=fp,
            )

        in_range = version_in_range(fp["version"], self.AFFECTED)
        if in_range is True:
            return Result.vulnerable(
                self.GHSA_ID, self.CVE, target,
                evidence=(f"detected Next.js {fp['version']} which is in "
                          f"the affected range ({self.AFFECTED})"),
                impact_confirmed=False,
                confidence="tentative",
                extras=fp,
            )
        if in_range is False:
            return Result.patched(
                self.GHSA_ID, self.CVE, target,
                evidence=(f"detected Next.js {fp['version']} which is "
                          f"outside the affected range ({self.AFFECTED})"),
                extras=fp,
            )
        return Result.inconclusive(
            self.GHSA_ID, self.CVE, target,
            evidence=f"Next.js {fp['version']} detected but range parse failed",
            extras=fp,
        )
