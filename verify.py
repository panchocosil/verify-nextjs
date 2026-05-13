#!/usr/bin/env python3
"""verify-nextjs — bulk in-band verifier for High-severity Next.js CVEs.

Each known CVE is implemented as a module in `modules/`. This entry-point
discovers every module and runs its `Verifier.verify(target)` against every
provided target.

For authorized security testing only. Probes are non-destructive
(single-digit request count, no DoS) but you still need permission.

Usage:
    python3 verify.py --target https://app.example.com
    python3 verify.py --target https://a.com --target https://b.com
    python3 verify.py --targets-file targets.txt --json
    python3 verify.py --target ... --module GHSA-c4j6-fc7j-m34r  # subset
    python3 verify.py --list                                       # show modules
"""
from __future__ import annotations

import argparse
import dataclasses
import importlib
import json
import pkgutil
import sys
from typing import Iterable

import modules
from modules.base import CVEVerifier, Result


def discover_modules() -> list[type[CVEVerifier]]:
    """Import every `modules.ghsa_*` and collect their `Verifier` class."""
    out: list[type[CVEVerifier]] = []
    for _, name, _ in pkgutil.iter_modules(modules.__path__):
        if name == "base":
            continue
        mod = importlib.import_module(f"modules.{name}")
        verifier = getattr(mod, "Verifier", None)
        if verifier is None:
            continue
        if not isinstance(verifier, type) or not issubclass(verifier, CVEVerifier):
            continue
        out.append(verifier)
    out.sort(key=lambda v: v.GHSA_ID)
    return out


def load_targets(args) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    if args.targets_file:
        with open(args.targets_file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and line not in seen:
                    seen.add(line)
                    out.append(line)
    for t in args.target or []:
        if t not in seen:
            seen.add(t)
            out.append(t)
    if not out and not sys.stdin.isatty():
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith("#") and line not in seen:
                seen.add(line)
                out.append(line)
    return out


VERDICT_TAG = {
    "vulnerable":            ("VULN",  "\033[31m"),
    "patched":               ("OK",    "\033[32m"),
    "front_end_intercepts":  ("FE",    "\033[33m"),
    "inconclusive":          ("????",  "\033[36m"),
    "error":                 ("ERR",   "\033[90m"),
}
RESET = "\033[0m"


def print_human(results: Iterable[Result], use_color: bool) -> None:
    by_target: dict[str, list[Result]] = {}
    for r in results:
        by_target.setdefault(r.target, []).append(r)
    for target, rs in by_target.items():
        print(f"\n=== {target} ===")
        for r in rs:
            tag, color = VERDICT_TAG.get(r.verdict, ("??", ""))
            label = f"[{tag:>4}]"
            if use_color:
                label = f"{color}{label}{RESET}"
            impact = "  impact=YES" if r.impact_confirmed else ""
            print(f"  {label} {r.ghsa_id:<22} {r.cve:<16}"
                  f"  verdict={r.verdict:<22}"
                  f"  conf={r.confidence}{impact}")
            if r.evidence:
                print(f"           evidence: {r.evidence}")


def print_json(results: Iterable[Result]) -> None:
    for r in results:
        print(json.dumps(dataclasses.asdict(r)))


def main() -> int:
    p = argparse.ArgumentParser(
        description="Bulk in-band verifier for High-severity Next.js CVEs"
    )
    p.add_argument("--target", action="append", default=[],
                   help="Target host/URL. Repeat for multiple.")
    p.add_argument("--targets-file",
                   help="File with one target per line.")
    p.add_argument("--module", action="append", default=[],
                   help="Restrict to specific GHSA-ID (repeatable). "
                        "Default: run all modules.")
    p.add_argument("--probe-path",
                   help="For modules that need a known-protected route "
                        "(e.g. middleware-bypass), use this path.")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--insecure", action="store_true",
                   help="Skip TLS verification.")
    p.add_argument("--json", action="store_true",
                   help="JSON Lines output instead of human-readable.")
    p.add_argument("--list", action="store_true",
                   help="List discovered modules and exit.")
    p.add_argument("--no-color", action="store_true")
    args = p.parse_args()

    modules_found = discover_modules()
    if not modules_found:
        sys.stderr.write("no verifier modules discovered in modules/\n")
        return 2

    if args.list:
        print(f"{'GHSA ID':<24} {'CVE':<18} {'Kind':<16} Affected")
        print("-" * 100)
        for v in modules_found:
            print(f"{v.GHSA_ID:<24} {v.CVE:<18} {v.KIND:<16} {v.AFFECTED}")
        return 0

    if args.module:
        wanted = {m.lower() for m in args.module}
        modules_found = [v for v in modules_found
                         if v.GHSA_ID.lower() in wanted
                         or v.CVE.lower() in wanted]
        if not modules_found:
            sys.stderr.write("no modules matched --module filter\n")
            return 2

    targets = load_targets(args)
    if not targets:
        sys.stderr.write("provide --target, --targets-file, or pipe stdin\n")
        return 2

    use_color = (not args.no_color) and sys.stdout.isatty()

    results: list[Result] = []
    for target in targets:
        for V in modules_found:
            init_kwargs = {"timeout": args.timeout, "insecure": args.insecure}
            if args.probe_path and "probe_path" in V.__init__.__code__.co_varnames:
                init_kwargs["probe_path"] = args.probe_path
            verifier = V(**init_kwargs)
            try:
                r = verifier.verify(target)
            except Exception as e:
                r = Result.error(V.GHSA_ID, V.CVE, target,
                                 evidence=f"verifier crashed: {e}")
            results.append(r)

    if args.json:
        print_json(results)
    else:
        print_human(results, use_color)
        # summary
        counts: dict[str, int] = {}
        for r in results:
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
        print()
        print("summary:")
        for v in sorted(counts):
            print(f"  {v}: {counts[v]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
