"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .errors import NftproofError, ProfileError
from .invariants import FAIL, PASS, SKIP, VACUOUS, Profile, check, render_packet
from .parser import parse_ruleset

DEFAULT_PROFILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "profiles", "home-it-ot.json")

STATUS_ORDER = {FAIL: 0, "ERROR": 1, VACUOUS: 2, PASS: 3, SKIP: 4}


def load_policy(path):
    with open(path) as fh:
        return parse_ruleset(fh.read())


def cmd_check(args):
    try:
        rs = load_policy(args.policy)
    except OSError as exc:
        print(f"error: cannot read {args.policy}: {exc}", file=sys.stderr)
        return 2
    profile_path = args.profile or DEFAULT_PROFILE
    try:
        profile = Profile.from_file(profile_path)
    except ProfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        findings = check(rs, profile, timeout_ms=args.timeout)
    except NftproofError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.only:
        wanted = {s.strip().upper() for s in args.only.split(",") if s.strip()}
        findings = [f for f in findings if f.id in wanted]

    checker = None
    if args.json:
        from .invariants import Checker

        checker = Checker(rs, profile, timeout_ms=args.timeout)
    if args.json:
        payload = {
            "tool": "nftproof",
            "version": __version__,
            "policy": args.policy,
            "profile": {"name": profile.name, "path": profile_path},
            "stats": {
                "tables": len(rs.tables),
                "chains": len(rs.chains),
                "rules": rs.rule_count(),
                "base_chains": len(rs.base_chains),
            },
            "unclassified_interfaces": checker.unclassified if checker else [],
            "findings": [f.to_dict() for f in findings],
            "summary": summarise(findings),
        }
        print(json.dumps(payload, indent=2))
    else:
        print_report(args.policy, profile, profile_path, rs, findings)

    return EXIT_VIOLATION if any(f.status == FAIL or f.status == "ERROR" for f in findings) else EXIT_PASS


def summarise(findings):
    out = {}
    for f in findings:
        out[f.status.lower()] = out.get(f.status.lower(), 0) + 1
    out["total"] = len(findings)
    return out


def print_report(policy_path, profile, profile_path, rs, findings):
    from .invariants import Checker

    print(f"nftproof {__version__}")
    print(f"policy:  {policy_path}")
    print(f"profile: {profile.name} ({profile_path})")
    print(f"parsed:  {len(rs.tables)} table(s), {len(rs.chains)} chain(s), "
          f"{rs.rule_count()} rule(s), {len(rs.base_chains)} base chain(s)")
    try:
        checker = Checker(rs, profile, timeout_ms=1000)
        if checker.unclassified:
            print(f"unclassified interfaces (treated as WAN): {', '.join(checker.unclassified)}")
    except NftproofError:
        pass
    print()
    for f in findings:
        print(f"{f.id:<7} {f.title:<26} {f.status:<8} {f.detail}")
        if f.counterexample:
            print(f"{'':<7} counterexample: {render_packet(f.counterexample)}")
        if f.rule:
            print(f"{'':<7} rule (line {f.line}): {f.rule}")
    print()
    counts = summarise(findings)
    parts = [f"{counts[k]} {k}" for k in ("fail", "error", "vacuous", "pass", "skip") if counts.get(k)]
    print("summary: " + ", ".join(parts))


def cmd_nftcheck(args):
    from . import nftgate

    result = nftgate.check_syntax(args.policy, nft_path=args.nft_path, alpine=args.alpine)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"nft: {result.get('nft_version', 'not found')}")
        print(f"command: {result['command']}")
        print(f"exit: {result['returncode']}")
        if result["output"].strip():
            print(result["output"].rstrip())
        print("result: " + ("valid" if result["ok"] else "REJECTED BY KERNEL"))
    return 0 if result["ok"] else 1


def cmd_probe(args):
    from . import nftgate

    result = nftgate.probe(
        policy=args.policy,
        packet=args.packet,
        iface=args.iface,
        nft_path=args.nft_path,
        alpine=args.alpine,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"probe on {args.iface or 'lo'}: {args.packet}")
        print(f"accepted: {result.get('accepted')}")
        for line in result.get("counter_deltas", []):
            print("  " + line)
    return 0 if result.get("ok") else 2


def build_parser():
    p = argparse.ArgumentParser(
        prog="nftproof",
        description="Pre-deployment safety gate for nftables firewall policies.",
        epilog=(
            "exit codes: 0 every invariant passes, 1 at least one invariant is "
            "violated, 2 the input could not be analysed, 3 internal error (a "
            "crash, never a verdict)."
        ),
    )
    p.add_argument("--version", action="version", version=f"nftproof {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="verify a ruleset against the invariants")
    c.add_argument("policy")
    c.add_argument("--profile", help="zone profile JSON (default: profiles/home-it-ot.json)")
    c.add_argument("--json", action="store_true", help="machine readable output")
    c.add_argument("--only", help="comma separated invariant ids, e.g. INV-2,INV-8")
    c.add_argument("--timeout", type=int, default=20000, help="solver timeout per query, ms")
    c.set_defaults(func=cmd_check)

    n = sub.add_parser("nftcheck", help="run the kernel's own nft -c -f on a ruleset")
    n.add_argument("policy")
    n.add_argument("--nft-path", help="path to the nft binary")
    n.add_argument("--alpine", help="prefix containing a musl nftables install")
    n.add_argument("--json", action="store_true")
    n.set_defaults(func=cmd_nftcheck)

    pr = sub.add_parser("probe", help="send one crafted packet through a loaded policy")
    pr.add_argument("policy")
    pr.add_argument("--packet", required=True,
                    help="src,dst,sport,dport,proto  e.g. 203.0.113.9,127.0.0.1,51000,22,tcp")
    pr.add_argument("--iface", help="interface name to present as the ingress interface")
    pr.add_argument("--nft-path")
    pr.add_argument("--alpine")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=cmd_probe)
    return p


EXIT_PASS = 0
EXIT_VIOLATION = 1
EXIT_INPUT_ERROR = 2
EXIT_INTERNAL_ERROR = 3


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except NftproofError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except Exception as exc:  # noqa: BLE001 - an internal error is not a verdict
        # A crash must never look like a finding. Exit 1 means "this policy is
        # unsafe", and accusing a policy because the tool failed would be a
        # false accusation from a tool whose job is to stop deployments.
        import traceback

        traceback.print_exc()
        print(f"internal error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        print("this is a bug in nftproof, not a finding about the policy", file=sys.stderr)
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
