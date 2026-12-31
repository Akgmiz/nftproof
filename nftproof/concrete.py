"""A second, independent evaluator: concrete packet in, verdict out.

This exists to be compared against the solver encoding. If the two disagree on
any packet, one of them is wrong, and the differential test is the only reason
we would ever find out.
"""

from __future__ import annotations

import fnmatch

from .model import CT_BY_NAME, PROTO_TCP, TRANSPORT_PROTOS
from .semantics import resolve_ranges


def _in_ranges(value, ranges):
    return any(lo <= value <= hi for lo, hi in ranges)


def atom_holds(atom, p, sets) -> bool:
    if atom.kind in ("always", "limit"):
        return True
    if atom.kind == "never":
        return False

    if atom.kind == "ct_state":
        states = {CT_BY_NAME[s] for s in atom.states}
        inside = p["ct"] in states
        return (not inside) if atom.neg else inside

    if atom.kind == "iface":
        field = p["iif"] if atom.field == "iifname" else p["oif"]
        inside = any(fnmatch.fnmatchcase(field, n) for n in atom.names)
        return (not inside) if atom.neg else inside

    if atom.kind == "addr":
        field = p["saddr"] if atom.field == "saddr" else p["daddr"]
        ranges = resolve_ranges(atom.ranges, sets, "addr")
        inside = _in_ranges(field, ranges)
        return (not inside) if atom.neg else inside

    if atom.kind == "proto":
        ranges = atom.ranges or [(atom.proto, atom.proto)]
        inside = _in_ranges(p["proto"], ranges)
        return (not inside) if atom.neg else inside

    if atom.kind == "port":
        field = p["dport"] if atom.field == "dport" else p["sport"]
        ranges = resolve_ranges(atom.ranges, sets, "port")
        inside = _in_ranges(field, ranges)
        if atom.proto is None:
            guard = p["proto"] in TRANSPORT_PROTOS
        else:
            guard = p["proto"] == atom.proto
        if not guard:
            return False
        return (not inside) if atom.neg else inside

    if atom.kind == "tcpflags":
        if p["proto"] != PROTO_TCP:
            return False
        inside = bool(p["flags"] & atom.mask)
        return (not inside) if atom.neg else inside

    raise KeyError(f"cannot evaluate atom kind {atom.kind!r}")


def rule_matches(rule, p, sets) -> bool:
    return all(atom_holds(a, p, sets) for a in rule.atoms)


def chain_verdict(rules, policy, p, sets) -> str:
    for rule in rules:
        if not rule_matches(rule, p, sets):
            continue
        if rule.verdict in ("accept", "drop", "reject"):
            return rule.verdict
    return policy or "accept"


def hook_verdict(rs, hook, p, sets) -> str:
    from .engine import expand_chain

    chains = [c for c in rs.base_chains if c.hook == hook]
    if not chains:
        return "no-chain"
    verdicts = []
    for chain in chains:
        rules = expand_chain(chain, rs)
        verdicts.append(chain_verdict(rules, chain.policy, p, sets))
    if any(v in ("drop", "reject") for v in verdicts):
        return "drop"
    if all(v == "accept" for v in verdicts):
        return "accept"
    return "drop"


def hook_accepts(rs, hook, p, sets) -> bool:
    return hook_verdict(rs, hook, p, sets) == "accept"
