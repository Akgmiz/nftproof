"""Compile parsed match atoms into Z3 constraints over a packet model.

The subtle rule, and the reason the differential test exists: `tcp dport 22`
means "protocol is TCP and destination port is 22", and `tcp dport != 22`
means "protocol is TCP and destination port is not 22". The negation applies
to the value test, not to the protocol guard. Getting this backwards would
make the verifier silently unsound.
"""

from __future__ import annotations

from z3 import And, BitVecVal, BoolVal, Not, Or, UGE, ULE

from .model import (
    CT_BY_NAME,
    PROTO_TCP,
    TRANSPORT_PROTOS,
    iface_constraint,
)


def resolve_ranges(items, sets, kind):
    """Turn parsed range items into plain (lo, hi) pairs, following set refs."""
    out = []
    for item in items:
        if isinstance(item, tuple) and len(item) == 2 and item[0] == "ref":
            name = item[1]
            if name not in sets:
                raise KeyError(f"unknown set @{name}")
            sdef = sets[name]
            if sdef.kind != kind:
                raise KeyError(f"set @{name} is a {sdef.kind} set, used as {kind}")
            out.extend(sdef.ranges)
        else:
            out.append(item)
    return out


def _range_expr(field, ranges, width):
    exprs = []
    for lo, hi in ranges:
        if lo == hi:
            exprs.append(field == BitVecVal(lo, width))
        else:
            exprs.append(And(UGE(field, BitVecVal(lo, width)), ULE(field, BitVecVal(hi, width))))
    if not exprs:
        return BoolVal(False)
    return exprs[0] if len(exprs) == 1 else Or(*exprs)


def compile_atom(atom, m, sets):
    """Return a Z3 Boolean expression for one match atom."""
    if atom.kind in ("always", "limit"):
        return BoolVal(True)
    if atom.kind == "never":
        return BoolVal(False)

    if atom.kind == "ct_state":
        states = [CT_BY_NAME[s] for s in atom.states]
        expr = _range_expr(m.ct, [(v, v) for v in states], 8)
        return Not(expr) if atom.neg else expr

    if atom.kind == "iface":
        indices = m.match_indices(atom.names)
        expr = iface_constraint(m, atom.field, indices)
        return Not(expr) if atom.neg else expr

    if atom.kind == "addr":
        field = m.saddr if atom.field == "saddr" else m.daddr
        ranges = resolve_ranges(atom.ranges, sets, "addr")
        expr = _range_expr(field, ranges, 32)
        return Not(expr) if atom.neg else expr

    if atom.kind == "proto":
        ranges = atom.ranges or [(atom.proto, atom.proto)]
        expr = _range_expr(m.proto, ranges, 8)
        return Not(expr) if atom.neg else expr

    if atom.kind == "port":
        field = m.dport if atom.field == "dport" else m.sport
        ranges = resolve_ranges(atom.ranges, sets, "port")
        value = _range_expr(field, ranges, 16)
        if atom.neg:
            value = Not(value)
        if atom.proto is None:
            guard = Or([m.proto == BitVecVal(p, 8) for p in TRANSPORT_PROTOS])
        else:
            guard = m.proto == BitVecVal(atom.proto, 8)
        return And(guard, value)

    if atom.kind == "tcpflags":
        value = (m.flags & BitVecVal(atom.mask, 8)) != 0
        if atom.neg:
            value = Not(value)
        return And(m.proto == BitVecVal(PROTO_TCP, 8), value)

    raise KeyError(f"cannot compile atom kind {atom.kind!r}")


def compile_rule_match(rule, m, sets):
    if not rule.atoms:
        return BoolVal(True)
    exprs = [compile_atom(a, m, sets) for a in rule.atoms]
    return exprs[0] if len(exprs) == 1 else And(*exprs)


def rule_pins_ct_new(rule) -> bool:
    """True if the rule's own ct atoms force the state to `new`."""
    for atom in rule.atoms:
        if atom.kind == "ct_state" and not atom.neg and atom.states == frozenset({"new"}):
            return True
    return False


def rule_mentions_established(rule) -> bool:
    """True if the rule can match established or related traffic.

    Negation matters: `ct state != invalid` matches established just as surely
    as naming it, and a laundering rule written that way is the common case.
    """
    for atom in rule.atoms:
        if atom.kind != "ct_state":
            continue
        if atom.neg:
            if "established" not in atom.states or "related" not in atom.states:
                return True
        elif atom.states & {"established", "related"}:
            return True
    return False
