"""The eleven invariants, the zone profile, and the report types."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Optional

from z3 import And, BitVecVal, BoolVal, Not, Or, Solver, UGE, ULE, sat

from .engine import Encoder, normalise_priority, ruleset_interface_names
from .errors import ProfileError
from .model import (
    CT_ESTABLISHED,
    CT_INVALID,
    CT_NEW,
    PROTO_TCP,
    PROTO_UDP,
    PacketModel,
    hook_constraint,
    swap_constraints,
)
from .semantics import compile_rule_match, rule_mentions_established, rule_pins_ct_new

PASS = "PASS"
FAIL = "FAIL"
VACUOUS = "VACUOUS"
SKIP = "SKIP"
ERROR = "ERROR"


def _cidr_ranges(items):
    out = []
    for item in items:
        net = ipaddress.IPv4Network(item, strict=False)
        out.append((int(net.network_address), int(net.broadcast_address)))
    return out


@dataclass
class Profile:
    name: str
    zones: dict = field(default_factory=dict)
    cidrs: dict = field(default_factory=dict)
    resolvers: list = field(default_factory=list)
    admin_cidrs: list = field(default_factory=list)
    ot_ports: dict = field(default_factory=dict)
    egress_ports: dict = field(default_factory=dict)
    mgmt_ports: list = field(default_factory=list)
    ot_allow: list = field(default_factory=list)
    host_addresses: list = field(default_factory=list)
    source: str = ""

    @classmethod
    def from_dict(cls, data, source=""):
        try:
            p = cls(
                name=data.get("name", "unnamed"),
                zones={k: list(v) for k, v in data.get("zones", {}).items()},
                cidrs={k: _cidr_ranges(v) for k, v in data.get("cidrs", {}).items()},
                resolvers=_cidr_ranges(data.get("resolvers", [])),
                admin_cidrs=_cidr_ranges(data.get("admin_cidrs", [])),
                ot_ports={k: list(v) for k, v in data.get("ot_ports", {}).items()},
                egress_ports={k: list(v) for k, v in data.get("egress_ports", {}).items()},
                mgmt_ports=list(data.get("mgmt_ports", [])),
                ot_allow=[(str(a), int(b)) for a, b in data.get("ot_allow", [])],
                host_addresses=_cidr_ranges(data.get("host_addresses", [])),
                source=source,
            )
        except (ValueError, TypeError) as exc:
            raise ProfileError(f"bad profile: {exc}")
        if not p.zones:
            raise ProfileError("profile has no zones")
        for lo, hi in p.admin_cidrs:
            if lo == 0 and hi == 0xFFFFFFFF:
                raise ProfileError(
                    "admin_cidrs contains 0.0.0.0/0: a profile that says the whole "
                    "internet is the admin network is a configuration error, not an "
                    "input this tool will reason from"
                )
        return p

    @classmethod
    def from_file(cls, path):
        try:
            with open(path) as fh:
                data = json.load(fh)
        except OSError as exc:
            raise ProfileError(f"cannot read profile {path}: {exc}")
        except json.JSONDecodeError as exc:
            raise ProfileError(f"profile {path} is not valid JSON: {exc}")
        return cls.from_dict(data, source=path)

    def zone_ifaces(self, zone):
        return list(self.zones.get(zone, []))

    def zone_cidrs(self, zone):
        return list(self.cidrs.get(zone, []))

    def all_zone_ifaces(self):
        out = set()
        for v in self.zones.values():
            out.update(v)
        return out

    def protected_cidrs(self):
        out = []
        for zone in ("lan", "ot"):
            out.extend(self.zone_cidrs(zone))
        return out

    def ot_port_pairs(self):
        pairs = []
        for proto_name, ports in self.ot_ports.items():
            num = {"tcp": PROTO_TCP, "udp": PROTO_UDP}.get(proto_name)
            if num is None:
                continue
            pairs.extend((num, p) for p in ports)
        return pairs

    def egress_pairs(self):
        pairs = []
        for proto_name, ports in self.egress_ports.items():
            num = {"tcp": PROTO_TCP, "udp": PROTO_UDP}.get(proto_name)
            if num is None:
                continue
            pairs.extend((num, p) for p in ports)
        return pairs


@dataclass
class Finding:
    id: str
    title: str
    status: str
    detail: str = ""
    counterexample: Optional[dict] = None
    rule: Optional[str] = None
    line: Optional[int] = None

    def to_dict(self):
        out = {"id": self.id, "title": self.title, "status": self.status, "detail": self.detail}
        if self.counterexample:
            out["counterexample"] = render_packet(self.counterexample)
            out["counterexample_raw"] = self.counterexample
        if self.rule:
            out["rule"] = self.rule
            out["line"] = self.line
        return out


PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 132: "sctp", 58: "icmpv6"}

DOC_NETS = _cidr_ranges(["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"])


FLAG_NAMES = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U")]


def render_packet(p) -> str:
    proto = PROTO_NAMES.get(p["proto"], f"proto-{p['proto']}")
    saddr = str(ipaddress.IPv4Address(p["saddr"]))
    daddr = str(ipaddress.IPv4Address(p["daddr"]))
    ports = ""
    if p["proto"] in (6, 17, 132):
        ports = f":{p['sport']} -> {daddr}:{p['dport']}"
    else:
        ports = f" -> {daddr}"
    flags = ""
    if p["proto"] == 6:
        names = "".join(name for bit, name in FLAG_NAMES if p.get("flags", 0) & bit)
        flags = f" flags={names or 'none'}"
    return (
        f"iif={p['iif']} oif={p['oif']} ct={p['ct_name']} {proto} {saddr}{ports}{flags}"
    )


@dataclass
class Hit:
    """The result of searching for a violating packet."""

    packet: Optional[dict] = None
    hook: Optional[str] = None
    reading: Optional[str] = None
    ambiguous: bool = False

    def __bool__(self):
        return self.packet is not None


class Checker:
    def __init__(self, rs, profile: Profile, timeout_ms=20000):
        self.rs = rs
        self.profile = profile
        self.timeout_ms = timeout_ms
        names = set(profile.all_zone_ifaces())
        names |= ruleset_interface_names(rs)
        local = set(profile.zone_ifaces("local")) | {"lo"}
        self.local_ifaces = local
        self.unclassified = sorted(names - profile.all_zone_ifaces() - local)
        self.model = PacketModel(names, prefix="req", host_addresses=profile.host_addresses)
        self.encoder = Encoder(rs, self.model)
        self.sets = rs.sets
        self.hooks = sorted({c.hook for c in rs.base_chains if c.hook})
        self.ambiguous_hooks = sorted(
            h for h in self.hooks if self.encoder.ambiguous_priority(h)
        )

    # -- helpers ----------------------------------------------------------
    def zone_indices(self, zone):
        return self.model.match_indices(self.profile.zone_ifaces(zone))

    def wan_indices(self):
        idx = set(self.zone_indices("wan"))
        idx.update(self.model.match_indices(self.unclassified))
        return sorted(idx)

    def _range_expr(self, field, ranges, width):
        exprs = []
        for lo, hi in ranges:
            if lo == hi:
                exprs.append(field == BitVecVal(lo, width))
            else:
                exprs.append(And(UGE(field, BitVecVal(lo, width)), ULE(field, BitVecVal(hi, width))))
        if not exprs:
            return BoolVal(False)
        return exprs[0] if len(exprs) == 1 else Or(*exprs)

    def _pairs_expr(self, proto_field, port_field, pairs, negate=False):
        exprs = [And(proto_field == BitVecVal(p, 8), port_field == BitVecVal(q, 16)) for p, q in pairs]
        if not exprs:
            return BoolVal(False) if not negate else BoolVal(True)
        expr = exprs[0] if len(exprs) == 1 else Or(*exprs)
        return Not(expr) if negate else expr

    def _preferred(self, m):
        """Soft constraints that make counterexamples look like real packets."""
        prefs = [
            UGE(m.sport, BitVecVal(1024, 16)),
            UGE(m.dport, BitVecVal(1, 16)),
            m.saddr != BitVecVal(0, 32),
            m.daddr != BitVecVal(0, 32),
            Or(m.proto == BitVecVal(6, 8), m.proto == BitVecVal(17, 8), m.proto == BitVecVal(1, 8)),
        ]
        protected = self.profile.protected_cidrs()
        if protected:
            prefs.append(Not(self._range_expr(m.saddr, protected, 32)))
            # a forwarded witness that lands inside the protected networks is
            # one any topology with those routes will actually deliver
            # prefer a destination a test topology will deliver: inside the
            # protected networks, or in a documentation range that any host
            # with a default route will forward
            prefs.append(Or(
                self._range_expr(m.daddr, protected, 32),
                self._range_expr(m.daddr, DOC_NETS, 32),
            ))
        return And(*prefs)

    def _witness(self, solver, m):
        """Decode a model, preferring a readable packet but never losing one.

        The preference is an optimisation, not a constraint: if it costs
        satisfiability it is dropped and the plain model is re-derived. Reading
        a model after a pop without re-checking raises, which is how this
        function came to exist.
        """
        solver.push()
        solver.add(self._preferred(m))
        if solver.check() == sat:
            pkt = m.decode(solver.model())
        else:
            solver.pop()
            if solver.check() != sat:
                raise RuntimeError("plain query lost satisfiability after dropping preferences")
            pkt = m.decode(solver.model())
        return pkt

    def _sat(self, expr, hook, extra_fn, m):
        def build(soft):
            solver = Solver()
            solver.set("timeout", self.timeout_ms)
            solver.add(m.constraints())
            solver.add(hook_constraint(m, hook))
            solver.add(expr)
            solver.add(extra_fn(m))
            if soft:
                solver.add(self._preferred(m))
            return solver

        solver = build(True)
        if solver.check() == sat:
            return True, m.decode(solver.model())
        solver = build(False)
        if solver.check() == sat:
            return True, m.decode(solver.model())
        return False, None

    def find(self, hooks, extra_fn, model=None, encoder=None):
        m = model or self.model
        enc = encoder or self.encoder
        ambiguous = False
        for hook in hooks:
            readings = enc.hook_readings(hook)
            if not readings:
                continue
            results = []
            for reading in readings:
                ok, pkt = self._sat(reading.expr, hook, extra_fn, m)
                results.append((reading.name, ok, pkt))
            flags = [ok for _, ok, _ in results]
            if any(flags) and not all(flags):
                ambiguous = True
            for name, ok, pkt in results:
                if ok:
                    return Hit(packet=pkt, hook=hook, reading=name, ambiguous=ambiguous)
        return Hit(ambiguous=ambiguous)

    def has_chain(self, hooks):
        return any(self.encoder.hook_readings(h) for h in hooks)

    def _verdict(self, inv_id, title, hit, fail_detail, pass_detail):
        if hit.ambiguous:
            return Finding(inv_id, title, ERROR,
                           "base chains share a priority on this hook, so their order is "
                           f"undefined and the readings disagree: {fail_detail}")
        if hit.packet:
            return Finding(inv_id, title, FAIL, fail_detail, counterexample=hit.packet)
        return Finding(inv_id, title, PASS, pass_detail)

    # -- invariants -------------------------------------------------------
    def inv1_default_deny(self):
        """No packet is accepted at a hook without matching an accept rule there.

        The property is about the hook, not about one chain. A packet may reach
        an accept policy line in one chain and still be decided by another
        chain at the same hook, so the question is: is there a packet the hook
        accepts that no accept rule at that hook matched? That is exactly the
        packet a chain's default policy let in, and it is what "default deny"
        means when a host has more than one base chain.
        """
        hooks = [h for h in ("input", "forward") if self.encoder.hook_readings(h)]
        if not hooks:
            return Finding("INV-1", "default-deny", SKIP, "no input or forward base chain")
        for hook in hooks:
            hook_accept = self.encoder.hook_accept(hook)
            rule_accepts = []
            for enc in self.encoder.hook_encodings(hook):
                for entry in enc.entries:
                    if entry.rule.verdict == "accept":
                        rule_accepts.append(And(entry.reach, entry.match))
            matched = Or(*rule_accepts) if rule_accepts else BoolVal(False)
            solver = Solver()
            solver.set("timeout", self.timeout_ms)
            solver.add(self.model.constraints())
            solver.add(hook_constraint(self.model, hook))
            solver.add(hook_accept)
            solver.add(Not(matched))
            solver.add(self._preferred(self.model))
            if solver.check() == sat:
                pkt = self.model.decode(solver.model())
                return Finding(
                    "INV-1", "default-deny", FAIL,
                    f"a packet is accepted on the {hook} hook without matching any accept rule, "
                    "so a chain's default policy let it in",
                    counterexample=pkt,
                )
        return Finding("INV-1", "default-deny", PASS,
                       "every packet accepted on input or forward matched an accept rule")

    def inv2_wan_new_inbound(self):
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-2", "wan-new-inbound", SKIP, "no input or forward base chain")
        wan = self.wan_indices()
        if not wan:
            return Finding("INV-2", "wan-new-inbound", ERROR, "profile defines no WAN interface")
        admin = self.profile.admin_cidrs
        ambiguous = False

        for hook in hooks:
            for enc in self.encoder.hook_encodings(hook):
                # a packet the chain's accept policy lets in has no rule to exempt
                alive = enc.fallthrough
                if (enc.chain.policy or "accept") == "accept":
                    solver = Solver()
                    solver.set("timeout", self.timeout_ms)
                    solver.add(self.model.constraints())
                    solver.add(hook_constraint(self.model, hook))
                    solver.add(self.encoder.hook_accept(hook))
                    solver.add(alive)
                    solver.add(self.model.ct == BitVecVal(CT_NEW, 8))
                    solver.add(Or([self.model.iif == BitVecVal(i, 8) for i in wan]))
                    if solver.check() == sat:
                        return Finding(
                            "INV-2", "wan-new-inbound", FAIL,
                            f"a new packet from WAN is accepted by the policy of chain {enc.chain.name} ({hook})",
                            counterexample=self.model.decode(solver.model()),
                            line=enc.chain.line,
                        )

                for entry in enc.entries:
                    rule = entry.rule
                    if rule.verdict != "accept":
                        continue
                    solver = Solver()
                    solver.set("timeout", self.timeout_ms)
                    solver.add(self.model.constraints())
                    solver.add(hook_constraint(self.model, hook))
                    solver.add(entry.reach, entry.match)
                    solver.add(self.model.ct == BitVecVal(CT_NEW, 8))
                    solver.add(Or([self.model.iif == BitVecVal(i, 8) for i in wan]))
                    if solver.check() != sat:
                        continue
                    if admin and self._rule_source_within(rule, admin):
                        # the rule itself restricts its source to the admin set,
                        # which is the operator's claim; a rule that does not is
                        # never exempt, whatever the profile says
                        continue
                    pkt = self._witness(solver, self.model)
                    return Finding(
                        "INV-2", "wan-new-inbound", FAIL,
                        f"a new packet from WAN is accepted by a rule on the {hook} hook",
                        counterexample=pkt,
                        rule=rule.raw, line=rule.line,
                    )
        return Finding("INV-2", "wan-new-inbound", PASS,
                       "no new packet arriving on a WAN interface is accepted outside a rule "
                       "whose own source restriction is inside the admin set")

    def _rule_source_within(self, rule, admin):
        """True if the rule's own match restricts saddr to a subset of admin."""
        has_source_atom = any(
            a.kind == "addr" and a.field == "saddr" and not a.neg for a in rule.atoms
        )
        if not has_source_atom:
            return False
        solver = Solver()
        solver.set("timeout", self.timeout_ms)
        solver.add(self.model.constraints())
        solver.add(compile_rule_match(rule, self.model, self.sets))
        solver.add(Not(self._range_expr(self.model.saddr, admin, 32)))
        return solver.check() != sat

    def inv3_dns_egress(self):
        hooks = ["output", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-3", "dns-egress-containment", SKIP, "no output or forward base chain")
        protected = self.profile.protected_cidrs()
        resolvers = self.profile.resolvers

        def extra(m):
            return And(
                m.ct == BitVecVal(CT_NEW, 8),
                Or([m.proto == BitVecVal(PROTO_TCP, 8), m.proto == BitVecVal(PROTO_UDP, 8)]),
                Or([m.dport == BitVecVal(53, 16), m.dport == BitVecVal(853, 16)]),
                Not(self._range_expr(m.daddr, protected, 32)),
                Not(self._range_expr(m.daddr, resolvers, 32)),
            )

        hit = self.find(hooks, extra)
        return self._verdict(
            "INV-3", "dns-egress-containment", hit,
            f"DNS to a destination that is neither a resolver nor internal is accepted ({hit.hook})",
            "no DNS leaves for a destination outside the resolver set",
        )

    def inv4_ot_wan(self):
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-4", "ot-wan-exposure", SKIP, "no input or forward base chain")
        wan = self.wan_indices()
        pairs = self.profile.ot_port_pairs()
        if not pairs:
            return Finding("INV-4", "ot-wan-exposure", ERROR, "profile defines no OT ports")

        def extra(m):
            return And(m.ct == BitVecVal(CT_NEW, 8),
                       Or([m.iif == BitVecVal(i, 8) for i in wan]),
                       self._pairs_expr(m.proto, m.dport, pairs))

        hit = self.find(hooks, extra)
        return self._verdict(
            "INV-4", "ot-wan-exposure", hit,
            f"a new packet from WAN to an OT protocol port is accepted ({hit.hook})",
            "no OT protocol port is reachable from WAN",
        )

    def inv5_it_ot(self):
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-5", "it-ot-lateral", SKIP, "no input or forward base chain")
        lan = self.zone_indices("lan")
        ot_cidrs = self.profile.zone_cidrs("ot")
        pairs = self.profile.ot_port_pairs()
        allowed = []
        for proto_name, port in self.profile.ot_allow:
            num = {"tcp": PROTO_TCP, "udp": PROTO_UDP}.get(proto_name)
            if num is not None:
                allowed.append((num, port))

        def extra(m):
            expr = And(
                m.ct == BitVecVal(CT_NEW, 8),
                Or([m.iif == BitVecVal(i, 8) for i in lan]),
                self._range_expr(m.daddr, ot_cidrs, 32),
                self._pairs_expr(m.proto, m.dport, pairs),
            )
            if allowed:
                expr = And(expr, self._pairs_expr(m.proto, m.dport, allowed, negate=True))
            return expr

        hit = self.find(hooks, extra)
        return self._verdict(
            "INV-5", "it-ot-lateral", hit,
            f"a new packet from LAN to an OT host on an OT port is accepted ({hit.hook})",
            "no LAN host reaches an OT port except the allowlisted flows",
        )

    def inv6_invalid(self):
        # Deliberately not the output hook. A locally generated packet that
        # conntrack cannot classify is a host-integrity question, not a policy
        # one: the process that produced it already runs on the machine. The
        # inbound and forwarded cases are the ones an attacker can reach.
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-6", "invalid-state-drop", SKIP,
                           "evaluated on input and forward only by design; this policy has "
                           "neither, so the output chain was not assessed")

        def extra(m):
            return m.ct == BitVecVal(CT_INVALID, 8)

        hit = self.find(hooks, extra)
        return self._verdict(
            "INV-6", "invalid-state-drop", hit,
            f"a packet conntrack marked invalid is accepted ({hit.hook})",
            "no invalid-state packet is accepted",
        )

    def inv7_state_laundering(self):
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-7", "no-state-laundering", SKIP, "no input or forward base chain")
        wan = self.wan_indices()
        for hook in hooks:
            for enc in self.encoder.hook_encodings(hook):
                for entry in enc.entries:
                    rule = entry.rule
                    if rule.verdict != "accept":
                        continue
                    if not rule_mentions_established(rule) or rule_pins_ct_new(rule):
                        continue
                    solver = Solver()
                    solver.set("timeout", self.timeout_ms)
                    solver.add(self.model.constraints())
                    solver.add(hook_constraint(self.model, hook))
                    solver.add(entry.reach, entry.match)
                    solver.add(self.model.ct == BitVecVal(CT_NEW, 8))
                    solver.add(Or([self.model.iif == BitVecVal(i, 8) for i in wan]))
                    if solver.check() == sat:
                        pkt = self._witness(solver, self.model)
                        return Finding(
                            "INV-7", "no-state-laundering", FAIL,
                            f"a rule written for return traffic also admits new sessions on the {hook} hook",
                            counterexample=pkt,
                            rule=rule.raw, line=rule.line,
                        )
        return Finding("INV-7", "no-state-laundering", PASS,
                       "no rule that matches established traffic is reachable by a new WAN packet")

    def inv8_egress(self):
        hooks = ["output", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-8", "egress-allowlist", SKIP, "no output or forward base chain")
        wan = self.wan_indices()
        pairs = self.profile.egress_pairs()
        if not pairs:
            return Finding("INV-8", "egress-allowlist", ERROR, "profile defines no egress ports")

        def extra(m):
            return And(
                m.ct == BitVecVal(CT_NEW, 8),
                Or([m.oif == BitVecVal(i, 8) for i in wan]),
                Or([m.proto == BitVecVal(PROTO_TCP, 8), m.proto == BitVecVal(PROTO_UDP, 8)]),
                self._pairs_expr(m.proto, m.dport, pairs, negate=True),
            )

        hit = self.find(hooks, extra)
        return self._verdict(
            "INV-8", "egress-allowlist", hit,
            f"a new packet leaves for WAN on a port outside the allowlist ({hit.hook})",
            "egress to WAN is limited to the allowlisted ports",
        )

    def inv9_mgmt(self):
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-9", "mgmt-plane", SKIP, "no input or forward base chain")
        wan = self.wan_indices()
        ports = self.profile.mgmt_ports
        admin = self.profile.admin_cidrs
        if not ports:
            return Finding("INV-9", "mgmt-plane", ERROR, "profile defines no management ports")

        def extra(m):
            return And(
                m.ct == BitVecVal(CT_NEW, 8),
                Or([m.iif == BitVecVal(i, 8) for i in wan]),
                Or([m.dport == BitVecVal(p, 16) for p in ports]),
                Not(self._range_expr(m.saddr, admin, 32)),
            )

        hit = self.find(hooks, extra)
        return self._verdict(
            "INV-9", "mgmt-plane", hit,
            f"a management port is reachable from WAN outside the admin networks ({hit.hook})",
            "management ports are reachable from WAN only from admin networks",
        )

    def inv10_hygiene(self):
        hooks = ["input", "forward"]
        if not self.has_chain(hooks):
            return Finding("INV-10", "no-catchall-and-reachable", SKIP, "no input or forward base chain")
        problems = []
        for hook in hooks:
            for enc in self.encoder.hook_encodings(hook):
                for entry in enc.entries:
                    rule = entry.rule
                    if rule.verdict == "accept" and not rule.atoms:
                        problems.append(
                            f"unconditional accept in chain {enc.chain.name} at line {rule.line}"
                        )
        if problems:
            return Finding("INV-10", "no-catchall-and-reachable", FAIL, "; ".join(problems))

        unreachable = []
        for hook in self.hooks:
            for enc in self.encoder.hook_encodings(hook):
                for entry in enc.entries:
                    solver = Solver()
                    solver.set("timeout", self.timeout_ms)
                    solver.add(self.model.constraints())
                    solver.add(hook_constraint(self.model, hook))
                    solver.add(entry.reach, entry.match)
                    if solver.check() != sat:
                        unreachable.append(f"line {entry.rule.line}: {entry.rule.raw}")
        if unreachable:
            return Finding("INV-10", "no-catchall-and-reachable", FAIL,
                           "rules that no packet can reach: " + "; ".join(unreachable[:5]))
        return Finding("INV-10", "no-catchall-and-reachable", PASS,
                       "no catch-all accept, and no rule is unreachable within its own chain "
                       "(shadowing across chains at the same hook is not claimed)")

    def inv11_return_path(self):
        pairs = [("output", "input"), ("forward", "forward"), ("input", "output")]
        pairs = [(a, b) for a, b in pairs
                 if self.encoder.hook_readings(a) and self.encoder.hook_readings(b)]
        if not pairs:
            return Finding("INV-11", "return-path", SKIP, "no hook pair to compare")

        reply = PacketModel(self.model.names[1:], prefix="rep",
                            host_addresses=self.profile.host_addresses)
        enc_reply = Encoder(self.rs, reply)
        checked_any = False
        ambiguous = False
        for req_hook, rep_hook in pairs:
            req_accept = self.encoder.hook_accept(req_hook)
            rep_accept = enc_reply.hook_accept(rep_hook)
            if req_accept is None or rep_accept is None:
                continue
            base = []
            base += self.model.constraints()
            base += reply.constraints()
            base += [hook_constraint(self.model, req_hook), hook_constraint(reply, rep_hook)]
            base += [req_accept, self.model.ct == BitVecVal(CT_NEW, 8)]
            base += swap_constraints(self.model, reply, CT_ESTABLISHED)
            if self.profile.host_addresses:
                if req_hook == "output":
                    base.append(self._range_expr(self.model.saddr, self.profile.host_addresses, 32))
                if rep_hook == "output":
                    base.append(self._range_expr(reply.saddr, self.profile.host_addresses, 32))
            base += [
                UGE(self.model.sport, BitVecVal(1024, 16)),
                self.model.saddr != BitVecVal(0, 32),
                self.model.daddr != BitVecVal(0, 32),
            ]

            solver = Solver()
            solver.set("timeout", self.timeout_ms)
            solver.add(base)
            if solver.check() != sat:
                continue
            checked_any = True
            solver.add(Not(rep_accept))
            if solver.check() == sat:
                return Finding(
                    "INV-11", "return-path", FAIL,
                    f"a permitted new flow on {req_hook} has a reply that {rep_hook} drops",
                    counterexample=self.model.decode(solver.model()),
                )
        if not checked_any:
            return Finding("INV-11", "return-path", VACUOUS,
                           "the policy permits no new flow, so return traffic cannot be tested")
        return Finding("INV-11", "return-path", PASS,
                       "every permitted new flow has an accepted reply")

    def run(self):
        return [
            self.inv1_default_deny(),
            self.inv2_wan_new_inbound(),
            self.inv3_dns_egress(),
            self.inv4_ot_wan(),
            self.inv5_it_ot(),
            self.inv6_invalid(),
            self.inv7_state_laundering(),
            self.inv8_egress(),
            self.inv9_mgmt(),
            self.inv10_hygiene(),
            self.inv11_return_path(),
        ]


def check(rs, profile, timeout_ms=20000):
    return Checker(rs, profile, timeout_ms=timeout_ms).run()
