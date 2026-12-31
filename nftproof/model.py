"""The symbolic packet and its finite interface universe."""

from __future__ import annotations

import fnmatch

from z3 import And, BitVec, BitVecVal, BoolVal, Not, Or, UGE, ULE, ULT

# Address space a router will not forward: unspecified, loopback, link-local,
# multicast, reserved, broadcast.
NON_ROUTABLE = [
    (0x00000000, 0x00FFFFFF),  # 0.0.0.0/8
    (0x7F000000, 0x7FFFFFFF),  # 127.0.0.0/8
    (0xA9FE0000, 0xA9FEFFFF),  # 169.254.0.0/16
    (0xE0000000, 0xFFFFFFFF),  # 224.0.0.0/4 and above, including 240/4 and broadcast
]

CT_INVALID = 0x01
CT_ESTABLISHED = 0x02
CT_RELATED = 0x04
CT_NEW = 0x08
CT_UNTRACKED = 0x40

CT_BY_NAME = {
    "invalid": CT_INVALID,
    "established": CT_ESTABLISHED,
    "related": CT_RELATED,
    "new": CT_NEW,
    "untracked": CT_UNTRACKED,
}

CT_ALL = tuple(CT_BY_NAME.values())

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_SCTP = 132
TRANSPORT_PROTOS = (PROTO_TCP, PROTO_UDP, PROTO_SCTP)


class PacketModel:
    """One symbolic packet.

    Interfaces are a finite enumerated set rather than strings: interface
    matching becomes an equality over small integers, which keeps the solver
    fast and makes wildcard expansion explicit.
    """

    def __init__(self, ifaces, prefix="p", host_addresses=None):
        self.prefix = prefix
        self.host_addresses = list(host_addresses or [])
        self.names = ["<none>"] + sorted({i for i in ifaces if i})
        self.index = {n: i for i, n in enumerate(self.names)}
        p = prefix
        self.iif = BitVec(f"{p}.iif", 8)
        self.oif = BitVec(f"{p}.oif", 8)
        self.saddr = BitVec(f"{p}.saddr", 32)
        self.daddr = BitVec(f"{p}.daddr", 32)
        self.sport = BitVec(f"{p}.sport", 16)
        self.dport = BitVec(f"{p}.dport", 16)
        self.proto = BitVec(f"{p}.proto", 8)
        self.ct = BitVec(f"{p}.ct", 8)
        self.flags = BitVec(f"{p}.flags", 8)

    # -- universe ---------------------------------------------------------
    def constraints(self):
        """Everything true of every packet a kernel could carry.

        These live with the packet model rather than in a query helper, so a
        solver that forgets to ask for them does not exist. That is deliberate:
        the same class of bug, a shared rule applied in most places, appeared
        once on the forward path and once on the input path.
        """
        n = BitVecVal(len(self.names), 8)
        has_ports = Or([self.proto == BitVecVal(p, 8) for p in TRANSPORT_PROTOS])
        conds = [
            ULT(self.iif, n),
            ULT(self.oif, n),
            Or([self.ct == BitVecVal(v, 8) for v in CT_ALL]),
            # a protocol without ports has no port fields, and a protocol with
            # them cannot have port zero
            Or(has_ports, And(self.sport == BitVecVal(0, 16), self.dport == BitVecVal(0, 16))),
            Or(Not(has_ports), And(self.sport != BitVecVal(0, 16), self.dport != BitVecVal(0, 16))),
            # protocol 0 is reserved: no kernel sends it, so it is not a packet
            self.proto != BitVecVal(0, 8),
        ]
        for low, high in NON_ROUTABLE:
            for field in (self.saddr, self.daddr):
                conds.append(Not(And(UGE(field, BitVecVal(low, 32)), ULE(field, BitVecVal(high, 32)))))
        return conds

    def iface_index(self, name: str) -> int:
        if name in self.index:
            return self.index[name]
        raise KeyError(f"interface {name!r} is not in the model universe")

    def match_indices(self, names) -> list[int]:
        """Expand literal and glob interface names to model indices."""
        out = set()
        for name in names:
            if any(ch in name for ch in "*?["):
                for cand in self.names:
                    if fnmatch.fnmatchcase(cand, name):
                        out.add(self.index[cand])
            elif name in self.index:
                out.add(self.index[name])
        return sorted(out)

    # -- decoding ---------------------------------------------------------
    def decode(self, model) -> dict:
        def val(expr, default=0):
            try:
                return model.eval(expr, model_completion=True).as_long()
            except Exception:
                return default

        ct = val(self.ct)
        ct_name = next((k for k, v in CT_BY_NAME.items() if v == ct), f"0x{ct:02x}")
        iif = val(self.iif)
        oif = val(self.oif)
        return {
            "iif": self.names[iif] if 0 <= iif < len(self.names) else "<none>",
            "oif": self.names[oif] if 0 <= oif < len(self.names) else "<none>",
            "saddr": val(self.saddr),
            "daddr": val(self.daddr),
            "sport": val(self.sport),
            "dport": val(self.dport),
            "proto": val(self.proto),
            "ct": ct,
            "ct_name": ct_name,
            "flags": val(self.flags),
        }


def _in_ranges(field, ranges):
    exprs = []
    for lo, hi in ranges:
        exprs.append(And(UGE(field, BitVecVal(lo, 32)), ULE(field, BitVecVal(hi, 32))))
    return Or(*exprs) if exprs else BoolVal(False)


def iface_constraint(model: PacketModel, field, indices):
    if not indices:
        return BoolVal(False)
    target = model.iif if field == "iifname" else model.oif
    return Or([target == BitVecVal(i, 8) for i in indices])


def hook_constraint(model: PacketModel, hook: str):
    """Which interfaces carry a value at a given hook.

    A packet on the input hook always arrived on an interface and has no
    output interface yet; the reverse holds for output; forward has both.
    """
    none = BitVecVal(0, 8)  # index 0 is <none>
    if hook == "input":
        conds = [model.oif == none, model.iif != none]
        # a packet is delivered to us only if it is addressed to us
        if model.host_addresses:
            conds.append(_in_ranges(model.daddr, model.host_addresses))
        return And(*conds)
    if hook == "output":
        conds = [model.iif == none, model.oif != none]
        # we can only send from one of our own addresses
        if model.host_addresses:
            conds.append(_in_ranges(model.saddr, model.host_addresses))
        return And(*conds)
    if hook == "forward":
        # a forwarded packet arrived on one real interface and leaves on
        # another; loopback is neither, and neither is the router itself
        lo = model.index.get("lo")
        conds = [model.iif != none, model.oif != none, model.iif != model.oif]
        if lo is not None:
            conds.append(model.iif != BitVecVal(lo, 8))
            conds.append(model.oif != BitVecVal(lo, 8))
        return And(*conds)
    return BoolVal(True)


def swap_constraints(req: PacketModel, rep: PacketModel, ct_value: int):
    """The reply packet's fields, expressed in terms of the request's."""
    return [
        rep.saddr == req.daddr,
        rep.daddr == req.saddr,
        rep.sport == req.dport,
        rep.dport == req.sport,
        rep.proto == req.proto,
        rep.iif == req.oif,
        rep.oif == req.iif,
        rep.ct == BitVecVal(ct_value, 8),
    ]


def and_all(exprs):
    exprs = [e for e in exprs if e is not None]
    if not exprs:
        return BoolVal(True)
    if len(exprs) == 1:
        return exprs[0]
    return And(*exprs)
