"""Tokenizer and parser for the subset of the nftables ruleset language that
nftproof reasons about.

The parser is deliberately strict. Anything it does not understand raises
Unsupported with a line number, because a verifier that quietly skips a rule
reports "safe" about a policy it never read.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field as dc_field
from typing import Optional

from .errors import ParseError, Unsupported

# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tok:
    text: str
    quoted: bool = False
    line: int = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"Tok({self.text!r}, line={self.line})"


_PUNCT = "{}", ",", ";", "=", "!"


def tokenize(src: str) -> list[Tok]:
    toks: list[Tok] = []
    i, line, n = 0, 1, len(src)
    while i < n:
        c = src[i]
        if c == "\n":
            toks.append(Tok("\n", False, line))
            line += 1
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and src[j] != '"':
                if src[j] == "\\" and j + 1 < n:
                    buf.append(src[j + 1])
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            if j >= n:
                raise ParseError("unterminated string", line)
            toks.append(Tok("".join(buf), True, line))
            i = j + 1
            continue
        if c in "{};,=":
            toks.append(Tok(c, False, line))
            i += 1
            continue
        if c == "!" and i + 1 < n and src[i + 1] == "=":
            toks.append(Tok("!=", False, line))
            i += 2
            continue
        if c == "=" and i + 1 < n and src[i + 1] == "=":
            toks.append(Tok("==", False, line))
            i += 2
            continue
        j = i
        while j < n and src[j] not in " \t\r\n{},;=!":
            j += 1
        toks.append(Tok(src[i:j], False, line))
        i = j
    return toks


# ---------------------------------------------------------------------------
# AST
# ---------------------------------------------------------------------------

CT_STATES = {
    "invalid": 0x01,
    "established": 0x02,
    "related": 0x04,
    "new": 0x08,
    "untracked": 0x40,
}

PROTO_NUMS = {
    "tcp": 6,
    "udp": 17,
    "sctp": 132,
    "icmp": 1,
    "icmpv6": 58,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "igmp": 2,
}

SERVICE_PORTS = {
    "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53,
    "http": 80, "https": 443, "ntp": 123, "snmp": 161, "ldap": 389,
    "rdp": 3389, "mysql": 3306, "postgresql": 5432, "redis": 6379,
    "modbus": 502, "opcua": 4840, "s7comm": 102, "dnp3": 20000,
    "ethernet-ip": 44818, "bacnet": 47808,
}

TCP_FLAG_BITS = {
    "fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08,
    "ack": 0x10, "urg": 0x20, "ecn": 0x40, "cwr": 0x80,
}


@dataclass
class Atom:
    """One match condition inside a rule."""

    kind: str  # ct_state | addr | proto | port | iface | tcpflags | never | always
    neg: bool = False
    states: frozenset = frozenset()
    field: Optional[str] = None
    ranges: list = dc_field(default_factory=list)  # [(lo, hi), ...]
    names: list = dc_field(default_factory=list)
    proto: Optional[int] = None  # guard protocol for port atoms
    mask: Optional[int] = None
    value: Optional[int] = None

    def describe(self) -> str:
        neg = "!=" if self.neg else "="
        if self.kind == "ct_state":
            return f"ct state {neg} {{{','.join(sorted(self.states))}}}"
        if self.kind == "addr":
            return f"ip {self.field} {neg} {fmt_ranges(self.ranges, ip=True)}"
        if self.kind == "proto":
            return f"meta l4proto {neg} {self.proto}"
        if self.kind == "port":
            pname = {6: "tcp", 17: "udp"}.get(self.proto, "th")
            return f"{pname} {self.field} {neg} {fmt_ranges(self.ranges)}"
        if self.kind == "iface":
            return f"{self.field} {neg} {','.join(self.names)}"
        if self.kind == "tcpflags":
            return f"tcp flags {neg} {self.mask:#04x}"
        return self.kind


@dataclass
class Rule:
    atoms: list
    verdict: Optional[str] = None
    target: Optional[str] = None
    line: int = 0
    raw: str = ""

    def describe(self) -> str:
        parts = [a.describe() for a in self.atoms]
        if self.verdict:
            parts.append(self.verdict + (f" {self.target}" if self.target else ""))
        return " ".join(parts) if parts else "<empty>"


@dataclass
class Chain:
    name: str
    type: Optional[str] = None
    hook: Optional[str] = None
    priority: Optional[str] = None
    policy: Optional[str] = None
    rules: list = dc_field(default_factory=list)
    line: int = 0
    is_base: bool = False


@dataclass
class SetDef:
    name: str
    kind: str  # addr | port
    ranges: list = dc_field(default_factory=list)


@dataclass
class Table:
    family: str
    name: str
    chains: list = dc_field(default_factory=list)
    sets: dict = dc_field(default_factory=dict)


@dataclass
class Ruleset:
    tables: list = dc_field(default_factory=list)
    defines: dict = dc_field(default_factory=dict)
    warnings: list = dc_field(default_factory=list)

    @property
    def chains(self) -> dict:
        out = {}
        for t in self.tables:
            for c in t.chains:
                out[c.name] = c
        return out

    @property
    def base_chains(self) -> list:
        return [c for t in self.tables for c in t.chains if c.is_base]

    @property
    def sets(self) -> dict:
        out = {}
        for t in self.tables:
            out.update(t.sets)
        return out

    def rule_count(self) -> int:
        return sum(len(c.rules) for t in self.tables for c in t.chains)


# ---------------------------------------------------------------------------
# value helpers
# ---------------------------------------------------------------------------


def fmt_ranges(ranges, ip=False):
    out = []
    for lo, hi in ranges:
        if ip:
            a = str(ipaddress.IPv4Address(lo))
            b = str(ipaddress.IPv4Address(hi))
        else:
            a, b = str(lo), str(hi)
        out.append(a if lo == hi else f"{a}-{b}")
    return "{" + ",".join(out) + "}"


def parse_addr_item(text: str):
    """Return a list of (lo, hi) integer ranges for one address literal."""
    text = text.strip()
    if not text:
        raise Unsupported("empty address literal")
    if "/" in text:
        try:
            net = ipaddress.IPv4Network(text, strict=False)
        except ValueError as exc:
            raise Unsupported(f"bad network {text!r}: {exc}")
        return [(int(net.network_address), int(net.broadcast_address))]
    if "-" in text:
        lo, _, hi = text.partition("-")
        try:
            return [(int(ipaddress.IPv4Address(lo)), int(ipaddress.IPv4Address(hi)))]
        except ValueError:
            raise Unsupported(f"bad address range {text!r}")
    if text in ("0.0.0.0/0",):
        return [(0, 0xFFFFFFFF)]
    try:
        v = int(ipaddress.IPv4Address(text))
    except ValueError:
        raise Unsupported(f"bad address literal {text!r}")
    return [(v, v)]


def parse_port_item(text: str):
    text = text.strip()
    if not text:
        raise Unsupported("empty port literal")
    if "-" in text:
        lo, _, hi = text.partition("-")
        return [(port_num(lo), port_num(hi))]
    if text.isdigit():
        return [(int(text), int(text))]
    if text.lower() in SERVICE_PORTS:
        p = SERVICE_PORTS[text.lower()]
        return [(p, p)]
    raise Unsupported(f"unknown port or service {text!r}")


def port_num(text: str) -> int:
    text = text.strip()
    if text.isdigit():
        return int(text)
    if text.lower() in SERVICE_PORTS:
        return SERVICE_PORTS[text.lower()]
    raise Unsupported(f"unknown port or service {text!r}")


def proto_num(text: str) -> int:
    t = text.strip().lower()
    if t.isdigit():
        return int(t)
    if t in PROTO_NUMS:
        return PROTO_NUMS[t]
    raise Unsupported(f"unknown protocol {text!r}")


# ---------------------------------------------------------------------------
# rule parsing
# ---------------------------------------------------------------------------

VERDICTS = {"accept", "drop", "reject", "return", "jump", "goto", "queue", "continue"}

# words that may follow a verdict without being part of the match
_VERDICT_TAIL = {"counter", "comment", "log", "prefix", "level", "flags"}


def parse_rule(toks: list[Tok], line: int = 0, raw: str = "") -> Rule:
    verdict, target, idx = None, None, None
    for i, tk in enumerate(toks):
        if not tk.quoted and tk.text in VERDICTS:
            verdict, idx = tk.text, i
            break
    if verdict is None:
        match_toks, tail = toks, []
    else:
        match_toks, tail = toks[:idx], toks[idx + 1 :]

    if verdict in ("jump", "goto"):
        if not tail:
            raise ParseError(f"{verdict} without a target chain", line)
        target = tail[0].text
        tail = tail[1:]
    elif verdict == "reject":
        # 'with icmp type X' and friends carry no reachability meaning here
        tail = []
    elif verdict == "queue":
        raise Unsupported("queue verdict is not modelled", line)

    atoms = parse_atoms(match_toks)
    if any(a.kind == "limit" for a in atoms) and verdict not in (None, "accept"):
        raise Unsupported(
            "a rate-limited drop is not modelled: a packet beyond the rate falls "
            "through, so treating the rule as always matching would be unsound",
            line,
        )
    return Rule(atoms=atoms, verdict=verdict, target=target, line=line, raw=raw)


def _read_neg(toks: list[Tok], i: int):
    tk = toks[i] if i < len(toks) else Tok("", False, -1)
    if tk.text == "!=":
        return True, i + 1
    if tk.text == "==":
        return False, i + 1
    return False, i


def _read_brace_items(toks: list[Tok], i: int):
    """Read '{ a, b, c }' (or a single bare token) into a list of strings."""
    items: list[str] = []
    if i < len(toks) and toks[i].text == "{":
        i += 1
        while True:
            if i >= len(toks):
                raise ParseError("unterminated set literal")
            tk = toks[i]
            if tk.text == "}":
                i += 1
                break
            if tk.text in (",", "\n"):
                i += 1
                continue
            items.append(tk.text)
            i += 1
        return items, i
    if i >= len(toks):
        raise ParseError("missing match value")
    items = []
    while True:
        if i >= len(toks):
            raise ParseError("missing match value")
        items.append(toks[i].text)
        i += 1
        if i < len(toks) and toks[i].text == ",":
            i += 1
            continue
        break
    return items, i


def parse_atoms(toks: list[Tok]) -> list[Atom]:
    atoms: list[Atom] = []
    i, n = 0, len(toks)

    def tk(k=0):
        return toks[i + k] if i + k < n else Tok("", False, -1)

    while i < n:
        t = tk().text

        if t in ("counter", "notrack"):
            i += 1
            continue
        if t == "comment":
            i += 2
            continue
        if t == "log":
            i += 1
            while i < n and tk().text in ("prefix", "level", "flags", "group", "snaplen"):
                if tk().text == "prefix":
                    i += 2
                else:
                    i += 2
            continue

        if t == "ct":
            nxt = tk(1).text
            if nxt == "state":
                i += 2
                neg, i = _read_neg(toks, i)
                items, i = _read_brace_items(toks, i)
                states = set()
                for it in items:
                    key = it.lower()
                    if key not in CT_STATES:
                        raise Unsupported(f"unknown ct state {it!r}", tk().line)
                    states.add(key)
                atoms.append(Atom(kind="ct_state", neg=neg, states=frozenset(states)))
                continue
            if nxt in ("status", "direction", "mark", "helper", "count", "event"):
                raise Unsupported(f"ct {nxt} is not modelled", tk().line)
            raise Unsupported(f"ct match {nxt!r}", tk().line)

        if t in ("iifname", "oifname"):
            i += 1
            neg, i = _read_neg(toks, i)
            items, i = _read_brace_items(toks, i)
            atoms.append(Atom(kind="iface", field=t, names=items, neg=neg))
            continue
        if t in ("iif", "oif"):
            if tk(1).text.isdigit():
                raise Unsupported("ifindex matching (iif/oif with a number) is not modelled", tk().line)
            field = t + "name"
            i += 1
            neg, i = _read_neg(toks, i)
            items, i = _read_brace_items(toks, i)
            atoms.append(Atom(kind="iface", field=field, names=items, neg=neg))
            continue

        if t == "ip":
            f = tk(1).text
            if f in ("saddr", "daddr"):
                i += 2
                neg, i = _read_neg(toks, i)
                items, i = _read_brace_items(toks, i)
                ranges = []
                for it in items:
                    if it.startswith("@"):
                        ranges.append(("ref", it[1:]))
                    else:
                        ranges.extend(parse_addr_item(it))
                atoms.append(Atom(kind="addr", field=f, ranges=ranges, neg=neg))
                continue
            if f == "protocol":
                i += 2
                neg, i = _read_neg(toks, i)
                items, i = _read_brace_items(toks, i)
                protos = [proto_num(it) for it in items]
                atoms.append(Atom(kind="proto", proto=protos[0] if len(protos) == 1 else None,
                                  ranges=[(p, p) for p in protos], neg=neg))
                continue
            if f in ("sport", "dport"):
                raise Unsupported(f"ip {f} is not a thing nftables has", tk().line)
            raise Unsupported(f"ip match {f!r} is not modelled", tk().line)

        if t in ("ip6", "icmpv6"):
            raise Unsupported("IPv6 is not modelled in v0.1", tk().line)

        if t == "meta":
            f = tk(1).text
            if f == "l4proto":
                i += 2
                neg, i = _read_neg(toks, i)
                items, i = _read_brace_items(toks, i)
                protos = [proto_num(it) for it in items]
                atoms.append(Atom(kind="proto", proto=protos[0] if len(protos) == 1 else None,
                                  ranges=[(p, p) for p in protos], neg=neg))
                continue
            if f in ("iifname", "oifname"):
                i += 2
                neg, i = _read_neg(toks, i)
                items, i = _read_brace_items(toks, i)
                atoms.append(Atom(kind="iface", field=f, names=items, neg=neg))
                continue
            if f == "nfproto":
                i += 2
                neg, i = _read_neg(toks, i)
                fam = tk().text.lower()
                i += 1
                if fam in ("ipv4", "ip"):
                    atoms.append(Atom(kind="never" if neg else "always"))
                elif fam in ("ipv6", "ip6"):
                    atoms.append(Atom(kind="always" if neg else "never"))
                else:
                    raise Unsupported(f"meta nfproto {fam!r}", tk().line)
                continue
            if f in ("mark", "priority", "iif", "oif", "skuid", "skgid", "cgroup", "pkttype",
                     "protocol", "nfproto"):
                raise Unsupported(f"meta {f} is not modelled", tk().line)
            raise Unsupported(f"meta match {f!r}", tk().line)

        if t in ("tcp", "udp", "th", "sctp"):
            f = tk(1).text
            proto = {"tcp": 6, "udp": 17, "sctp": 132}.get(t)
            if f in ("dport", "sport"):
                i += 2
                neg, i = _read_neg(toks, i)
                items, i = _read_brace_items(toks, i)
                ranges = []
                for it in items:
                    if it.startswith("@"):
                        ranges.append(("ref", it[1:]))
                    else:
                        ranges.extend(parse_port_item(it))
                atoms.append(Atom(kind="port", field=f, ranges=ranges, proto=proto, neg=neg))
                continue
            if f == "flags" and t == "tcp":
                i += 2
                neg, i = _read_neg(toks, i)
                mask = _read_tcp_flags(toks, i)
                i = _skip_tcp_flags(toks, i)
                atoms.append(Atom(kind="tcpflags", mask=mask, neg=neg))
                continue
            if f in ("type", "code", "sequence", "window", "ackseq", "doff", "option"):
                raise Unsupported(f"{t} {f} is not modelled", tk().line)
            raise Unsupported(f"{t} match {f!r}", tk().line)

        if t in ("icmp",):
            raise Unsupported("icmp type/code matching is not modelled", tk().line)

        if t == "limit":
            # A rate limit does not make an accept rule safe: a packet inside
            # the rate still gets through, so the rule is treated as matching.
            # On a drop rule that reading would be unsound, and parse_rule
            # refuses that case.
            i += 1
            while i < n and tk().text in ("rate", "over", "burst"):
                if tk().text == "burst":
                    i += 1
                    i += 1
                    if i < n and tk().text == "packets":
                        i += 1
                else:
                    i += 1
                    if i < n:
                        i += 1
            atoms.append(Atom(kind="limit"))
            continue

        if t in ("quota", "meter", "flow", "fib", "socket", "osf", "vmap",
                 "synproxy", "tproxy", "numgen", "hash", "jhash", "cthelper"):
            raise Unsupported(f"{t!r} is not modelled", tk().line)

        if t in ("ether", "vlan", "arp", "bridge"):
            raise Unsupported(f"layer-2 match {t!r} is not modelled", tk().line)

        raise Unsupported(f"unexpected token {t!r} in rule", tk().line)

    return atoms


def _read_tcp_flags(toks: list[Tok], i: int) -> int:
    """Read a tcp flags expression and return the bit mask it tests."""
    mask = 0
    n = len(toks)
    # forms: syn | { syn, ack } | & (syn|ack) == syn
    while i < n:
        tk = toks[i]
        if tk.text in ("&", "=="):
            i += 1
            continue
        if tk.text in ("(", ")"):
            i += 1
            continue
        if tk.text in (",", "|"):
            i += 1
            continue
        name = tk.text.lower()
        if name in TCP_FLAG_BITS:
            mask |= TCP_FLAG_BITS[name]
            i += 1
            continue
        break
    if mask == 0:
        raise Unsupported("could not read tcp flags expression")
    return mask


def _skip_tcp_flags(toks: list[Tok], i: int) -> int:
    n = len(toks)
    while i < n:
        tk = toks[i]
        if tk.text in ("&", "==", "(", ")", ",", "|") or tk.text.lower() in TCP_FLAG_BITS:
            i += 1
            continue
        break
    return i


# ---------------------------------------------------------------------------
# ruleset parsing
# ---------------------------------------------------------------------------


class Parser:
    def __init__(self, toks: list[Tok]):
        self.t = toks
        self.i = 0
        self.rs = Ruleset()

    # -- cursor helpers ----------------------------------------------------
    def peek(self, k=0) -> Tok:
        j = self.i + k
        return self.t[j] if j < len(self.t) else Tok("", False, -1)

    def next(self) -> Tok:
        tok = self.peek()
        self.i += 1
        return tok

    def skip_seps(self):
        while self.peek().text in ("\n", ";"):
            self.i += 1

    def expect(self, text):
        tok = self.next()
        if tok.text != text:
            raise ParseError(f"expected {text!r}, found {tok.text!r}", tok.line)
        return tok

    # -- grammar -----------------------------------------------------------
    def parse(self) -> Ruleset:
        while True:
            self.skip_seps()
            if self.peek().text == "":
                break
            self.parse_top()
        return self.rs

    def parse_top(self):
        tok = self.peek()
        t = tok.text
        if t == "define":
            self.next()
            name = self.next().text
            self.expect("=")
            vals = []
            while self.peek().text not in ("\n", ";", ""):
                vals.append(self.next().text)
            self.rs.defines[name] = vals[0] if len(vals) == 1 else " ".join(vals)
            return
        if t == "table":
            self.next()
            fam = self.next().text
            name = self.next().text
            if fam not in ("inet", "ip", "arp", "bridge", "netdev"):
                raise ParseError(f"unknown table family {fam!r}", tok.line)
            self.expect("{")
            self.parse_table_body(fam, name, tok.line)
            return
        if t == "include":
            raise Unsupported("include of an external file is not followed", tok.line)
        if t == "flush":
            # `flush ruleset` at the top of a standalone file clears state and
            # changes nothing about what this file accepts
            self.next()
            self.next()
            return
        if t in ("add", "insert", "delete", "replace", "flush", "list", "nft"):
            raise Unsupported(
                "this looks like a command-line nft invocation, not a ruleset file; "
                "wrap the rules in 'table ... { chain ... { ... } }'",
                tok.line,
            )
        raise ParseError(f"unexpected token {t!r} at top level", tok.line)

    def parse_table_body(self, family: str, name: str, line: int):
        table = Table(family=family, name=name)
        self.rs.tables.append(table)
        while True:
            self.skip_seps()
            tok = self.peek()
            if tok.text == "}":
                self.next()
                return
            if tok.text == "":
                raise ParseError("unterminated table", tok.line)
            if tok.text == "set":
                self.parse_set(table)
            elif tok.text == "chain":
                self.parse_chain(table)
            elif tok.text in ("map", "flowtable", "counter", "quota", "limit"):
                raise Unsupported(f"table object {tok.text!r} is not modelled", tok.line)
            else:
                raise ParseError(f"unexpected {tok.text!r} inside table", tok.line)

    def parse_set(self, table: Table):
        line = self.next().line  # 'set'
        name = self.next().text
        self.expect("{")
        stype = None
        elems: list[str] = []
        while True:
            self.skip_seps()
            tok = self.peek()
            if tok.text == "}":
                self.next()
                break
            if tok.text == "":
                raise ParseError("unterminated set", tok.line)
            if tok.text == "type":
                self.next()
                stype = self.next().text
                if self.peek().text in (".", "timeout"):
                    raise Unsupported("set of concatenated types or timeouts is not modelled", tok.line)
            elif tok.text in ("flags", "size", "policy", "timeout", "gc-interval"):
                self.next()
                self.next()
            elif tok.text == "elements":
                self.next()
                self.expect("=")
                elems, _ = _read_brace_items(self.t, self.i)
                # advance the cursor past the element list
                depth = 0
                while True:
                    tk = self.next()
                    if tk.text == "{":
                        depth += 1
                    elif tk.text == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    if tk.text == "":
                        raise ParseError("unterminated element list", tok.line)
            else:
                raise ParseError(f"unexpected {tok.text!r} in set definition", tok.line)

        if stype is None:
            raise ParseError(f"set {name!r} has no type", line)
        if stype.startswith("ipv4_addr") or stype.startswith("ipv6_addr"):
            ranges = []
            for it in elems:
                if it in (",", "\n"):
                    continue
                ranges.extend(parse_addr_item(it))
            table.sets[name] = SetDef(name=name, kind="addr", ranges=ranges)
        elif stype.startswith("inet_service") or stype.startswith("tcp") or stype.startswith("udp"):
            ranges = []
            for it in elems:
                if it in (",", "\n"):
                    continue
                ranges.extend(parse_port_item(it))
            table.sets[name] = SetDef(name=name, kind="port", ranges=ranges)
        else:
            raise Unsupported(f"set type {stype!r} is not modelled", line)

    def parse_chain(self, table: Table):
        line = self.next().line  # 'chain'
        name = self.next().text
        chain = Chain(name=name, line=line)
        table.chains.append(chain)
        self.expect("{")
        while True:
            self.skip_seps()
            tok = self.peek()
            if tok.text == "}":
                self.next()
                return
            if tok.text == "":
                raise ParseError("unterminated chain", tok.line)
            if tok.text == "type":
                self.next()
                chain.type = self.next().text
                if self.peek().text != "hook":
                    raise Unsupported("non-base chains with a type are not modelled", tok.line)
                self.next()
                chain.hook = self.next().text
                if chain.hook not in ("input", "output", "forward", "prerouting", "postrouting", "ingress"):
                    raise ParseError(f"unknown hook {chain.hook!r}", tok.line)
                if self.peek().text == "device":
                    self.next()
                    self.next()
                self.expect("priority")
                prio = []
                while self.peek().text not in ("\n", ";", "", "}"):
                    prio.append(self.next().text)
                chain.priority = " ".join(prio)
                chain.is_base = True
                continue
            if tok.text == "policy":
                self.next()
                chain.policy = self.next().text
                if chain.policy not in ("accept", "drop", "reject"):
                    raise ParseError(f"unknown chain policy {chain.policy!r}", tok.line)
                continue
            if tok.text == "comment":
                self.next()
                self.next()
                continue
            if tok.text == "devices":
                raise Unsupported("chain 'devices' clause is not modelled", tok.line)

            toks = self.collect_rule_tokens()
            if toks:
                raw = " ".join(t.text for t in toks)
                chain.rules.append(parse_rule(toks, toks[0].line, raw))

    def collect_rule_tokens(self) -> list[Tok]:
        out: list[Tok] = []
        depth = 0
        while True:
            tok = self.peek()
            if tok.text == "":
                break
            if depth == 0 and tok.text in ("\n", ";", "}"):
                break
            if tok.text == "{":
                depth += 1
            elif tok.text == "}":
                depth -= 1
            out.append(self.next())
        return out


def parse_ruleset(src: str) -> Ruleset:
    """Parse a ruleset file's text into a Ruleset."""
    # nftables files are often shipped as executables, with a shebang line
    lines = src.splitlines(keepends=True)
    if lines and lines[0].startswith("#!"):
        lines[0] = "\n"
        src = "".join(lines)
    if "$" in src:
        src = _expand_defines(src)
    return Parser(tokenize(src)).parse()


def _expand_defines(src: str) -> str:
    """Substitute simple `define NAME = value` variables.

    Done textually, before tokenizing, because nftables itself substitutes at
    parse time. Only whole-token substitutions are performed.
    """
    defines = {}
    for m in re.finditer(r"^\s*define\s+([A-Za-z_][\w]*)\s*=\s*(\"[^\"]*\"|\S+)\s*$", src, re.M):
        val = m.group(2)
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        defines[m.group(1)] = val
    if not defines:
        return src
    out = []
    for line in src.splitlines(keepends=True):
        if re.match(r"^\s*define\s", line):
            out.append(line)
            continue

        def repl(m):
            name = m.group(1)
            return defines.get(name, m.group(0))

        out.append(re.sub(r"\$([A-Za-z_][\w]*)", repl, line))
    return "".join(out)
