"""Turn a parsed ruleset into a Boolean formula over a packet model.

Two pieces of nftables semantics live here, and both are easy to get wrong:

* Verdict composition across base chains. An `accept` ends only the chain that
  issued it and the packet moves on to the next base chain at the hook; a
  `drop` ends the whole ruleset. So a packet is accepted if and only if no
  matching rule and no base chain policy drops it.
* `jump`, `goto` and `return` are a call stack. `goto` does not push a return
  position, so a `return` inside a goto target pops the *caller's* frame; with
  an empty stack it falls back to the base chain policy.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, replace
from typing import Optional

from z3 import And, BoolVal, Not, Or

from .errors import ParseError, Unsupported
from .parser import Chain, Rule, Ruleset
from .semantics import compile_rule_match

PRIORITY_NAMES = {
    "raw": -300,
    "mangle": -150,
    "dstnat": -100,
    "filter": 0,
    "security": 50,
    "srcnat": 100,
}


def normalise_priority(text: Optional[str]) -> int:
    """Turn a chain priority into an integer.

    Accepts '0', '-100', 'filter', 'filter + 10', 'srcnat - 5'. Anything else
    is treated as priority 0 with the caller's ambiguity check still applying.
    """
    if text is None:
        return 0
    text = text.strip()
    if not text:
        return 0
    m = re.match(r"^(?P<base>[A-Za-z_]+|-?\d+)(?:\s*(?P<sign>[+-])\s*(?P<off>\d+))?$", text)
    if not m:
        return 0
    base = m.group("base")
    if re.fullmatch(r"-?\d+", base):
        value = int(base)
    else:
        value = PRIORITY_NAMES.get(base.lower(), 0)
    if m.group("sign") and m.group("off"):
        off = int(m.group("off"))
        value = value + off if m.group("sign") == "+" else value - off
    return value


def expand_chain(chain: Chain, rs: Ruleset, stack=()) -> list[Rule]:
    """Flatten a chain into a linear rule list with call-stack semantics.

    A jump's target is inlined and evaluation continues after the jump when the
    target returns. A goto's target is inlined and the rest of the calling
    chain is discarded, because goto does not push a return position: a return
    inside the target pops the caller's frame, and reaching the end of the
    target is an implicit return.
    """
    out: list[Rule] = []
    chains = rs.chains
    for rule in chain.rules:
        if rule.verdict in ("jump", "goto"):
            target = chains.get(rule.target)
            if target is None:
                raise ParseError(f"{rule.verdict} to unknown chain {rule.target!r}", rule.line)
            if target.is_base:
                raise Unsupported(f"{rule.verdict} to base chain {target.name!r}", rule.line)
            if target.name in stack or target.name == chain.name:
                raise Unsupported(f"recursive {rule.verdict} to {target.name!r}", rule.line)
            sub = expand_chain(target, rs, stack + (chain.name,))
            for subrule in sub:
                out.append(replace(subrule, atoms=rule.atoms + subrule.atoms,
                                   line=subrule.line, raw=subrule.raw))
            if rule.verdict == "goto":
                break
            continue
        if rule.verdict == "return":
            # pops this frame: the rest of this chain does not run
            break
        out.append(rule)
    return out


@dataclass
class Entry:
    """One rule of a flattened chain with its reachability condition."""

    rule: Rule
    reach: object  # BoolRef: no earlier terminal rule matched
    match: object  # BoolRef: this rule's own match


@dataclass
class ChainEncoding:
    chain: Chain
    entries: list
    accept: object  # BoolRef
    fallthrough: object = None  # BoolRef: no terminal rule decided


@dataclass
class Reading:
    """One defensible reading of a hook's verdict.

    With a single base chain there is exactly one reading. With several at
    distinct priorities the order is defined and the reading is the composition
    the man page describes. With several at the same priority the order is
    undefined, so a second reading exists and both are checked.
    """

    name: str
    expr: object


class Encoder:
    """Encodes a ruleset against one packet model."""

    def __init__(self, rs: Ruleset, model):
        self.rs = rs
        self.m = model
        self.sets = rs.sets
        self._chains: dict = {}

    def chain(self, chain: Chain) -> ChainEncoding:
        if chain.name in self._chains:
            return self._chains[chain.name]
        rules = expand_chain(chain, self.rs)
        alive = BoolVal(True)
        accepts = []
        entries = []
        for rule in rules:
            match = compile_rule_match(rule, self.m, self.sets)
            entries.append(Entry(rule=rule, reach=alive, match=match))
            if rule.verdict == "accept":
                accepts.append(And(alive, match))
            if rule.verdict in ("accept", "drop", "reject"):
                alive = And(alive, Not(match))
        # an unset policy means accept, which is what makes 07-default-accept
        # a real vulnerability rather than a formatting choice
        if (chain.policy or "accept") == "accept":
            accepts.append(alive)
        accept = Or(*accepts) if accepts else BoolVal(False)
        enc = ChainEncoding(chain=chain, entries=entries, accept=accept, fallthrough=alive)
        self._chains[chain.name] = enc
        return enc

    def base_chains(self, hook: str) -> list:
        return [c for c in self.rs.base_chains if c.hook == hook]

    def ambiguous_priority(self, hook: str) -> bool:
        prios = [normalise_priority(c.priority) for c in self.base_chains(hook)]
        return len(prios) != len(set(prios))

    def hook_readings(self, hook: str) -> list:
        """Every defensible accept predicate for a hook."""
        chains = self.base_chains(hook)
        if not chains:
            return []
        accepts = [self.chain(c).accept for c in chains]
        if len(accepts) == 1:
            return [Reading("single-chain", accepts[0])]

        composed = And(*accepts)
        readings = [Reading("drop-wins", composed)]

        if self.ambiguous_priority(hook) and len(chains) <= 3:
            # Undefined order: also evaluate as if the first terminal verdict
            # in traversal order decided, over every order the kernel might pick.
            seq = []
            for order in itertools.permutations(range(len(accepts))):
                term = []
                blocked = BoolVal(False)
                for idx in order:
                    term.append(And(Not(blocked), accepts[idx]))
                    blocked = Or(blocked, Not(accepts[idx]))
                seq.append(Or(*term))
            readings.append(Reading("first-verdict-wins", Or(*seq)))
        return readings

    def hook_accept(self, hook: str):
        """Primary accept predicate for a hook, or None if no base chain sits there."""
        readings = self.hook_readings(hook)
        return readings[0].expr if readings else None

    def hook_encodings(self, hook: str) -> list:
        return [self.chain(c) for c in self.base_chains(hook)]


def ruleset_interface_names(rs: Ruleset) -> set:
    """Every literal interface name the ruleset mentions."""
    names = set()
    for chain in rs.chains.values():
        for rule in chain.rules:
            for atom in rule.atoms:
                if atom.kind == "iface":
                    for n in atom.names:
                        if not any(ch in n for ch in "*?["):
                            names.add(n)
    return names
