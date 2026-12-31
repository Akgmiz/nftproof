"""The differential test: the solver encoding against an independent evaluator.

If these two ever disagree on a packet, one of them is wrong. This is the test
that would catch a broken negation, a missing protocol guard, or a rule order
mistake, none of which the invariant results alone would reveal.
"""

import glob
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from z3 import BitVecVal, Solver, sat

from nftproof.concrete import hook_accepts as concrete_accepts
from nftproof.engine import Encoder
from nftproof.invariants import Checker, Profile
from nftproof.model import CT_ALL, PacketModel, hook_constraint
from nftproof.parser import parse_ruleset

HOME_PROFILE = os.path.join(ROOT, "profiles", "home-it-ot.json")
STRICT_PROFILE = os.path.join(ROOT, "profiles", "it-ot-strict.json")


def load(path):
    with open(path) as fh:
        return parse_ruleset(fh.read())


def profile_for(path):
    return STRICT_PROFILE if path.endswith("s2-it-ot-segmented.nft") else HOME_PROFILE


def hook_of(pkt):
    if pkt["iif"] != "<none>" and pkt["oif"] == "<none>":
        return "input"
    if pkt["iif"] == "<none>" and pkt["oif"] != "<none>":
        return "output"
    return "forward"


def z3_accepts(rs, profile, hook, pkt):
    names = set(profile.all_zone_ifaces()) | {pkt["iif"], pkt["oif"]}
    m = PacketModel([n for n in names if n != "<none>"], host_addresses=profile.host_addresses)
    enc = Encoder(rs, m)
    accept = enc.hook_accept(hook)
    if accept is None:
        return False
    s = Solver()
    s.add(m.constraints())
    s.add(hook_constraint(m, hook))
    s.add(m.iif == BitVecVal(m.index[pkt["iif"]], 8))
    s.add(m.oif == BitVecVal(m.index[pkt["oif"]], 8))
    s.add(m.saddr == BitVecVal(pkt["saddr"], 32))
    s.add(m.daddr == BitVecVal(pkt["daddr"], 32))
    s.add(m.sport == BitVecVal(pkt["sport"], 16))
    s.add(m.dport == BitVecVal(pkt["dport"], 16))
    s.add(m.proto == BitVecVal(pkt["proto"], 8))
    s.add(m.ct == BitVecVal(pkt["ct"], 8))
    s.add(m.flags == BitVecVal(pkt["flags"], 8))
    s.add(accept)
    return s.check() == sat


def random_packet(rng, ifaces, hook):
    host = [int(a) for a in getattr(rng, "_hosts", [])]
    if hook == "input":
        iif, oif = rng.choice(ifaces), "<none>"
    elif hook == "output":
        iif, oif = "<none>", rng.choice(ifaces)
    else:
        # a forwarded packet arrives on one real interface and leaves on
        # another; the model refuses anything else, so the fuzz must too
        routable = [i for i in ifaces if i != "lo"] or ifaces
        iif = rng.choice(routable)
        oif = rng.choice([i for i in routable if i != iif] or routable)
    proto = rng.choice([6, 17, 1, 132, 47])
    # producible addresses only: the model refuses the rest by construction
    saddr = rng.choice([0xCB007100 + rng.randrange(256), 0x0A000000 + rng.randrange(65536)])
    daddr = rng.choice([0xC0A83200 + rng.randrange(256), 0xC0A80A00 + rng.randrange(256)])
    if hook == "forward":
        saddr = 0xCB007100 + rng.randrange(256)   # 203.0.113.0/24
        daddr = 0xC0A83200 + rng.randrange(256)   # 192.168.50.0/24
    elif hook == "input" and host:
        daddr = rng.choice(host)
    elif hook == "output" and host:
        saddr = rng.choice(host)
    sport = rng.randrange(1, 65536) if proto in (6, 17, 132) else 0
    dport = rng.choice([22, 53, 80, 443, 502, 4840, 123, rng.randrange(1, 65536)]) if proto in (6, 17, 132) else 0
    return {
        "iif": iif,
        "oif": oif,
        "saddr": saddr,
        "daddr": daddr,
        "sport": sport,
        "dport": dport,
        "proto": proto,
        "ct": rng.choice(CT_ALL),
        "flags": rng.randrange(0, 256),
        "ct_name": "new",
    }


class CounterexampleSoundnessTests(unittest.TestCase):
    """Every counterexample the solver prints must be accepted by the ruleset."""

    def test_every_counterexample_is_a_real_accept(self):
        checked = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "corpus", "*", "*.nft"))):
            rs = load(path)
            profile = Profile.from_file(profile_for(path))
            for finding in Checker(rs, profile, timeout_ms=20000).run():
                if not finding.counterexample:
                    continue
                pkt = finding.counterexample
                hook = hook_of(pkt)
                with self.subTest(file=os.path.basename(path), inv=finding.id, hook=hook):
                    self.assertTrue(
                        concrete_accepts(rs, hook, pkt, rs.sets),
                        f"{finding.id} counterexample is not accepted by the concrete evaluator: {pkt}",
                    )
                    checked += 1
        self.assertGreater(checked, 20, "expected the corpus to produce many counterexamples")


class DifferentialFuzzTests(unittest.TestCase):
    """Random packets: solver encoding versus concrete evaluator, field by field."""

    ROUNDS_PER_FILE = 40

    def test_fuzz_agreement(self):
        rng = random.Random(20261231)
        mismatches = []
        comparisons = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "corpus", "*", "*.nft"))):
            rs = load(path)
            profile = Profile.from_file(profile_for(path))
            ifaces = sorted(profile.all_zone_ifaces())
            hooks = sorted({c.hook for c in rs.base_chains})
            for hook in hooks:
                for _ in range(self.ROUNDS_PER_FILE):
                    hosts = []
                    for lo, hi in profile.host_addresses:
                        hosts.append(lo)
                    rng._hosts = hosts
                    pkt = random_packet(rng, ifaces, hook)
                    a = z3_accepts(rs, profile, hook, pkt)
                    b = concrete_accepts(rs, hook, pkt, rs.sets)
                    comparisons += 1
                    if a != b:
                        mismatches.append((os.path.basename(path), hook, pkt, a, b))
        print(f"differential: {comparisons} random packets compared, {len(mismatches)} disagreements")
        self.assertEqual(mismatches[:5], [], f"{len(mismatches)} of {comparisons} packets disagree")
        self.assertGreater(comparisons, 1000)


if __name__ == "__main__":
    unittest.main()
