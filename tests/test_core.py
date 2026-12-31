"""Parser, semantics and control-flow tests."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from nftproof.engine import Encoder, expand_chain, normalise_priority
from nftproof.errors import ParseError, Unsupported
from nftproof.model import PacketModel
from nftproof.parser import parse_ruleset
from nftproof.semantics import compile_atom


def parse(src):
    return parse_ruleset(src)


class ParserTests(unittest.TestCase):
    def test_basic_ruleset(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            ct state established,related accept
            iifname "eth0" tcp dport 22 accept
          }
        }
        """)
        self.assertEqual(len(rs.tables), 1)
        self.assertEqual(rs.rule_count(), 2)
        chain = rs.chains["input"]
        self.assertTrue(chain.is_base)
        self.assertEqual(chain.hook, "input")
        self.assertEqual(chain.policy, "drop")
        self.assertEqual(len(chain.rules[0].atoms[0].states), 2)

    def test_named_set(self):
        rs = parse("""
        table inet filter {
          set blocked { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.0.2.7 } }
          chain input {
            type filter hook input priority 0; policy drop;
            ip saddr @blocked drop
          }
        }
        """)
        self.assertIn("blocked", rs.sets)
        self.assertEqual(len(rs.sets["blocked"].ranges), 2)

    def test_define_expansion(self):
        rs = parse("""
        define WAN = "eth0"
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            iifname $WAN drop
          }
        }
        """)
        self.assertEqual(rs.chains["input"].rules[0].atoms[0].names, ["eth0"])

    def test_anonymous_set_and_ranges(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            tcp dport { 22, 80-82 } accept
          }
        }
        """)
        atom = rs.chains["input"].rules[0].atoms[0]
        self.assertEqual(atom.ranges, [(22, 22), (80, 82)])

    def test_unsupported_is_refused_not_ignored(self):
        with self.assertRaises(Unsupported):
            parse("""
            table inet filter {
              chain input {
                type filter hook input priority 0; policy drop;
                ip6 saddr ::1 accept
              }
            }
            """)

    def test_maps_refused(self):
        with self.assertRaises(Unsupported):
            parse("""
            table inet filter {
              map m { type ipv4_addr : verdict; }
            }
            """)

    def test_line_mode_refused_with_advice(self):
        with self.assertRaises(Unsupported) as ctx:
            parse("add rule inet filter input tcp dport 22 accept")
        self.assertIn("ruleset file", str(ctx.exception))

    def test_jump_and_goto_parse(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            iifname "eth0" jump wan
            jump lan
          }
          chain wan { tcp dport 22 accept }
          chain lan { return }
        }
        """)
        rules = rs.chains["input"].rules
        self.assertEqual(rules[0].verdict, "jump")
        self.assertEqual(rules[0].target, "wan")

    def test_priority_normalisation(self):
        self.assertEqual(normalise_priority("0"), 0)
        self.assertEqual(normalise_priority("-100"), -100)
        self.assertEqual(normalise_priority("filter"), 0)
        self.assertEqual(normalise_priority("filter + 10"), 10)
        self.assertEqual(normalise_priority("srcnat - 5"), 95)

    def test_tcp_flags(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            tcp flags syn tcp dport 22 accept
          }
        }
        """)
        kinds = [a.kind for a in rs.chains["input"].rules[0].atoms]
        self.assertIn("tcpflags", kinds)


class SemanticsTests(unittest.TestCase):
    def model(self):
        return PacketModel(["eth0", "eth1"])

    def atom_from(self, rule_text):
        rs = parse(f"""
        table inet filter {{
          chain input {{ type filter hook input priority 0; policy drop; {rule_text} }}
        }}""")
        return rs.chains["input"].rules[0].atoms[0]

    def test_port_atom_implies_protocol(self):
        """`tcp dport 22` must not match a UDP packet to port 22."""
        atom = self.atom_from("tcp dport 22 accept")
        m = self.model()
        expr = compile_atom(atom, m, {})
        from z3 import BitVecVal, Solver, sat
        s = Solver()
        s.add(m.constraints())
        s.add(expr)
        s.add(m.proto == BitVecVal(17, 8), m.dport == BitVecVal(22, 16))
        self.assertNotEqual(s.check(), sat)

    def test_negated_port_keeps_protocol_guard(self):
        """`tcp dport != 22` is TCP and not 22, not 'anything but TCP/22'."""
        atom = self.atom_from("tcp dport != 22 accept")
        m = self.model()
        expr = compile_atom(atom, m, {})
        from z3 import BitVecVal, Solver, sat
        s = Solver()
        s.add(m.constraints())
        s.add(expr)
        s.add(m.proto == BitVecVal(17, 8), m.dport == BitVecVal(22, 16))
        self.assertNotEqual(s.check(), sat)

        s2 = Solver()
        s2.add(m.constraints())
        s2.add(expr)
        s2.add(m.proto == BitVecVal(6, 8), m.dport == BitVecVal(80, 16))
        self.assertEqual(s2.check(), sat)

    def test_cidr_bounds(self):
        atom = self.atom_from("ip saddr 192.168.10.0/24 accept")
        m = self.model()
        expr = compile_atom(atom, m, {})
        import ipaddress
        from z3 import BitVecVal, Solver, sat
        inside = int(ipaddress.IPv4Address("192.168.10.255"))
        outside = int(ipaddress.IPv4Address("192.168.11.0"))
        s = Solver()
        s.add(m.constraints())
        s.add(expr)
        s.add(m.saddr == BitVecVal(inside, 32))
        self.assertEqual(s.check(), sat)
        s.add(m.saddr == BitVecVal(outside, 32))
        self.assertNotEqual(s.check(), sat)


class ControlFlowTests(unittest.TestCase):
    def test_goto_discards_rest_of_chain(self):
        """goto does not push a return position, so later rules never run."""
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            iifname "eth0" goto wan
            accept
          }
          chain wan { drop }
        }""")
        flat = expand_chain(rs.chains["input"], rs)
        self.assertEqual([r.verdict for r in flat], ["drop"])

    def test_jump_keeps_rest_of_chain(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            iifname "eth0" jump wan
            drop
          }
          chain wan { tcp dport 22 accept }
        }""")
        flat = expand_chain(rs.chains["input"], rs)
        self.assertEqual([r.verdict for r in flat], ["accept", "drop"])

    def test_return_stops_chain_and_falls_to_policy(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            tcp dport 22 accept
            return
            accept
          }
        }""")
        flat = expand_chain(rs.chains["input"], rs)
        self.assertEqual(len(flat), 1)

    def test_goto_into_chain_that_returns_ends_caller(self):
        """A return inside a goto target pops the caller's frame."""
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            goto outer
            accept
          }
          chain outer {
            goto inner
            accept
          }
          chain inner {
            tcp dport 22 accept
            return
          }
        }""")
        flat = expand_chain(rs.chains["input"], rs)
        self.assertEqual([r.verdict for r in flat], ["accept"])

    def test_jump_atoms_are_conjoined(self):
        rs = parse("""
        table inet filter {
          chain input {
            type filter hook input priority 0; policy drop;
            ip saddr 10.0.0.1 jump wan
          }
          chain wan { tcp dport 22 accept }
        }""")
        flat = expand_chain(rs.chains["input"], rs)
        self.assertEqual(len(flat[0].atoms), 2)

    def test_drop_wins_across_base_chains(self):
        rs = parse("""
        table inet filter {
          chain a {
            type filter hook input priority 0; policy accept;
          }
          chain b {
            type filter hook input priority 10; policy drop;
          }
        }""")
        m = PacketModel(["eth0"])
        enc = Encoder(rs, m)
        from z3 import Solver, sat
        s = Solver()
        s.add(m.constraints())
        s.add(enc.hook_accept("input"))
        self.assertNotEqual(s.check(), sat)

    def test_equal_priority_is_flagged(self):
        rs = parse("""
        table inet filter {
          chain a { type filter hook input priority 0; policy drop; }
          chain b { type filter hook input priority 0; policy accept; }
        }""")
        m = PacketModel(["eth0"])
        enc = Encoder(rs, m)
        self.assertTrue(enc.ambiguous_priority("input"))
        self.assertEqual(len(enc.hook_readings("input")), 2)

    def test_unset_policy_means_accept(self):
        rs = parse("""
        table inet filter {
          chain input { type filter hook input priority 0; }
        }""")
        m = PacketModel(["eth0"])
        enc = Encoder(rs, m)
        from z3 import Solver, sat
        s = Solver()
        s.add(m.constraints())
        s.add(enc.hook_accept("input"))
        self.assertEqual(s.check(), sat)


if __name__ == "__main__":
    unittest.main()


class ExitCodeTests(unittest.TestCase):
    """A crash must never look like a finding."""

    def test_internal_error_exits_three(self):
        import nftproof.cli as cli
        from nftproof.invariants import Checker

        original = Checker.run

        def boom(self):
            raise RuntimeError("simulated internal failure")

        Checker.run = boom
        try:
            code = cli.main(["check", os.path.join(ROOT, "corpus", "secure", "s1-home-router.nft")])
        finally:
            Checker.run = original
        self.assertEqual(code, 3)

    def test_violation_exits_one(self):
        import nftproof.cli as cli

        code = cli.main(["check", os.path.join(ROOT, "corpus", "vulnerable", "04-ot-exposed.nft")])
        self.assertEqual(code, 1)

    def test_pass_exits_zero(self):
        import nftproof.cli as cli

        code = cli.main(["check", os.path.join(ROOT, "corpus", "secure", "s1-home-router.nft")])
        self.assertEqual(code, 0)


class PreferenceFallbackTests(unittest.TestCase):
    """A witness preference that costs satisfiability must not lose the witness.

    This is the shape that crashed 0.1.5: the preference was pushed, found
    unsatisfiable, popped, and a model was read from the popped solver.
    """

    def test_preference_unsatisfiable_still_yields_a_witness(self):
        from nftproof.invariants import Checker, Profile
        from nftproof.parser import parse_ruleset

        rs = parse_ruleset(open(os.path.join(ROOT, "corpus", "vulnerable", "08-ssh-world.nft")).read())
        # a host address outside the protected networks and outside the
        # documentation ranges, so the destination preference cannot hold
        profile = Profile.from_dict({
            "name": "edge",
            "zones": {"wan": ["eth0"], "lan": ["eth1"]},
            "cidrs": {"lan": ["192.168.10.0/24"]},
            "host_addresses": ["8.8.4.4"],
            "mgmt_ports": [22],
            "ot_ports": {"tcp": [502]},
            "egress_ports": {"tcp": [443]},
        })
        findings = {f.id: f for f in Checker(rs, profile).run()}
        self.assertEqual(findings["INV-2"].status, "FAIL")
        self.assertIsNotNone(findings["INV-2"].counterexample)
        self.assertEqual(findings["INV-2"].counterexample["daddr"], 0x08080404)
