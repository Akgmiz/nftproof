"""Real-kernel tests: nft -c -f on the corpus, and probes that must agree.

These skip cleanly when no nft binary is reachable, so the suite still runs on
a machine without one.
"""

import glob
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from nftproof import nftgate
from nftproof.concrete import hook_accepts
from nftproof.parser import parse_ruleset

PROBE_POLICY = os.path.join(ROOT, "tools", "probe-policy.nft")

CMD, LIBPATH = nftgate.find_nft()
HAVE_NFT = CMD is not None
HAVE_USERNS = nftgate._userns_available() if HAVE_NFT else False


@unittest.skipUnless(HAVE_NFT, "no nft binary available")
class KernelSyntaxTests(unittest.TestCase):
    def test_corpus_is_valid_nftables(self):
        paths = sorted(glob.glob(os.path.join(ROOT, "corpus", "*", "*.nft")))
        self.assertGreater(len(paths), 10)
        for path in paths:
            with self.subTest(file=os.path.basename(path)):
                result = nftgate.check_syntax(path)
                self.assertTrue(result["ok"], f"{path} rejected by the kernel:\n{result['output']}")

    def test_kernel_rejects_a_broken_ruleset(self):
        broken = "/tmp/nftproof-broken.nft"
        with open(broken, "w") as fh:
            fh.write("table inet x { chain y { this_is_not_a_match accept } }\n")
        result = nftgate.check_syntax(broken)
        self.assertFalse(result["ok"])


@unittest.skipUnless(HAVE_NFT and HAVE_USERNS, "needs nft and user namespaces")
class ProbeTests(unittest.TestCase):
    CASES = [
        ("203.0.113.9,192.168.10.1,51000,22,tcp", "eth0", True),
        ("203.0.113.9,192.168.10.1,51001,53,udp", "eth0", True),
        ("203.0.113.9,192.168.10.1,51002,502,tcp", "eth0", False),
    ]

    def test_kernel_agrees_with_the_encoding(self):
        rs = parse_ruleset(open(PROBE_POLICY).read())
        for spec, iface, expected in self.CASES:
            with self.subTest(packet=spec):
                result = nftgate.probe(PROBE_POLICY, spec, iface=iface)
                self.assertTrue(result.get("ok"), result)
                self.assertEqual(result["accepted"], expected, result["counter_deltas"])

                src, dst, sport, dport, proto = spec.split(",")
                pkt = {
                    "iif": iface, "oif": "<none>",
                    "saddr": int.from_bytes(bytes(map(int, src.split("."))), "big"),
                    "daddr": int.from_bytes(bytes(map(int, dst.split("."))), "big"),
                    "sport": int(sport), "dport": int(dport),
                    "proto": {"tcp": 6, "udp": 17}.get(proto, 6),
                    "ct": 8, "flags": 2, "ct_name": "new",
                }
                self.assertEqual(hook_accepts(rs, "input", pkt, rs.sets), expected)


if __name__ == "__main__":
    unittest.main()
