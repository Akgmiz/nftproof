# nftproof

A pre-deployment safety gate for Linux nftables firewall policies. It reads a ruleset, encodes what that ruleset accepts as constraints over bitvectors, and asks the Z3 solver whether a packet exists that violates one of eleven security invariants. When one does, it prints the packet: interface, addresses, protocol, ports, connection-tracking state, TCP flags. `nft -c -f` tells you a ruleset is valid; it does not tell you it is safe, and the difference is what this closes.

See [SECURITY-IMPACT.md](SECURITY-IMPACT.md) for what each invariant catches and how bad that failure is, and [docs/REPORT.pdf](docs/REPORT.pdf) for the technical report.

## Install

```console
$ pip install z3-solver
```

That is enough for the verifier. The kernel checks need an nftables binary; `tools/setup.sh` fetches nftables 1.0.9 and its libraries from Alpine into `~/.nftproof/alpine` and needs no root, because everything runs inside an unprivileged user namespace.

```console
$ bash tools/setup.sh
nftables v1.0.9 (Old Doc Yak #3)
installed under /home/you/.nftproof/alpine
```

## Three commands

### check a policy

```console
$ python3 -m nftproof.cli check corpus/vulnerable/04-ot-exposed.nft
nftproof 0.1.6
policy:  corpus/vulnerable/04-ot-exposed.nft
profile: home-it-ot (profiles/home-it-ot.json)
parsed:  1 table(s), 2 chain(s), 3 rule(s), 2 base chain(s)

INV-1   default-deny               PASS     every packet accepted on input or forward matched an accept rule
INV-2   wan-new-inbound            FAIL     a new packet from WAN is accepted by a rule on the input hook
        counterexample: iif=eth0 oif=<none> ct=new tcp 202.175.51.0:2048 -> 192.168.10.1:502 flags=none
        rule (line 6): iifname eth0 tcp dport 502 accept
INV-3   dns-egress-containment     PASS     no DNS leaves for a destination outside the resolver set
INV-4   ot-wan-exposure            FAIL     a new packet from WAN to an OT protocol port is accepted (input)
        counterexample: iif=eth0 oif=<none> ct=new tcp 128.8.50.0:1024 -> 192.168.10.1:502 flags=none
INV-5   it-ot-lateral              PASS     no LAN host reaches an OT port except the allowlisted flows
INV-6   invalid-state-drop         FAIL     a packet conntrack marked invalid is accepted (input)
        counterexample: iif=eth0 oif=<none> ct=invalid tcp 128.8.50.0:1024 -> 192.168.10.1:502 flags=none
INV-7   no-state-laundering        PASS     no rule that matches established traffic is reachable by a new WAN packet
INV-8   egress-allowlist           PASS     egress to WAN is limited to the allowlisted ports
INV-9   mgmt-plane                 PASS     management ports are reachable from WAN only from admin networks
INV-10  no-catchall-and-reachable  PASS     no catch-all accept, and no rule is unreachable within its own chain (shadowing across chains at the same hook is not claimed)
INV-11  return-path                FAIL     a permitted new flow on output has a reply that input drops
        counterexample: iif=<none> oif=eth0 ct=new tcp 192.168.10.1:2048 -> 1.0.0.0:443 flags=none

summary: 4 fail, 7 pass
```

Exit code 1. The same command on `corpus/secure/s1-home-router.nft` prints eleven PASS lines and exits 0.

### check the ruleset against the kernel

```console
$ python3 -m nftproof.cli nftcheck corpus/vulnerable/04-ot-exposed.nft
nft: nftables v1.0.9 (Old Doc Yak #3)
command: unshare -rn /home/you/.nftproof/alpine/lib/ld-musl-x86_64.so.1 /home/you/.nftproof/alpine/usr/sbin/nft -c -f corpus/vulnerable/04-ot-exposed.nft
exit: 0
result: valid
```

### send a packet through a loaded policy

```console
$ python3 -m nftproof.cli probe tools/probe-policy.nft --packet 203.0.113.9,192.168.10.1,51002,502,tcp --iface eth0
probe on eth0: 203.0.113.9,192.168.10.1,51002,502,tcp
accepted: False
  input:6 +1 (drop)
```

The probe loads the policy in a throwaway network namespace, presents the interface under the name the packet names, sends the crafted packet with a raw socket, and reads the per-rule counters back.

## The profile

Invariants are statements about zones, so the tool needs to know which interface is which. That is a reviewable file, not a default buried in code:

```json
{
  "zones": {"wan": ["eth0"], "lan": ["eth1"], "ot": ["eth2"], "local": ["lo"]},
  "cidrs": {"lan": ["192.168.10.0/24"], "ot": ["192.168.50.0/24"]},
  "host_addresses": ["192.168.10.1"],
  "resolvers": ["192.168.10.53"],
  "admin_cidrs": ["192.168.10.0/24"],
  "ot_ports": {"tcp": [502, 4840, 102, 20000, 44818], "udp": [47808, 161]},
  "egress_ports": {"tcp": [443, 80], "udp": [443, 123, 53]},
  "mgmt_ports": [22]
}
```

An interface a ruleset names but the profile does not is treated as WAN: the conservative direction, which can raise a false alarm and cannot miss an exposure. `lo` is always local. A profile whose `admin_cidrs` is `0.0.0.0/0` is refused, because a profile that says the whole internet is the admin network is a configuration error.

## Exit codes

| code | meaning |
|---|---|
| 0 | every invariant passes |
| 1 | at least one invariant is violated |
| 2 | the input could not be analysed: a parse error, an unsupported construct, a bad profile |
| 3 | internal error, a crash |

Exit 3 exists because a crash must never be readable as a verdict. Exit 1 accuses a policy of being unsafe, and a tool that stops deployments must not make that accusation because it failed itself.

## What it refuses

IPv6, NAT, maps, vmaps, `meter`, `limit`, `quota`, `flowtable`, `synproxy`, `ifindex` matching, `meta mark`, `ct status`, `ct direction`, `ct helper`, `fib`, dynamic sets, `include`, and line-mode `nft add rule` commands. Each is refused with a line number, because a partial analysis that silently drops a rule reports safety about a policy it never read. NAT is refused for a reason: a `nat` chain sees only the first packet of a flow, so translated traffic is a flow-level property and a per-packet encoding that applied NAT rules to every packet would be wrong.

## Limitations

These are the report's limitations, in the same words.

1. **Model, not kernel.** PASS means no packet in the model violates the invariant. The model is IPv4, single-packet, and state-free beyond the five conntrack states.
2. **Conntrack is an over-approximation.** `ct state` is modelled as a free input rather than a fixpoint over flows. Every invariant either fixes the state to `new` or tests `invalid`, so the safety invariants are unaffected, and INV-11 covers liveness for permitted flows. A policy that permits no new flows passes INV-11 vacuously, which is reported as VACUOUS rather than PASS.
3. **Profile dependence.** Wrong zones, wrong networks, wrong answers. The profile is data, reviewed like code.
4. **Equal priorities.** Where two base chains share a priority the tool evaluates both readings and refuses to return PASS if they disagree, but it cannot prove which order the kernel picks.
5. **Reachability.** INV-10 claims per-chain reachability only. Effective shadowing across two chains at the same hook is not detected.
6. **Forward hook probes.** The probe layer covers the input and output hooks. Forward witnesses are checked in the model for well-formedness and for visibility to the hook they name, and are not kernel-replayed by this tool.
7. **The benchmark.** The LLM benchmark harness and 60 scenarios exist, but no measurement has been run: there is no API access in the environment where this was built. No number is claimed.

## Reproduction

```console
$ pip install z3-solver
$ bash tools/setup.sh
$ python3 -m unittest discover -s tests
$ python3 -m nftproof.cli check corpus/vulnerable/04-ot-exposed.nft
$ python3 -m nftproof.cli check corpus/secure/s1-home-router.nft
$ python3 -m nftproof.cli nftcheck corpus/vulnerable/04-ot-exposed.nft
$ python3 -m nftproof.cli probe tools/probe-policy.nft \
      --packet 203.0.113.9,192.168.10.1,51002,502,tcp --iface eth0
```

The suite is 33 tests: parser and semantics, control flow, the corpus expectations, a differential test that compares the solver encoding against an independent concrete evaluator on 1,400 random packets, kernel syntax checks over the whole corpus, and real packet probes. Where no nft binary is reachable the kernel tests skip and the rest still runs.

## Layout

```
nftproof/          parser, Z3 encoding, invariants, concrete evaluator, CLI
corpus/            12 insecure and 4 secure rulesets with expected findings
tests/             33 tests including the differential fuzz and the kernel checks
profiles/          zone profiles
bench/             60 scenarios and the LLM benchmark harness
docs/              report, architecture, gap analysis, case study, verification transcript
tools/             setup script and the kernel transcript script
```

## Licence

MIT.
