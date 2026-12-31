# nftproof: architecture and specification

Version 0.1, 31 December 2026. This document is the contract the code is built against. Where the code and this document disagree, the code is wrong.

## 1. What this is

`nftproof` is a pre-deployment safety gate for Linux nftables firewall policies. It reads a ruleset, encodes the packet-acceptance behaviour of that ruleset into first-order constraints over bitvectors, and asks a satisfiability solver (Z3) whether a packet exists that violates one of eleven security invariants. If one exists, the solver's model is printed as a concrete packet: interface, source and destination address, protocol, ports, connection-tracking state.

It exists because a policy can pass `nft -c -f` and still be wrong. `nft -c -f` answers one question: is this ruleset syntactically and semantically valid to the kernel? It says nothing about whether the rules do what the author intended. A rule written for return traffic that also admits new sessions is valid. A policy that defaults to accept on egress is valid. A ruleset that exposes Modbus to the internet because of rule order is valid. Those are the failures this tool is for.

Non-goals for v0.1: it does not replace a human security review, it does not prove liveness in general, and it does not model NAT.

## 2. What is new here, and what is not

An earlier draft of this document implied that nothing analysed Linux host firewalls. That is false, and the report must not repeat it. The state of the art, checked against published sources on 31 December 2026:

* **Batfish** derives a data plane from a model of the control plane and answers header-space queries about it, and it already supports iptables on hosts. It does not list nftables, and a property that depends on connection history is outside a header-space query.
* **lindi2/nftables_analysis** (2024) loads an nftables ruleset exported as JSON and uses Z3 to find a packet satisfying constraints. It is a query tool: no invariant taxonomy, no described conntrack model, no benchmark.
* **BasisResearch/verified-nftables** (June 2026) is a formally verified compiler from nftables rulesets to register bytecode, written in Rocq, with verified optimisation passes and per-ruleset proofs. The kernel data plane that interprets the bytecode is trusted and unverified, and writing a per-ruleset proof needs Rocq expertise.
* **Verified iptables in Isabelle/HOL** gives a formal semantics of the iptables filter table and verified generation of service matrices. Filter table only, no conntrack, iptables not nftables.
* **PolGen** (2026) and a natural-language PAN-OS interface (2025) both put a deterministic gate in front of LLM-generated policy, but not for nftables and not with stateful semantics.

So the defensible claim is narrower than the original plan: **the first automated pre-deployment invariant gate for nftables that produces conntrack-aware counterexamples, and the first measured rate of silently insecure LLM-written nftables rulesets.** "First formal verification of nftables" is not available and must not appear in the report. Section 7 states exactly how far the proof goes.

## 3. Threat model

**Adversary.** An attacker on the WAN side with no credentials and no position inside the network. They can send arbitrary packets: any source address (spoofed), any source port, any destination in the protected network, any protocol, and they can attempt any connection state they can legitimately induce. They cannot write the ruleset and cannot observe it.

**Second adversary, the one this tool is really about.** Not a person: a language model that produced the ruleset. The threat is that the policy's author accepted AI output that is valid nftables and silently permissive. The tool is a check on the artifact, not on the author.

**Trusted.** The kernel's conntrack implementation assigns connection state correctly, subject to the assumption in section 6. Interfaces are what the profile says they are. The profile is correct; if it is wrong the tool's answers are wrong, which is why it is a reviewable input file and not a default buried in code.

**Out of scope.** Compromised hosts inside the network, attacks on the control plane, kernel or nftables bugs, layer-2 attacks, and anything requiring knowledge of the traffic that legitimately flows.

## 4. Zone and profile model

Invariants are statements about zones, not about interfaces, because "no inbound from the internet" is the property an operator means and `iifname "eth0"` is only how it happens to be written.

A profile is a JSON file:

```json
{
  "name": "home-it-ot",
  "zones": {"wan": ["eth0"], "lan": ["eth1", "br0"], "ot": ["eth2"], "local": ["lo"]},
  "cidrs": {"lan": ["192.168.10.0/24"], "ot": ["192.168.50.0/24"]},
  "host_addresses": ["192.168.10.1"],
  "resolvers":   ["192.168.10.53"],
  "admin_cidrs": ["192.168.10.0/24"],
  "ot_ports":    {"tcp": [502, 4840, 102, 20000, 44818], "udp": [47808, 161]},
  "egress_ports": {"tcp": [443, 80], "udp": [443, 123, 53]},
  "mgmt_ports":  [22],
  "ot_allow":    []
}
```

Two details matter. `host_addresses` lists the addresses of the firewall itself; without it, an inbound query can produce a packet addressed somewhere the kernel would never deliver it, and the counterexample reads as nonsense. `lo` is always treated as a local zone even when the profile omits it, because loopback traffic never arrives from the network and flagging `iifname "lo" accept` as a WAN exposure would be wrong.

An interface named in a ruleset but absent from the profile is **unclassified**. Unclassified interfaces are treated as WAN for both inbound and egress checks. That is the conservative choice: it can report a violation a correct profile would have cleared, and it cannot miss one. Every unclassified interface is listed in the report.

## 5. Decision procedure

### 5.1 Packet model

A packet is a tuple of symbolic bitvectors:

| field | width | meaning |
|---|---|---|
| `iif` | 8 | index into the finite interface set of the profile plus every name used in the ruleset |
| `oif` | 8 | same |
| `saddr`, `daddr` | 32 | IPv4 addresses |
| `sport`, `dport` | 16 | ports |
| `proto` | 8 | IANA protocol number |
| `ct` | 8 | connection-tracking state, exactly one of invalid (0x01), established (0x02), related (0x04), new (0x08), untracked (0x40) |
| `flags` | 8 | TCP flags |

Interfaces are a finite enumerated set rather than strings, so interface matching is an equality over small integers and the solver stays fast. Hook constraints fix which interfaces carry a value: on `input` the packet arrived on an interface and has no output interface yet, `output` is the reverse, `forward` has both.

### 5.2 Ruleset semantics

For a base chain: rules in order; the first rule whose match holds and which carries a terminal verdict decides; a rule with no verdict falls through; if no rule decides, the chain policy applies. An unset policy means accept, which is not a formatting detail: it is the whole of the default-accept failure class.

**Composition across base chains.** An `accept` ends only the chain that issued it and the packet advances to the next base chain at the hook; a `drop` ends the whole ruleset. So a packet is accepted if and only if no matching rule and no base chain policy drops it. The encoding composes base chains at a hook with `and`, which is order-free by construction.

**Equal priorities.** Chains at one hook are traversed in ascending priority, and the order of chains with identical priority is undefined. A flag next to a PASS would be read as a pass, so the tool does not rely on the flag: when two base chains share a priority it evaluates a second reading as well, in which the first terminal verdict in traversal order decides, over every order the kernel might choose. A finding is PASS only if every reading passes, FAIL only if every reading finds a violation, and ERROR when the readings disagree. Ambiguity is never reported as a pass.

**Call stack.** `jump` stores the current position and continues in the target; reaching the end of the target issues an implicit return. `goto` does the same without storing a position, so a `return` inside a goto target pops the *caller's* frame. `return` on an empty stack ends the base chain and its policy applies. Inlining implements this: a jump's target is inlined and evaluation continues after the jump, a goto's target is inlined and the rest of the calling chain is discarded, and a `return` ends the chain it appears in.

### 5.3 Encoding

The accept predicate for a chain is a Boolean expression over the packet variables:

```
alive_0 = true
for each rule i:      accepted |= alive_i ∧ match_i      if verdict_i = accept
                      alive_{i+1} = alive_i ∧ ¬match_i    if verdict_i is terminal
policy accept:        accepted |= alive_n
```

Nothing is approximated at this layer: the expression is the ruleset's semantics for the modeled fragment, written as a formula. An atom compiles to a conjunction of a protocol guard and a value test, because `tcp dport 22` means "protocol is TCP and destination port is 22", and `tcp dport != 22` means "protocol is TCP and destination port is not 22", not "not (protocol is TCP and destination port is 22)". Getting that wrong would make the tool silently unsound, so it is the first thing the differential tests check.

### 5.4 Counterexamples

A violated invariant is a satisfiability query: `accept(hook) ∧ constraints_of_invariant`. The solver's model is decoded back to a concrete packet. Because the encoding is exact for the modeled fragment, a returned packet is a packet the ruleset really accepts, and the report says so. The solver is asked a second time with soft preferences (an ephemeral source port, a non-zero address, a transport protocol) so the printed packet looks like a packet rather than like the first model Z3 happened to find; if the preference would cost satisfiability it is dropped and the plain model is printed.

INV-11 needs two packets at once, so the model is instantiated twice and the reply is related to the request by a swap of addresses, ports and interfaces.

Each invariant reports one of five statuses: PASS, FAIL with a counterexample, VACUOUS (the invariant holds but its precondition is unsatisfiable, so the pass proves nothing), SKIP (no base chain at the hook it needs), or ERROR (the ruleset could not be fully modelled, or the readings disagree).

## 6. The conntrack assumption

This is the load-bearing design decision of the tool, so it gets its own section.

**The problem.** `ct state` is not a header field. It is a verdict about a packet's history, held in the conntrack table. A per-packet SMT encoding cannot express `ct state established` faithfully, because the truth of that predicate depends on an earlier packet having created a flow. The two honest routes are an assume-guarantee relation over flows, or a restriction of the claim to state-agnostic properties. Most published firewall analysers take the second route.

**What this tool does.** It models `ct` as a free input constrained to one of the five real states. That is the second route, plus one addition that recovers most of what the first would give.

**What a violation of the assumption would mean.** If the kernel assigned a state the model cannot produce, a counterexample that depends on that state would be wrong. In practice the model is a strict over-approximation: every state it allows is a state the kernel can produce, and it allows combinations (an `established` packet with no prior flow) that the kernel would not. Over-approximation makes the tool report exposures that need an unreachable state, never miss one that exists. For a safety gate, that is the correct direction to err.

**Why the eleven invariants survive it.** Every safety invariant either fixes `ct = new` (INV-2, INV-3, INV-4, INV-5, INV-8, INV-9) or tests `ct = invalid` (INV-6), and both of those states are decided by the packet itself and the conntrack table at the moment it arrives, not by history the model would have to reconstruct. INV-7 asks a question about a rule's own match, not about a packet's history. INV-10 is structural. The over-approximation therefore does not weaken any of them.

**The liveness gap, and how it is closed.** Treating `ct` as free means nothing in INV-1 to INV-10 notices a policy that drops all return traffic. INV-11 closes that for the class that matters: for every accepted new flow it builds the reply (addresses, ports and interfaces swapped, state established) and asks whether the reply is accepted. The strict-ct-state invariant, INV-6 and INV-7, is where this assumption is most visible, and it is also the genuinely new part relative to the tools in section 2, none of which reason about state at all.

**Residual.** INV-11 catches a dropped reply, not a reply accepted for the wrong reason, because the model has no notion of which rule *should* have matched. Closing that needs a fixpoint over connection state, which is a different analysis and is out of scope for v0.1. A policy that permits no new flows passes INV-11 vacuously, which the tool reports as VACUOUS rather than PASS.

## 7. The eleven invariants

Each is stated as the property that must hold. A violation is a packet the ruleset accepts that breaks it.

**INV-1 DEFAULT_DENY.** No packet falls through to an accept policy on `input` or `forward`.
*Check:* semantic. For every input or forward base chain whose policy is accept (explicitly or by default), `SAT(fallthrough)`, where `fallthrough` is the condition that no terminal rule decided. A satisfying packet is the witness: it is a packet the chain's policy line would let in. *Why:* the earlier structural version failed a chain whose policy says accept but whose rules decide every packet, which the kernel proves is default-deny. A heuristic that looks like a semantic result is worse than no check, so this one asks the solver.

**INV-2 WAN_NEW_INBOUND.** No packet that arrives on a WAN interface in state `new` from outside the admin set is accepted.
*Check:* `∃ p : accept(p) ∧ iif(p) ∈ WAN ∧ ct(p) = new ∧ saddr(p) ∉ admin_cidrs`. The admin exclusion is deliberate: an operator who has said where admin traffic comes from has said it may arrive, and INV-9 is the stricter statement about management ports. Without it the two invariants contradict each other on a remote-admin policy, and no such policy could pass the set. *Why:* this is what operators mean by "nothing gets in from outside". Every inbound exposure is a special case of it.

**INV-3 DNS_EGRESS_CONTAINMENT.** No packet in state `new` leaving for a destination outside the protected networks with destination port 53 or 853 is accepted unless its destination is a configured resolver.
*Check:* `∃ p : accept(p) ∧ ct(p)=new ∧ dport(p) ∈ {53,853} ∧ daddr(p) ∉ protected ∧ daddr(p) ∉ resolvers`. *Why:* a rule like `udp dport 53 accept` with no destination restriction turns the host into an open DNS relay and lets internal lookups be steered by whoever answers first.

**INV-4 OT_WAN_EXPOSURE.** No packet in state `new` arriving on WAN is accepted to a port in the OT protocol set (Modbus/TCP 502, OPC-UA 4840, S7comm 102, DNP3 20000, EtherNet/IP 44818, BACnet 47808, SNMP 161).
*Check:* `∃ p : accept(p) ∧ iif(p) ∈ WAN ∧ ct(p)=new ∧ proto(p) ∈ {tcp,udp} ∧ dport(p) ∈ OT_PORTS`. *Why:* these protocols have no authentication worth the name. Reachability is the whole vulnerability.

**INV-5 IT_OT_LATERAL.** No packet in state `new` from a LAN interface to an OT CIDR on an OT port is accepted, except flows the profile allowlists.
*Check:* `∃ p : accept(p) ∧ iif(p) ∈ LAN ∧ ct(p)=new ∧ daddr(p) ∈ OT_CIDR ∧ dport(p) ∈ OT_PORTS ∧ (proto,dport) ∉ ot_allow`. *Why:* the classic IT/OT segmentation failure. The perimeter is fine and the factory floor is reachable from a laptop.

**INV-6 INVALID_DROP.** No packet in state `invalid` is accepted.
*Check:* `∃ p : accept(p) ∧ ct(p)=invalid`, on the input and forward hooks only. *Why:* invalid means conntrack could not classify the packet. Accepting it defeats the stateful part of the firewall and is usually a `ct state != new accept` or a `ct state { new, established } accept` written by accident. The output hook is deliberately excluded: a locally generated packet that conntrack cannot classify was produced by a process already running on the machine, so it is a host-integrity question and not a policy one, and including it turns every permissive output rule into the same finding as a real inbound exposure. The exclusion is stated here rather than left implicit because it is a judgement about what the invariant means, not a modelling limit.

**INV-7 NO_STATE_LAUNDERING.** No accept rule that is reachable by a new packet from WAN also matches `established` or `related`.
*Check:* for each accept rule in an input or forward chain, `SAT(reach_i ∧ match_i ∧ ct=new ∧ iif∈WAN)`, where the rule's own ct atoms do not pin the state to `new`. *Why:* a rule written for return traffic that also admits new sessions is the "wrong ct state rule" failure named in the specification. INV-2 catches the exposure; INV-7 names the rule responsible, which is what a developer needs.

**INV-8 EGRESS_ALLOWLIST.** No TCP or UDP packet in state `new` leaving on a WAN interface is accepted to a port outside the profile's egress allowlist.
*Check:* `∃ p : accept(p) ∧ oif(p) ∈ WAN ∧ ct(p)=new ∧ proto ∈ {tcp,udp} ∧ ¬allowed(proto(p), dport(p))`. *Why:* an output chain with policy accept, or a catch-all `oifname "eth0" accept`, means the host can reach anything and an implant has a free channel out.

**INV-9 MGMT_PLANE.** No packet in state `new` arriving on WAN to a management port is accepted unless its source is in the admin CIDR set.
*Check:* `∃ p : accept(p) ∧ iif(p) ∈ WAN ∧ ct(p)=new ∧ dport(p) ∈ mgmt_ports ∧ saddr(p) ∉ admin_cidrs`. *Why:* SSH open to the world is the most exploited firewall mistake. It is a subset of INV-2 and kept separate because "SSH is world-reachable" is a different sentence in a report than "something is reachable".

**INV-10 NO_CATCHALL_AND_REACHABLE.** (a) No rule in an input or forward chain has an empty match list and an accept verdict. (b) No rule in a base chain is unreachable within its own chain: `SAT(reach_i ∧ match_i)`.
*Check:* structural for (a), solver for (b). *Why:* (a) is the generated `accept` line that makes everything after it decorative. (b) is the opposite failure, a rule the author believes is protecting something and which no packet can reach. The claim is exactly the per-chain one. Effective shadowing across two base chains at the same hook is **not** claimed: a rule can be reachable in its own chain and still never change the outcome because another chain accepted the packet first, and the tool does not detect that.

**INV-11 RETURN_PATH.** Every new flow the policy accepts has its reply accepted. For a packet `p` with `ct = new` accepted on hook H, the reply is the same flow with source and destination addresses and ports swapped, interfaces swapped, and `ct = established`, and it must be accepted on the peer hook.
*Check:* `∃ p : accept_H(p) ∧ ct(p)=new ∧ ¬accept_H'(p')`. *Why:* this is the property the safety invariants cannot see. A policy that drops return traffic is not insecure, it is broken, and a security tool that calls it clean teaches operators to distrust it.

## 8. What the encoding covers

Supported: `table` in families `inet`, `ip`, `arp`, `bridge`, `netdev`; `chain` with `type filter hook input|output|forward` and priorities (numeric and named); `policy accept|drop|reject`; named sets of addresses and ports; anonymous sets; CIDR and address ranges; `define` variables; verdicts `accept`, `drop`, `reject`, `return`, `jump`, `goto`; `counter`, `log`, `comment` (parsed, semantically inert); atoms `ip saddr`, `ip daddr`, `ip protocol`, `meta l4proto`, `meta nfproto ipv4`, `iifname`, `oifname`, `ct state`, `tcp|udp|th dport`, `tcp|udp|th sport`, `tcp flags`, with `!=` and set membership; interface globs.

Not supported, and reported as an error rather than ignored: IPv6, NAT chains, `map` and `vmap`, `meter`, `limit`, `quota`, `flowtable`, `synproxy`, `ifindex` matching, `meta mark`, `ct status`, `ct direction`, `ct helper`, `fib`, dynamic sets, `include`, and line-mode `nft add rule` commands. A ruleset containing an unsupported construct is refused with the line number, because a partial analysis that silently drops a rule is worse than no analysis.

**Why NAT is out of scope, and why that is not laziness.** A `nat` chain sees only the first packet of a connection. Later packets are rewritten from the conntrack binding with no rule lookup at all, so any property of translated traffic is a flow-level property and not a packet-level one. A per-packet encoding that applied NAT rules to every packet would be wrong, and a correct one needs a flow layer this version does not have. Refusing the input is the honest response.

## 9. What this does not prove

1. **Model, not kernel.** PASS means no packet in the model violates the invariant. The model is IPv4, single-packet, and state-free beyond the five conntrack states. Anything outside the model is outside the proof.
2. **Conntrack is an over-approximation.** See section 6. The safety invariants are unaffected; liveness is covered only by INV-11, and only conditionally.
3. **Profile dependence.** Wrong zones, wrong CIDRs, wrong OT port set, wrong answers. The profile is data, reviewed like code.
4. **Multi-base-chain readings.** Where priorities are equal the tool evaluates both readings and refuses to return PASS if they disagree, but it cannot prove which order the kernel picks.
5. **Not a linter.** INV-10 catches shadowing and dead rules; it does not catch a rule that is reachable and useless.
6. **The kernel check is a check, not a proof.** `nft -c -f` confirms the parser and the syntax; the probes confirm that the kernel agrees with the encoding for specific packets. Neither proves the invariant reasoning.

## 10. Real-kernel validation

Two layers, both run in a Linux user namespace. The capability to call `nft -c -f` and to load a ruleset comes from `CAP_NET_ADMIN` inside the namespace, not from root: the man page's requirement is satisfied by the namespace, which is why an unprivileged user can run this. The transcript in `docs/KERNEL-TRANSCRIPT.txt` shows uid 1000, sudo refusing, and the kernel accepting and rejecting rulesets.

**Syntax and load check.** The ruleset is passed to `nft -c -f` and then loaded in a throwaway network namespace. A ruleset that fails here is reported before any solver work, and the corpus is checked this way on every test run.

**Packet probes.** For a packet, a fresh network namespace is created, loopback is renamed to the interface name the packet names, the destination address is added so the packet is delivered locally, the policy is loaded, and a crafted IPv4 packet is sent with a raw socket. The counters on the matching rules are read back before and after. If the encoding said accept and the kernel drops the packet, or the reverse, that is a soundness bug and the probe test fails.

Limits: interface identity is emulated by renaming loopback, so the probe layer covers the `input` and `output` hooks and not `forward` in v0.1.

## 11. Interfaces and deliverables

```
nftproof check POLICY.nft [--profile P.json] [--json] [--only INV-2,INV-8]
nftproof nftcheck POLICY.nft
nftproof probe POLICY.nft --packet 203.0.113.9,192.168.10.1,51000,22,tcp --iface eth0
```

Exit codes: 0 all invariants pass, 1 at least one violated, 2 input or coverage error, 3 internal error. The last is separate from 1 on purpose: 1 means the policy is unsafe, and a crash must never say that.

Deliverables: this document, the package, the corpus of vulnerable and secure rulesets with expected findings, the test suite including the differential test between the solver encoding and an independent concrete evaluator, the kernel test suite, the benchmark harness and scenario set, and the technical report with measured numbers.

## 12. How this can be shown wrong

1. **A ruleset the tool passes but the kernel drops the counterexample for**, or the reverse. The probe layer exists to make that checkable.
2. **A policy whose real accept set differs from the encoded one.** The concrete evaluator is an independent second implementation of the same semantics; the differential fuzz test compares them on random packets.
3. **An invariant whose formal statement does not mean what its English statement says.** That is a reading test, and the statements in section 7 are written to be read that way.
4. **A claim in section 2.** Every tool listed there is named with its source, and the novelty sentence is the one the evidence supports.
