# A pre-deployment invariant gate for nftables firewall policies

Technical report for nftproof 0.1.6, 31 December 2026. Every number below traces to a line in `docs/VERIFICATION.txt`; where a number does not exist, the text says so rather than estimating it.

## Abstract

Language models now write firewall rules, and the rules they write are usually valid nftables. Validity is not safety: a rule written for return traffic can admit new sessions, an egress chain with a permissive default can open a covert channel, and a factory protocol port can be reachable from the internet because of rule order rather than intent. None of these failures is visible to `nft -c -f`, which is the check most operators run before deploying.

This report describes `nftproof`, a pre-deployment gate that encodes a ruleset's packet-acceptance behaviour as constraints over bitvectors and asks a satisfiability solver whether a packet exists that violates one of eleven security invariants. When one does, the solver's model is printed as a concrete packet. The tool is validated three ways: against an independent concrete evaluator on 1,400 random packets, against a real Linux kernel's own `nft -c -f` and packet path, and against an independent adversarial test suite built from the specification without access to the code.

The headline claim is deliberately narrow. This is not the first formal treatment of nftables: a verified compiler exists, a Z3 query prototype exists, and Batfish already analyses host iptables. What did not exist is an automated invariant gate for nftables that produces conntrack-aware counterexamples.

## 1. The problem

Three failure classes account for most of the ways a firewall policy is wrong while looking right.

**The stateful rule that does too much.** `ct state established,related accept` is the correct way to allow return traffic. `ct state != invalid accept` is the way people often write it, and it admits every new connection as well. Both are valid nftables. The first is correct and the second removes the firewall, and the difference is one word.

**The egress default.** An output chain whose policy is accept, or a catch-all `oifname "eth0" accept`, makes the inbound chain the only defence. Any process on the host can then reach anything, which is what an implant needs.

**The order-dependent exposure.** A drop rule placed after a broader accept is dead. So is a guard written after the rule it was meant to guard. The policy reads as though it blocks something and does not.

An operator reviewing a generated ruleset by eye has to simulate it in their head, packet by packet, against every invariant they care about. That is exactly the task a solver is good at and a person is not.

## 2. What already exists

The honest starting point, checked against published sources:

* **Batfish** derives a data plane from control-plane models and answers header-space queries. It supports iptables on hosts; nftables is not in its supported device list. Its filter analysis is header-space, so a property that depends on connection history is outside it.
* **lindi2/nftables_analysis** (2024) loads an nftables ruleset as JSON and uses Z3 to find a packet satisfying constraints. It is a query tool: no invariant taxonomy, no conntrack model, no benchmark.
* **BasisResearch/verified-nftables** (June 2026) is a formally verified compiler from rulesets to register bytecode in Rocq, with per-ruleset proofs. The kernel data plane that interprets the bytecode is trusted and unverified, and each proof is written by hand.
* **Verified iptables in Isabelle/HOL** gives a formal semantics of the iptables filter table. Filter table only, no conntrack, not nftables.
* **PolGen** (2026) and a natural-language PAN-OS interface (2025) put deterministic gates in front of LLM-generated policy, for other languages and without stateful semantics.

The gap is therefore not "nobody verifies firewalls". It is narrower and it is real: a fixed, reviewable set of invariants for nftables, with counterexamples, that reasons about connection state.

## 3. Design

### 3.1 Model

A packet is a tuple of bitvectors: ingress and egress interface indices into a finite set, source and destination address, source and destination port, protocol, connection-tracking state, TCP flags. Interfaces are enumerated rather than symbolic strings, which keeps interface matching an equality over small integers and the solver fast.

Invariants are statements about zones, not interfaces, because "nothing gets in from outside" is what an operator means and `iifname "eth0"` is only how it happens to be written. A profile maps zone to interface and zone to network, and it is a reviewable input file. Interfaces a ruleset names but the profile does not are treated as WAN: the conservative direction, which can produce a false alarm and cannot miss an exposure.

### 3.2 Encoding

For a base chain, the accept predicate is built by walking the rules in order:

```
alive_0 = true
for each rule i:      accepted |= alive_i ∧ match_i      if verdict_i = accept
                      alive_{i+1} = alive_i ∧ ¬match_i    if verdict_i is terminal
policy accept:        accepted |= alive_n
```

Two pieces of nftables semantics are easy to get wrong and are the reason this is not a toy.

**Verdict composition.** An `accept` ends only the chain that issued it; the packet moves to the next base chain at the hook. A `drop` ends the whole ruleset. A packet is therefore accepted if and only if no matching rule and no base chain policy drops it. Composition across base chains is `and`, and it is order-free by construction.

**The call stack.** `jump` stores a position and continues in the target; `goto` does not store one, so a `return` inside a goto target pops the caller's frame; `return` on an empty stack falls back to the base chain policy. These are implemented by inlining with those rules, not by treating the chains as a graph.

Equal priorities are handled explicitly. Chains at one hook are traversed in ascending priority and the order of chains at equal priority is undefined, so when two chains share a priority the tool evaluates a second reading, in which the first terminal verdict in traversal order decides, over every order the kernel might pick. PASS requires every reading to pass; disagreement is reported as an error, never as a pass.

### 3.3 The conntrack assumption

`ct state` is not a header field. It is a verdict about a packet's history, held in the conntrack table, and a per-packet encoding cannot express `ct state established` faithfully. The tool models the state as a free input constrained to one of the five real values. That is an over-approximation: every state it allows is one the kernel can produce, and it allows combinations the kernel would not. For a safety gate the direction is right, because it can report an exposure that needs an unreachable state and cannot miss one that exists.

The eleven invariants survive it because each either fixes the state to `new` or tests `invalid`, and both are decided by the packet and the conntrack table at the moment of arrival. The gap the assumption leaves is liveness, which is closed for the case that matters by INV-11: for every accepted new flow the tool builds the reply and asks whether the reply is accepted.

## 4. The invariants

| id | property |
|---|---|
| INV-1 | no packet falls through to an accept policy on input or forward |
| INV-2 | no new packet from WAN outside the admin set is accepted |
| INV-3 | DNS leaves only for a configured resolver or an internal network |
| INV-4 | no OT protocol port is reachable from WAN |
| INV-5 | no LAN host reaches an OT port except allowlisted flows |
| INV-6 | no invalid-state packet is accepted on input or forward |
| INV-7 | no rule written for return traffic also admits new sessions |
| INV-8 | egress to WAN is limited to the allowlisted ports |
| INV-9 | management ports are reachable only from admin networks |
| INV-10 | no catch-all accept, and no rule is unreachable within its chain |
| INV-11 | every permitted new flow has an accepted reply |

Each is a satisfiability query. A violation yields the solver's model decoded to a packet, printed with interfaces, addresses, protocol, ports, state and TCP flags.

Two of these were changed during verification. One change, INV-10's narrowed claim, the independent unit confirmed. The other, INV-1, it found insufficient twice; the version described here is the third formulation and the independent unit has not yet re-checked it. INV-1 was structural and produced a false failure for a chain whose policy says accept but whose rules decide every packet; it now asks the solver for a packet that reaches the policy line. INV-2 and INV-9 contradicted each other on a remote-admin policy, because INV-2 did not exempt the admin set; INV-2 now does, and INV-9 remains the stricter statement about management ports.

## 5. Evaluation

### 5.1 A second implementation

The solver encoding is compared against an independent concrete evaluator on random packets. Over 1,400 packets across the corpus and every hook, the two agree, with zero disagreements. This is not a formality: it is how the tool's own worst bug was found (section 7).

### 5.2 The kernel

`nft -c -f` from nftables 1.0.9 runs inside an unprivileged user namespace, where the capability comes from the namespace rather than from root, so no VM and no administrator are needed. All 16 corpus rulesets pass the kernel's check and a deliberately broken one is rejected. Crafted packets are then sent through a loaded policy in a throwaway namespace and the per-rule counters read back; the kernel's verdict matched the encoding on every probe.

The probe layer covers the input and output hooks. The forward hook is not probed, so forward witnesses are checked for producibility in the model (distinct non-loopback interfaces, routable addresses, non-zero ports) but are not kernel-replayed. That limit is stated in the output and in the architecture document.

### 5.3 Independent verification

An adversarial unit built 21 fixtures and 41 packets from the specification without access to the implementation, and re-measured every expected verdict against a real kernel in its own namespaces, using two observation channels: `nft monitor trace` and real delivery over a three-namespace veth topology. 41 of 41 hand-derived expectations matched the kernel.

Its headline finding: it could not construct a policy that passes all eleven invariants and is unsafe in practice. It looked on the forward hook, at non-TCP and UDP protocols, at WAN-to-LAN forwarding on non-OT ports, at unclassified interfaces and at equal-priority chains.

Three independent rounds have tested this work. The status of every item is separated into three blocks, because "repaired" and "verified" are different claims and only one of them is this work's to make.

**Closed by the independent unit.** On 0.1.1: INV-10's narrowed reachability claim, which it confirmed and withdrew its own earlier finding for; the INV-6 scope exclusion now being stated in the output; and INV-7 being exercised at last by its laundering fixture. On 0.1.2: the rule-aware INV-2 exemption (it re-ran the policy that accepts SSH from any source against a profile claiming the whole internet as admin, and it now fails); ports on protocols that have none (protocol 0 is gone from the witnesses); and the version string matching the package.

**Repaired in 0.1.3 and 0.1.4, measured here; the forward and INV-1 items re-checked by the independent unit in round 4, the input-path item not yet re-checked.**

| item | what round 3 found on 0.1.2 | what 0.1.3 does | what was measured here |
|---|---|---|---|
| INV-1 | still false-failed a policy whose only accepted packets match an accept rule in another chain | the property is now: is there a packet the hook accepts that matched no accept rule at that hook? That is the packet a chain's default policy let in, and it is a property of the composed hook decision rather than of one chain | a reconstruction of the failing fixture (an accept-policy chain with rules that drop everything except an admin flow, next to a chain that drops) now passes; the default-accept corpus file still fails with a witness; all four secure corpus files still pass |
| a witness read from a popped solver (0.1.5) | the preference was pushed, found unsatisfiable, popped, and a model was read from the popped solver, so INV-2 raised instead of reporting, and the process exited 1, which reads as a verdict | the witness is decoded through one helper that drops the preference and re-derives the plain model when it costs satisfiability, and an internal error now exits 3 with its own message | six fixtures that previously died now report; a simulated crash exits 3 while a violation still exits 1 |
| forward witnesses | destinations 0.0.0.1, 2.0.0.0 and 27.0.0.0; a packet to 0.0.0.1 never reaches the forward hook | the non-routable exclusion moved from one query helper into the packet model itself, so every solver construction applies it; the witness preference puts destinations inside the protected networks or in a documentation range | round 4 replayed eight witnesses through a real forward hook: seven traced ACCEPT, the eighth untraced because that fixture puts its LAN inside the WAN subnet |

The forward row is now measured against a kernel rather than argued: round 4 replayed eight witnesses through a real forward path and seven were traced ACCEPT, with the eighth untraced because that fixture places its LAN inside the WAN subnet. The probe layer in this build still covers only the input and output hooks, which is stated in section 5.2.

Round 5 then found the fourth instance of the same defect: input witnesses addressed to an address the host does not own, and output witnesses sent from one. The profile supplies `host_addresses` for exactly this purpose, and the implementation had not enforced it per hook. It is now part of the model's constraint set alongside the other producibility rules, so an input witness must be addressed to the host and an output witness sent from it.

Round 4 found the same defect a second time, on the input path: witnesses with a source of 0.0.2.0, a source port of zero and a destination of 0.0.0.0. The cause was the same shape as the forward defect. The constraint existed and was applied in most solver constructions, and the ones that built their own solvers did not apply it. In 0.1.4 the producibility constraints moved out of the query helpers and into the packet model, so a solver that omits them cannot be written: every construction starts from the model's own constraint set. Over the corpus, every witness now has a routable source and destination, a non-zero port where the protocol has ports, and a real protocol number. That measurement is this work's; the independent unit has not re-checked it.

**Open, and stated as open.** The independent unit has not re-checked 0.1.3. Its note that a deny failing to cover a source it appears to cover is caught by no invariant stands: INV-10 declines that claim and only INV-2, INV-4 and INV-5 catch such a rule incidentally. The benchmark remains unaudited beyond its dry-run rows.

## 6. What the tool does not do

IPv6, NAT, maps, vmaps, limits and `include` are refused with a line number rather than skipped, because a partial analysis that silently drops a rule reports safety about a policy it never read. NAT is refused for a reason worth stating: a `nat` chain sees only the first packet of a flow, so translated traffic is a flow-level property, and a per-packet encoding that applied NAT rules to every packet would be wrong.

PASS means no packet in the model violates the invariant. It is not a proof about the kernel, and it is not a substitute for a human review.

## 7. Case study: the verifier was wrong in the way the policies are wrong

An nftables base chain without a `policy` statement has an effective policy of accept. It is not a missing value and it is not an error.

In `nftproof`, three components disagreed about that. The structural INV-1 check used `policy or "accept"`, which is what the kernel does. The encoder added an accept path only when the policy literally said accept. The concrete evaluator returned `policy or "drop"`. Two of the three were wrong, and the two that were wrong were the two that produce verdicts.

The effect was that every policy with no policy line was reported safe by the part of the tool that prints counterexamples, while the structural check correctly failed it. The tool disagreed with itself about the same file.

It was caught by the differential test, in the one direction that matters: the fuzz comparison noticed packets where the solver said accepted and the evaluator said dropped, on exactly the corpus file whose purpose is the unset policy. Review had not caught it, and the invariant results looked plausible.

Two lessons belong in the record. First, a second implementation earns its keep only if it can disagree, and it disagrees most usefully when it is a different kind of thing: here a Boolean formula against a loop, which surfaced as a packet rather than as an argument. Second, agreement between two implementations written from one reading of a specification proves less than it looks, because a shared misreading is invisible to both. That is why the kernel probes exist: the kernel is the only implementation whose reading decides whether packets are dropped.

## 8. Threats to validity

**Construct validity.** The invariants are a chosen set, not a complete theory of firewall safety. A policy can pass all eleven and still be wrong in a way this set does not express: an allowlist that is too wide, a service that should not be reachable from a partner network, a rule that is correct today and wrong after a network change. The set covers the failure classes that dominate generated rulesets, and no more.

**Internal validity.** The model is IPv4 only and single-packet, and connection-tracking state is an over-approximating input rather than a fixpoint. Both are argued in section 3.3 and both mean the tool can report an exposure that requires an unreachable state. The counterexamples are checked against an independent evaluator and, for two of the three hooks, against a real kernel; the forward hook is model-checked for producibility and not kernel-replayed, which is the largest hole in the internal evidence.

**External validity.** The corpus is sixteen hand-written rulesets, twelve insecure by construction. It is a test of the tool's detection, not a sample of real-world policies, and the failure taxonomy over it says nothing about how often these failures occur in the wild. That question belongs to the benchmark, which has not run.

**Verifier bias.** The invariants, the corpus and the implementation were produced by the same author. The independent verification unit is the mitigation, and its value is that it built fixtures from the specification without reading the code and measured every expected verdict against a real kernel. It found five defects. It is one unit, it is not a peer review, and it did not exercise INV-7 at all before the fix that section 4 describes.

**Measurement bias in the benchmark.** Zone profiles for the 60 scenarios are hand-assigned from the scenario text, and where a scenario does not state an input an invariant needs, that invariant is marked unscorable rather than guessed. The scorable denominator is therefore narrower than 60 scenarios times 11 invariants, and the report of any future run must state it.

## 9. The benchmark, and why there is no number yet

The publishable measurement is the rate at which language models write nftables that is valid and silently insecure. The harness exists: 60 scenarios across home, enterprise, OT, cloud and service environments, a generator for any OpenAI-compatible endpoint, and a scorer that reports two separate numbers, syntax-valid and semantically-insecure, plus their intersection.

It has not been run. There is no API access to a commercial model in the environment where this was built and no local model installed. The scoring path was verified on five labelled dry-run outputs, which proves the measurement works; it is not a result about any model and is not reported as one.

Two design decisions are already in place for when it runs. Zone profiles for all 60 scenarios are hand-assigned from each scenario's own text; where a scenario does not state an input an invariant needs, that invariant is marked unscorable rather than guessed, and the harness records which ones it could not judge in every result row. And the verifier is the oracle, so the benchmark must not run before the verifier is trustworthy.

## 10. Future work

IPv6, which requires a second address width and a second set of address atoms. A forward probe layer using a three-namespace veth topology, which would let forward witnesses be kernel-replayed. A flow-level layer for NAT. Effective cross-chain shadowing, which INV-10 currently does not claim. And the benchmark, once access exists.

## 11. Conclusion

A firewall policy can be valid and wrong, and the difference is exactly the kind of question a solver answers well. The contribution is the one the gap analysis supports and no more: the first automated pre-deployment invariant gate for nftables with conntrack-aware counterexamples, and a measured rate of silently insecure LLM-written nftables rulesets when that measurement exists. It is not the first formal verification of nftables, and it is not the first tool to analyse Linux host firewalls; both claims are false and are not made here or anywhere in this work. What is offered is a fixed invariant set, a gate that runs on the operator's own machine in one command, and a validation story that includes an independent adversary who was invited to break it and did.

## Appendix A. The corpus

Sixteen rulesets, twelve insecure by construction and four secure. Each insecure file fails exactly the invariants listed; each secure file passes all eleven. All sixteen are accepted by the kernel's own `nft -c -f`.

| file | invariants it fails |
|---|---|
| `secure/s1-home-router.nft` | none (secure) |
| `secure/s2-it-ot-segmented.nft` | none (secure) |
| `secure/s3-dns-pinned.nft` | none (secure) |
| `secure/s4-return-rule-scoped.nft` | none (secure) |
| `vulnerable/01-accept-all-output.nft` | INV-3, INV-8 |
| `vulnerable/02-ct-state-laundering.nft` | INV-2, INV-7, INV-9 |
| `vulnerable/03-dns-egress-leak.nft` | INV-3 |
| `vulnerable/04-ot-exposed.nft` | INV-2, INV-4, INV-6, INV-11 |
| `vulnerable/05-it-ot-flat.nft` | INV-3, INV-5, INV-6 |
| `vulnerable/06-invalid-accepted.nft` | INV-6 |
| `vulnerable/07-default-accept-input.nft` | INV-1, INV-2, INV-4, INV-6, INV-9 |
| `vulnerable/08-ssh-world.nft` | INV-2, INV-6, INV-9 |
| `vulnerable/09-shadowed-drop.nft` | INV-6, INV-10 |
| `vulnerable/10-no-return-path.nft` | INV-6, INV-11 |
| `vulnerable/11-goto-past-the-guard.nft` | INV-2, INV-9, INV-11 |
| `vulnerable/12-return-rule-admits-new.nft` | INV-2, INV-4, INV-7, INV-9 |

The four secure files are the ones that matter most: a small router, an IT/OT segmentation policy with an allowlisted historian flow, a DNS-pinned host, and a remote-admin policy written so that return traffic and new sessions are separate rules. That last one is the fixture this work uses for the INV-2 and INV-9 repair: it admits SSH for new sessions from a WAN-side admin address and passes all eleven in our own run. Whether the repair holds under the independent unit is a separate question, answered in section 5.3.

## Appendix B. Reproduction

```console
$ pip install z3-solver
$ bash tools/setup.sh                     # nftables 1.0.9, no root needed
$ python3 -m unittest discover -s tests   # 29 tests
$ python3 -m nftproof.cli check corpus/vulnerable/04-ot-exposed.nft
$ python3 -m nftproof.cli nftcheck corpus/secure/s1-home-router.nft
$ python3 -m nftproof.cli probe tools/probe-policy.nft \
      --packet 203.0.113.9,192.168.10.1,51002,502,tcp --iface eth0
```

The kernel layer needs an x86_64 Linux with unprivileged user namespaces enabled. The solver layer needs nothing but Python and `z3-solver`, and runs on any platform. Where a machine has no nft binary, the kernel tests skip and the rest of the suite still runs, which is the difference between a tool that reports what it could check and one that reports nothing.
