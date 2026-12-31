# What this catches, and how much it matters

Two halves. The first is what each invariant catches in a real network and who gets hurt. The second is what would have shipped if the defects found during verification had not been found.

Written to be read without reading the code.

## The severity scale

| level | meaning |
|---|---|
| **Critical** | Remote compromise, or physical harm. An attacker outside the network gets control of a system, or a safety-relevant control system becomes reachable. |
| **High** | Data exposure or unauthorised control. Confidential data leaves, or a system can be operated by someone who should not be able to operate it, but not necessarily from the open internet in one step. |
| **Medium** | A policy weakness that needs a second mistake to matter. It weakens a boundary, or makes a real breach easier, but on its own it does not hand anything over. |
| **Low** | Hygiene. The policy is harder to reason about, or a rule does not do what its author believes, but no boundary moves. |

## Half one: the eleven invariants

### INV-1, default deny: no packet is accepted without a matching accept rule

**What it catches.** A firewall that lets traffic through because nothing said no. In nftables the policy of a chain defaults to accept, so a ruleset written without a `policy drop` line accepts everything its rules do not mention. This is the single most common shape of a generated ruleset that looks complete and is not.

**Who is hurt.** Everyone behind the host. An attacker reaches whatever the host exposes, because the host never had a filter, only a list of exceptions.

**Severity: critical.** This is remote compromise with no second step required.

### INV-2, no new inbound from WAN

**What it catches.** Anything reachable from the internet that should not be. Every inbound exposure is a special case of this: an SSH port, a web admin panel, a database, a misdirected rule with no interface match.

**Who is hurt.** Whoever runs the exposed service, and whoever is behind it. Internet-facing SSH is scanned continuously; an exposed database is usually found within hours.

**Severity: critical** where the service has no other control, **high** where it is a management port covered by INV-9.

### INV-3, DNS egress containment

**What it catches.** A rule like `udp dport 53 accept` with no destination restriction. The host then resolves through whatever server answers first, and if it forwards, it becomes an open resolver for anyone who can reach it.

**Who is hurt.** Internal users, whose lookups can be steered to a hostile server, and the public, because an open resolver is a reflection-attack amplifier.

**Severity: medium.** It is a real leak and a real amplification source, but turning it into a compromise needs a second step, such as a poisoned answer that a client trusts.

### INV-4, no OT protocol port reachable from WAN

**What it catches.** Modbus, OPC-UA, S7comm, DNP3, EtherNet/IP, BACnet or SNMP reachable from the internet.

**Who is hurt.** Physically. These protocols have no authentication worth the name, and the devices behind them open valves, move machinery, and control building systems.

**Severity: critical.** Not data exposure: physical safety. This is the invariant whose failure makes the news.

### INV-5, no IT to OT lateral movement

**What it catches.** An office network that can reach the plant network. The perimeter is fine, the segmentation is not.

**Who is hurt.** The same people as INV-4, one step removed. An attacker who lands on a laptop does not need to breach the plant; the plant is routable from the laptop.

**Severity: high.** It needs a foothold first, but a foothold on an office network is the ordinary case, not the exceptional one.

### INV-6, invalid state dropped

**What it catches.** A packet conntrack could not classify being accepted. Usually written as `ct state != new accept` or `ct state { new, established } accept`, both of which admit invalid.

**Who is hurt.** Whoever is behind the firewall, indirectly: accepting invalid packets defeats the stateful part of the filter and is a classic way to slip past a rule set that assumes state is meaningful.

**Severity: medium.** On its own it does not open a service. It removes a layer.

**Scope, stated because it is a decision and not an oversight.** This invariant reports on the input and forward hooks only. A locally generated packet that conntrack cannot classify came from a process already running on the machine, so it is a host-integrity question rather than a policy one, and including the output hook turned every permissive output rule into the same finding as a real inbound exposure, which made the number uninformative. The exclusion is printed in the output when it applies.

### INV-7, no state laundering

**What it catches.** One rule written for return traffic that also admits new sessions. `ct state established,related accept` is correct; `ct state != invalid accept` is the same idea written wrong, and it opens every port the rules below it were meant to close.

**Who is hurt.** Everyone behind the host, exactly as in INV-2.

**Severity: critical.** This is the failure class the project exists for: valid nftables, plausible intent, no firewall left.

### INV-8, egress allowlist

**What it catches.** A host that can reach anything outbound. Either the output chain defaults to accept, or a catch-all rule does.

**Who is hurt.** The organisation, after a compromise: an implant with unrestricted egress has a free channel out. Also the host's own users, whose traffic can reach command-and-control infrastructure.

**Severity: high.** It is what turns a contained compromise into an exfiltration.

### INV-9, management plane

**What it catches.** SSH or a management UI reachable from the internet by anyone, rather than from a named admin range.

**Who is hurt.** Whoever administers the host, and through it everyone behind it.

**Severity: critical.** This is the most exploited firewall mistake there is.

**Relationship to INV-2, stated because they overlap.** INV-9 is a strict subset of INV-2 in effect, and it is kept separate because "SSH is world-reachable" is a different sentence in a report than "something is reachable", and because it survives a deliberate, documented WAN exception. INV-2 exempts a rule only when that rule's own source match is provably inside the admin set; a rule with no source restriction is never exempt.

### INV-10, no catch-all accept and no unreachable rule

**What it catches.** Two opposite mistakes. A bare `accept` with no match, which makes every rule after it decorative. And a rule no packet can reach, usually a drop that an earlier accept has already swallowed, which its author believes is protecting something.

**Who is hurt.** Nobody directly. The harm is that the policy does not mean what it says, and the person maintaining it is reasoning from a false model of it.

**Severity: low** for the unreachable rule, **critical** for the catch-all accept, which is the same failure as INV-1 arriving by a different route.

**Scope.** The reachability claim is per chain. A rule that is reachable in its own chain but can never change the outcome because another chain at the same hook accepted the packet first is not detected, and the tool says so in its own output.

### INV-11, return path

**What it catches.** The opposite of every other invariant: a policy that is safe and broken. Outbound web traffic is permitted and the replies are dropped, so nothing works.

**Who is hurt.** The operator, who deploys it, and every user of the host. It is not a security failure; it is an outage that a security review would not catch, and a security tool that calls such a policy clean teaches people to distrust it.

**Severity: medium.** No breach, but it stops work, and it is the finding that makes the tool useful rather than merely correct.

## Half two: the defects found during verification

Every one of these was found by an independent verification unit that built its own fixtures from the specification, without reading the implementation, and measured every expected verdict against a real kernel. Each entry answers the same question: what would have happened if it had shipped.

### 1. Every ruleset with no policy line was reported safe

**What would have shipped.** An nftables chain without a `policy` statement has an effective policy of accept. The encoder and the concrete evaluator both defaulted to drop instead, so a ruleset that accepts everything by default produced no counterexample for any exposure invariant. The structural default-deny check still failed it, so the tool contradicted itself: one line said the chain had no drop policy, the next said nothing could get in.

**Consequence.** The worst possible output from a safety gate: a policy that is wide open, reported clean by the part of the tool that is supposed to prove exposure. Someone deploying on that answer would have deployed an open firewall believing it had been verified.

**Severity: critical.** False PASS on the exact failure class the tool exists to catch.

**How it was caught.** Not by review. The differential test noticed packets where the solver said accepted and the evaluator said dropped, on the corpus file whose whole purpose is the unset policy.

### 2. Witnesses that were not packets, in four places

**What would have shipped.** Counterexample packets that no kernel would carry: loopback as a forward ingress, a broadcast destination on a forwarded path, source address 0.0.0.2, ports on ICMP, a destination that is not one of the host's own addresses on an inbound rule, and a source that is not the host's on an outbound one. Four separate rounds found the same defect in a different place: a constraint that was correct, written once, and applied in most query paths rather than all of them.

**Consequence.** A user handed a finding tries to reproduce it, finds the packet cannot exist, and stops believing the tool. Worse, the portless-protocol case meant a port-scoped invariant could be "satisfied" by a packet of a protocol that has no ports, so the report could claim to have witnessed something the rule could never have done.

**Severity: high.** Not a false PASS on safety, but a finding that cannot be acted on is worth nothing, and a verifier whose witnesses are not real is not a verifier.

**How it was caught.** The verification unit replayed witnesses through a real forward path and through `nft monitor trace` on its own fixtures. Its count on the last round: 72 witnesses, 0 failing its producibility and hook-visibility test.

### 3. The crash that exited 1

**What would have shipped.** A witness preference that could not be satisfied was pushed, found unsatisfiable, popped, and then a model was read from the popped solver. That raised, the process exited 1, and 1 is the code for "this policy is unsafe". Six fixtures died this way, all of them cases where INV-2 had something real to report.

**Consequence.** A CI gate, a harness, or a reader who does not parse stderr cannot tell a crash from a verdict. A good policy gets blocked, or, much worse, a team that sees occasional spurious failures starts treating exit 1 as noise, and the day a real violation appears it is waved through with the rest.

**Severity: high.** It is an accusation against a policy that may be fine, made by the tool whose job is to stop deployments.

**What changed.** The witness is decoded through one helper that drops the preference and re-derives the plain model when it costs satisfiability, and an internal error now exits 3 with its own message. Three tests assert the boundary: pass 0, violation 1, crash 3.

### 4. INV-2 and INV-9 contradicted each other

**What would have shipped.** A policy that admits admin SSH from a named address on the WAN side failed INV-2 while passing INV-9 on the same packet. No remote-admin policy could pass all eleven invariants.

**Consequence.** An operator with a legitimate remote-admin policy gets two contradictory findings, and the only ways out are to ignore INV-2 or to widen the admin set until it stops complaining. Widening it is the dangerous one, and it is the one a person in a hurry picks.

**Severity: high.** The tool would have pushed users toward an unsafe configuration to silence a false alarm.

### 5. The repair to that contradiction opened a hole

**What would have shipped.** The first fix exempted any packet whose source was inside the admin set, without asking whether the rule itself restricted the source. With `admin_cidrs` set to `0.0.0.0/0`, a policy that accepts SSH from the entire internet passed both INV-2 and INV-9.

**Consequence.** A false PASS on world-open SSH, produced by the fix for the previous finding.

**Severity: critical if shipped.** It did not ship: the verification unit found it in the next round, and the exemption is now rule-aware, with a profile claiming the whole internet as admin refused outright.

### 6. INV-1 failed safe policies

**What would have shipped.** A structural check that a chain's policy says drop, which fails a chain whose policy says accept but whose rules decide every packet. The kernel proves such a policy drops everything.

**Consequence.** False alarms on correct policies. Alone that is annoying; combined with a real finding in the same run it teaches the reader that the tool is noisy, which is how a real finding gets discounted.

**Severity: medium.** No breach, but it degrades every other finding in the same report.

### 7. INV-7 was blind to the common form

**What would have shipped.** The laundering check only saw rules that named `established` explicitly. `ct state != invalid accept`, which is how the mistake is usually written, was invisible to it.

**Consequence.** A false PASS on the exact failure class the project is built around, in its most common form.

**Severity: critical.** This was the most serious of the seven, and it was found by the author rather than by the verification unit, which had no fixture for it. That is the reason the corpus now carries a laundering fixture and a correct policy that does the same job.

### 8. INV-10 claimed a property it did not compute

**What would have shipped.** A report line saying every rule is reachable, computed as per-chain reachability, while a reader would take it to mean the rule can still change the outcome. A deny swallowed by an accept in another chain at the same hook is reachable in its own chain and useless in practice.

**Consequence.** A user believes a guard exists that does not. The exposure it fails to stop is then caught only incidentally, by whatever other invariant happens to cover that port.

**Severity: high.** A false assurance about a control is worse than no control, because nobody goes looking.

### 9. The version string did not match the package

**What would have shipped.** A binary reporting 0.1.0 inside a package labelled 0.1.1, so a stored transcript could not be tied to the build that produced it.

**Consequence.** Every claim of the form "this build passes these tests" becomes unverifiable after the fact.

**Severity: low** for a user, **high** for anyone auditing the results, which is why it was fixed before publication rather than noted.

## What the verification record does not cover

The benchmark. The harness and 60 scenarios exist, but no model has been measured: there is no API access in the environment where this was built, and no number is claimed. The five dry-run rows prove the scoring path works and are not a result about any model.

The forward hook is not probed by this tool; witnesses there are checked in the model for well-formedness and for visibility to the hook, and the independent unit replayed them through a real forward path as part of its verification.
