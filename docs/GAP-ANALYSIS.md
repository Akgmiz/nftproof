# Gap analysis: what already exists, and what is actually missing

Written 31 December 2026 against published sources, not against assumptions. The one-page version the plan asked for, with the correction that matters: the earlier framing ("existing tools such as Batfish have gaps") implied nothing analyses Linux host firewalls. That is false, and repeating it would be the first thing a reviewer destroys.

## What exists

| Tool | What it does | What it does not do |
|---|---|---|
| **Batfish** ([supported devices](https://batfish.readthedocs.io/en/latest/supported_devices.html), [lessons paper](https://ratul.org/papers/sigcomm2023-batfish-lessons.pdf)) | Builds a data plane from control-plane models and answers header-space queries: does A reach B, what does this filter do to a packet class, which filter lines are unreachable. Scales to thousands of nodes. | Its filter analysis is header-space. A property that depends on connection history is outside it. **It already lists iptables on hosts**; nftables is not in the supported list. |
| **lindi2/nftables_analysis** (2024, [repo](https://github.com/lindi2/nftables_analysis)) | Loads an nftables ruleset exported as JSON, uses Z3 to find a packet satisfying constraints ("a packet accepted with tcp.dport == 1234"). | A query tool, not an invariant suite: no taxonomy of what must never happen, no described conntrack model, no benchmark. |
| **BasisResearch/verified-nftables** (June 2026, [repo](https://github.com/BasisResearch/verified-nftables), [writeup](https://www.basis.ai/blog/verified-nftables/)) | A formally verified compiler from nftables rulesets to register bytecode, in Rocq, with verified optimisation and per-ruleset proofs. | The kernel data plane interpreting the bytecode is trusted and unverified. Per-ruleset proofs need Rocq expertise and are written by hand. Not a gate, not an invariant suite. |
| **Verified iptables in Isabelle/HOL** ([paper](https://pmc.ncbi.nlm.nih.gov/articles/PMC6044321/)) | Formal semantics of the iptables filter table, machine-checked simplification, verified service matrices. | Filter table only: no NAT, no conntrack-driven behaviour, iptables not nftables. |
| **Minesweeper** ([paper](https://www.cs.princeton.edu/~dpw/papers/minesweeper-sigcomm17.pdf)) | Logical encoding of control-plane stable states; reachability, isolation, waypointing. | Control plane, not host firewalls, not conntrack. |
| **PolGen** (2026, [DOI](https://doi.org/10.1109/gaiss66401.2026.11779645)) | Small fine-tuned model from intent to canonical policy, with a deterministic verifier gate for shadowing, conflicts and over-permissive wildcards. Reports 88% on familiar intents, 0% on unseen phrasing. | Not nftables, no conntrack or NAT, and the headline is about a gate for LLM output rather than about Linux policy semantics. |
| **NL firewall interface** (2025, [arXiv](https://arxiv.org/html/2512.10789v1)) | LLM as parser into a typed IR, compilation to PAN-OS, linter, safety gate blocking any-to-any, Batfish simulator. | Structural and referential validation plus one crude over-permissiveness rule. No stateful semantics. |

## What is missing, precisely

1. **An invariant gate for nftables.** Not a query tool that answers "is there a packet matching this", but a fixed, reviewable set of properties a policy must satisfy before deployment, each with a counterexample when it does not.
2. **Stateful reasoning in the counterexample.** The interesting nftables failures are stateful: a rule written for return traffic that admits new sessions, an `invalid` state accepted because nobody dropped it. None of the tools above reason about `ct state` at all.
3. **A measured number for LLM-written nftables.** PolGen measures its own gate on its own model for another language. Nobody has measured how often a general-purpose model writes nftables that is valid and silently insecure.
4. **A gate that runs where the policy runs.** Batfish needs a control-plane model and a server; verified-nftables needs Rocq. An operator with a `.nft` file on a laptop needs a check that runs on that laptop in one command.

## The novelty statement this supports

> The first automated pre-deployment invariant gate for nftables that produces conntrack-aware counterexamples, and the first measured rate of silently insecure LLM-written nftables rulesets.

Not available, and not to be written: "first formal verification of nftables", "no existing tool analyses Linux firewalls", "Batfish only handles routers".

## Where this tool still loses to the alternatives

Honest accounting, because a gap analysis that only lists the other tool's gaps is marketing.

* **Batfish is stronger on routing.** It models control-plane convergence, failover and path length. This tool models one host's packet filter.
* **verified-nftables proves more about less.** It has a machine-checked proof from ruleset to bytecode. This tool has a solver model of a fragment, and the fragment's semantics are asserted in prose, not proved.
* **lindi2 is smaller and easier to read.** If the question is "is there a packet matching X", that tool already answers it in a few hundred lines. What it does not have is the invariant layer, the conntrack treatment, the kernel probes and the corpus.
