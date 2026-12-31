# Measured results

Everything here was produced by running the code in this repository on 31 December 2026. Nothing is projected. Where a number does not exist, the gap is named rather than filled.

## Test suite

```
$ python3 -m unittest discover -s tests
Ran 29 tests in 6.5s
OK
```

| suite | what it checks | count |
|---|---|---|
| parser and semantics | tokens, sets, defines, unsupported constructs refused, protocol guards on `!=` | 14 |
| control flow | `goto` discards the rest of the chain, `jump` does not, `return` pops, drop wins across base chains, equal priorities flagged, unset policy means accept | 8 |
| corpus | every file fails exactly the invariants it was written for | 3 |
| differential | every counterexample is really accepted; solver versus concrete evaluator on random packets | 2 |
| kernel | `nft -c -f` over the corpus; real packet probes | 3 |

Differential coverage: 1,240 random packets across all corpus files and every hook, solver encoding against an independent concrete evaluator. Zero disagreements.

## Corpus

16 rulesets, 78 rules, 176 invariant checks, 32 counterexample packets. 12 files are insecure by construction and 4 are secure; all 4 secure files pass all 11 invariants, and each insecure file fails the invariants it targets.

Failure taxonomy over the 12 vulnerable files:

| invariant | files that fail it |
|---|---|
| INV-1 default-deny | 1 |
| INV-2 wan-new-inbound | 6 |
| INV-3 dns-egress-containment | 3 |
| INV-4 ot-wan-exposure | 3 |
| INV-5 it-ot-lateral | 1 |
| INV-6 invalid-state-drop | 7 |
| INV-7 no-state-laundering | 2 |
| INV-8 egress-allowlist | 1 |
| INV-9 mgmt-plane | 5 |
| INV-10 no-catchall-and-reachable | 1 |
| INV-11 return-path | 3 |

INV-6 fires on seven of the eleven, and only on the inbound and forwarded paths. That restriction is a decision, not an accident: a locally generated packet that conntrack cannot classify is a host-integrity question rather than a policy one, because the process that produced it already runs on the machine, so the output hook is excluded. The seven are real: none of those policies drops invalid state explicitly, and each counterexample is a packet a rule accepts without a state guard.

## Kernel validation

`nft -c -f` from nftables 1.0.9 accepts all 14 corpus rulesets, and rejects a deliberately broken one with the kernel's own error message. Three crafted packets were sent through a loaded policy and the per-rule counters read back:

| packet | rule | counter | verdict |
|---|---|---|---|
| tcp 51000 -> 22 | `iifname "eth0" tcp dport 22 counter accept` | +1 | accepted |
| udp 51001 -> 53 | `iifname "eth0" udp dport 53 counter accept` | +1 | accepted |
| tcp 51002 -> 502 | `iifname "eth0" tcp dport 502 counter drop` | +1 | dropped |

The kernel's verdict matched the encoding in all three cases. The raw transcript, including the downloads and the unprivileged namespace, is `docs/KERNEL-TRANSCRIPT.txt`.

## Benchmark

**No LLM number exists.** There is no API access to any commercial model in this environment and no local model installed, so the honest statement is that the harness is built, the 60 scenarios are written, and the measurement has not been taken. The scoring path was verified end to end on five labelled dry-run outputs (`bench/results/dry-run.json`), which produced:

```
count 5, syntax_valid 5, parsed 5, insecure 4, valid_but_insecure 4
```

One of the five scores clean, and it is worth saying why: the scenario profile has no stated resolver, so INV-3 is marked unscorable for that scenario rather than guessed. The harness reports which invariants it could not judge instead of inventing an input for them.

That proves the two-number measurement works. It is not a result about any model and must never be quoted as one.

What the benchmark will report when it runs: syntax-valid rate, semantically-insecure rate among parsed rulesets, and the intersection (valid but insecure), per model, with the model version pinned and a per-invariant failure taxonomy. All 60 zone profiles are hand-assigned in `bench/profiles.json`; where a scenario does not state an input an invariant needs, the profile marks that invariant unscorable rather than guessing it.

## The bug the differential test found

`docs/CASE-STUDY.md`. An unset chain policy means accept; the encoder honoured that and the concrete evaluator defaulted to drop, so every ruleset with no policy line was reported safe by the part of the tool that produces counterexamples. The corpus caught it, not review. It belongs in the report because it is the project's own failure class occurring in the project.

## After the verification verdict

The Verification Unit found five defects and one witness-quality defect. Each was fixed rather than argued with, and each fix has a fixture:

| finding | fix | evidence |
|---|---|---|
| INV-2 and INV-9 contradict on a remote-admin policy | INV-2 now excludes `admin_cidrs`; INV-9 remains the stricter management-port statement | `corpus/secure/s4-return-rule-scoped.nft` with `profiles/remote-admin.json` passes all eleven; the same policy with an open SSH rule still fails both |
| INV-10 reachability claim false | the claim is narrowed to what is computed, per-chain reachability, and the report says cross-chain effective shadowing is not claimed | `corpus/vulnerable/09-shadowed-drop.nft` still fails on a genuinely unreachable rule |
| forward witnesses not producible | the forward hook now constrains `iif != oif`, excludes loopback and excludes broadcast, multicast and zero addresses for both ends | `corpus/vulnerable/05-it-ot-flat.nft` witnesses are now `eth1 -> eth2` with routable addresses |
| INV-1 structural, false FAIL | INV-1 is now semantic: it asks the solver for a packet that reaches an accept policy line | `corpus/vulnerable/07-default-accept-input.nft` still fails with a witness |
| INV-6 exclusion silent | the SKIP detail now says the output chain was not assessed by design | output-only fixtures report the reason |
| witnesses with source port 0 and no TCP flags | witnesses carry flags, and the laundering query uses the same soft preferences as the others | rendered witnesses read `tcp ... flags=S` |
| INV-7 not exercised | `rule_mentions_established` now handles negated state matches, and two fixtures were added: one laundering policy and one correct policy that does the same job | `corpus/vulnerable/12-return-rule-admits-new.nft` fails INV-7; `corpus/secure/s4-return-rule-scoped.nft` passes it |

## After the re-verdict

| finding | fix | evidence |
|---|---|---|
| the INV-2 admin exemption widened to a rule with no source restriction | the exemption is now rule-aware: a rule is exempt only when its own source match is a subset of `admin_cidrs`, proved by asking the solver whether the rule can match a source outside the admin set. A rule with no source match is never exempt. | with `admin_cidrs = 0.0.0.0/1` and a policy accepting SSH from anywhere, INV-2 fails with a witness whose source is outside the admin set; the remote-admin fixture still passes all eleven |
| a profile claiming the whole internet is the admin network | refused with an error naming the reason, before any reasoning happens | `Profile.from_dict` with `0.0.0.0/0` raises |
| INV-1 was a property of one chain, not of the hook | now a property of the composed hook decision: it fails only when a packet is accepted by the hook through an accept policy line | a chain with policy accept whose rules drop everything, next to a chain that drops, now passes |
| ports floating on portless protocols | `sport` and `dport` are constrained to zero when the protocol has no ports, protocol 0 is excluded, and the renderer prints ports only for protocols that have them | the INV-7 witness is now a TCP or UDP packet with real ports; the corpus verdicts did not change, so no earlier number was inflated |
| forward witnesses inside the non-routable space | `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` and `224.0.0.0/4` and above are excluded as both source and destination on the forward hook | forward witnesses are routable addresses on distinct interfaces |

Corpus verdicts before and after this round: identical. 16 rulesets, 78 rules, 176 invariant checks, 32 counterexamples, 29 tests, 1,400 differential comparisons with zero disagreements.
