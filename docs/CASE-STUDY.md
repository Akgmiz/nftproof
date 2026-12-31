# Case study: the verifier reported a policy safe because it read the policy the same way the kernel does and the checker did not

This is the project's own failure class occurring in the project. It belongs in the technical report as its own subsection, because it is the honest answer to "has this tool been tested against real mistakes".

## What happened

An nftables base chain that does not carry a `policy` statement has an effective policy of `accept`. It is not a missing value and it is not an error: `policy` defaults to accept, and a chain written without the line is a chain that accepts whatever its rules do not decide.

The corpus file `07-default-accept-input.nft` is a one-line vulnerability: an input chain with no policy statement, so the host accepts every packet that reaches it.

```
table inet filter {
  chain input {
    type filter hook input priority 0;
    ct state established,related accept
  }
  chain output { ... }
}
```

The tool reported **INV-1 FAIL** for it, correctly, because the default-deny check reads `chain.policy or "accept"`. It also reported **INV-2 PASS**, which is the claim that no new packet from WAN is accepted, about a chain whose effective policy is accept. Two parts of the same tool disagreed about the same policy, and the part that produces counterexamples was the one that was wrong.

## What each implementation assumed

| | unset policy | source of the assumption |
|---|---|---|
| the encoder (`engine.Encoder.chain`) | drop | `if chain.policy == "accept": accepts.append(alive)`, so an unset policy contributed no accept path |
| the concrete evaluator (`concrete.chain_verdict`) | drop | `return policy or "drop"` |
| the structural check (`INV-1`) | accept | `policy = chain.policy or "accept"` |
| the kernel | accept | nftables defaults the policy to accept |

Three of the four had a defensible-looking reason. The encoder's version reads as "only add an accept path when the policy says accept", which is correct for every chain that states its policy and silently wrong for the one that does not. The concrete evaluator copied the same idea independently, which is the interesting part: the two implementations were written by the same hand and made the same mistake, so agreement between them would not have caught it.

## How it was caught

Not by review, and not by the invariant results, which looked plausible. It was caught by the differential test, in the one direction that matters: the fuzz comparison noticed packets where the solver said *accepted* and the concrete evaluator said *dropped*, on exactly the file whose whole point is the unset policy. The corpus regression then failed on the expected findings, and the mismatch pointed at the encoder.

The fix is one line in the encoder and one in the evaluator, plus the test that would have caught it: `test_unset_policy_means_accept` now asserts that a chain with no policy line accepts a packet, and the corpus manifest pins the resulting failures.

## What it says about why a second implementation is not optional

A second implementation only earns its keep if it can disagree. Two consequences fell out of this bug:

1. **The differential test must compare the *decisions*, not the *derivations*.** The two implementations here were not independent in design: the same mental model produced both. They still disagreed, because one was a Boolean formula and the other was a loop, and the discrepancy showed up as a packet rather than as a proof. Structural independence is what bought the detection, not authorial independence.
2. **Agreement between two implementations written from one specification proves less than it looks.** The concrete evaluator is a useful oracle because it is a different *kind* of thing, not because it was written by a different person. Where both were written from the same reading of the man page, a shared misreading is invisible. That is why the kernel probes exist as a third, external opinion: the kernel is the only implementation whose reading of the semantics actually decides whether packets are dropped.

## The same bug, four times, in four places

The default-policy defect was the first instance of a pattern that recurred three more times. All four were the same shape: a constraint that was correct, was written once, and was applied in most places.

1. The chain policy default, honoured by the encoder and not by the evaluator.
2. Non-routable addresses and ports on the forward path, applied in one query helper and not in the invariants that built their own solvers.
3. The same producibility rule on the input path, where it had never reached the source address or the source port.
4. The hook-critical address: an input witness must be addressed to one of the host's own addresses and an output witness must be sent from one, and neither was constrained even though the profile supplied the addresses for exactly that purpose.

Each was found by a different reader or a different test, and each looked correct in the place it was read.

The constraint was written once and applied where the author remembered to apply it. It reached the forward path and not the input path; it reached the shared query helper and not the three invariants that build their own solvers. Independent verification found it on the forward path in one round and on the input path in the next, and both times the code looked correct in the place it was read.

The repair was not to add the constraint in the missing places. It was to move it into the packet model, so that every solver construction starts from the model's own constraint set and a query that forgets it cannot be written. After the fourth instance the model carries the hook's address constraint as well, which is the one the architecture document had already argued for in prose and the implementation had not enforced. The distinction is the one that matters: an exclusion enforced by convention grows places where the convention is not followed, and a verifier with an unbounded number of those is a verifier whose witnesses cannot be trusted. An exclusion enforced by construction has one place to be wrong.

## The fallback that was documented but not implemented

The fourth round of verification found a crash rather than a wrong answer, and it is a different lesson from the shared-rule pattern.

Every witness is decoded through a preference: the solver is asked a second time with soft constraints that make the printed packet look like a packet, an ephemeral source port, a routable address. The architecture document says what happens when that preference cannot be satisfied: it is dropped and the plain model is printed. That is what the document said, and it was not what the code did. The code pushed the preference, found it unsatisfiable, popped it, and then read a model from the popped solver, whose last result was unsat. The read raised.

The interesting part is why nobody saw it. A documented fallback and an implemented fallback look identical in every case where the branch is not taken, and the branch had never been taken, because the constraint that made the preference unsatisfiable was added in the same round as the code that would take it. The repair to one defect created the conditions for the next one to surface. That is normal in a system with a fixed set of queries and a growing set of constraints, and it is the argument for re-running the whole suite against every change rather than testing the change.

The second half of the lesson is about the exit code. The crash exited 1, which is the code for "this policy is unsafe". A CI gate, a harness, or a reader who does not parse stderr cannot tell the two apart, and a tool whose purpose is to stop a bad policy being deployed was accusing a policy that might be fine of being unsafe because the tool itself had failed. The exit code for an internal error is now its own, 3, documented in the interface section and asserted by a test that makes the checker raise.

A crash must never be readable as a verdict.

## The general lesson, stated for the report

Every invariant this tool checks is a claim about what a policy accepts. The tool's own credibility rests on the same claim about itself, and the way it fails is the way the policies it checks fail: a default that is correct in every case that states its intent and wrong in the one case that does not. The defence is not care. It is a second implementation that can say "no", and a third that is not ours.
