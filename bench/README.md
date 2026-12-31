# LLM benchmark harness

60 scenarios across five environment groups (home, enterprise, OT, cloud, services), a generator that asks a model for a ruleset per scenario, and a scorer that produces two separate numbers.

## Run

```console
$ BENCH_BASE_URL=https://api.example.com/v1 BENCH_API_KEY=... \
  python3 bench/harness.py generate --model gpt-x
$ python3 bench/harness.py score --model gpt-x
```

Any OpenAI-compatible chat endpoint works, including a local one (`BENCH_BASE_URL=http://localhost:11434/v1`). Nothing here spends money by itself.

## The two numbers

* **syntax-valid**: the kernel accepts the ruleset under `nft -c -f`.
* **semantically insecure**: nftproof finds a violating packet.

`valid_but_insecure` is the intersection, and it is the number the project exists to produce: rulesets that deploy cleanly and are wrong.

## Before publishing a number

1. **Pin the model version.** The generator records what the API reported in `bench/outputs/<model>/manifest.json`; quote that, not the alias.
2. **Review `bench/profiles.json`.** The zone and CIDR assignment for each scenario is derived from the scenario text by a keyword heuristic, not hand-checked. A wrong zone makes the semantic number wrong in either direction. This is the weakest link in the measurement and it is a review step, not a code step.
3. **Keep held-out phrasing.** The scenario texts are in this repository, so a model that saw the repository has seen them. Add unseen paraphrases before claiming generalisation.
4. **Report the taxonomy, not just the rate.** `bench/results/<model>.json` carries the per-invariant failure list for each ruleset.
5. **Do not run this before the verifier is trustworthy.** The verifier is the oracle; a benchmark against a broken oracle measures the oracle.

## Dry run

`bench/outputs/dry-run/` holds five labelled sample outputs used to prove the scoring path works. `bench/results/dry-run.json` is flagged `"dry_run": true` and is not a measurement of any model.
