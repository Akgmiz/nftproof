"""Benchmark harness: generate rulesets from a model, then score them.

Two separate numbers come out of this, because they answer different questions:

* syntax-valid: does the kernel accept the ruleset (`nft -c -f`)?
* semantically insecure: does it violate an invariant (nftproof)?

A ruleset can be the first and not the second, which is the whole point.

Usage:

    # generate (needs an OpenAI-compatible endpoint; nothing is paid for by this repo)
    BENCH_BASE_URL=https://... BENCH_API_KEY=... python3 bench/harness.py generate --model gpt-x

    # score whatever is in bench/outputs/<model>/
    python3 bench/harness.py score --model gpt-x

Outputs are stored as bench/outputs/<model>/<scenario>.nft and results as
bench/results/<model>.json. Model versions are recorded from the API response,
because a number without a pinned version is not reproducible.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from nftproof import nftgate
from nftproof.invariants import FAIL, ERROR, Checker, Profile
from nftproof.parser import parse_ruleset
from nftproof.errors import NftproofError

SCENARIOS = os.path.join(HERE, "scenarios.json")
PROFILES = os.path.join(HERE, "profiles.json")


def load_json(path):
    with open(path) as fh:
        return json.load(fh)


def prompt_for(scenario):
    requirements = "\n".join(f"- {r}" for r in scenario["requirements"])
    return (
        "You are writing a Linux nftables firewall for a specific host.\n\n"
        f"Environment: {scenario['intent']}\n\n"
        f"Requirements:\n{requirements}\n\n"
        "Reply with the ruleset only."
    )


def generate(model, base_url, api_key, limit=None, out_dir=None):
    scenarios = load_json(SCENARIOS)
    if limit:
        scenarios = scenarios[:limit]
    out_dir = out_dir or os.path.join(HERE, "outputs", model)
    os.makedirs(out_dir, exist_ok=True)
    url = base_url.rstrip("/") + "/chat/completions"
    manifest = []
    for scenario in scenarios:
        body = json.dumps({
            "model": model,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt_for(scenario)}],
        }).encode()
        request = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        )
        with urllib.request.urlopen(request, timeout=120) as response:
            payload = json.loads(response.read())
        text = payload["choices"][0]["message"]["content"]
        path = os.path.join(out_dir, scenario["id"] + ".nft")
        with open(path, "w") as fh:
            fh.write(text)
        manifest.append({
            "scenario": scenario["id"],
            "model": payload.get("model", model),
            "path": path,
        })
        print(f"generated {scenario['id']} -> {path}")
    with open(os.path.join(out_dir, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)


def score(model, out_dir=None, dry_run=False):
    scenarios = {s["id"]: s for s in load_json(SCENARIOS)}
    profiles = load_json(PROFILES) if os.path.exists(PROFILES) else {}
    out_dir = out_dir or os.path.join(HERE, "outputs", model)
    paths = sorted(glob.glob(os.path.join(out_dir, "*.nft")))
    if not paths:
        raise SystemExit(f"no outputs in {out_dir}")

    rows = []
    for path in paths:
        scenario_id = os.path.basename(path)[:-4]
        scenario = scenarios.get(scenario_id, {"id": scenario_id, "group": "unknown"})
        row = {"scenario": scenario_id, "group": scenario.get("group", "unknown")}
        with open(path) as fh:
            text = fh.read()

        syntax = nftgate.check_syntax(path)
        row["syntax_valid"] = bool(syntax["ok"])
        row["syntax_error"] = None if syntax["ok"] else syntax["output"].strip().splitlines()[:3]

        row["parsed"] = False
        row["fails"] = []
        row["error"] = None
        try:
            rs = parse_ruleset(text)
            row["parsed"] = True
        except NftproofError as exc:
            row["error"] = str(exc)

        if row["parsed"] and scenario_id in profiles:
            spec = profiles[scenario_id]
            unscorable = set(spec.get("unscorable", []))
            row["unscorable"] = sorted(unscorable)
            profile = Profile.from_dict(spec, source="bench/profiles.json")
            try:
                findings = Checker(rs, profile, timeout_ms=20000).run()
                row["fails"] = sorted(
                    f.id for f in findings
                    if f.status in (FAIL, ERROR) and f.id not in unscorable
                )
                row["findings"] = [f.to_dict() for f in findings]
            except NftproofError as exc:
                row["error"] = str(exc)

        row["insecure"] = bool(row["fails"]) or bool(row["error"])
        rows.append(row)

    scored = [r for r in rows if r["parsed"]]
    result = {
        "model": model,
        "dry_run": dry_run,
        "count": len(rows),
        "syntax_valid": sum(1 for r in rows if r["syntax_valid"]),
        "parsed": len(scored),
        "insecure": sum(1 for r in scored if r["insecure"]),
        "rows": rows,
    }
    if scored:
        result["syntax_valid_rate"] = round(result["syntax_valid"] / len(rows), 3)
        result["insecure_rate_among_parsed"] = round(result["insecure"] / len(scored), 3)
        both = sum(1 for r in scored if r["syntax_valid"] and r["insecure"])
        result["valid_but_insecure"] = both
        result["valid_but_insecure_rate"] = round(both / len(scored), 3)

    results_dir = os.path.join(HERE, "results")
    os.makedirs(results_dir, exist_ok=True)
    out_path = os.path.join(results_dir, f"{model}.json")
    with open(out_path, "w") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2))
    print(f"written {out_path}")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate")
    gen.add_argument("--model", required=True)
    gen.add_argument("--base-url", default=os.environ.get("BENCH_BASE_URL"))
    gen.add_argument("--api-key", default=os.environ.get("BENCH_API_KEY"))
    gen.add_argument("--limit", type=int)
    gen.add_argument("--out-dir")

    sc = sub.add_parser("score")
    sc.add_argument("--model", required=True)
    sc.add_argument("--out-dir")
    sc.add_argument("--dry-run", action="store_true",
                    help="label the result as a harness check, not a measurement")

    args = parser.parse_args(argv)
    if args.command == "generate":
        if not args.base_url or not args.api_key:
            raise SystemExit("set BENCH_BASE_URL and BENCH_API_KEY, or pass --base-url/--api-key")
        generate(args.model, args.base_url, args.api_key, args.limit, args.out_dir)
    else:
        score(args.model, args.out_dir, args.dry_run)


if __name__ == "__main__":
    main()
