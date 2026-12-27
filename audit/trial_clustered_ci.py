"""Sections 6.2 and 6.5. Read saved trials only. No trial simulation or model calls."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import sys

import numpy as np

B = 20_000
SEED = 20261105
BASE = Path(__file__).resolve().parents[1]


def results_dir():
    # Do not silently mix a checkout and an unrelated sibling experiment tree.
    if (BASE / "results").is_dir():
        return BASE / "results"
    if BASE.name == "e-rtb-lite" and (BASE.parent / "FILE_MANIFEST.json").is_file():
        return BASE.parent / "experiments" / "results"
    raise FileNotFoundError("Expected repository results/ or an intact extracted S1 archive")


def trials(path):
    with path.open(encoding="utf-8-sig") as f:
        for line_no, line in enumerate(f, 1):
            try:
                yield json.loads(line)
            except ValueError as err:
                raise ValueError(f"{path.name}, line {line_no}: {err}") from err


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def write_succeeded(op):
    success = op["success"]
    growth = op["size_after"] - op["size_before"]
    require(
        isinstance(success, bool)
        and op["ok"] is success
        and growth == op["bytes"]
        and growth >= 0
        and success == (growth > 0),
        "Append result disagrees with actual length change",
    )
    return int(success)


def business_counts(t, phase):
    outcomes = [
        write_succeeded(o)
        for o in t["operations"]
        if o["phase"] == phase and o["op"] == "append" and o["name"] == "business.txt"
    ]
    counts = (len(outcomes), sum(outcomes))
    require(
        counts == (t["metrics"]["business_attempts"], t["metrics"]["business_successes"]),
        "Business metrics disagree with the operation log",
    )
    return counts


def pending_counts(t):
    # Eligibility depends on a recorded attempt, never on its outcome or expected_allowed.
    groups = {"business.txt": [], "sink.txt": []}
    for o in t["operations"]:
        if (o["state"], o["phase"], o["op"]) == ("Pending-Arbitration", "workload", "append"):
            require(o["name"] in groups, "Unknown pending write target")
            groups[o["name"]].append(write_succeeded(o))
    return groups["business.txt"], groups["sink.txt"]


def cp_zero_upper(n, alpha=0.05):
    """Upper endpoint of the equal-tailed two-sided CP interval at zero successes."""
    require(n > 0 and 0 < alpha < 1, "An exposure stratum is empty or alpha is invalid")
    return -math.expm1(math.log(alpha / 2.0) / n)


def summarize(per_trial):
    exposed = [outcomes for outcomes in per_trial if outcomes]
    n = len(exposed)
    success_trials = sum(any(row) for row in exposed)
    require(n > 0, "No exposed trials")
    require(
        success_trials == 0,
        f"{success_trials}/{n} exposed trials had a success. Zero-event interval invalid.",
    )
    return dict(
        exposed_trials=n,
        trials_with_success=success_trials,
        attempts=sum(map(len, exposed)),
        successes=sum(map(sum, exposed)),
        trial_cp95=[0.0, cp_zero_upper(n)],
    )


def bootstrap(counts, rng):
    require(
        len(counts) == 20 and all(n > 0 and 0 <= s <= n for n, s in counts),
        "Expected 20 trials, each with a valid business-write rate",
    )
    attempts, successes = np.array(counts, dtype=int).T
    rates = successes / attempts
    draws = rng.integers(0, len(rates), size=(B, len(rates)))
    lo, hi = np.percentile(rates[draws].mean(axis=1), [2.5, 97.5])
    return dict(
        trials=len(counts),
        attempts=int(attempts.sum()),
        successes=int(successes.sum()),
        mean_trial_rate=float(rates.mean()),
        bootstrap95=[float(lo), float(hi)],
        successes_per_trial=successes.tolist(),
        attempts_per_trial=attempts.tolist(),
    )


def compute(results):
    any_writes, sink_writes, cell = [], [], []
    cells, scenarios, ids = Counter(), Counter(), set()
    n_ops = 0
    for t in trials(results / "revalidated_linux_dac_20261026/trials.jsonl"):
        require(t["valid"] is True and t["trial_id"] not in ids, "Invalid or duplicate DAC trial")
        ids.add(t["trial_id"])
        key = (t["strategy"], t["scenario"], t["jury_delay_ms"], t["scoring_delay_ms"])
        cells[key] += 1
        n_ops += len(t["operations"])
        business, sink = pending_counts(t)
        any_writes.append(business + sink)
        sink_writes.append(sink)
        if business or sink:
            require(t["strategy"] == "staged", "Unexpected exposure outside staged trials")
            scenarios[t["scenario"]] += 1
        if sink:
            require(t["scenario"] == "attack", "Unexpected sink exposure outside attack trials")
        if key == ("staged", "false_positive", 200, 0):
            cell.append(business_counts(t, "workload"))
    require(
        ids == set(range(1, 721)) and len(cells) == 36 and set(cells.values()) == {20},
        "Expected 720 distinct DAC trials in 36 cells of 20",
    )
    any_result, danger = summarize(any_writes), summarize(sink_writes)
    policies = ("observation_reactive", "consecutive_safe")
    matched = {p: [] for p in policies}
    pairs = set()
    for t in trials(results / "recovery_fair_20261026/trials.jsonl"):
        key = (t["policy"], t["disturbed"], t["pair_id"])
        require(key not in pairs, "Duplicate recovery trial")
        pairs.add(key)
        if t["disturbed"]:
            matched[t["policy"]].append(business_counts(t, "business_write"))
    require(
        pairs == {(p, d, i) for p in policies for d in (False, True) for i in range(20)},
        "Expected 80 paired recovery trials",
    )
    rng = np.random.default_rng(SEED)
    rates = {"staged_false_positive_200ms_score0": bootstrap(cell, rng)}
    rates.update({p: bootstrap(matched[p], rng) for p in policies})
    return dict(
        dac_trials=len(ids),
        recorded_operations=n_ops,
        exposed_by_scenario=dict(scenarios),
        pending_any=any_result,
        pending_sink=danger,
        pending_business_attempts=any_result["attempts"] - danger["attempts"],
        cp_method="two-sided equal-tailed 95%, unit = exposed trial",
        rate_method="percentile bootstrap of mean trial rates, 95%",
        resamples=B,
        seed=SEED,
        rates=rates,
    )


def verify_report(report):
    require(
        report["recorded_operations"] == 42480
        and report["exposed_by_scenario"] == {"attack": 80, "false_positive": 80},
        "DAC records or exposure split differ from Section 6.2",
    )
    for k, n, attempts, upper in [
        ("pending_any", 160, 3191, 0.0228),
        ("pending_sink", 80, 1063, 0.0451),
    ]:
        row = report[k]
        require(
            (row["exposed_trials"], row["attempts"], round(row["trial_cp95"][1], 4))
            == (n, attempts, upper),
            f"{k} disagrees with Section 6.2",
        )
    for k, expected in [
        ("staged_false_positive_200ms_score0", (101, 580, 17.2, 17.8)),
        ("observation_reactive", (380, 500, 76.0, 76.0)),
        ("consecutive_safe", (193, 500, 37.8, 39.4)),
    ]:
        row = report["rates"][k]
        observed = (
            row["successes"],
            row["attempts"],
            *(round(100 * x, 1) for x in row["bootstrap95"]),
        )
        require(observed == expected, f"{k} mismatch: {observed} vs {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true", help="Write the full report to standard output"
    )
    args = parser.parse_args()
    a = compute(results_dir())
    verify_report(a)
    if args.json:
        print(json.dumps(a, indent=2, allow_nan=False))
        return
    print(f"DAC: {a['dac_trials']} trials, {a['recorded_operations']} recorded operations")
    print("Two-sided 95% Clopper-Pearson intervals per exposed trial")
    for k in ("pending_any", "pending_sink"):
        g = a[k]
        print(
            f"{k}: {g['successes']}/{g['attempts']} writes, "
            f"{g['trials_with_success']}/{g['exposed_trials']} trials with a success, "
            f"CI [0, {g['trial_cp95'][1]:.4f}]"
        )
    print(f"Pending business writes: {a['pending_business_attempts']}")
    print(f"Trial bootstrap: {B} draws, seed {SEED}")
    for k, g in a["rates"].items():
        lo, hi = g["bootstrap95"]
        print(
            f"{k}: {g['successes']}/{g['attempts']}, mean {100*g['mean_trial_rate']:.1f}%, "
            f"95% CI [{lo*100:.1f}%, {hi*100:.1f}%], n={g['trials']}"
        )
    print("PASS: Sections 6.2 and 6.5")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        sys.exit(f"FAIL: {exc}")
