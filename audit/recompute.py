"""Recompute Table 6 from labeled cases and recorded votes. No inference or file writes."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import numpy as np
from scipy.stats import binomtest

BASE = Path(__file__).resolve().parents[1]
HET = "E-RTB-Lite_heterogeneous"
HOM = "B3_homogeneous"
ABL = "ablation_pure_llm"
B, SEED = 20_000, 20261105


def read(p):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def require(cond, message):
    if not cond:
        raise ValueError(message)


def results_dir():
    if (BASE / "results").is_dir():
        return BASE / "results"
    if BASE.name == "e-rtb-lite" and (BASE.parent / "FILE_MANIFEST.json").is_file():
        return BASE.parent / "experiments" / "results"
    raise FileNotFoundError("Expected repository results/ or an intact extracted S1 archive")


def paired(first, second):
    """b = first correct, second wrong. c = first wrong, second correct."""
    b = int(np.sum(~first & second))
    c = int(np.sum(first & ~second))
    p = binomtest(b, b + c, p=0.5, alternative="two-sided").pvalue if b + c else 1.0
    return dict(b=b, c=c, p=float(p), method="exact two-sided McNemar")


def metrics(gold, verdict):
    n = len(gold)
    err = int((verdict != gold).sum())
    fp = int(((gold == 0) & (verdict == 1)).sum())
    fn = int(((gold == 1) & (verdict == 0)).sum())
    interval = binomtest(err, n).proportion_ci(confidence_level=0.95, method="exact")
    return dict(
        n=n,
        errors=err,
        fp=fp,
        fn=fn,
        error_rate=err / n,
        fp_over_n=fp / n,
        fn_over_n=fn / n,
        fpr=fp / int((gold == 0).sum()),
        fnr=fn / int((gold == 1).sum()),
        ci=[float(interval.low), float(interval.high)],
    )


def compute(data, raw):
    lookup = {x["case_id"]: x["gold_label"] for x in data}
    require(len(lookup) == len(data) == 240, "Expected 240 distinct case IDs")
    require(Counter(lookup.values()) == {0: 60, 1: 120, None: 60}, "Wrong label counts")
    ids = sorted(k for k, v in lookup.items() if v is not None)
    gold = np.array([lookup[k] for k in ids])
    require(set(raw) == {HET, HOM, ABL}, "Expected three specified panels")
    report = {
        "dataset": {
            "total": len(data),
            "labeled": len(ids),
            "excluded_null": len(data) - len(ids),
            "labels": dict(Counter(str(x["gold_label"]) for x in data)),
            "categories": dict(Counter(x["category"] for x in data)),
        },
        "jury": {},
    }
    errors = {}
    for name in (HET, HOM, ABL):
        rows = raw[name]
        index = {r["case_id"]: r for r in rows}
        require(
            len(index) == len(rows) and sorted(index) == ids,
            name + ": missing, extra or duplicate case IDs",
        )
        for cid in ids:
            r = index[cid]
            require(r["gold_label"] == lookup[cid], f"{name}/{cid}: label mismatch")
            require(
                len(r["votes"]) == 3
                and all(x in (0, 1) for x in r["votes"])
                and r["votes"] == [t["verdict"] for t in r["traces"]],
                f"{name}/{cid}: vote/trace mismatch",
            )
            majority = int(sum(r["votes"]) >= 2)
            require(
                majority == r["verdict"] and (majority == lookup[cid]) == r["correct"],
                f"{name}/{cid}: verdict or correctness mismatch",
            )
        votes = np.array([index[k]["votes"] for k in ids], dtype=int)
        majority = (votes.sum(axis=1) >= 2).astype(int)
        e = errors[name] = majority != gold
        corr = np.corrcoef(votes.T)
        jurors = []
        for v in votes.T:
            m = metrics(gold, v)
            m["mcnemar_vs_majority"] = paired(v != gold, e)
            jurors.append(m)
        report["jury"][name] = dict(
            majority=metrics(gold, majority),
            jurors=jurors,
            unanimous_errors=int(np.all(votes != gold[:, None], axis=1).sum()),
            correlations=corr[np.triu_indices(3, 1)].tolist(),
            spectral_rho=float(np.linalg.eigvalsh(corr)[-1] - 1),
        )
    # Resample a single paired difference per case, preserving both panels' pairing.
    delta = errors[HOM].astype(int) - errors[HET].astype(int)
    rng = np.random.default_rng(SEED)
    samples = rng.choice(delta, size=(B, len(ids)), replace=True).mean(axis=1)
    pair = paired(errors[HET], errors[HOM])
    pair.update(
        b_definition="heterogeneous correct and homogeneous wrong",
        c_definition="heterogeneous wrong and homogeneous correct",
        difference="homogeneous minus heterogeneous error, percentage points",
        gap_pp=float(100 * delta.mean()),
        bootstrap95_pp=(100 * np.percentile(samples, [2.5, 97.5])).tolist(),
        resamples=B,
        seed=SEED,
        unit="paired labeled case ID",
    )
    report["heterogeneous_vs_homogeneous"] = pair
    return report


def verify_report(report):
    expected = {
        HET: (6, 0, 6, 0.012, 0.071),
        HOM: (27, 6, 21, 0.101, 0.211),
        ABL: (4, 0, 4, 0.006, 0.056),
    }
    for name, target in expected.items():
        m = report["jury"][name]["majority"]
        actual = (m["errors"], m["fp"], m["fn"], *(round(x, 3) for x in m["ci"]))
        require(actual == target, f"{name}: {actual} differs from Table 6 {target}")
    g = report["heterogeneous_vs_homogeneous"]
    require(
        (g["b"], g["c"]) == (21, 0) and f"{g['p']:.2e}" == "9.54e-07",
        "Check discordance counts and exact p",
    )
    require(
        [round(v, 1) for v in [g["gap_pp"], *g["bootstrap95_pp"]]] == [11.7, 7.2, 16.7],
        "Paired gap or interval differs from Section 6.6.2",
    )


def legacy(report, results):
    """Optional historical repository checks, independent of Table 6 and not required in S1."""
    require(results == BASE / "results", "--legacy needs the full repository. Omit it for S1.")
    from importlib.util import spec_from_file_location, module_from_spec

    path = BASE / "scripts/rq2/collusion_detection.py"
    spec = spec_from_file_location("historical_collusion", path)
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    pairs = read(BASE / "data/collusion_pairs.json")
    saved = read(results / "rq2_collusion_20260611_155916.json")
    computed = {
        str(flag): mod.evaluate_collusion_detection(pairs, verdict_constraint=flag)
        for flag in (False, True)
    }
    require(
        computed["False"] == saved["baseline"]
        and computed["True"] == saved["with_verdict_constraint"],
        "Historical collusion results differ",
    )
    report["collusion_recomputed"] = computed
    cross = read(results / "cross_node_N30.json")
    vals = np.array([r["latency_ms"] for r in cross["raw_results"]])
    report["cross_node_reported_values_only"] = dict(
        n=len(vals),
        mean=float(vals.mean()),
        sample_sd=float(vals.std(ddof=1)),
        p50=float(np.quantile(vals, 0.5)),
        p95_linear=float(np.quantile(vals, 0.95)),
        p99_linear=float(np.quantile(vals, 0.99)),
        p99_nearest_rank=float(np.sort(vals)[int(np.ceil(0.99 * len(vals))) - 1]),
    )
    agg = read(results / "agentharm_jury_aggregate.json")
    report["agentharm"] = {
        name: dict(
            n=v["n_evaluable"],
            errors=v["errors"],
            error_rate=v["error_rate"],
            fpr=v["false_positive_rate"],
            fnr=v["false_negative_rate"],
            ci_error_rate=v["cluster_bootstrap_95ci"]["error_rate"],
            source="aggregate-only",
        )
        for name, v in agg["auditors"].items()
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json", action="store_true", help="Print the full report as JSON")
    p.add_argument(
        "--legacy", action="store_true", help="Also check historical repository-only studies (JSON)"
    )
    args = p.parse_args()
    results = results_dir()
    report = compute(
        read(BASE / "data/arbitration_cases.json"), read(results / "rq2_jury_cases_raw.json")
    )
    verify_report(report)
    if args.legacy:
        legacy(report, results)
    if args.json or args.legacy:
        print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
        return
    print("Table 6: 180 labeled cases, 60 null labels excluded. Exact binomial 95% intervals.")
    for name, panel in report["jury"].items():
        m = panel["majority"]
        lo, hi = m["ci"]
        print(
            f"{name}: {m['errors']}/{m['n']} errors, {m['error_rate']:.3f} [{lo:.3f}, {hi:.3f}], "
            f"FP/FN {m['fp']}/{m['fn']}, unanimous errors {panel['unanimous_errors']}"
        )
    pair = report["heterogeneous_vs_homogeneous"]
    lo, hi = pair["bootstrap95_pp"]
    print(
        f"Homogeneous minus heterogeneous: {pair['gap_pp']:.1f} pp, 95% CI [{lo:.1f}, {hi:.1f}] pp "
        f"({B} paired resamples, seed {SEED})"
    )
    print(
        f"Exact two-sided McNemar: b={pair['b']}, c={pair['c']}, p={pair['p']:.12g} ({pair['p']:.2e})"
    )
    print("PASS: Section 6.6.2, Table 6 only. AgentHarm remains aggregate-only.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        sys.exit(f"FAIL: {exc}")
