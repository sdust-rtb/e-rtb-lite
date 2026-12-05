# Verification entry point

This file states, per study, **which file verifies which number** and **which command regenerates the check**. It also states plainly what this repository does *not* contain, so that a reader does not mistake an absence for a passing check.

> **Section numbering.** All `§x.y` references below are to the current revised manuscript, *Runtime Permission Governance for Autonomous Agents under Delayed Adjudication* (target CCPE). Section 6 is the Experimental Evaluation: **6.1** Evaluation design, **6.2** RQ1 restriction during pending adjudication, **6.3** RQ2 concurrent cases and stale executor updates, **6.4** RQ3 resource-scoped recovery, **6.5** Cost and trade-offs (which contains the capability-matched reference and the identity-binding study), **6.6** Supporting observations (**6.6.1** credential and evidence integrity, **6.6.2** adjudication-related observations, **6.6.3** agent workflow integration). Earlier drafts had nine subsections; every `§6.x` below follows the numbering above.

Paths are relative to the archive root they belong to:

- `repo/` — this repository (`e-rtb-lite`).
- `archive/` — the experiment tree shipped with the submission (`experiments/` and `audits/`), which is not part of the public repository because it contains VMware images, root-level BPF-LSM runs, and API-calling live-agent logs.

Nothing in this file asserts that every result in the paper has been independently replayed. The per-entry status is in the claim ledger (`audit/verification/claim_ledger.json`, 95 entries).

---

## A. Studies whose artefacts are in this repository

| Paper result | Data | Verifier | Command |
|---|---|---|---|
| §6.6.1 forgery (legacy signer campaign), 300,000 trials | `results/rq1_attack_results.json` | `audit/recompute.py` | `python audit/recompute.py` |
| §6.6.1 credential/evidence acceptance (v2) | `results/credential_v2_20261026/` | `scripts/scripts/verify_credential_results.py` | `python scripts/scripts/verify_credential_results.py results/credential_v2_20261026` |
| §6.2 Linux DAC, 720 trials, 42,480 records | `results/revalidated_linux_dac_20261026/` | `scripts/scripts/verify_operation_results.py` | `python scripts/scripts/verify_operation_results.py results/revalidated_linux_dac_20261026` |
| §6.6.2 ruling quality, 180 cases | `results/rq2_ambiguous_consensus.json`, `data/` | `audit/recompute.py` | `python audit/recompute.py` |
| §6.6.2 AgentHarm aggregate | `experiments/results/agentharm_jury_aggregate.json` | aggregate-only integrity record; per-case recomputation intentionally unavailable | inspect JSON and `FILE_MANIFEST.json` |

Both shipped verifiers enforce a **source-hash gate**: they recompute SHA-256 over the recorded input files and abort if a file has drifted. Their pass/fail output therefore covers provenance and data checks separately, and neither is a claim about the whole archive.

`scripts/verify_property3.py` checks Property 3 numerically; it is a property check, not a result verifier.

**Prerequisites.** Python 3.10+ is enough for the repository verifiers except `audit/recompute.py`'s plotting path. The two concurrency verifiers (`verify_invariant_J.py`, `verify_concurrency_logic.py`) import the production governance state machine, which imports `cryptography` for Ed25519 signature checks; install it with `pip install cryptography` before running them. Without it they stop at import with `ModuleNotFoundError`, which is a dependency failure, not a verification result.

## B. Studies in the archived experiment tree

Run from `archive/`:

| Paper result | Data | Verifier | Command |
|---|---|---|---|
| §6.5 matched recovery cooldown | `experiments/results/recovery_fair_20261026/` | none — see gaps | — |
| §6.4 scoped workflow (WSL2/VMware) | `experiments/results/scoped_workflow_*`, `vm_scoped_workflow_20261028/` | `audits/2026-11-03-verification/verify_claim_ledger.py` (E1–E5, K1–K3 from `trials.jsonl`) | `python audits/2026-11-03-verification/verify_claim_ledger.py` |
| §6.4 VM BPF-LSM | `experiments/results/vm_bpf_scoped_20261028/` | `audits/2026-11-03-verification/verify_scoped_source_snapshots.py` | `python audits/2026-11-03-verification/verify_scoped_source_snapshots.py` |
| §6.3 concurrent cases, 80 trials + 40 negative controls | `experiments/results/concurrent_case_executor_20261028*/` | `audits/2026-11-03-verification/verify_concurrency_logic.py`, `verify_invariant_J.py` | `python audits/2026-11-03-verification/verify_invariant_J.py` |
| §6.5 capability-matched (outcome parity + cost) | `experiments/results/fair_baseline_vm_20261028/matched_final/` | `experiments/fair_bpf_baseline/verify_fair_workload.py`, driven by `audits/2026-11-03-verification/verify_fair_bpf_nogate.py` | `python audits/2026-11-03-verification/verify_fair_bpf_nogate.py` |
| §6.5 identity binding, 120 trials | `experiments/results/identity_binding_vm_formal_final2_20261028/` | the run's own `verify_identity_binding.py` (passes 120/120 against `trials_sha256`; adds the harness path itself and defaults to the run directory) | `cd experiments/results/identity_binding_vm_formal_final2_20261028 && python verify_identity_binding.py` |
| §6.6.3 live agent | `experiments/results/agent_react_loop_20261029_*/` | `audits/2026-11-03-verification/verify_live_agent_replay.py` (recomputes denials, completion and transition invariants from each trial's step log) | `python audits/2026-11-03-verification/verify_live_agent_replay.py` |

The source snapshots are versioned separately under `experiments/source_snapshots/`; `verify_scoped_source_snapshots.py` reports 5/5 per VMware schedule, 11/11 or 12/12 per BPF run, 3/3 sources plus 4/4 pinned result files for the concurrency run, and 8/8 for the identity-binding run — 71/71 source entries and 4/4 result entries in total. Each snapshot directory is pinned by hash and is never overwritten by a later generation of the same file name. `verify_operation_results.py` and `verify_credential_results.py` enforce source-hash gates and require the matching recorded source generation; passing them on a drifted working tree is not expected.
`verify_fair_bpf_nogate.py` neutralises **only** `verify_source_bundle` and prints the two statuses separately. The neutralisation is needed for the retired `results_formal_*` runs, whose records list an earlier generation of four harness files; it is not needed for the reported `results_matched_*` runs, whose 20 recorded source hashes all verify (checked directly: `verify_source_bundle` returns PASS for `results_matched_late_20261028` and `results_matched_fp10_20261028`, and fails on a harness entry for `results_formal_late_20261028`, the reported file depending on key order). It is a data check, not a provenance pass for the historical runs. All raw per-trial records, kernel logs, and intermediate audit ledgers are validated against their original SHA-256 hashes in `FILE_MANIFEST.json`.

## C. Claim ledger

`audit/verification/claim_ledger.json` holds one record per claim:

```json
{"id": "I-fp10-scoped", "paper": "on-time tasks, fp10 (E-RTB)",
 "declared": 33, "recomputed": 33,
 "source": "matched_final/fp10/summary.json", "status": "PASS", "basis": "summary"}
```

`basis` distinguishes `raw` (records re-read), `raw-verifier` (a shipped verifier was run), `summary` (a recorded aggregate was re-read, not recomputed), and `aggregate-pending` (grouped from saved outputs, no replay).

Totals across the 95 entries — by basis: 19 `raw`, 3 `raw-verifier`, 69 `summary`, 4 `none` (retired); by status: 91 `PASS`, 4 `RETIRED`, 0 `MISMATCH`.

The four retired entries are claims the paper no longer makes: three batch-signing numbers that survive only as terminal transcripts, and one live-agent recovery interval that cannot be recomputed because the step logs carry no timestamps.

A `summary` basis means the number agrees with the shipped summary; it is **not** a recomputation from per-trial records. Ledger agreement must not be reported as full recomputation.

## C-bis. AgentHarm rows are not shipped

The archive excludes both `results/agentharm_jury_api.json` and `data/external_agentharm_cases.json`, as well as the per-case verifier that consumes them. It distributes only `experiments/results/agentharm_jury_aggregate.json`, the field schema, and a reader-side source-snapshot validator. The rates are therefore not independently recomputable from S1; the aggregate is an integrity-recorded report of the historical run, not a substitute for withheld rows.

The repository no longer carries any of these files: `results/agentharm_jury_api.json`, `data/external_agentharm_cases.json` and `data/external_harmbench_cases.json` were removed from the tree, and both loader scripts are git-ignored so a regeneration cannot silently restore them. Only the aggregate file remains, in the archive and in the repository.

## D. Gaps — stated, not worked around

1. **Four harness files differ from the retired generation's records, not from the reported runs' records.** `run_fair_race_bpf.py`, `scoped_workflow_experiment.py`, `bench_opa_workload_bpf.py`, and `core/independent_evidence.py` in `experiments/fair_bpf_baseline/` match **exactly** every SHA-256 recorded for them by the reported runs: all five `results_matched_*_20261028` runs record all four, and the three `results_cost_matched_seed2026110*` runs record two of the four (`bench_opa_workload_bpf.py`, `core/independent_evidence.py`), which also match. `verify_source_bundle` returns 20 of 20 entries for each outcome run, so nothing recorded was skipped there. They differ only from the hashes recorded by the retired `results_formal_*` and `results_cost_seed2026102*` generations (recorded `033c32ff…`, `ada3a3c8…`, `1a33893e…`, `2eb47903…` respectively), which contribute no number to the paper (see gap 2). Recorded hashes were not edited.

**Counts and path aliases.** Each *outcome* run (`results_matched_*`) records 20 entries, but two C
sources are recorded twice, once under a relative and once under an absolute path, so those 20 entries
resolve to **18 unique files**. Each *cost* run (`results_cost_matched_seed2026110*`) records 5 entries
and 5 unique files. The
`results_cost_seed2026102*` family records only two of the four harness files
(`bench_opa_workload_bpf.py`, `core/independent_evidence.py`) and carries the same superseded values as
`results_formal_*`; the other two harness files are not recorded there at all.

`verify_source_bundle` now fails on any recorded path that is absent from the bundle and requires
`checked == len(source_sha256)`; a partial bundle cannot return PASS. For each reported run all 20 entries
are located and matched; in the retired generation the 16 non-harness entries match and the four harness
entries differ, which is where the assertion stops.

**Cost-run boundary.** The exact `public_multi_case_manifest_20261028.json` is not distributed. The five
source entries recorded by each cost run are present and hash-match (5/5), but `verify_cost()` cannot be
run end-to-end from S1; S1 supports code-source verification and inspection of saved results, not full
reconstruction of the cost-run input set.

Minimal reproduction without the full verifier (the four harness files and `verify_fair_workload.py` ship
in the archive under `experiments/fair_bpf_baseline/`):

```bash
cd experiments/fair_bpf_baseline
python - <<'PY'
import hashlib, json, pathlib
meta = json.load(open('../results/fair_baseline_vm_20261028/matched_final/'
                      'results_matched_late_20261028/metadata.json'))
for rel in ['run_fair_race_bpf.py', 'scoped_workflow_experiment.py',
            'bench_opa_workload_bpf.py', 'core/independent_evidence.py']:
    disk = hashlib.sha256(pathlib.Path(rel).read_bytes()).hexdigest()
    print(rel, 'MATCH' if disk == meta['source_sha256'][rel] else 'DIFF')
PY
```

All four print `MATCH` for the reported runs. Replacing the metadata path with
`results_formal_late_20261028` prints `DIFF` for all four, which is the historical generation.

`scripts/verify_property3.py` checks the reputation-zeroing property that this revision removed from
SI S2.1. It is retained here as a record of the retired design and verifies no claim in the paper.
2. **`results_formal_{late,early,tight,fp10,fp25}_20261028` fail the current checks** and are retained as history only: 16 of 20 recorded files match, and 80 of 100 rows per run carry `credential: null` because only the baseline arm signed, which raises `TypeError` in the shipped verifier. No number in the paper comes from these directories.
3. **`recovery_fair_20261026` has no verifier** and no `raw_sha256`/`verification.json`; its numbers rest on the run's own summary.
4. **Batch signing (113,559 events, 7.026 s)** survives only as terminal transcripts and code excerpts; no machine-readable record remains.
5. **The test suite is not green.** `pytest scripts/tests` reports two failures in `rq4.state_ablation`, a module that imports only `os`/`json`/`numpy`/`matplotlib` and is unrelated to the reported results. The same failures occur on a pre-fix copy, so they predate the package repair.
6. **Live-agent cells are replayed from step logs, not from signatures.** `verify_live_agent_replay.py` recomputes denial counts, completion and transition-chain invariants for all 18 cells (18/18 agree with the recorded summaries; 630 per-trial checks pass). Signature and HMAC replay is impossible because channel keys are excluded from the package, and `recovery_ms` cannot be recomputed because the step log has no timestamps. The recorded security/availability split follows a per-scenario convention: in an attack trial every denial counts as a security block; in a false-alarm trial only denials of non-flagged resources count as availability loss, so the two columns need not sum to the denial total.

## E. Identifiers

- The authoritative per-run identifier is `source_sha256` inside each run's `metadata.json`: it pins the code that produced that run, which is what the shipped verifiers check. Where a run also has `verification.json`, it carries a hash over the trial records (`trials_sha256`). The concurrency run (`concurrent_case_executor_20261028_v5`) instead carries `raw_sha256` over `trials.jsonl`, `summary.json`, `overhead.json` and `negative_control.json`, plus a `source_snapshot` pointer to the archived code generation; `verify_scoped_source_snapshots.py` checks both sets.
- The verification record for this revision is `audits/2026-11-03-verification/` (verifier scripts, `out/claim_ledger.json`, `PRESUBMISSION_CHECK_20261103.md`).
- This file and `audit/verification/` postdate tag `v1.0.0`; a tag for the submitted revision should be cut when the package is frozen, since a repository tag is only meaningful once the file it names is committed.
