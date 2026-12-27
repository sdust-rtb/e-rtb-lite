# E-RTB Lite — Reproducibility Artifact

**Paper:** Runtime Permission Governance for Autonomous Agents under Delayed Adjudication (target: CCPE)

## Reproducing the second revision

- [r4](https://github.com/sdust-rtb/e-rtb-lite/tree/ccpe-cpe-26-10446-r4) (commit `63e0ee9`) is the source snapshot cited in the manuscript. Use this commit for the Linux DAC and credential v2 source checks described in Supporting Information S1.
- [r5](https://github.com/sdust-rtb/e-rtb-lite/tree/ccpe-cpe-26-10446-r5) publishes the two statistical scripts supplied with the second revision in S1. It also updates the verification guide and the LA1 and LA2 ledger entries for the three live-agent false-alarm batches. The experimental records are unchanged.

Run the following commands at the repository root with Python 3.10 or later. Both checks use saved records and run offline once the dependencies are installed.

```sh
git switch --detach ccpe-cpe-26-10446-r5
python -m pip install "numpy>=1.24" "scipy>=1.10"
python audit/trial_clustered_ci.py
python audit/recompute.py
```

The first command after installation checks the exposed-trial intervals and recovery statistics in Sections 6.2 and 6.5. The second recomputes the Table 6 error counts from votes. See [VERIFY.md](VERIFY.md) for expected results and separate instructions for the extracted S1 archive.

S1 supplies additional experiment records and verifiers. Some results can only be checked against summaries. Individual AgentHarm records and the exact cost-run input manifest are withheld. [ARTIFACT_MANIFEST.json](ARTIFACT_MANIFEST.json) indexes historical experiments. S1 contains the submission inventory in `DATASET_INVENTORY_20261103.md` and file digests in `FILE_MANIFEST.json`.

**Verification entry point:** [`VERIFY.md`](VERIFY.md) lists, per study, which file verifies which number and which command regenerates the check, together with the studies whose artefacts are *not* in this repository and the gaps that remain open. Per-claim status is in [`audit/verification/claim_ledger.json`](audit/verification/claim_ledger.json) (95 entries: 19 `raw`, 3 `raw-verifier`, 69 `summary`, 4 retired; 91 PASS, 0 MISMATCH).

> **Scope reminder.** E-RTB Lite is a **single-node engineering prototype**. Several results are **simulations** (loss-tolerance, dynamics, ablation, resilience, dynamic-ρ loop) that are pure post-processing on captured baseline data and need no kernel/cloud; others are **real** measurements (forgery, LLM jury, e2e, benchmarks, cross-node feasibility). See `simulation_vs_real` in the manifest.

## Artifact map for the current revision

The manuscript numbers its evaluation **§6.1–§6.6**; the `rq1/`–`rq4/` directory names below are historical experiment identifiers retained for provenance. This table is the authoritative mapping for *CPE-26-10446*.

| Manuscript | Data | Verifier | Command |
|---|---|---|---|
| §6.2 pending exposure and §6.5 recovery | `results/revalidated_linux_dac_20261026/` and `results/recovery_fair_20261026/` | `audit/trial_clustered_ci.py` | `python audit/trial_clustered_ci.py` |
| §6.3 RQ2 concurrent cases and stale updates | S1 `experiments/results/concurrent_case_executor_20261028_v5/` | S1 `audits/2026-11-03-verification/verify_invariant_J.py`, `verify_concurrency_logic.py` | `python audits/2026-11-03-verification/verify_invariant_J.py` |
| §6.4 RQ3 resource-scoped recovery | S1 `experiments/results/scoped_workflow_*`, `vm_scoped_workflow_20261028/`, `vm_bpf_scoped_20261028/` | S1 `verify_claim_ledger.py` (E1–E5, K1–K3), `verify_scoped_source_snapshots.py` | `python audits/2026-11-03-verification/verify_scoped_source_snapshots.py` |
| §6.5 cost, capability-matched parity, identity binding | S1 `experiments/results/fair_baseline_vm_20261028/matched_final/`, `identity_binding_vm_formal_final2_20261028/` | S1 `verify_fair_bpf_nogate.py`; the identity run's own `verify_identity_binding.py` | `python audits/2026-11-03-verification/verify_fair_bpf_nogate.py` |
| §6.6.1 credential and evidence integrity | `results/rq1_attack_results.json` (summary only), `results/credential_v2_20261026/` | S1 `README_VERIFY_R4.md` | `python recheck_r4.py /path/to/e-rtb-lite` from S1 |
| §6.6.2 Table 6 | `data/arbitration_cases.json`, `results/rq2_jury_cases_raw.json` | `audit/recompute.py` | `python audit/recompute.py` |
| §6.6.3 agent workflow integration | S1 `experiments/results/agent_react_loop_20261029_*/` | S1 `audits/2026-11-03-verification/verify_live_agent_replay.py` | `python audits/2026-11-03-verification/verify_live_agent_replay.py` |

Run commands marked S1 from the extracted S1 root. The two concurrency verifiers require `cryptography`. The S1 helper `recheck_r4.py` requires Python 3.11+, Git, `cryptography` and a clone containing the r4 commit.

The historical `rq2_bootstrap_mcnemar.json` is not the source of Table 6.

## Directory layout

The layout below indexes the historical experiment tree (the `rq1/`–`rq4/` drivers and their outputs). Section numbers inside `ARTIFACT_MANIFEST.json` follow that same historical numbering; use the artifact map above rather than the manifest when matching a number to a file.

| Path | Contents |
|------|----------|
| `ARTIFACT_MANIFEST.json` | Machine-readable index: each experiment → scripts, raw output, seed, paper section/table/figure, environment, hardware requirements |
| `configs/` | Jury system prompt, user-prompt template, and the deterministic Rego violation-pattern set |
| `data/` | 180-case arbitration dataset (+240 pool), synthetic behavior events, collusion pairs, raw observation entries |
| `results/` | Selected JSON records and summaries (RQ1–RQ4, dual-obs + bursty + common-cause, single-juror, cross-node, e2e) |
| `scripts/` | Experiment drivers: `core/` (bsigner, data_gen), `rq1/`–`rq4/`, cross-node, e2e |
| `figures/` | Figure-generation scripts (Fig 4 TikZ source, Fig 6/7/8/9 generators) |
| `requirements.txt` | Python dependencies |

## Historical experiment environment

- **Local dev / CPU experiments:** x86_64, Python 3.9 (repo bytecode is cpython-39).
- **eBPF experiments:** Linux host, **root + BCC**, Kernel ≥ 5.15 (Ubuntu 22.04 used).
- **LLM (jury / e2e) experiments:** **NVIDIA A40, ≥ 48 GB** GPU memory, **vLLM v0.20.1**, serving `Qwen/Qwen2.5-3B-Instruct` and `THUDM/glm-4-9b-chat`; `DeepSeek-V3.2` via API for the without-Rego ablation. Decoding is **temperature = 0** (greedy) for deterministic verdicts; the homogeneous baseline uses temperature perturbation to break determinism.

## Historical experiment commands

The commands below reproduce the **historical** RQ1–RQ4 harness. They are not the per-number checks used in the revised manuscript; for those, use the artifact map above or `VERIFY.md`.

```bash
pip install -r requirements.txt

# 1. Data generation (deterministic, seed 42)
python scripts/core/data_gen.py

# 2. CPU experiments (no special hardware)
python scripts/rq1/attack_simulator.py        # 300K forgery
python scripts/rq3/micro_benchmark.py         # component benchmark
python scripts/rq3/stress_test.py             # concurrent signer
python scripts/rq3/dct_vs_jwt.py              # credential ablation

# 3. Dual-observation (simulation on the captured baseline; no kernel needed)
python scripts/rq2/dual_obs_bursty.py          # uniform + bursty eBPF loss, seed 20260905
python scripts/rq2/dual_obs_common_cause.py    # common-cause (correlated) outage layer, seed 20260905

# 4. Jury quality (needs A40 + vLLM endpoints; see scripts/rq2/jury_quality.py)
python scripts/rq2/jury_quality.py
python scripts/rq2/single_juror_stats.py       # per-auditor error rates (post-processing, no GPU)

# 5. Regenerate figures
python figures/gen_fig11.py                   # Figure 7
python figures/regenerate_fig6_dual_obs.py    # Figure 6
```

The eBPF capture that feeds the dual-observation baseline is produced by `scripts/rq2/ebpf_runner.py` on the Linux host (`sudo python scripts/rq2/ebpf_runner.py 60 --dual-obs`); the captured baseline is committed in `results/rq2_real_dual_obs_baseline.json` so the loss-tolerance evaluation can be reproduced without re-capture.

## Random seeds

| Experiment | Seed |
|------------|------|
| Data generation | 42 |
| Cross-node rounds (N=30) | 42 + i, i = 0..29 |
| Figure generation | 42 |
| Dual-obs bursty loss | 20260905 |
| Dual-obs common-cause outage layer | 20260905 |
| Single-juror error rates | deterministic post-processing (no RNG) |
| Dual-obs original uniform loss | **not seeded** (known reproducibility gap — see paper Limitations) |
| bsigner key derivation | `os.urandom(32)` (non-deterministic by design; key material is not committed) |

## What is and is not included

- **Included:** all experiment scripts, raw JSON results, the 180-case dataset, jury prompts, Rego rules, figure generators, environment/seed documentation.
- **Not included (by design):** signer private keys and channel keys (secret material); the A40 model weights (use the public Hugging Face checkpoints listed in `environment.models`); the raw multi-GB eBPF capture archives (a 10,000-event sample is committed in the baseline JSON).
- **Model versions:** `Qwen2.5-3B-Instruct`, `GLM-4-9B-Chat` (public checkpoints); `DeepSeek-V3.2` (API). Pin these for exact reproduction.

## Known limitations carried into the paper

- The dual-observation loss-tolerance result is a **simulation** over the per-event baseline sample (uniform, bursty, and common-cause), not a physical re-capture under induced kernel loss. The common-cause case (`scripts/rq2/dual_obs_common_cause.py`) is quantified rather than ignored: dual-path detection degrades as `rate_dual = (1 - p_cc) * U`, so a shared-infrastructure outage that silences both paths in the same window is **not** covered by the redundancy claim — holding detection ≥ 99% requires `p_cc ≤ 0.50%`.
- The dynamic ρ control loop / juror replacement is **simulation-only**.
- Cross-node is a **feasibility** measurement (controlled 10 ms simulated one-way delay, one-way path), not a replicated multi-node deployment.
- Systematic fault-injection and a quantitative Falco+OPA+SPIFFE head-to-head are **future work**.
