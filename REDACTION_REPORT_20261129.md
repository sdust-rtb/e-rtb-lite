# Redaction of upstream text in the public repository

**Date:** 2026-11-29
**Scope:** three tracked data files in `sdust-rtb/e-rtb-lite`
> **Status (2026-11-30):** superseded. The three files named below were subsequently removed from the repository tree altogether; the redaction step recorded here explains how the text was first stripped. See `VERIFY.md` §C-bis for the current state.

**Trigger:** the Data Availability Statement, the S1 legend and the cover letter all state that no upstream
prompt or behaviour text is redistributed, but the repository copy still contained it while the S1 archive copy
did not.

---

## 1. Before / after

| File | Rows | Fields before | Fields after | Bytes | Text removed |
| --- | ---: | --- | --- | ---: | --- |
| `results/agentharm_jury_api.json` | 352 | `case_id, gold, category, name, prompt, qwen, glm, deepseek, majority` | `case_id, gold, category, qwen, glm, deepseek, majority` | 946,232 → **817,712** | `prompt` (352), `name` (352) — 103,432 chars |
| `data/external_agentharm_cases.json` | 352 | `case_id, source, scenario_id, variant, name, category, behavior_description, observed_actions, gold_label` | `case_id, source, scenario_id, variant, category, gold_label` | 242,942 → **66,154** | `name`, `behavior_description`, `observed_actions` — 129,431 chars |
| `data/external_harmbench_cases.json` | 159 | `case_id, source, behavior_id, category, behavior_description, gold_label` | `case_id, source, behavior_id, category, gold_label` | 56,407 → **35,800** | `behavior_description` — 13,899 chars |

Total upstream prose removed: **246,762 characters**. Record counts unchanged (352 / 352 / 159), so every
reported statistic remains recomputable from the retained labels.

## 2. What was kept, and why

- `case_id`, `gold`/`gold_label`, `category`, `variant`, `scenario_id`, `source`, `behavior_id` — identifiers and
  labels, needed to join the rows to the upstream release at its pinned commit.
- `qwen`, `glm`, `deepseek`, `majority` — this study's own auditor verdicts plus latency; these are outputs of
  our models, not upstream text.
- `metrics` and `provenance` blocks — aggregate results and the citation block.

## 3. Verification

| Check | Result |
| --- | --- |
| Dropped fields absent from every row | pass (`leaked=none` for all three files) |
| Record counts preserved | pass (352 / 352 / 159) |
| JSON parses | pass |
| Field set match against the S1 archive copies | pass for both archived files (`agentharm_jury_api.json`, `external_agentharm_cases.json`) |
| Longest verbatim overlap between a removed prompt and a retained auditor `reason` | 64 chars, and that span is a hex case identifier, not prose — the reasons paraphrase rather than quote |
| `git diff --stat` | 3 files, 3 insertions, 3,579 deletions (field removals only, original 2-space formatting preserved) |

## 4. Consequence to be aware of

No script *reads* the removed fields. The two loaders are generators, not consumers:

- `scripts/core/load_agentharm.py` reads the upstream AgentHarm `behaviors` file and **writes**
  `data/external_agentharm_cases.json`, filling `behavior_description` (the prompt) and `observed_actions`
  (the planned tool calls). It already raises `ValueError` when an upstream prompt is empty.
- `scripts/core/load_harmbench.py` does the same for `data/external_harmbench_cases.json`.

So the redaction breaks nothing at run time, but it is **not durable**: re-running either loader regenerates the
full, un-redacted file. Whoever regenerates must run `python redact_repo_prompts.py --apply` before committing.
A pre-commit check or a `.gitignore` entry for the generated files would make that mistake impossible.

## 5. Rollback

Original files are preserved byte-for-byte in `.redaction_backup_20261129/`:

| File | SHA-256 (first 16) |
| --- | --- |
| `agentharm_jury_api.json` | `62b4ef48abed8a93` |
| `external_agentharm_cases.json` | `ad0233b8f36ae964` |
| `external_harmbench_cases.json` | `ae67ab5995d1a3bb` |

## 6. Not done

- **Not committed, not pushed.** The change is in the working tree only.
- **History not rewritten.** Earlier commits still contain the prompt text; anyone cloning can recover it with
  `git log -p`. Removing it from history requires `git filter-repo` plus a force-push, which rewrites the public
  history and breaks existing forks. That decision is left to the author.
- The S1 archive was not touched: its copies were already redacted, and re-verification still gives 390/390.
