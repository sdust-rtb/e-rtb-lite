# RQ4 State Ablation — Exploratory Design Simulation

The `state_ablation.py` script in this directory is an early-stage, in-memory mathematical
simulation used during design exploration. It implements a discrete-time step model of risk
scoring and reputation tracking with synthetic thresholds.

**This script is NOT part of the OS-level enforcement evaluation (Sections 6.2–6.5) and does
not produce any numbers reported in the paper.**

Specifically:
- It does not invoke `core/linux_dac.py`, `core/bsigner.py`, or `core/governance.py`.
- It performs no file permission changes, no signature verification, and no kernel-level operations.
- It is a standalone numerical simulation with hardcoded heuristic parameters.

Two tests in the shipped test suite (`scripts/tests`) that exercise this module currently fail.
These failures are confined to this exploratory simulation and do not affect any reported
experimental result, table, or figure in the manuscript.
