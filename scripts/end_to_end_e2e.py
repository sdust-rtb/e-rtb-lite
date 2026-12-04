"""Actual-operation Linux DAC comparison; see REVALIDATION.md for boundaries.

Historical mock/real drivers are archived in the audit before-repair directory.
This entry point never presents simulated blocking as real enforcement.
"""
from core.experiment import ExecutionMismatch, main, perform, run_trial, summarize

if __name__ == "__main__":
    main()
