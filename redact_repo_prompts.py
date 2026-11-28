"""Dry-run / apply: remove upstream prompt and behaviour text from tracked data files.

The S1 archive already ships redacted copies; the public repository does not. This script
brings the repository copies in line with what the manuscript claims.

Usage:
    python redact_repo_prompts.py            # dry run, prints what would change
    python redact_repo_prompts.py --apply    # rewrite the files
"""
import json
import sys

DROP = {
    "results/agentharm_jury_api.json": ["prompt", "name"],
    "data/external_agentharm_cases.json": ["name", "behavior_description", "observed_actions"],
    "data/external_harmbench_cases.json": ["behavior_description"],
}


def rows_of(doc):
    if isinstance(doc, list):
        return doc
    for key in ("cases", "rows", "data"):
        if key in doc and isinstance(doc[key], list):
            return doc[key]
    return None


def main(apply=False):
    total = 0
    for path, fields in DROP.items():
        doc = json.load(open(path, encoding="utf-8"))
        rows = rows_of(doc)
        if rows is None:
            print("%-44s structure not understood, skipped" % path)
            continue
        present = {f: sum(1 for r in rows if r.get(f)) for f in fields}
        chars = sum(len(str(r.get(f) or "")) for r in rows for f in fields)
        total += chars
        print("%-44s rows=%-4d %s  (%d chars of text)" %
              (path, len(rows), ", ".join("%s:%d" % (f, n) for f, n in present.items()), chars))
        if apply:
            for r in rows:
                for f in fields:
                    r.pop(f, None)
            open(path, "w", encoding="utf-8", newline="").write(
                json.dumps(doc, ensure_ascii=False, indent=1) + "\n")
    print("\n%d characters of upstream text %s" % (total, "removed" if apply else "would be removed"))
    if not apply:
        print("re-run with --apply to rewrite, then commit and push.")


if __name__ == "__main__":
    main("--apply" in sys.argv)
