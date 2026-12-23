"""leakplan: scan a repository's full history and print a rotation and purge plan."""
from __future__ import annotations

import argparse
import json
import sys

from .history import GitError, scan_history
from .plan import build_plan, to_markdown, write_replacements


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="leakplan", description=__doc__)
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--write-replacements", metavar="FILE",
                    help="write a git filter-repo --replace-text file (contains raw secrets, mode 0600)")
    ap.add_argument("--fail-on", choices=["P1", "P2", "P3", "none"], default="P2")
    a = ap.parse_args(argv)
    try:
        secrets = scan_history(a.repo)
    except (GitError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    plan = build_plan(secrets)
    md = to_markdown(plan, a.repo)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps(plan, indent=2) + "\n")
    if not a.md and not a.json:
        print(md)
    if a.write_replacements:
        n = write_replacements(secrets, a.write_replacements)
        print(f"{n} replacement rules written to {a.write_replacements} (keep it out of the repo, delete after use)",
              file=sys.stderr)
    if a.fail_on == "none":
        return 0
    limit = {"P1": 0, "P2": 1, "P3": 2}[a.fail_on]
    return 1 if any({"P1": 0, "P2": 1, "P3": 2}[r["priority"]] <= limit for r in plan) else 0


if __name__ == "__main__":
    raise SystemExit(main())
