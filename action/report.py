#!/usr/bin/env python3
"""Turn the audit's CSV into outputs, annotations, a job summary and an exit code. Standard library only."""
import csv
import io
import os
import re
import shutil
import sys
from pathlib import Path

RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "INFO": 1}
FAIL_RANK = {"critical": 4, "high": 3, "medium": 2, "info": 1, "none": 99}
LINK = "https://toritic.gumroad.com/l/rls-security-pack"


def esc(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def locate(obj: str, migrations: str):
    """Best effort: the migration file and line that creates this table or view."""
    if not migrations:
        return None
    name = obj.split(".", 1)[-1].strip('"')
    create = re.compile(r'create\s+(?:or\s+replace\s+)?(?:table|view)\s+(?:if\s+not\s+exists\s+)?(?:public\.)?"?%s"?\b' % re.escape(name), re.I)
    for f in sorted(Path(migrations).glob("*.sql")):
        for i, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
            if create.search(line):
                return str(f), i
    return None


def main() -> int:
    raw = Path(sys.argv[1]).read_text()
    rows = list(csv.DictReader(io.StringIO(raw)))
    rows.sort(key=lambda r: -RANK.get(r["severity"], 0))
    counts = {k: sum(1 for r in rows if r["severity"] == k) for k in RANK}
    highest = rows[0]["severity"] if rows else "NONE"
    fail_on = os.environ.get("RLS_FAIL_ON", "high")
    mig_err = os.environ.get("RLS_MIGRATION_ERRORS", "0")
    migrations = os.environ.get("RLS_MIGRATIONS", "")
    report = os.environ.get("RLS_REPORT", "rls-audit-report.csv")

    Path(report).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(sys.argv[1], report)

    failed = bool(rows) and RANK[highest] >= FAIL_RANK[fail_on]

    # Plain log, readable without the Actions UI
    print(f"\nRLS audit: {len(rows)} finding(s)  CRITICAL {counts['CRITICAL']}  HIGH {counts['HIGH']}  MEDIUM {counts['MEDIUM']}  INFO {counts['INFO']}")
    for r in rows:
        print(f"  {r['severity']:<8} {r['object']:<40} {r['check']}")

    # Annotations
    for r in rows:
        level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(r["severity"], "notice")
        loc = locate(r["object"], migrations)
        where = f"file={loc[0]},line={loc[1]}," if loc else ""
        title = f"RLS audit {r['severity']}: {r['check']} ({r['object']})"
        print(f"::{level} {where}title={esc(title).replace(':', '%3A').replace(',', '%2C')}::{esc(r['finding'])}")

    # Outputs
    out = os.environ.get("GITHUB_OUTPUT")
    pairs = {"findings": len(rows), "critical": counts["CRITICAL"], "high": counts["HIGH"], "medium": counts["MEDIUM"],
             "info": counts["INFO"], "highest-severity": highest, "migration-errors": mig_err,
             "report-path": report, "failed": str(failed).lower()}
    if out:
        with open(out, "a") as fh:
            for k, v in pairs.items():
                fh.write(f"{k}={v}\n")

    # Job summary
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        L = ["## Supabase RLS audit", ""]
        if rows:
            L += [f"{len(rows)} finding(s): CRITICAL {counts['CRITICAL']}, HIGH {counts['HIGH']}, MEDIUM {counts['MEDIUM']}, INFO {counts['INFO']}. "
                  f"Failing at: `{fail_on}`.", "", "| Severity | Object | Check |", "|---|---|---|"]
            L += [f"| {r['severity']} | `{r['object']}` | {r['check']} |" for r in rows]
            L += [""]
            for r in rows:
                L += [f"<details><summary>{r['severity']} {r['check']} on <code>{r['object']}</code></summary>", "",
                      r["finding"], "", "```sql", r["fix"].strip(), "```", "", "</details>", ""]
        else:
            L += ["No findings for the patterns this audit checks. That is not a full security review.", ""]
        if mig_err != "0":
            L += [f"{mig_err} migration statement(s) failed to apply on the throwaway database; the audit sees only what was created. See the warnings in the log.", ""]
        if os.environ.get("RLS_SHOW_LINK", "true").lower() != "false":
            L += [f"Want tested fixes for each finding? [Supabase RLS Security Pack]({LINK}). The audit stays free.", ""]
        with open(summ, "a") as fh:
            fh.write("\n".join(L) + "\n")

    if failed:
        print(f"::error::RLS audit found {highest} (threshold: {fail_on}). See the annotations above.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
