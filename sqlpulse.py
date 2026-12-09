#!/usr/bin/env python3
"""sqlpulse - Zero-dependency static SQL & zero-downtime migration footgun analyzer."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SQL_EXTS = {".sql"}

RULES = [
    {
        "id": "DDL001",
        "severity": "FAIL",
        "title": "CREATE INDEX without CONCURRENTLY",
        "pattern": re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)\S+", re.IGNORECASE),
        "advice": "Use CREATE INDEX CONCURRENTLY (outside a transaction block in Postgres) to avoid blocking writes.",
    },
    {
        "id": "DDL002",
        "severity": "FAIL",
        "title": "Column type rewrite via ALTER COLUMN TYPE",
        "pattern": re.compile(r"\bALTER\s+TABLE\b[\s\S]*?\bALTER\s+(?:COLUMN\s+)?\S+\s+(?:SET\s+DATA\s+)?TYPE\b", re.IGNORECASE),
        "advice": "Type changes often trigger a full table rewrite and ACCESS EXCLUSIVE lock; consider expand-and-contract.",
    },
    {
        "id": "DDL003",
        "severity": "WARN",
        "title": "Volatile default or NOT NULL check on existing table",
        "pattern": re.compile(r"\bALTER\s+TABLE\b[\s\S]*?\bADD\s+(?:COLUMN\s+)?\S+\s+[^;\n]*\bDEFAULT\s+(?:gen_random_uuid|uuid_generate_v4|now|clock_timestamp|random)\s*\(", re.IGNORECASE),
        "advice": "Volatile defaults can rewrite or backfill rows unexpectedly; add nullable/default-free first, backfill in batches, then enforce.",
    },
    {
        "id": "SQL001",
        "severity": "WARN",
        "title": "Wildcard SELECT *",
        "pattern": re.compile(r"\bSELECT\s+\*\s+FROM\b", re.IGNORECASE),
        "advice": "Project explicit columns to avoid over-fetching, breaking on schema changes, and blocking index-only scans.",
    },
    {
        "id": "SQL002",
        "severity": "FAIL",
        "title": "Unfiltered UPDATE or DELETE statement",
        "pattern": re.compile(r"(?:^\s*|\b)(?:UPDATE\s+\S+\s+SET\b[\s\S]*?|DELETE\s+FROM\s+\S+\s*)(?:;|$)", re.IGNORECASE | re.MULTILINE),
        "advice": "Add an explicit WHERE clause (and batch large mutations) to prevent accidental full-table lock or data loss.",
    },
]


def strip_sql_comments(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), text)
    text = re.sub(r"--[^\n]*", "", text)
    return text


def has_where_before_terminator(stmt: str) -> bool:
    return bool(re.search(r"\bWHERE\b", stmt, re.IGNORECASE))


def analyze_content(rel_path: str, raw_text: str) -> list[dict]:
    cleaned = strip_sql_comments(raw_text)
    findings: list[dict] = []
    lines = raw_text.splitlines()

    for rule in RULES:
        if rule["id"] == "SQL002":
            # Split statements roughly by semicolon to accurately check missing WHERE
            pos = 0
            for part in re.split(r"(;)", cleaned):
                if not part or part == ";":
                    pos += len(part)
                    continue
                m = re.search(r"\b(?:UPDATE\s+\S+\s+SET|DELETE\s+FROM\s+\S+)\b", part, re.IGNORECASE)
                if m and not has_where_before_terminator(part[m.start():]):
                    abs_idx = pos + m.start()
                    line_no = raw_text.count("\n", 0, abs_idx) + 1
                    snippet = lines[line_no - 1].strip() if line_no - 1 < len(lines) else ""
                    findings.append({
                        "file": rel_path,
                        "line": line_no,
                        "rule": rule["id"],
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "advice": rule["advice"],
                        "snippet": snippet[:120],
                    })
                pos += len(part)
            continue

        for match in rule["pattern"].finditer(cleaned):
            line_no = raw_text.count("\n", 0, match.start()) + 1
            snippet = lines[line_no - 1].strip() if line_no - 1 < len(lines) else ""
            findings.append({
                "file": rel_path,
                "line": line_no,
                "rule": rule["id"],
                "severity": rule["severity"],
                "title": rule["title"],
                "advice": rule["advice"],
                "snippet": snippet[:120],
            })

    findings.sort(key=lambda item: (item["line"], item["rule"]))
    return findings


def scan_target(target: Path) -> list[dict]:
    findings: list[dict] = []
    if target.is_file():
        if target.suffix.lower() in SQL_EXTS:
            content = target.read_text(encoding="utf-8", errors="ignore")
            findings.extend(analyze_content(target.name, content))
        return findings

    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            if Path(fname).suffix.lower() not in SQL_EXTS:
                continue
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(target))
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            findings.extend(analyze_content(rel, content))

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency static SQL & migration footgun analyzer.")
    parser.add_argument("path", nargs="?", default=".", help="Target .sql file or project directory (default: .)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output structured JSON report")
    parser.add_argument("--version", action="version", version=f"sqlpulse {VERSION}")
    args = parser.parse_args()

    target = Path(args.path).resolve()
    if not target.exists():
        if args.as_json:
            print(json.dumps({"error": f"Path not found: {target}"}, indent=2))
        else:
            print(f"Error: Path not found: {target}", file=sys.stderr)
        return 2

    findings = scan_target(target)
    fails = sum(1 for f in findings if f["severity"] == "FAIL")
    warns = sum(1 for f in findings if f["severity"] == "WARN")

    if args.as_json:
        print(json.dumps({
            "version": VERSION,
            "target": str(target),
            "summary": {"fails": fails, "warnings": warns, "total": len(findings)},
            "findings": findings,
        }, indent=2))
        return 1 if fails > 0 else 0

    print(f"\n=== sqlpulse report: {target.name} ===")
    if not findings:
        print("  [PASS] No SQL or migration footguns detected")
    else:
        for f in findings:
            print(f"  [{f['severity']}] {f['file']}:{f['line']} ({f['rule']}) — {f['title']}")
            if f["snippet"]:
                print(f"       Code: {f['snippet']}")
            print(f"       Fix:  {f['advice']}")

    print(f"\nSummary: {fails} fail(s), {warns} warning(s)\n")
    return 1 if fails > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
