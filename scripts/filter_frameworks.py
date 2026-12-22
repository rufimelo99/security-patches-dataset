#!/usr/bin/env python3
"""Filter vulnerabilities by framework and export to JSONL.

Filters the framework-annotated dataset by framework type and exports
results to JSONL format for downstream processing, ML, or analysis.

Usage:
    # Export all Django vulnerabilities
    python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \
        -fout output/django_vulns.jsonl --backend django

    # Export vulnerabilities with both React and Tailwind
    python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \
        -fout output/react_tailwind.jsonl --frontend react --css tailwind

    # Export all Python web framework vulnerabilities
    python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \
        -fout output/python_web.jsonl --backend django flask fastapi

    # Export vulnerabilities with databases
    python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \
        -fout output/with_databases.jsonl --database postgresql mysql mongodb
"""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

import pandas as pd


def parse_frameworks(fw_str) -> List[str]:
    """Parse framework string (pipe-separated)."""
    if not fw_str or pd.isna(fw_str):
        return []
    return [f.strip() for f in str(fw_str).split("|") if f.strip()]


def row_to_dict(row) -> dict:
    """Convert DataFrame row to dictionary, handling special fields."""
    data = row.to_dict()

    # Parse frameworks
    data["backends"] = parse_frameworks(data.get("backends"))
    data["frontends"] = parse_frameworks(data.get("frontends"))
    data["css_frameworks"] = parse_frameworks(data.get("css_frameworks"))
    data["databases"] = parse_frameworks(data.get("databases"))

    # Clean up None/NaN values for cleaner JSON
    def is_empty(v):
        if v is None:
            return True
        if isinstance(v, float) and pd.isna(v):
            return True
        if isinstance(v, list) and len(v) == 0:
            return True
        return False

    data = {k: v for k, v in data.items() if not is_empty(v)}

    return data


def matches_filters(
    row,
    backends: Optional[List[str]] = None,
    frontends: Optional[List[str]] = None,
    css: Optional[List[str]] = None,
    databases: Optional[List[str]] = None,
    any_match: bool = False,
) -> bool:
    """Check if row matches filter criteria.

    Args:
        row: DataFrame row
        backends: List of backend frameworks to match
        frontends: List of frontend frameworks to match
        css: List of CSS frameworks to match
        databases: List of databases to match
        any_match: If False (default), ALL specified filters must match.
                  If True, ANY filter matching is sufficient.

    Returns:
        True if row matches criteria, False otherwise
    """
    matches = []

    row_backends = parse_frameworks(row.get("backends"))
    row_frontends = parse_frameworks(row.get("frontends"))
    row_css = parse_frameworks(row.get("css_frameworks"))
    row_databases = parse_frameworks(row.get("databases"))

    if backends:
        match = any(b in row_backends for b in backends)
        matches.append(match)

    if frontends:
        match = any(f in row_frontends for f in frontends)
        matches.append(match)

    if css:
        match = any(c in row_css for c in css)
        matches.append(match)

    if databases:
        match = any(d in row_databases for d in databases)
        matches.append(match)

    if not matches:
        return True  # No filters specified, accept all

    if any_match:
        return any(matches)
    else:
        return all(matches)


def filter_and_export(
    input_csv: str,
    output_jsonl: str,
    backends: Optional[List[str]] = None,
    frontends: Optional[List[str]] = None,
    css: Optional[List[str]] = None,
    databases: Optional[List[str]] = None,
    any_match: bool = False,
    language: Optional[List[str]] = None,
    with_code_changes: bool = False,
) -> int:
    """Filter dataset and export to JSONL.

    Args:
        input_csv: Path to input CSV with framework columns
        output_jsonl: Path to output JSONL file
        backends: List of backend frameworks to include
        frontends: List of frontend frameworks to include
        css: List of CSS frameworks to include
        databases: List of databases to include
        any_match: If True, match ANY filter; if False, match ALL filters
        language: Filter by programming language (e.g., ['py', 'js'])
        with_code_changes: If True, only include rows with code_changes

    Returns:
        Number of records written
    """
    print(f"Loading {input_csv}...")
    df = pd.read_csv(input_csv, low_memory=False)
    print(f"Total records: {len(df)}")

    # Apply filters
    filtered = df.copy()

    # Language filter
    if language:
        filtered = filtered[filtered["language"].isin(language)]
        print(f"After language filter ({language}): {len(filtered)} records")

    # Code changes filter
    if with_code_changes:
        filtered = filtered[pd.notna(filtered.get("code_changes"))]
        print(f"After code_changes filter: {len(filtered)} records")

    # Framework filters
    framework_filtered = []
    for idx, row in filtered.iterrows():
        if matches_filters(
            row,
            backends=backends,
            frontends=frontends,
            css=css,
            databases=databases,
            any_match=any_match,
        ):
            framework_filtered.append(idx)

    filtered = filtered.loc[framework_filtered]
    print(f"After framework filters: {len(filtered)} records")

    if len(filtered) == 0:
        print("Warning: No records matched filters")
        return 0

    # Export to JSONL
    output_path = Path(output_jsonl)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"Writing to {output_jsonl}...")
    with open(output_path, "w") as f:
        for idx, row in filtered.iterrows():
            record = row_to_dict(row)
            f.write(json.dumps(record) + "\n")

    print(f"✓ Exported {len(filtered)} records to {output_jsonl}")
    return len(filtered)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Filter vulnerabilities by framework and export to JSONL",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # All Django vulnerabilities
  python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \\
    -fout output/django.jsonl --backend django

  # Python backends + databases
  python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \\
    -fout output/python_with_db.jsonl --backend django flask fastapi \\
    --database postgresql mysql

  # React + Tailwind combinations
  python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \\
    -fout output/react_tailwind.jsonl --frontend react --css tailwind

  # Any JavaScript framework
  python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \\
    -fout output/js_any.jsonl --backend express nestjs --any-match
        """,
    )

    parser.add_argument(
        "-fin",
        type=str,
        required=True,
        metavar="INPUT_CSV",
        help="Input CSV file with framework columns",
    )
    parser.add_argument(
        "-fout",
        type=str,
        required=True,
        metavar="OUTPUT_JSONL",
        help="Output JSONL file",
    )
    parser.add_argument(
        "--backend",
        nargs="+",
        type=str,
        choices=["django", "flask", "fastapi", "express", "nestjs"],
        help="Backend frameworks to include",
    )
    parser.add_argument(
        "--frontend",
        nargs="+",
        type=str,
        choices=["react", "vue", "angular", "svelte", "solid"],
        help="Frontend frameworks to include",
    )
    parser.add_argument(
        "--css",
        nargs="+",
        type=str,
        choices=["tailwind", "bootstrap"],
        help="CSS frameworks to include",
    )
    parser.add_argument(
        "--database",
        nargs="+",
        type=str,
        choices=["postgresql", "mysql", "sqlite", "mongodb", "redis"],
        help="Databases to include",
    )
    parser.add_argument(
        "--language",
        nargs="+",
        type=str,
        help="Programming languages to include (e.g., py js c java)",
    )
    parser.add_argument(
        "--any-match",
        action="store_true",
        help="Match ANY filter (OR logic) instead of ALL filters (AND logic)",
    )
    parser.add_argument(
        "--with-code-changes",
        action="store_true",
        help="Only include records with code_changes",
    )

    args = parser.parse_args()

    if not Path(args.fin).exists():
        print(f"Error: Input file not found: {args.fin}")
        sys.exit(1)

    count = filter_and_export(
        args.fin,
        args.fout,
        backends=args.backend,
        frontends=args.frontend,
        css=args.css,
        databases=args.database,
        any_match=args.any_match,
        language=args.language,
        with_code_changes=args.with_code_changes,
    )

    sys.exit(0 if count > 0 else 1)
