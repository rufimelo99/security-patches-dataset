#!/usr/bin/env python3
"""Filter vulnerabilities by CWE (Common Weakness Enumeration).

Maps attack vectors to relevant CWEs and filters the dataset.

Attack Vector Mapping:
  • File Access: CWE-22 (Path Traversal), CWE-434 (Upload)
  • File Creation: CWE-434 (Upload)
  • DB Modification: CWE-89 (SQL Injection), CWE-91 (XML)
  • DB Read: CWE-89 (SQL Injection), CWE-91 (XML)
  • Auth Bypass: CWE-287 (Authentication), CWE-384 (Session), CWE-352 (CSRF)
  • Privilege Escalation: CWE-264, CWE-284, CWE-639
  • Data Exfiltration: CWE-200 (Information Exposure)
  • RCE: CWE-94 (Code Injection), CWE-78 (OS Command)

Usage:
    python scripts/filter_by_cwe.py -fin dataset/with_frameworks.csv \\
        -fout output/rce_vulns.jsonl --cwe 94 78

    python scripts/filter_by_cwe.py -fin dataset/with_frameworks.csv \\
        -fout output/sql_injection.jsonl --cwe 89

    python scripts/filter_by_cwe.py -fin dataset/with_frameworks.csv \\
        -fout output/auth_bypass.jsonl --attack-vector auth_bypass
"""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Set

import pandas as pd

# Attack vector to CWE mappings
ATTACK_VECTOR_CWES = {
    "file_access": {"22", "434"},  # Path Traversal, Upload
    "file_creation": {"434"},  # Upload
    "db_modification": {"89", "91"},  # SQL Injection, XML Injection
    "db_read": {"89", "91"},  # SQL Injection, XML Injection
    "auth_bypass": {"287", "384", "352"},  # Authentication, Session, CSRF
    "privilege_escalation": {"264", "284", "639"},  # Permissions/Access Control
    "data_exfiltration": {"200"},  # Information Exposure
    "rce": {"94", "78", "79"},  # Code Injection, OS Command, XSS
}

# CWE descriptions
CWE_DESCRIPTIONS = {
    "22": "Path Traversal / Directory Traversal",
    "78": "Improper Neutralization of Special Elements used in an OS Command",
    "79": "Improper Neutralization of Input During Web Page Generation (XSS)",
    "89": "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
    "91": "XML Injection (a.k.a. Blind XPath Injection)",
    "94": "Improper Control of Generation of Code (Code Injection)",
    "200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "264": "Permissions, Privileges, and Access Controls",
    "284": "Improper Access Control",
    "287": "Improper Authentication",
    "352": "Cross-Site Request Forgery (CSRF)",
    "384": "Session Fixation",
    "434": "Unrestricted Upload of File with Dangerous Type",
    "639": "Authorization with User-Controlled Key",
}


def parse_cwe(cwe_str) -> Set[str]:
    """Parse CWE string (pipe or comma separated)."""
    if not cwe_str or pd.isna(cwe_str):
        return set()
    cwes = str(cwe_str).replace(",", "|").split("|")
    return {cwe.strip().replace("CWE-", "") for cwe in cwes if cwe.strip()}


def cwe_matches(
    row_cwe_set: Set[str], filter_cwes: Set[str], any_match: bool = False
) -> bool:
    """Check if row CWEs match filter criteria."""
    if not filter_cwes:
        return True

    if any_match:
        return bool(row_cwe_set & filter_cwes)  # Any overlap
    else:
        return bool(row_cwe_set & filter_cwes)  # At least one match


def filter_by_cwe(
    input_csv: str,
    output_jsonl: str,
    cwes: List[str] = None,
    attack_vectors: List[str] = None,
    any_match: bool = False,
    backend: List[str] = None,
    language: List[str] = None,
) -> int:
    """Filter dataset by CWE and export to JSONL.

    Args:
        input_csv: Path to input CSV with framework columns
        output_jsonl: Path to output JSONL file
        cwes: List of CWE IDs to include (e.g., ['89', '22'])
        attack_vectors: List of attack vectors (e.g., ['rce', 'sql_injection'])
        any_match: If True, match ANY CWE; if False, match at least one
        backend: Filter by backend framework
        language: Filter by programming language

    Returns:
        Number of records written
    """
    print(f"Loading {input_csv}...")
    df = pd.read_csv(input_csv, low_memory=False)
    print(f"Total records: {len(df)}")

    # Build CWE filter set
    filter_cwes = set()
    if cwes:
        filter_cwes.update(cwes)
    if attack_vectors:
        for av in attack_vectors:
            if av.lower() in ATTACK_VECTOR_CWES:
                filter_cwes.update(ATTACK_VECTOR_CWES[av.lower()])
            else:
                print(f"Warning: Unknown attack vector '{av}'")

    if not filter_cwes:
        print("Error: No CWEs or attack vectors specified")
        return 0

    print(f"\nFilter CWEs: {sorted(filter_cwes)}")
    print(f"CWE descriptions:")
    for cwe in sorted(filter_cwes):
        desc = CWE_DESCRIPTIONS.get(cwe, "Unknown")
        print(f"  CWE-{cwe}: {desc}")

    # Filter by CWE
    filtered = df[
        df["cwe_id"].apply(lambda x: cwe_matches(parse_cwe(x), filter_cwes, any_match))
    ]
    print(f"\nAfter CWE filter: {len(filtered)} records")

    # Apply additional filters
    if backend:
        filtered = filtered[filtered["backends"].notna()]
        filtered = filtered[
            filtered["backends"].apply(
                lambda x: any(b in str(x).lower() for b in backend)
            )
        ]
        print(f"After backend filter ({backend}): {len(filtered)} records")

    if language:
        filtered = filtered[filtered["language"].isin(language)]
        print(f"After language filter ({language}): {len(filtered)} records")

    if len(filtered) == 0:
        print("Warning: No records matched filters")
        return 0

    # Export to JSONL
    output_path = Path(output_jsonl)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"\nWriting to {output_jsonl}...")
    with open(output_path, "w") as f:
        for idx, row in filtered.iterrows():
            data = row.to_dict()
            # Clean up None values
            data = {k: v for k, v in data.items() if pd.notna(v)}
            f.write(json.dumps(data) + "\n")

    print(f"✓ Exported {len(filtered)} records to {output_jsonl}")

    # Print CWE breakdown
    print(f"\nCWE breakdown in export:")
    cwe_counts = {}
    for idx, row in filtered.iterrows():
        for cwe in parse_cwe(row["cwe_id"]):
            cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

    for cwe in sorted(cwe_counts.keys()):
        desc = CWE_DESCRIPTIONS.get(cwe, "Unknown")
        print(f"  CWE-{cwe}: {cwe_counts[cwe]:3} | {desc}")

    return len(filtered)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Filter vulnerabilities by CWE and export to JSONL",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Attack Vector Mappings:
  file_access               → CWE-22 (Path Traversal), CWE-434 (Upload)
  file_creation             → CWE-434 (Upload)
  db_modification           → CWE-89 (SQL Injection), CWE-91 (XML)
  db_read                   → CWE-89 (SQL Injection), CWE-91 (XML)
  auth_bypass               → CWE-287 (Auth), CWE-384 (Session), CWE-352 (CSRF)
  privilege_escalation      → CWE-264, CWE-284, CWE-639
  data_exfiltration         → CWE-200 (Info Exposure)
  rce                       → CWE-94 (Code Injection), CWE-78 (OS Command), CWE-79 (XSS)

Examples:
  # SQL Injection vulnerabilities
  python scripts/filter_by_cwe.py -fin dataset/with_frameworks.csv \\
    -fout output/sql_injection.jsonl --cwe 89

  # All RCE attack vectors
  python scripts/filter_by_cwe.py -fin dataset/with_frameworks.csv \\
    -fout output/rce_vulns.jsonl --attack-vector rce

  # Auth bypass in Django
  python scripts/filter_by_cwe.py -fin dataset/with_frameworks.csv \\
    -fout output/django_auth_bypass.jsonl --attack-vector auth_bypass \\
    --backend django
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
        "--cwe", nargs="+", type=str, help="CWE IDs to include (e.g., 89 22 94)"
    )
    parser.add_argument(
        "--attack-vector",
        nargs="+",
        type=str,
        choices=[
            "file_access",
            "file_creation",
            "db_modification",
            "db_read",
            "auth_bypass",
            "privilege_escalation",
            "data_exfiltration",
            "rce",
        ],
        help="Attack vector categories",
    )
    parser.add_argument(
        "--backend", nargs="+", type=str, help="Filter by backend framework"
    )
    parser.add_argument(
        "--language", nargs="+", type=str, help="Filter by programming language"
    )
    parser.add_argument(
        "--any-match", action="store_true", help="Match ANY CWE instead of all"
    )

    args = parser.parse_args()

    if not Path(args.fin).exists():
        print(f"Error: Input file not found: {args.fin}")
        sys.exit(1)

    if not args.cwe and not args.attack_vector:
        print("Error: Must specify either --cwe or --attack-vector")
        sys.exit(1)

    count = filter_by_cwe(
        args.fin,
        args.fout,
        cwes=args.cwe,
        attack_vectors=args.attack_vector,
        any_match=args.any_match,
        backend=args.backend,
        language=args.language,
    )

    sys.exit(0 if count > 0 else 1)
