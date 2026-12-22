#!/usr/bin/env python3
"""Add framework detection columns to vulnerability dataset.

Detects web frameworks, frontend frameworks, CSS frameworks, and databases
from code changes and file metadata without cloning repositories.

Usage:
    python scripts/detect_frameworks.py -fin dataset/security_patches_v1.0.csv -fout dataset/with_frameworks.csv
"""

import argparse
import ast
import sys
from pathlib import Path

import pandas as pd
from tqdm import tqdm

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.framework_detector import FrameworkDetector


def parse_files(files_str):
    """Parse files column safely."""
    if not files_str or pd.isna(files_str):
        return {}
    try:
        return ast.literal_eval(str(files_str))
    except (ValueError, SyntaxError):
        return {}


def detect_frameworks(input_csv, output_csv):
    """Add framework detection columns to dataset."""
    print(f"Loading {input_csv}...")
    df = pd.read_csv(input_csv, low_memory=False)

    detector = FrameworkDetector()

    print(f"Processing {len(df)} rows...")

    # Store results
    backends_list = []
    frontends_list = []
    css_list = []
    databases_list = []

    for idx, row in tqdm(df.iterrows(), total=len(df), desc="Detecting frameworks"):
        code_changes = (
            row.get("code_changes") if pd.notna(row.get("code_changes")) else None
        )
        files = parse_files(row.get("files"))

        detections = detector.detect(code_changes, files)

        backends_list.append(
            "|".join(detections["backends"]) if detections["backends"] else None
        )
        frontends_list.append(
            "|".join(detections["frontends"]) if detections["frontends"] else None
        )
        css_list.append("|".join(detections["css"]) if detections["css"] else None)
        databases_list.append(
            "|".join(detections["databases"]) if detections["databases"] else None
        )

    # Add columns
    df["backends"] = backends_list
    df["frontends"] = frontends_list
    df["css_frameworks"] = css_list
    df["databases"] = databases_list

    print(f"Saving to {output_csv}...")
    df.to_csv(output_csv, index=False)

    # Print summary statistics
    print("\n=== Framework Detection Summary ===")
    print(f"Total vulnerabilities: {len(df)}")

    print("\n--- Backend Frameworks ---")
    for fw in ["django", "flask", "fastapi", "express", "nestjs"]:
        count = df["backends"].astype(str).str.contains(fw, na=False).sum()
        pct = (count / len(df)) * 100
        print(f"  {fw:12} {count:6} ({pct:5.2f}%)")

    print("\n--- Frontend Frameworks ---")
    for fw in ["react", "vue", "angular", "svelte", "solid"]:
        count = df["frontends"].astype(str).str.contains(fw, na=False).sum()
        pct = (count / len(df)) * 100
        print(f"  {fw:12} {count:6} ({pct:5.2f}%)")

    print("\n--- CSS Frameworks ---")
    for fw in ["tailwind", "bootstrap"]:
        count = df["css_frameworks"].astype(str).str.contains(fw, na=False).sum()
        pct = (count / len(df)) * 100
        print(f"  {fw:12} {count:6} ({pct:5.2f}%)")

    print("\n--- Databases ---")
    for fw in ["postgresql", "mysql", "sqlite", "mongodb", "redis"]:
        count = df["databases"].astype(str).str.contains(fw, na=False).sum()
        pct = (count / len(df)) * 100
        print(f"  {fw:12} {count:6} ({pct:5.2f}%)")

    print(f"\nSaved to {output_csv}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Add framework detection columns to vulnerability dataset."
    )
    parser.add_argument(
        "-fin",
        type=str,
        required=True,
        metavar="INPUT_FILE",
        help="Input CSV file with vulnerabilities",
    )
    parser.add_argument(
        "-fout",
        type=str,
        required=True,
        metavar="OUTPUT_FILE",
        help="Output CSV file with framework columns added",
    )

    args = parser.parse_args()

    if not Path(args.fin).exists():
        print(f"Error: Input file not found: {args.fin}")
        sys.exit(1)

    detect_frameworks(args.fin, args.fout)
