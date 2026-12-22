#!/usr/bin/env python3
"""Example: How to process JSONL vulnerability exports.

Shows practical examples of reading and analyzing JSONL files.
"""

import json
from collections import Counter
from pathlib import Path

import pandas as pd


def read_jsonl_lazy(filepath):
    """Read JSONL line by line (memory efficient)."""
    with open(filepath) as f:
        for line in f:
            yield json.loads(line)


def read_jsonl_all(filepath):
    """Read entire JSONL into memory (faster for small files)."""
    records = []
    with open(filepath) as f:
        for line in f:
            records.append(json.loads(line))
    return records


def example_1_basic_stats():
    """Example 1: Get basic statistics."""
    print("=" * 60)
    print("Example 1: Basic Statistics")
    print("=" * 60)

    # Read as DataFrame (easiest for pandas operations)
    df = pd.read_json("output/django_vulns.jsonl", lines=True)

    print(f"Total vulnerabilities: {len(df)}")
    print(f"Average CVSS score: {df['score'].mean():.2f}")
    print(f"Median CVSS score: {df['score'].median():.2f}")
    print(f"Max CVSS score: {df['score'].max():.2f}")
    print(f"Min CVSS score: {df['score'].min():.2f}")

    print(f"\nDatasets represented:")
    for dataset, count in df["dataset"].value_counts().items():
        pct = (count / len(df)) * 100
        print(f"  {dataset}: {count} ({pct:.1f}%)")

    print(f"\nLanguages affected:")
    for lang, count in df["language"].value_counts().items():
        print(f"  {lang}: {count}")


def example_2_filtering():
    """Example 2: Filter and extract specific records."""
    print("\n" + "=" * 60)
    print("Example 2: Filtering")
    print("=" * 60)

    df = pd.read_json("output/django_vulns.jsonl", lines=True)

    # High severity (> 7.0)
    high_severity = df[df["score"] > 7.0]
    print(f"\nHigh severity (CVSS > 7.0): {len(high_severity)} vulns")
    print(high_severity[["cve_id", "score", "dataset"]].to_string())

    # Python language
    python_vulns = df[df["language"] == "py"]
    print(f"\nPython vulnerabilities: {len(python_vulns)}")

    # With databases
    with_db = df[df["databases"].apply(lambda x: isinstance(x, list) and len(x) > 0)]
    print(f"Django vulns with databases: {len(with_db)}")


def example_3_export_cves():
    """Example 3: Extract CVE IDs."""
    print("\n" + "=" * 60)
    print("Example 3: Extract CVE IDs")
    print("=" * 60)

    cves = []
    for record in read_jsonl_lazy("output/django_vulns.jsonl"):
        if record.get("cve_id"):
            cves.append(record["cve_id"])

    print(f"Found {len(cves)} CVE IDs")
    print(f"Sample: {cves[:10]}")

    # Save to file
    with open("output/django_cves.txt", "w") as f:
        for cve in cves:
            f.write(cve + "\n")
    print(f"Saved to output/django_cves.txt")


def example_4_analyze_frameworks():
    """Example 4: Analyze framework usage."""
    print("\n" + "=" * 60)
    print("Example 4: Framework Analysis")
    print("=" * 60)

    frontend_counter = Counter()
    css_counter = Counter()
    db_counter = Counter()

    for record in read_jsonl_lazy("output/frontend_css.jsonl"):
        for fw in record.get("frontends", []):
            frontend_counter[fw] += 1
        for css in record.get("css_frameworks", []):
            css_counter[css] += 1
        for db in record.get("databases", []):
            db_counter[db] += 1

    print("\nFrontend frameworks in dataset:")
    for fw, count in frontend_counter.most_common():
        print(f"  {fw}: {count}")

    print("\nCSS frameworks in dataset:")
    for css, count in css_counter.most_common():
        print(f"  {css}: {count}")

    print("\nDatabases in dataset:")
    if db_counter:
        for db, count in db_counter.most_common():
            print(f"  {db}: {count}")
    else:
        print("  (none found)")


def example_5_cooccurrence():
    """Example 5: Analyze framework co-occurrence."""
    print("\n" + "=" * 60)
    print("Example 5: Frontend + CSS Co-occurrence")
    print("=" * 60)

    combinations = Counter()

    for record in read_jsonl_lazy("output/frontend_css.jsonl"):
        frontends = record.get("frontends", [])
        css = record.get("css_frameworks", [])

        for fe in frontends:
            for c in css:
                combinations[f"{fe} + {c}"] += 1

    print("\nMost common combinations:")
    for combo, count in combinations.most_common(10):
        print(f"  {combo}: {count}")


def example_6_score_distribution():
    """Example 6: CVSS score distribution."""
    print("\n" + "=" * 60)
    print("Example 6: CVSS Score Distribution")
    print("=" * 60)

    df = pd.read_json("output/with_databases.jsonl", lines=True)

    print("\nScore ranges:")
    ranges = [(0, 3.9), (4.0, 6.9), (7.0, 8.9), (9.0, 10.0)]
    for low, high in ranges:
        count = len(df[(df["score"] >= low) & (df["score"] <= high)])
        pct = (count / len(df)) * 100
        print(f"  {low}-{high}: {count} ({pct:.1f}%)")

    print("\nDatabases by average score:")
    df_with_db = df[df["databases"].apply(lambda x: isinstance(x, list) and len(x) > 0)]
    if len(df_with_db) > 0:
        for db in ["postgresql", "mysql", "mongodb"]:
            matching = df_with_db[df_with_db["databases"].apply(lambda x: db in x)]
            if len(matching) > 0:
                avg = matching["score"].mean()
                print(f"  {db}: {avg:.2f}")


def example_7_batch_processing():
    """Example 7: Process large files efficiently."""
    print("\n" + "=" * 60)
    print("Example 7: Batch Processing Large Files")
    print("=" * 60)

    # Process in batches
    batch_size = 100
    batch_num = 0
    total = 0
    high_score_count = 0

    for record in read_jsonl_lazy("output/python_backends.jsonl"):
        total += 1
        if record.get("score", 0) > 7.0:
            high_score_count += 1

        if total % batch_size == 0:
            batch_num += 1
            print(f"  Processed batch {batch_num} ({total} records)")

    print(f"\nTotal records: {total}")
    print(
        f"High severity (>7.0): {high_score_count} ({(high_score_count/total)*100:.1f}%)"
    )


if __name__ == "__main__":
    # Check if output files exist
    if not Path("output/django_vulns.jsonl").exists():
        print("Error: output/django_vulns.jsonl not found")
        print("Please run the filtering script first:")
        print(
            "  python scripts/filter_frameworks.py -fin dataset/with_frameworks.csv \\"
        )
        print("    -fout output/django_vulns.jsonl --backend django")
        exit(1)

    try:
        example_1_basic_stats()
        example_2_filtering()
        example_3_export_cves()
        example_4_analyze_frameworks()
        example_5_cooccurrence()
        example_6_score_distribution()
        example_7_batch_processing()

        print("\n" + "=" * 60)
        print("All examples completed!")
        print("=" * 60)
    except Exception as e:
        print(f"Error: {e}")
        import traceback

        traceback.print_exc()
