#!/usr/bin/env python3
"""Generate framework statistics and portion breakdown.

Analyzes the framework detection results to produce:
- Framework portions (% of vulnerabilities per framework)
- Framework co-occurrence (e.g., React + Tailwind)
- Language + Framework breakdown

Usage:
    python scripts/framework_stats.py -fin dataset/with_frameworks.csv -fout stats/framework_report.csv
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

import pandas as pd


def parse_frameworks(fw_str):
    """Parse framework string (pipe-separated)."""
    if not fw_str or pd.isna(fw_str):
        return []
    return [f.strip() for f in str(fw_str).split("|") if f.strip()]


def generate_stats(input_csv, output_dir=None):
    """Generate framework statistics."""
    print(f"Loading {input_csv}...")
    df = pd.read_csv(input_csv, low_memory=False)

    total_vulns = len(df)
    print(f"Total vulnerabilities: {total_vulns}\n")

    # Initialize stats
    stats = {
        "backends": {},
        "frontends": {},
        "css": {},
        "databases": {},
    }

    # Count frameworks
    all_backends = []
    all_frontends = []
    all_css = []
    all_databases = []

    for idx, row in df.iterrows():
        all_backends.extend(parse_frameworks(row.get("backends")))
        all_frontends.extend(parse_frameworks(row.get("frontends")))
        all_css.extend(parse_frameworks(row.get("css_frameworks")))
        all_databases.extend(parse_frameworks(row.get("databases")))

    # Calculate portions
    for fw, count in Counter(all_backends).items():
        stats["backends"][fw] = {"count": count, "portion": (count / total_vulns) * 100}

    for fw, count in Counter(all_frontends).items():
        stats["frontends"][fw] = {
            "count": count,
            "portion": (count / total_vulns) * 100,
        }

    for fw, count in Counter(all_css).items():
        stats["css"][fw] = {"count": count, "portion": (count / total_vulns) * 100}

    for fw, count in Counter(all_databases).items():
        stats["databases"][fw] = {
            "count": count,
            "portion": (count / total_vulns) * 100,
        }

    # Print results
    print("=" * 60)
    print("FRAMEWORK PORTIONS (% of vulnerabilities)")
    print("=" * 60)

    print("\n--- BACKEND FRAMEWORKS ---")
    backends_df = pd.DataFrame(stats["backends"]).T.sort_values(
        "portion", ascending=False
    )
    for fw, row in backends_df.iterrows():
        print(
            f"  {fw:15} {int(row['count']):6} vulnerabilities ({row['portion']:5.2f}%)"
        )

    print("\n--- FRONTEND FRAMEWORKS ---")
    if stats["frontends"]:
        frontends_df = pd.DataFrame(stats["frontends"]).T.sort_values(
            "portion", ascending=False
        )
        for fw, row in frontends_df.iterrows():
            print(
                f"  {fw:15} {int(row['count']):6} vulnerabilities ({row['portion']:5.2f}%)"
            )
    else:
        print("  (none detected)")

    print("\n--- CSS FRAMEWORKS ---")
    if stats["css"]:
        css_df = pd.DataFrame(stats["css"]).T.sort_values("portion", ascending=False)
        for fw, row in css_df.iterrows():
            print(
                f"  {fw:15} {int(row['count']):6} vulnerabilities ({row['portion']:5.2f}%)"
            )
    else:
        print("  (none detected)")

    print("\n--- DATABASES ---")
    if stats["databases"]:
        db_df = pd.DataFrame(stats["databases"]).T.sort_values(
            "portion", ascending=False
        )
        for fw, row in db_df.iterrows():
            print(
                f"  {fw:15} {int(row['count']):6} vulnerabilities ({row['portion']:5.2f}%)"
            )
    else:
        print("  (none detected)")

    # Co-occurrence analysis (Frontend + CSS)
    print("\n" + "=" * 60)
    print("FRONTEND + CSS FRAMEWORK CO-OCCURRENCE")
    print("=" * 60)

    cooccur = {}
    for idx, row in df.iterrows():
        frontends = parse_frameworks(row.get("frontends"))
        css = parse_frameworks(row.get("css_frameworks"))

        if frontends and css:
            for fe in frontends:
                for c in css:
                    key = f"{fe} + {c}"
                    cooccur[key] = cooccur.get(key, 0) + 1

    if cooccur:
        cooccur_df = pd.DataFrame(
            list(cooccur.items()), columns=["combination", "count"]
        ).sort_values("count", ascending=False)

        for _, row in cooccur_df.iterrows():
            print(f"  {row['combination']:30} {int(row['count']):6}")
    else:
        print("  (no co-occurrence found)")

    # Backend + Database co-occurrence
    print("\n" + "=" * 60)
    print("BACKEND + DATABASE CO-OCCURRENCE")
    print("=" * 60)

    backend_db_cooccur = {}
    for idx, row in df.iterrows():
        backends = parse_frameworks(row.get("backends"))
        databases = parse_frameworks(row.get("databases"))

        if backends and databases:
            for be in backends:
                for db in databases:
                    key = f"{be} + {db}"
                    backend_db_cooccur[key] = backend_db_cooccur.get(key, 0) + 1

    if backend_db_cooccur:
        backend_db_df = pd.DataFrame(
            list(backend_db_cooccur.items()), columns=["combination", "count"]
        ).sort_values("count", ascending=False)

        for _, row in backend_db_df.iterrows():
            print(f"  {row['combination']:30} {int(row['count']):6}")
    else:
        print("  (no co-occurrence found)")

    # Save detailed results to CSV
    if output_dir:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        # Save framework portions
        portions_data = []
        for fw, stats_dict in stats["backends"].items():
            portions_data.append(
                {
                    "framework": fw,
                    "category": "backend",
                    "count": stats_dict["count"],
                    "portion_percent": stats_dict["portion"],
                }
            )

        for fw, stats_dict in stats["frontends"].items():
            portions_data.append(
                {
                    "framework": fw,
                    "category": "frontend",
                    "count": stats_dict["count"],
                    "portion_percent": stats_dict["portion"],
                }
            )

        for fw, stats_dict in stats["css"].items():
            portions_data.append(
                {
                    "framework": fw,
                    "category": "css",
                    "count": stats_dict["count"],
                    "portion_percent": stats_dict["portion"],
                }
            )

        for fw, stats_dict in stats["databases"].items():
            portions_data.append(
                {
                    "framework": fw,
                    "category": "database",
                    "count": stats_dict["count"],
                    "portion_percent": stats_dict["portion"],
                }
            )

        portions_df = pd.DataFrame(portions_data).sort_values(
            "portion_percent", ascending=False
        )
        portions_file = output_dir / "framework_portions.csv"
        portions_df.to_csv(portions_file, index=False)
        print(f"\n✓ Saved portions to {portions_file}")

        # Save co-occurrence
        if cooccur:
            cooccur_df.to_csv(output_dir / "frontend_css_cooccurrence.csv", index=False)
            print(
                f"✓ Saved frontend+CSS co-occurrence to {output_dir / 'frontend_css_cooccurrence.csv'}"
            )

        if backend_db_cooccur:
            backend_db_df.to_csv(
                output_dir / "backend_database_cooccurrence.csv", index=False
            )
            print(
                f"✓ Saved backend+database co-occurrence to {output_dir / 'backend_database_cooccurrence.csv'}"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate framework statistics.")
    parser.add_argument(
        "-fin",
        type=str,
        required=True,
        metavar="INPUT_FILE",
        help="Input CSV file with framework columns",
    )
    parser.add_argument(
        "-fout",
        type=str,
        default=None,
        metavar="OUTPUT_DIR",
        help="Output directory for stats CSVs (optional)",
    )

    args = parser.parse_args()

    if not Path(args.fin).exists():
        print(f"Error: Input file not found: {args.fin}")
        sys.exit(1)

    generate_stats(args.fin, args.fout)
