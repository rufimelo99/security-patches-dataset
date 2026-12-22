#!/usr/bin/env python3
"""Download OSV vulnerabilities from multiple ecosystems and filter to attack scope."""

import json
import logging
import os
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ["PyPI", "npm", "Go"]

# Attack scope CWEs
ATTACK_SCOPE_CWES = {
    "22",
    "78",
    "79",
    "89",
    "91",
    "94",
    "200",
    "264",
    "284",
    "287",
    "352",
    "384",
    "434",
    "639",
}


def parse_iso(value):
    """Parse ISO-8601 timestamp."""
    if not value:
        return None
    s = str(value).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def get_cwe_ids(record):
    """Extract CWE IDs from OSV record."""
    if "database_specific" not in record:
        return set()
    db_specific = record["database_specific"]
    if "cwe_ids" not in db_specific:
        return set()
    cwe_list = db_specific["cwe_ids"]
    if not isinstance(cwe_list, list):
        return set()
    cwes = set()
    for cwe in cwe_list:
        # Extract number from "CWE-123" format
        if isinstance(cwe, str):
            if cwe.startswith("CWE-"):
                cwes.add(cwe[4:])
            else:
                cwes.add(cwe)
    return cwes


def matches_attack_scope(record):
    """Check if record matches attack scope CWEs."""
    cwes = get_cwe_ids(record)
    return bool(cwes & ATTACK_SCOPE_CWES)


def is_modified_since(record, since_dt):
    """Check if record was modified since given date."""
    if not since_dt:
        return True
    if "modified" not in record:
        return True
    mod_dt = parse_iso(record["modified"])
    if not mod_dt:
        return True
    return mod_dt >= since_dt


def download_ecosystem(ecosystem, output_dir):
    """Download OSV zip for ecosystem, return extracted directory."""
    url = f"{BASE_URL}/{ecosystem}/all.zip"
    log.info("Downloading %s from %s", ecosystem, url)

    try:
        with requests.get(url, stream=True, timeout=600) as r:
            r.raise_for_status()
            with tempfile.NamedTemporaryFile(delete=False, suffix=".zip") as tmp:
                for chunk in r.iter_content(chunk_size=8 * 1024 * 1024):
                    tmp.write(chunk)
                tmp_path = tmp.name
    except requests.RequestException as e:
        log.error("Failed to download %s: %s", ecosystem, e)
        return None

    ecosystem_dir = os.path.join(output_dir, ecosystem)
    os.makedirs(ecosystem_dir, exist_ok=True)

    try:
        log.info("Extracting %s...", ecosystem)
        with zipfile.ZipFile(tmp_path) as zf:
            zf.extractall(ecosystem_dir)
        log.info("Extracted %s", ecosystem)
        return ecosystem_dir
    finally:
        os.unlink(tmp_path)


def process_ecosystem(ecosystem_dir, output_jsonl, since_dt=None):
    """Process all JSON files in ecosystem directory, filter and export to JSONL."""
    count = 0
    json_files = sorted([f for f in os.listdir(ecosystem_dir) if f.endswith(".json")])
    log.info("Found %d JSON files in %s", len(json_files), ecosystem_dir)

    with open(output_jsonl, "a") as out_f:
        for i, filename in enumerate(json_files):
            if (i + 1) % 100 == 0:
                log.info("  Processed %d/%d files...", i + 1, len(json_files))

            file_path = os.path.join(ecosystem_dir, filename)
            try:
                with open(file_path, "r") as f:
                    record = json.load(f)
            except (json.JSONDecodeError, OSError) as e:
                log.warning("Skipping %s: %s", filename, e)
                continue

            # Filter by modification date
            if not is_modified_since(record, since_dt):
                continue

            # Filter by attack scope CWEs
            if not matches_attack_scope(record):
                continue

            out_f.write(json.dumps(record) + "\n")
            count += 1

    return count


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Download and filter OSV vulnerabilities"
    )
    parser.add_argument(
        "-o", "--output-dir", default="data/osv/fresh_2026_all", help="Output directory"
    )
    parser.add_argument(
        "-f", "--output-jsonl", default="all_vulns_2026.jsonl", help="Output JSONL file"
    )
    parser.add_argument(
        "--since",
        default="2026-01-01T00:00:00Z",
        help="Only include records modified since (ISO datetime)",
    )
    args = parser.parse_args()

    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)

    output_jsonl = os.path.join(output_dir, args.output_jsonl)
    # Clear previous run
    if os.path.exists(output_jsonl):
        os.remove(output_jsonl)

    since_dt = parse_iso(args.since)
    log.info("Filtering for records modified since: %s", since_dt)

    total_kept = 0
    for eco in ECOSYSTEMS:
        log.info("=" * 60)
        log.info("Processing %s", eco)
        log.info("=" * 60)

        eco_dir = download_ecosystem(eco, output_dir)
        if not eco_dir:
            continue

        eco_kept = process_ecosystem(eco_dir, output_jsonl, since_dt)
        log.info("%s: Kept %d vulnerabilities", eco, eco_kept)
        total_kept += eco_kept

    log.info("=" * 60)
    log.info("Total: Kept %d vulnerabilities from all ecosystems", total_kept)
    log.info("Output: %s", output_jsonl)


if __name__ == "__main__":
    main()
