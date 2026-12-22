#!/usr/bin/env python3
"""Download NVD JSON feeds and filter to attack scope."""

import json
import logging
import os
from pathlib import Path

import requests

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

# NVD JSON feeds (CVE 2.0 format)
# Available: 1999, 2000-2002, 2003-2010, 2011-2015, 2016-2017, 2018-2019, 2020-2021, 2022-2023, etc.
NVD_BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"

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


def get_cwe_ids(cve):
    """Extract CWE IDs from NVD CVE record."""
    cwes = set()

    # Check weaknesses in the CVE data
    if "weaknesses" not in cve:
        return cwes

    for weakness in cve.get("weaknesses", []):
        # NVD stores CWEs in description array
        for desc in weakness.get("description", []):
            value = desc.get("value", "")
            if value.startswith("CWE-"):
                cwes.add(value[4:])

    return cwes


def matches_attack_scope(cve):
    """Check if CVE matches attack scope CWEs."""
    cwes = get_cwe_ids(cve)
    return bool(cwes & ATTACK_SCOPE_CWES)


def download_nvd_feed(year_range, output_dir):
    """Download a single NVD feed and filter."""
    # Feed filenames: nvdCVE-1.1-2024.json.gz (old format)
    # New format: nvdCVE-2.0-2024.json.gz

    filename = f"nvdCVE-2.0-{year_range}.json.gz"
    url = f"{NVD_BASE_URL}/{filename}"

    output_file = os.path.join(output_dir, "nvd_vulns_all.jsonl")

    log.info(f"Downloading {filename} from {url}...")

    try:
        # Download with streaming
        response = requests.get(url, stream=True, timeout=60)
        response.raise_for_status()

        # Decompress and parse JSON
        import gzip
        import io

        content = b""
        for chunk in response.iter_content(chunk_size=8192):
            if chunk:
                content += chunk

        # Decompress
        log.info(f"Decompressing {filename}...")
        data_str = gzip.decompress(content).decode("utf-8")
        data = json.loads(data_str)

    except requests.RequestException as e:
        log.error(f"Failed to download {filename}: {e}")
        return 0

    # Filter and write
    kept = 0
    with open(output_file, "a") as f:
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})

            if not matches_attack_scope(cve):
                continue

            f.write(json.dumps(cve) + "\n")
            kept += 1

    log.info(f"{filename}: Found {kept} CVEs matching attack scope")
    return kept


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Download NVD JSON feeds and filter")
    parser.add_argument(
        "-o", "--output-dir", default="data/nvd/feeds_2026", help="Output directory"
    )
    parser.add_argument(
        "--years",
        default="2024,2025,2026",
        help="Year ranges to download (comma-separated)",
    )
    args = parser.parse_args()

    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)

    output_file = os.path.join(output_dir, "nvd_vulns_all.jsonl")
    if os.path.exists(output_file):
        os.remove(output_file)

    total = 0
    for year in args.years.split(","):
        year = year.strip()
        kept = download_nvd_feed(year, output_dir)
        total += kept

    log.info(f"Total CVEs matching attack scope: {total}")
    log.info(f"Output: {output_file}")


if __name__ == "__main__":
    main()
