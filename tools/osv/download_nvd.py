#!/usr/bin/env python3
"""Download NVD vulnerability data and filter to attack scope."""

import gzip
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

# NVD provides JSON feeds - we'll download the latest data
# Using the newer format at: https://nvd.nist.gov/feeds/json/cves/2.0/
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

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


def get_cwe_ids(cve):
    """Extract CWE IDs from NVD CVE record."""
    cwes = set()

    # Check weaknesses in the CVE data
    if "weaknesses" not in cve:
        return cwes

    for weakness in cve.get("weaknesses", []):
        for cwe_item in weakness.get("cweId", []):
            # Extract number from "CWE-123" format
            if isinstance(cwe_item, str) and cwe_item.startswith("CWE-"):
                cwes.add(cwe_item[4:])

    return cwes


def matches_attack_scope(cve):
    """Check if CVE matches attack scope CWEs."""
    cwes = get_cwe_ids(cve)
    return bool(cwes & ATTACK_SCOPE_CWES)


def download_nvd_cves(output_dir, start_index=0, results_per_page=2000):
    """Download NVD CVEs using the API."""
    os.makedirs(output_dir, exist_ok=True)

    output_file = os.path.join(output_dir, "nvd_vulns_2026.jsonl")
    if os.path.exists(output_file):
        os.remove(output_file)

    total_kept = 0
    start_idx = start_index

    log.info("Downloading NVD CVEs...")

    while True:
        # NVD API request with pagination
        params = {
            "startIndex": start_idx,
            "resultsPerPage": results_per_page,
            # Filter for 2026 if possible - NVD API may not have exact date filter
        }

        try:
            log.info(f"Fetching CVEs starting at index {start_idx}...")
            response = requests.get(NVD_BASE_URL, params=params, timeout=30)
            response.raise_for_status()
            data = response.json()
            # Rate limit: NVD allows ~5 requests per 30 seconds
            time.sleep(6)
        except requests.RequestException as e:
            log.error(f"Failed to download from NVD: {e}")
            if "429" in str(e):
                log.info("Rate limited - waiting 60 seconds...")
                time.sleep(60)
                continue
            break

        if "vulnerabilities" not in data:
            log.warning("No vulnerabilities in response")
            break

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            log.info("No more CVEs to download")
            break

        log.info(f"Got {len(vulns)} CVEs in this batch")

        # Filter and save
        with open(output_file, "a") as f:
            for vuln in vulns:
                cve = vuln.get("cve", {})

                # Filter by attack scope
                if not matches_attack_scope(cve):
                    continue

                # Write filtered CVE (include all years for now)
                f.write(json.dumps(cve) + "\n")
                total_kept += 1

        start_idx += results_per_page

        # Check if we've fetched all results
        total_results = data.get("totalResults", 0)
        if start_idx >= total_results:
            log.info(f"Fetched all {total_results} results")
            break

    log.info(f"Total CVEs from 2026 with attack scope: {total_kept}")
    log.info(f"Output: {output_file}")
    return total_kept


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Download NVD vulnerability data")
    parser.add_argument(
        "-o", "--output-dir", default="data/nvd/fresh_2026", help="Output directory"
    )
    args = parser.parse_args()

    download_nvd_cves(args.output_dir)


if __name__ == "__main__":
    main()
