#!/usr/bin/env python3
"""Download CVE data from NVD API 2.0.

Supports incremental updates via --last-modified-start, and publish-date
range queries via --pub-start-date/--pub-end-date (chunked into <=120 day
windows, which is the max range the NVD API accepts for date filters).

--min-score keeps only CVEs whose best CVSS base score is at or above the
given value, filtered after download. NVD's own cvssV3Severity/cvssV4Severity
query params are not used: they only match NVD ("Primary") scores, and most
recent CVEs carry only a CNA ("Secondary") score, so they drop most hits.
CVEs with no score at all are dropped.
Rate limit: 5 requests/30s (public) or 50/30s (with API key).
We use 6s delay between requests for safety without API key.
"""
import argparse
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone

import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000
REQUEST_DELAY = 6  # seconds between requests
MAX_DATE_RANGE_DAYS = 120  # NVD API 2.0 hard limit for date-range filters
# Version order matches tools/nvd/process.py (v3.1 > v3.0), with v4.0 as a
# fallback for recent CVEs that only carry a CNA v4 score.
SCORE_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")


def fetch_cves(
    start_index=0,
    last_mod_start=None,
    last_mod_end=None,
    pub_start=None,
    pub_end=None,
    api_key=None,
):
    """Fetch a page of CVEs from NVD API 2.0."""
    params = {
        "startIndex": start_index,
        "resultsPerPage": RESULTS_PER_PAGE,
    }
    if last_mod_start and last_mod_end:
        params["lastModStartDate"] = last_mod_start
        params["lastModEndDate"] = last_mod_end
    if pub_start and pub_end:
        params["pubStartDate"] = pub_start
        params["pubEndDate"] = pub_end

    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    response = requests.get(NVD_API_URL, params=params, headers=headers, timeout=120)
    response.raise_for_status()
    return response.json()


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _date_windows(start_dt, end_dt, max_days=MAX_DATE_RANGE_DAYS):
    """Split [start_dt, end_dt] into <=max_days windows."""
    windows = []
    window_start = start_dt
    while window_start < end_dt:
        window_end = min(window_start + timedelta(days=max_days), end_dt)
        windows.append((window_start, window_end))
        window_start = window_end
    return windows


def download_window(
    last_mod_start=None,
    last_mod_end=None,
    pub_start=None,
    pub_end=None,
    api_key=None,
):
    """Paginate through a single NVD API 2.0 date window, returning all vulnerabilities."""
    start_index = 0
    total_results = None
    vulnerabilities = []

    while total_results is None or start_index < total_results:
        log.info("  Fetching starting at index %d...", start_index)

        try:
            data = fetch_cves(
                start_index=start_index,
                last_mod_start=last_mod_start,
                last_mod_end=last_mod_end,
                pub_start=pub_start,
                pub_end=pub_end,
                api_key=api_key,
            )
        except requests.RequestException as e:
            log.error(
                "Request failed at index %d: %s. Retrying in 30s...", start_index, e
            )
            time.sleep(30)
            continue

        if total_results is None:
            total_results = data.get("totalResults", 0)
            log.info("  Total CVEs in window: %d", total_results)

        vulnerabilities.extend(data.get("vulnerabilities", []))
        start_index += RESULTS_PER_PAGE

        log.info("  Fetched %d/%d CVEs in window", len(vulnerabilities), total_results)

        time.sleep(REQUEST_DELAY)

    return vulnerabilities


def best_score(item):
    """Return the CVSS base score used for --min-score, or None if unscored.

    Takes the first version present in SCORE_METRIC_KEYS. Within a version,
    NVD's own ("Primary") score wins over the CNA's ("Secondary") one.
    """
    metrics = item.get("cve", {}).get("metrics", {})
    for key in SCORE_METRIC_KEYS:
        entries = metrics.get(key, [])
        if entries:
            primary = [m for m in entries if m.get("type") == "Primary"]
            return (primary or entries)[0].get("cvssData", {}).get("baseScore")
    return None


def filter_by_score(vulnerabilities, min_score):
    """Keep CVEs whose best_score is >= min_score (no-op if min_score is None)."""
    if min_score is None:
        return vulnerabilities
    kept = [v for v in vulnerabilities if (best_score(v) or 0) >= min_score]
    log.info(
        "Score filter >= %s: kept %d of %d CVEs", min_score, len(kept), len(vulnerabilities)
    )
    return kept


def download_all_cves(
    output_dir,
    last_mod_start=None,
    api_key=None,
    output_file="nvd_cves.json",
    pub_start_date=None,
    pub_end_date=None,
    min_score=None,
):
    """Download all CVEs, paginating through the NVD API 2.0.

    If pub_start_date is given, queries by publish-date range instead of
    last-modified-date range, chunked into <=120 day windows and concatenated.
    """
    os.makedirs(output_dir, exist_ok=True)

    all_vulnerabilities = []

    if pub_start_date:
        start_dt = datetime.fromisoformat(pub_start_date.replace("Z", "+00:00"))
        if pub_end_date:
            end_dt = datetime.fromisoformat(pub_end_date.replace("Z", "+00:00"))
        else:
            end_dt = datetime.now(timezone.utc)

        windows = _date_windows(
            start_dt.replace(tzinfo=None), end_dt.replace(tzinfo=None)
        )
        log.info(
            "Querying publish-date range %s to %s in %d window(s)",
            start_dt,
            end_dt,
            len(windows),
        )

        for i, (w_start, w_end) in enumerate(windows, 1):
            log.info("Window %d/%d: %s to %s", i, len(windows), w_start, w_end)
            vulns = download_window(
                pub_start=_fmt(w_start),
                pub_end=_fmt(w_end),
                api_key=api_key,
            )
            all_vulnerabilities.extend(vulns)

            checkpoint_path = os.path.join(output_dir, "checkpoint.json")
            with open(checkpoint_path, "w") as f:
                json.dump(all_vulnerabilities, f)
            log.info("Checkpoint saved: %d CVEs so far", len(all_vulnerabilities))
    else:
        last_mod_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
        all_vulnerabilities = download_window(
            last_mod_start=last_mod_start,
            last_mod_end=last_mod_end,
            api_key=api_key,
        )

    all_vulnerabilities = filter_by_score(all_vulnerabilities, min_score)

    # Save final output
    output_path = os.path.join(output_dir, output_file)
    with open(output_path, "w") as f:
        json.dump(all_vulnerabilities, f)
    log.info("Saved %d CVEs to %s", len(all_vulnerabilities), output_path)

    return all_vulnerabilities


def main():
    parser = argparse.ArgumentParser(description="Download CVEs from NVD API 2.0")
    parser.add_argument(
        "-o",
        "--output-dir",
        default="../../data/nvd/raw",
        help="Output directory (default: ../../data/nvd/raw)",
    )
    parser.add_argument(
        "--last-modified-start",
        default=None,
        help="ISO datetime for incremental updates (e.g. 2024-01-01T00:00:00.000)",
    )
    parser.add_argument(
        "--pub-start-date",
        default=None,
        help="ISO datetime lower bound on CVE publish date (e.g. 2026-01-01T00:00:00.000)",
    )
    parser.add_argument(
        "--pub-end-date",
        default=None,
        help="ISO datetime upper bound on CVE publish date (default: now)",
    )
    parser.add_argument(
        "--api-key", default=None, help="NVD API key for higher rate limits"
    )
    parser.add_argument(
        "--output-file",
        default="nvd_cves.json",
        help="Output filename inside --output-dir (default: nvd_cves.json)",
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=None,
        help="Keep only CVEs with CVSS base score >= this (e.g. 10.0 or 9.8); "
        "uses NVD's score if present, else the CNA's. Unscored CVEs are dropped.",
    )
    args = parser.parse_args()

    download_all_cves(
        args.output_dir,
        args.last_modified_start,
        args.api_key,
        args.output_file,
        args.pub_start_date,
        args.pub_end_date,
        args.min_score,
    )


if __name__ == "__main__":
    main()
