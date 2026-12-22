"""Tests for the --min-score filter in tools/nvd/download.py.

Run with: python -m pytest tests/test_nvd_download.py
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Load by path under a unique name: scripts/download.py would clash on "download".
_spec = importlib.util.spec_from_file_location(
    "nvd_download", ROOT / "tools" / "nvd" / "download.py"
)
nvd_download = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nvd_download)


def _metric(score, type_="Primary"):
    return {"type": type_, "cvssData": {"baseScore": score}}


def _cve(cve_id, **metrics):
    return {"cve": {"id": cve_id, "metrics": metrics}}


def test_best_score_prefers_v31_over_v40():
    item = _cve("CVE-1", cvssMetricV31=[_metric(9.8)], cvssMetricV40=[_metric(10.0)])
    assert nvd_download.best_score(item) == 9.8


def test_best_score_prefers_nvd_primary_over_cna_secondary():
    item = _cve(
        "CVE-1", cvssMetricV31=[_metric(10.0, "Secondary"), _metric(9.1, "Primary")]
    )
    assert nvd_download.best_score(item) == 9.1


def test_best_score_falls_back_to_v40_when_no_v3():
    item = _cve("CVE-1", cvssMetricV40=[_metric(10.0, "Secondary")])
    assert nvd_download.best_score(item) == 10.0


def test_best_score_none_when_unscored():
    assert nvd_download.best_score(_cve("CVE-1")) is None


def test_filter_by_score_keeps_only_at_or_above_threshold_and_drops_unscored():
    items = [
        _cve("CVE-10", cvssMetricV31=[_metric(10.0)]),
        _cve("CVE-98", cvssMetricV31=[_metric(9.8)]),
        _cve("CVE-none"),
    ]
    kept = nvd_download.filter_by_score(items, 9.8)
    assert [i["cve"]["id"] for i in kept] == ["CVE-10", "CVE-98"]


def test_filter_by_score_without_threshold_keeps_everything():
    items = [_cve("CVE-none")]
    assert nvd_download.filter_by_score(items, None) == items


def test_download_all_cves_applies_min_score_after_download(monkeypatch, tmp_path):
    items = [
        _cve("CVE-nvd", cvssMetricV31=[_metric(10.0)]),
        _cve("CVE-cna-only", cvssMetricV31=[_metric(10.0, "Secondary")]),
        _cve("CVE-low", cvssMetricV31=[_metric(7.5)]),
    ]
    sent = []

    def fake_window(**kwargs):
        sent.append(kwargs)
        return items

    monkeypatch.setattr(nvd_download, "download_window", fake_window)
    result = nvd_download.download_all_cves(
        str(tmp_path), pub_start_date="2026-12-01T00:00:00.000",
        pub_end_date="2026-12-21T00:00:00.000", min_score=10.0,
    )

    assert [i["cve"]["id"] for i in result] == ["CVE-nvd", "CVE-cna-only"]
    # No severity params reach NVD: they would only match NVD-scored CVEs.
    assert set(sent[0]) == {"pub_start", "pub_end", "api_key"}
