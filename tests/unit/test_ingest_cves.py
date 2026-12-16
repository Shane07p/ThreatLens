"""Reading the CISA KEV catalog.

How `ingest_cves` applies it to the CVE nodes is in test_ingest_steps.py.
"""

from __future__ import annotations

import json

from threatlens.ingest.nvd import load_kev_ids


def test_load_kev_ids_reads_cisa_format(tmp_path):
    catalog = {
        "title": "CISA Known Exploited Vulnerabilities Catalog",
        "vulnerabilities": [
            {"cveID": "CVE-2021-44228"},
            {"cveID": "CVE-2024-0001"},
        ],
    }
    kev_path = tmp_path / "kev-catalog.json"
    kev_path.write_text(json.dumps(catalog), encoding="utf-8")

    ids = load_kev_ids(kev_path)
    assert ids == {"CVE-2021-44228", "CVE-2024-0001"}


def test_load_kev_ids_uppercases_ids(tmp_path):
    catalog = {"vulnerabilities": [{"cveID": "cve-2021-44228"}]}
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(json.dumps(catalog), encoding="utf-8")

    assert "CVE-2021-44228" in load_kev_ids(kev_path)


def test_load_kev_ids_returns_empty_set_for_missing_file(tmp_path):
    assert load_kev_ids(tmp_path / "nonexistent.json") == set()


def test_load_kev_ids_skips_entries_without_cve_id(tmp_path):
    catalog = {"vulnerabilities": [{"cveID": ""}, {"cveID": "CVE-2021-44228"}, {}]}
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(json.dumps(catalog), encoding="utf-8")

    ids = load_kev_ids(kev_path)
    assert ids == {"CVE-2021-44228"}


def test_load_kev_ids_handles_empty_catalog(tmp_path):
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")

    assert load_kev_ids(kev_path) == set()


def test_load_kev_ids_reads_a_catalog_without_a_list_as_empty(tmp_path):
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(json.dumps({"title": "KEV"}), encoding="utf-8")

    assert load_kev_ids(kev_path) == set()
