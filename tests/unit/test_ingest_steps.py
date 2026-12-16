"""What the NVD and mappings ingest steps hand to the store, and what they report.

Both steps decide what the graph keeps: which kinds the step replaces, which CVEs carry the
KEV flag, and how much was dropped. The store is replaced by a recorder, so each decision is
checked without Postgres; tests/integration/ covers what Postgres then does with it.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from threatlens.ingest.mappings import ingest_mappings
from threatlens.ingest.nvd import ingest_cves

CONN = object()  # stands for the open transaction; every store call must receive this one

HEADER = "CVE ID,Primary Impact,Secondary Impact,Exploitation Technique,Uncategorized,Phase"


@dataclass
class RecordingStore:
    """Stands in for the store functions the ingest steps call."""

    existing: set[str] = field(default_factory=set)
    removed: tuple[int, int] = (0, 0)  # (nodes, edges) a refresh reports as gone
    written: list[tuple] = field(default_factory=list)
    runs: list[tuple] = field(default_factory=list)

    def get_node(self, conn, node_id):
        assert conn is CONN
        return object() if node_id in self.existing else None

    def replace_snapshot(self, conn, node_kinds, edge_kinds, nodes, edges):
        assert conn is CONN
        self.written.append((node_kinds, edge_kinds, nodes, edges))
        return len(nodes), len(edges), *self.removed

    def record_ingest_run(self, conn, *run):
        assert conn is CONN
        self.runs.append(run)


@pytest.fixture
def store(monkeypatch) -> RecordingStore:
    fake = RecordingStore()
    for name in ("get_node", "replace_snapshot", "record_ingest_run"):
        monkeypatch.setattr(f"threatlens.graph.store.{name}", getattr(fake, name))
    return fake


def nvd_snapshot(tmp_path: Path, *records) -> Path:
    """An NVD snapshot holding these records, with non-ASCII text stored as raw UTF-8."""
    path = tmp_path / "nvd-scoped.json"
    content = {"vulnerabilities": [{"cve": r} for r in records]}
    path.write_text(json.dumps(content, ensure_ascii=False), encoding="utf-8")
    return path


def mappings_file(tmp_path: Path, *rows: str) -> Path:
    path = tmp_path / "mappings.csv"
    path.write_text("\n".join([HEADER, *rows]) + "\n", encoding="utf-8")
    return path


def messages(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records]


# --- CVEs ---------------------------------------------------------------------------------


def test_cves_replace_only_the_cve_nodes_and_the_run_is_recorded(tmp_path, store):
    """Naming any other kind here would delete another step's nodes or edges."""
    path = nvd_snapshot(tmp_path, {"id": "CVE-2024-0001"}, {"id": "CVE-2024-0002"})

    assert ingest_cves(path, "sha", CONN, version="2026-08-31") == (2, 0)

    [(node_kinds, edge_kinds, nodes, edges)] = store.written
    assert (node_kinds, edge_kinds, edges) == (["cve"], [], [])
    assert [n.external_id for n in nodes] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert store.runs == [("nvd", "2026-08-31", "sha", 2, 0)]


def test_kev_flags_exactly_the_cves_in_the_catalog(tmp_path, store):
    ids = ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    path = nvd_snapshot(tmp_path, *({"id": i} for i in ids))

    counts = ingest_cves(path, "sha", CONN, kev_ids={"CVE-2024-0001", "CVE-2024-0003", "CVE-1"})

    assert counts == (3, 2)
    [(_, _, nodes, _)] = store.written
    assert {n.external_id: n.attrs.get("kev") for n in nodes} == {
        "CVE-2024-0001": True,
        "CVE-2024-0002": None,
        "CVE-2024-0003": True,
    }
    assert "kev" not in nodes[1].attrs, "an unlisted CVE gets no flag, not a false one"


@pytest.mark.parametrize("kev_ids", [None, set()], ids=["no-catalog", "empty-catalog"])
def test_without_a_kev_catalog_no_cve_is_flagged(tmp_path, store, kev_ids):
    path = nvd_snapshot(tmp_path, {"id": "CVE-2024-0001"})

    assert ingest_cves(path, "sha", CONN, kev_ids=kev_ids) == (1, 0)
    assert "kev" not in store.written[0][2][0].attrs


def test_unusable_records_are_counted_and_do_not_end_the_run(tmp_path, store, caplog):
    """The usable record sits after both bad ones, so stopping early would lose it."""
    path = nvd_snapshot(tmp_path, {}, {"id": True}, {"id": "CVE-2024-0001"})

    with caplog.at_level(logging.INFO, logger="threatlens.ingest.nvd"):
        assert ingest_cves(path, "sha", CONN) == (1, 0)

    assert [m for m in messages(caplog) if "skipped 2 unusable" in m]


def test_cves_that_left_the_snapshot_are_reported(tmp_path, store, caplog):
    store.removed = (4, 0)

    with caplog.at_level(logging.INFO, logger="threatlens.ingest.nvd"):
        ingest_cves(nvd_snapshot(tmp_path, {"id": "CVE-2024-0001"}), "sha", CONN)

    assert [m for m in messages(caplog) if "removed 4 CVE" in m]


def test_a_clean_run_reports_no_losses(tmp_path, store, caplog):
    with caplog.at_level(logging.INFO, logger="threatlens.ingest.nvd"):
        ingest_cves(nvd_snapshot(tmp_path, {"id": "CVE-2024-0001"}), "sha", CONN)

    assert messages(caplog) == []


def test_the_snapshot_is_read_as_utf_8_on_every_platform(tmp_path, store):
    """The default encoding on Windows is not UTF-8, and it turns "é" into "Ã©"."""
    record = {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "Café – flaw"}]}

    ingest_cves(nvd_snapshot(tmp_path, record), "sha", CONN)

    assert store.written[0][2][0].description == "Café – flaw"


@pytest.mark.parametrize("content", [[], {"totalResults": 0}, {"vulnerabilities": {}}])
def test_a_file_that_is_not_an_nvd_snapshot_is_refused(tmp_path, store, content):
    path = tmp_path / "wrong.json"
    path.write_text(json.dumps(content), encoding="utf-8")

    with pytest.raises(ValueError, match=r"wrong\.json is not an NVD snapshot"):
        ingest_cves(path, "sha", CONN)
    assert (store.written, store.runs) == ([], [])


def test_a_snapshot_with_no_usable_record_never_reaches_the_store(tmp_path, store):
    """Replacing with nothing would delete every CVE in the graph."""
    path = nvd_snapshot(tmp_path, {}, {"id": ""})

    with pytest.raises(ValueError, match=r"no usable CVE records \(2 in the file\)"):
        ingest_cves(path, "sha", CONN)
    assert (store.written, store.runs) == ([], [])


# --- mappings -----------------------------------------------------------------------------


def test_mappings_replace_only_the_enables_edges_and_the_run_is_recorded(tmp_path, store):
    store.existing = {"cve:CVE-2024-0001", "technique:T1059", "technique:T1190"}
    path = mappings_file(tmp_path, "CVE-2024-0001,T1059,T1190,,,")

    assert ingest_mappings(path, "sha", CONN, version="2026-08-31") == (2, 0)

    [(node_kinds, edge_kinds, nodes, edges)] = store.written
    assert (node_kinds, edge_kinds, nodes) == ([], ["ENABLES"], [])
    assert [(e.src, e.dst) for e in edges] == [
        ("cve:CVE-2024-0001", "technique:T1059"),
        ("cve:CVE-2024-0001", "technique:T1190"),
    ]
    assert store.runs == [("mappings-explorer", "2026-08-31", "sha", 0, 2)]


def test_only_edges_with_both_ends_in_the_graph_are_written(tmp_path, store, caplog):
    """The dropped count shows when the ATT&CK and mappings snapshots are out of step, so it
    covers both reasons, and each reason is reported with its own numbers."""
    store.existing = {"cve:CVE-2024-0001", "cve:CVE-2024-0002", "technique:T1059"}
    path = mappings_file(
        tmp_path,
        "CVE-2024-0001,T1059; T9998,T9997,,,",
        "CVE-2024-0002,T9998,,,,",
        "CVE-2024-0003,T1059,,,,",
    )

    with caplog.at_level(logging.INFO, logger="threatlens.ingest.mappings"):
        assert ingest_mappings(path, "sha", CONN) == (1, 4)

    [(_, _, _, edges)] = store.written
    assert [(e.src, e.dst) for e in edges] == [("cve:CVE-2024-0001", "technique:T1059")]

    techniques = [m for m in messages(caplog) if "absent technique" in m]
    assert len(techniques) == 2
    assert "1 edges" in techniques[0] and "technique:T9997" in techniques[0]
    assert "2 edges" in techniques[1] and "technique:T9998" in techniques[1]
    assert [m for m in messages(caplog) if "dropped 1 edges from 1 absent CVE" in m]


def test_edges_and_absent_cves_are_counted_separately(tmp_path, store, caplog):
    """One missing CVE can cost several edges; reporting either number as the other misleads."""
    store.existing = {"cve:CVE-2024-0001", "technique:T1059", "technique:T1190"}
    path = mappings_file(tmp_path, "CVE-2024-0001,T1059,,,,", "CVE-2024-0002,T1059,T1190,,,")

    with caplog.at_level(logging.INFO, logger="threatlens.ingest.mappings"):
        assert ingest_mappings(path, "sha", CONN) == (1, 2)

    assert [m for m in messages(caplog) if "dropped 2 edges from 1 absent CVE" in m]


def test_the_skip_report_does_not_call_a_malformed_token_a_row_without_a_cve(
    tmp_path, store, caplog
):
    """The count covers both kinds of loss. It used to be logged as "CSV rows with no CVE ID",
    which sent the reader looking for rows that are not in the file."""
    store.existing = {"cve:CVE-2024-0001", "technique:T1059"}
    path = mappings_file(tmp_path, "CVE-2024-0001,T1059; T99; Phishing,,,,", ",T1190,,,,")

    with caplog.at_level(logging.INFO, logger="threatlens.ingest.mappings"):
        ingest_mappings(path, "sha", CONN)

    [report] = [m for m in messages(caplog) if m.startswith("skipped")]
    assert "skipped 3 " in report
    assert "no CVE ID" in report and "malformed technique" in report


def test_mappings_that_left_the_file_are_reported(tmp_path, store, caplog):
    store.existing = {"cve:CVE-2024-0001", "technique:T1059"}
    store.removed = (0, 5)

    with caplog.at_level(logging.INFO, logger="threatlens.ingest.mappings"):
        ingest_mappings(mappings_file(tmp_path, "CVE-2024-0001,T1059,,,,"), "sha", CONN)

    assert [m for m in messages(caplog) if "removed 5 ENABLES" in m]


def test_a_mappings_file_with_no_rows_never_reaches_the_store(tmp_path, store):
    with pytest.raises(ValueError, match=r"mappings\.csv has no mappings"):
        ingest_mappings(mappings_file(tmp_path), "sha", CONN)
    assert (store.written, store.runs) == ([], [])
