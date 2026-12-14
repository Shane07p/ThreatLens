"""What an ingest run records about the snapshot it parsed.

`ingest_runs` is the provenance of every number measured on the graph. A sha256 that was
read from the manifest instead of hashed from the file, an empty one, or a version nobody
read from the snapshot all look like real provenance and describe nothing.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from threatlens.graph.store import record_ingest_run
from threatlens.ingest import mappings, nvd
from threatlens.ingest.fetch import verified_snapshot

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _snapshot(tmp_path: Path, content: bytes = b"snapshot bytes") -> Path:
    path = tmp_path / "raw" / "snap.csv"
    path.parent.mkdir(parents=True)
    path.write_bytes(content)
    return path


def _manifest(tmp_path: Path, entries: dict) -> Path:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(entries), encoding="utf-8")
    return manifest


# --- verified_snapshot ------------------------------------------------------------------------


def test_verified_snapshot_returns_the_files_hash_and_snapshot_date(tmp_path):
    path = _snapshot(tmp_path)
    sha = hashlib.sha256(b"snapshot bytes").hexdigest()
    manifest = _manifest(
        tmp_path, {path.name: {"sha256": sha, "fetched_at": "2026-08-31T07:50:26.195162+00:00"}}
    )

    assert verified_snapshot(path, manifest) == (sha, "2026-08-31")


def test_verified_snapshot_rejects_a_file_changed_after_it_was_pinned(tmp_path):
    """The bug: the manifest's hash was recorded for whatever bytes were on disk."""
    path = _snapshot(tmp_path, b"edited bytes")
    manifest = _manifest(
        tmp_path,
        {
            path.name: {
                "sha256": hashlib.sha256(b"snapshot bytes").hexdigest(),
                "fetched_at": "2026-08-31T07:50:26+00:00",
            }
        },
    )

    with pytest.raises(ValueError, match="does not match"):
        verified_snapshot(path, manifest)


@pytest.mark.parametrize(
    "entries",
    [{}, {"snap.csv": {"fetched_at": "2026-08-31T07:50:26+00:00"}}, {"snap.csv": {"sha256": ""}}],
    ids=["no-entry", "no-sha256", "empty-sha256"],
)
def test_verified_snapshot_rejects_a_snapshot_the_manifest_does_not_pin(tmp_path, entries):
    """An unpinned snapshot used to be recorded with an empty sha256."""
    path = _snapshot(tmp_path)

    with pytest.raises(ValueError, match="not pinned"):
        verified_snapshot(path, _manifest(tmp_path, entries))


def test_verified_snapshot_rejects_a_missing_manifest(tmp_path):
    with pytest.raises(ValueError, match="not pinned"):
        verified_snapshot(_snapshot(tmp_path), tmp_path / "manifest.json")


def test_verified_snapshot_rejects_a_corrupt_manifest(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{corrupted json", encoding="utf-8")

    with pytest.raises(ValueError, match="manifest"):
        verified_snapshot(_snapshot(tmp_path), manifest)


def test_verified_snapshot_date_is_none_when_the_manifest_has_none(tmp_path):
    path = _snapshot(tmp_path)
    sha = hashlib.sha256(b"snapshot bytes").hexdigest()

    assert verified_snapshot(path, _manifest(tmp_path, {path.name: {"sha256": sha}})) == (
        sha,
        None,
    )


# --- what the ingest functions record ---------------------------------------------------------


def test_record_ingest_run_refuses_an_empty_sha256():
    """Fails before touching the connection, so no database is needed."""
    with pytest.raises(ValueError, match="sha256"):
        record_ingest_run(None, "nvd", None, "", 1, 0)  # type: ignore[arg-type]


@pytest.fixture
def recorded_runs(monkeypatch) -> list[tuple]:
    """Capture record_ingest_run calls and stub the writes around them."""
    runs: list[tuple] = []
    monkeypatch.setattr("threatlens.graph.store.record_ingest_run", lambda *a: runs.append(a))
    monkeypatch.setattr("threatlens.graph.store.upsert_nodes", lambda conn, nodes: len(nodes))
    monkeypatch.setattr("threatlens.graph.store.upsert_edges", lambda conn, edges: len(edges))
    monkeypatch.setattr("threatlens.graph.store.get_node", lambda conn, node_id: object())
    return runs


@pytest.mark.parametrize("version", ["2026-08-31", None])
def test_ingest_cves_records_the_given_version_not_an_invented_one(recorded_runs, version):
    """The NVD snapshot's own "version" is the API format, not a snapshot version, and
    the run used to fall back to "2.0" when even that was missing."""
    nvd.ingest_cves(FIXTURES / "nvd-sample.json", "sha", conn=None, version=version)

    [(_, source, recorded_version, sha, *_)] = recorded_runs
    assert (source, recorded_version, sha) == ("nvd", version, "sha")


@pytest.mark.parametrize("version", ["2026-08-31", None])
def test_ingest_mappings_records_the_given_version_not_an_invented_one(recorded_runs, version):
    """The mappings CSV carries no version; the run used to record "1.0"."""
    mappings.ingest_mappings(FIXTURES / "mini-mappings.csv", "sha", conn=None, version=version)

    [(_, _, recorded_version, sha, *_)] = recorded_runs
    assert (recorded_version, sha) == (version, "sha")
