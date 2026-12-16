"""Ingesting a newer snapshot leaves the graph matching that snapshot, nothing more.

Upserts make re-running the *same* snapshot harmless, but on their own they never remove
anything. A technique MITRE revokes, a relationship it withdraws, a CVE that leaves the
NVD scope, a mapping row deleted upstream: each would survive every refresh, with its
edges, and keep turning up in answers as if it were current.

Each ingest step owns part of the graph. ATT&CK owns its five node kinds and the edges
it publishes, NVD owns `cve` nodes, the mappings own `ENABLES`. A refresh replaces what
its step owns and must leave every other step's rows alone, including the embeddings
attached to nodes that are still there.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import text

from threatlens.graph import store
from threatlens.graph.store import get_engine, get_node, init_schema, upsert_edges, upsert_nodes
from threatlens.ingest.attack import ingest_attack
from threatlens.ingest.chains import derive_chains
from threatlens.ingest.mappings import ingest_mappings
from threatlens.ingest.nvd import ingest_cves
from threatlens.models import Edge, Node

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(not os.getenv("THREATLENS_TEST_DSN"), reason="no THREATLENS_TEST_DSN"),
]

FIXTURES = Path(__file__).parent.parent / "fixtures"
BUNDLE = FIXTURES / "mini-attack-bundle.json"
NVD_SAMPLE = FIXTURES / "nvd-sample.json"


@pytest.fixture(scope="module")
def engine():
    eng = get_engine(os.environ["THREATLENS_TEST_DSN"])
    init_schema(eng)
    return eng


def reset(conn) -> None:
    conn.execute(text("TRUNCATE nodes CASCADE"))
    conn.execute(text("TRUNCATE ingest_runs"))


@pytest.fixture
def conn(engine):
    with engine.begin() as c:
        reset(c)
        yield c


def objects() -> list[dict]:
    return copy.deepcopy(json.loads(BUNDLE.read_text(encoding="utf-8"))["objects"])


def write_bundle(tmp_path: Path, objs: list[dict], name: str = "bundle.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps({"type": "bundle", "objects": objs}), encoding="utf-8")
    return path


def revoke(objs: list[dict], stix_id: str) -> list[dict]:
    for o in objs:
        if o["id"] == stix_id:
            o["revoked"] = True
    return objs


def without(objs: list[dict], stix_id: str) -> list[dict]:
    return [o for o in objs if o["id"] != stix_id]


def edges_touching(conn, node_id: str) -> list[tuple[str, str, str]]:
    rows = conn.execute(
        text("SELECT src, dst, kind FROM edges WHERE src = :n OR dst = :n ORDER BY 1, 2, 3"),
        {"n": node_id},
    )
    return [tuple(r) for r in rows]


def has_edge(conn, src: str, dst: str, kind: str) -> bool:
    return bool(
        conn.execute(
            text("SELECT 1 FROM edges WHERE src = :s AND dst = :d AND kind = :k"),
            {"s": src, "d": dst, "k": kind},
        ).first()
    )


def cve(cve_id: str) -> Node:
    return Node(id=f"cve:{cve_id}", kind="cve", external_id=cve_id, name=cve_id, source_url="u")


def enables(cve_id: str, technique: str) -> Edge:
    return Edge(src=f"cve:{cve_id}", dst=f"technique:{technique}", kind="ENABLES", source="test")


# --- ATT&CK ---------------------------------------------------------------------------


def test_a_technique_revoked_upstream_disappears_with_its_edges(conn, tmp_path):
    """The scenario from the issue: ingest a technique, revoke it in the next release,
    ingest again. Its tactic link, its mitigation and the actor using it must all go."""
    ingest_attack(BUNDLE, "v1", conn)
    assert len(edges_touching(conn, "technique:T1190")) == 3

    ingest_attack(write_bundle(tmp_path, revoke(objects(), "attack-pattern--t1190")), "v2", conn)

    assert get_node(conn, "technique:T1190") is None
    assert edges_touching(conn, "technique:T1190") == []


def test_a_relationship_withdrawn_upstream_disappears_and_both_ends_stay(conn, tmp_path):
    ingest_attack(BUNDLE, "v1", conn)
    assert has_edge(conn, "actor:G0016", "technique:T1190", "USES")

    ingest_attack(write_bundle(tmp_path, without(objects(), "relationship--r2")), "v2", conn)

    assert not has_edge(conn, "actor:G0016", "technique:T1190", "USES")
    assert get_node(conn, "actor:G0016") is not None
    assert get_node(conn, "technique:T1190") is not None


def test_refreshing_the_same_snapshot_changes_nothing(conn):
    ingest_attack(BUNDLE, "v1", conn)
    before = conn.execute(text("SELECT src, dst, kind FROM edges ORDER BY 1, 2, 3")).all()
    ingest_attack(BUNDLE, "v1", conn)
    after = conn.execute(text("SELECT src, dst, kind FROM edges ORDER BY 1, 2, 3")).all()
    assert before == after


def test_an_attack_refresh_leaves_other_steps_rows_alone(conn):
    """ENABLES belongs to the mappings and the chunks to the embedding step. Refreshing
    ATT&CK must not wipe either for a technique that is still in the release."""
    ingest_attack(BUNDLE, "v1", conn)
    upsert_nodes(conn, [cve("CVE-2021-44228")])
    upsert_edges(conn, [enables("CVE-2021-44228", "T1059")])
    store.upsert_node_chunks(
        conn,
        [{"node_id": "technique:T1059", "chunk_ix": 0, "text": "t", "embedding": [0.1] * 384}],
    )

    ingest_attack(BUNDLE, "v2", conn)

    assert has_edge(conn, "cve:CVE-2021-44228", "technique:T1059", "ENABLES")
    assert store.count_node_chunks(conn) == 1


def test_an_enables_edge_to_a_revoked_technique_goes_with_it(conn, tmp_path):
    ingest_attack(BUNDLE, "v1", conn)
    upsert_nodes(conn, [cve("CVE-2021-44228")])
    upsert_edges(conn, [enables("CVE-2021-44228", "T1190")])

    ingest_attack(write_bundle(tmp_path, revoke(objects(), "attack-pattern--t1190")), "v2", conn)

    assert not has_edge(conn, "cve:CVE-2021-44228", "technique:T1190", "ENABLES")
    assert get_node(conn, "cve:CVE-2021-44228") is not None


def test_a_refresh_that_fails_part_way_leaves_the_previous_graph(engine, tmp_path, monkeypatch):
    """Deleting the old rows and writing the new ones happen in one transaction. If the
    write fails, readers must still see the old release, not a half-emptied graph."""
    with engine.begin() as c:
        reset(c)
        ingest_attack(BUNDLE, "v1", c)

    def fail(*_args, **_kwargs):
        raise RuntimeError("write failed")

    monkeypatch.setattr(store, "upsert_edges", fail)
    revoked = write_bundle(tmp_path, revoke(objects(), "attack-pattern--t1190"))
    with pytest.raises(RuntimeError, match="write failed"), engine.begin() as c:
        ingest_attack(revoked, "v2", c)

    with engine.connect() as c:
        assert get_node(c, "technique:T1190") is not None
        assert len(edges_touching(c, "technique:T1190")) == 3


# --- derived chains ------------------------------------------------------------------


def chain_bundle(*, actor_uses_execution: bool) -> list[dict]:
    """The mini bundle with a kill-chain matrix, so chains can be derived. G0016 already
    uses T1190 (initial access); optionally it also uses T1059.001 (execution)."""
    objs = objects()
    objs.append(
        {
            "type": "x-mitre-matrix",
            "id": "x-mitre-matrix--test",
            "name": "Enterprise",
            "tactic_refs": ["x-mitre-tactic--ta0001", "x-mitre-tactic--ta0002"],
            "external_references": [{"source_name": "mitre-attack", "external_id": "enterprise"}],
        }
    )
    if actor_uses_execution:
        objs.append(
            {
                "type": "relationship",
                "id": "relationship--r7",
                "relationship_type": "uses",
                "source_ref": "intrusion-set--g0016",
                "target_ref": "attack-pattern--t1059-001",
            }
        )
    return objs


def test_chains_are_re_derived_after_a_refresh_at_the_last_threshold(conn, tmp_path):
    """CHAINS_TO is computed from USES and BELONGS_TO. When a release changes those, the
    chains must follow, using the threshold they were last derived with rather than the
    default, so a refresh does not quietly change how chains are defined."""
    ingest_attack(
        write_bundle(tmp_path, chain_bundle(actor_uses_execution=False), "a.json"), "v1", conn
    )
    assert derive_chains(conn, min_shared_actors=1) == 0

    with_chain = write_bundle(tmp_path, chain_bundle(actor_uses_execution=True), "b.json")
    ingest_attack(with_chain, "v2", conn)
    assert has_edge(conn, "technique:T1190", "technique:T1059.001", "CHAINS_TO")

    without_chain = write_bundle(tmp_path, chain_bundle(actor_uses_execution=False), "c.json")
    ingest_attack(without_chain, "v3", conn)
    assert not has_edge(conn, "technique:T1190", "technique:T1059.001", "CHAINS_TO")


def test_chains_are_not_derived_by_a_refresh_if_they_never_were(conn, tmp_path):
    """Deriving chains is a separate, deliberate step. A first ingest must not start doing
    it on its own."""
    ingest_attack(write_bundle(tmp_path, chain_bundle(actor_uses_execution=True)), "v1", conn)
    count = conn.execute(text("SELECT count(*) FROM edges WHERE kind = 'CHAINS_TO'")).scalar_one()
    assert count == 0


# --- NVD and mappings ----------------------------------------------------------------


def nvd_snapshot(tmp_path: Path, keep: set[str] | None = None) -> Path:
    raw = json.loads(NVD_SAMPLE.read_text(encoding="utf-8"))
    if keep is not None:
        raw["vulnerabilities"] = [v for v in raw["vulnerabilities"] if v["cve"]["id"] in keep]
    path = tmp_path / f"nvd-{len(raw['vulnerabilities'])}.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def test_a_cve_dropped_from_the_nvd_snapshot_disappears_with_its_links(conn, tmp_path):
    ingest_attack(BUNDLE, "v1", conn)
    ingest_cves(nvd_snapshot(tmp_path), "n1", conn)
    upsert_edges(conn, [enables("CVE-2021-44228", "T1190")])

    ingest_cves(nvd_snapshot(tmp_path, keep={"CVE-2024-0001"}), "n2", conn)

    assert get_node(conn, "cve:CVE-2021-44228") is None
    assert not has_edge(conn, "cve:CVE-2021-44228", "technique:T1190", "ENABLES")
    assert get_node(conn, "cve:CVE-2024-0001") is not None
    assert get_node(conn, "technique:T1190") is not None


def write_mappings(tmp_path: Path, rows: list[str]) -> Path:
    header = "CVE ID,Primary Impact,Secondary Impact,Exploitation Technique,Uncategorized,Phase"
    path = tmp_path / f"mappings-{len(rows)}.csv"
    path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")
    return path


def test_a_mapping_removed_upstream_disappears_and_its_nodes_stay(conn, tmp_path):
    ingest_attack(BUNDLE, "v1", conn)
    ingest_cves(nvd_snapshot(tmp_path), "n1", conn)
    ingest_mappings(write_mappings(tmp_path, ["CVE-2021-44228,T1059,T1190,,,"]), "m1", conn)
    assert has_edge(conn, "cve:CVE-2021-44228", "technique:T1190", "ENABLES")

    ingest_mappings(
        write_mappings(tmp_path, ["CVE-2021-44228,T1059,,,,", "CVE-2024-0001,,,,T1190,"]),
        "m2",
        conn,
    )

    assert not has_edge(conn, "cve:CVE-2021-44228", "technique:T1190", "ENABLES")
    assert has_edge(conn, "cve:CVE-2021-44228", "technique:T1059", "ENABLES")
    assert has_edge(conn, "cve:CVE-2024-0001", "technique:T1190", "ENABLES")
    assert get_node(conn, "cve:CVE-2021-44228") is not None


# --- empty snapshots -----------------------------------------------------------------
#
# A refresh removes whatever the new snapshot lacks, so a snapshot that yields nothing
# would remove everything its step owns. That is never what upstream meant: it is a failed
# download, an error payload, or a truncated file. Each step must refuse it before writing.


def graph_rows(conn) -> tuple[list, list]:
    nodes = conn.execute(text("SELECT id FROM nodes ORDER BY id")).all()
    edges = conn.execute(text("SELECT src, dst, kind FROM edges ORDER BY 1, 2, 3")).all()
    return nodes, edges


def loaded_graph(conn, tmp_path: Path) -> tuple[list, list]:
    """ATT&CK, CVEs and one mapping loaded. Returns the rows, to compare against later."""
    ingest_attack(BUNDLE, "v1", conn)
    ingest_cves(nvd_snapshot(tmp_path), "n1", conn)
    ingest_mappings(write_mappings(tmp_path, ["CVE-2021-44228,T1059,T1190,,,"]), "m1", conn)
    rows = graph_rows(conn)
    assert rows[0] and rows[1]
    return rows


@pytest.mark.parametrize(
    ("snapshot", "refusal"),
    [
        ({}, "no 'vulnerabilities' list"),
        ([], "no 'vulnerabilities' list"),
        ({"vulnerabilities": []}, "no usable CVE records"),
        ({"vulnerabilities": [{"not": "a cve"}]}, "no usable CVE records"),
    ],
    ids=["no-envelope", "json-array", "empty-list", "only-unusable-records"],
)
def test_an_nvd_snapshot_with_no_cves_is_refused_and_changes_nothing(
    conn, tmp_path, snapshot, refusal
):
    """`fetch nvd` itself writes an empty list when NVD returns no records for the
    requested ids. That is an upstream failure, not every CVE leaving scope."""
    before = loaded_graph(conn, tmp_path)
    path = tmp_path / "nvd-bad.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")

    with pytest.raises(ValueError, match=refusal):
        ingest_cves(path, "n2", conn)

    assert graph_rows(conn) == before


def test_an_attack_bundle_with_no_objects_is_refused_and_changes_nothing(conn, tmp_path):
    before = loaded_graph(conn, tmp_path)

    with pytest.raises(ValueError, match="no usable ATT&CK objects"):
        ingest_attack(write_bundle(tmp_path, []), "v2", conn)

    assert graph_rows(conn) == before


def test_a_header_only_mappings_file_is_refused_and_changes_nothing(conn, tmp_path):
    before = loaded_graph(conn, tmp_path)

    with pytest.raises(ValueError, match="no mappings"):
        ingest_mappings(write_mappings(tmp_path, []), "m2", conn)

    assert graph_rows(conn) == before


def test_mappings_that_match_nothing_in_the_graph_are_refused_and_change_nothing(conn, tmp_path):
    """The file has rows, so it is not empty, but none joins a CVE and a technique the graph
    holds. Every row is dropped, and what is left to write is as empty as a blank file."""
    before = loaded_graph(conn, tmp_path)

    with pytest.raises(ValueError, match="none of the 2 mappings"):
        ingest_mappings(
            write_mappings(tmp_path, ["CVE-2099-0001,T1190,,,,", "CVE-2021-44228,T9999,,,,"]),
            "m2",
            conn,
        )

    assert graph_rows(conn) == before
