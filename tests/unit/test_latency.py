"""Latency of a configuration: how long a query takes, and which stage the time goes to."""

from __future__ import annotations

import pytest

from threatlens.eval.latency import (
    _cpu_from_cpuinfo,
    describe_machine,
    latency_report,
    percentile,
)
from threatlens.retrieval.pipeline import Stage


def _query(**seconds: float) -> tuple[Stage, ...]:
    """The stages of one query, in the order given."""
    return tuple(Stage(name, candidates=None, seconds=s) for name, s in seconds.items())


# --- percentile ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "q", "expected"),
    [
        ([3.0], 50, 3.0),
        ([3.0], 95, 3.0),
        ([1.0, 2.0, 3.0], 50, 2.0),
        ([1.0, 2.0, 3.0, 4.0], 50, 2.5),
        ([4.0, 1.0, 3.0, 2.0], 50, 2.5),
        ([float(v) for v in range(1, 21)], 95, 19.05),
        ([1.0, 2.0], 0, 1.0),
        ([1.0, 2.0], 100, 2.0),
    ],
)
def test_percentile_interpolates_between_the_nearest_values(values, q, expected):
    """The method numpy and spreadsheets use by default, so a reader can check a number."""
    assert percentile(values, q) == pytest.approx(expected)


@pytest.mark.negative
def test_percentile_of_nothing_is_refused():
    with pytest.raises(ValueError, match="no values"):
        percentile([], 50)


@pytest.mark.negative
@pytest.mark.parametrize("q", [-1, 101])
def test_percentile_outside_0_to_100_is_refused(q):
    with pytest.raises(ValueError, match="between 0 and 100"):
        percentile([1.0], q)


# --- latency_report ------------------------------------------------------------------


def test_a_query_takes_as_long_as_its_stages_together():
    report = latency_report([_query(encode=0.1, dense=0.2), _query(encode=0.3, dense=0.4)])
    assert report is not None
    assert report.queries == 2
    assert report.p50 == pytest.approx(0.5)
    assert report.p95 == pytest.approx(0.3 + (0.7 - 0.3) * 0.95)


def test_the_slow_tail_shows_in_p95_and_not_in_p50():
    """One query in twenty stalls. The median hides it; the 95th percentile must not."""
    runs = [_query(dense=1.0)] * 19 + [_query(dense=100.0)]
    report = latency_report(runs)
    assert report is not None
    assert report.p50 == pytest.approx(1.0)
    assert report.p95 > 5.0


def test_each_stage_reports_its_share_of_all_the_time():
    """The reranker taking most of the time is the finding the report exists to show."""
    runs = [
        _query(encode=1.0, rerank=9.0),
        _query(encode=1.0, rerank=29.0),
        _query(encode=4.0, rerank=6.0),
    ]
    report = latency_report(runs)
    assert report is not None
    shares = {s.name: s.share for s in report.stages}
    assert shares == pytest.approx({"encode": 6 / 50, "rerank": 44 / 50})
    assert sum(shares.values()) == pytest.approx(1.0)


def test_stage_percentiles_are_over_the_queries_that_ran_the_stage():
    runs = [_query(encode=1.0), _query(encode=3.0, lexical=2.0)]
    report = latency_report(runs)
    assert report is not None
    stages = {s.name: s for s in report.stages}
    assert (stages["encode"].runs, stages["encode"].p50) == (2, pytest.approx(2.0))
    assert (stages["lexical"].runs, stages["lexical"].p50) == (1, pytest.approx(2.0))


def test_stages_are_listed_in_the_order_they_run():
    runs = [_query(encode=1.0, dense=1.0), _query(encode=1.0, dense=1.0, rerank=5.0)]
    report = latency_report(runs)
    assert report is not None
    assert [s.name for s in report.stages] == ["encode", "dense", "rerank"]


@pytest.mark.negative
def test_no_queries_give_no_report():
    """Not a report of zeros: zero seconds would read as instant."""
    assert latency_report([]) is None


# --- describe_machine ----------------------------------------------------------------


def test_the_cpu_name_is_read_from_linux_cpuinfo():
    """The `model` line, a bare number, comes first in the real file."""
    cpuinfo = (
        "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\n"
        "model name\t: Intel(R) Xeon(R) Platinum 8272CL CPU @ 2.60GHz\n"
        "processor\t: 1\nmodel name\t: Intel(R) Xeon(R) Platinum 8272CL CPU @ 2.60GHz\n"
    )
    assert _cpu_from_cpuinfo(cpuinfo) == "Intel(R) Xeon(R) Platinum 8272CL CPU @ 2.60GHz"


@pytest.mark.negative
def test_cpuinfo_without_a_model_name_gives_none():
    """Some ARM kernels leave it out. A guessed name would be worse than none."""
    assert _cpu_from_cpuinfo("processor\t: 0\nBogoMIPS\t: 50.00\n") is None


def test_the_machine_record_names_what_the_numbers_depend_on():
    machine = describe_machine()
    assert machine.cpu
    assert machine.logical_cpus >= 1
    assert machine.torch_threads >= 1
    assert machine.os and machine.python and machine.torch
