"""How long a configuration takes per query, where the time goes, and on what machine.

Accuracy alone does not decide between rows of the table: a row that is two points better
and fifty times slower is a different trade. The harness passes in the stages each query
ran, as `retrieve` records them, and writes the report and the machine next to the scores.

A query's latency is the sum of its stages: the time inside `retrieve`. Loading the model
weights and the BM25 index happens once per run, not per query, and is not in it.
"""

from __future__ import annotations

import os
import platform
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from threatlens.retrieval.pipeline import Stage


@dataclass(frozen=True)
class StageLatency:
    """One stage over a run. `runs` is how many queries ran it. `share` is its part of all
    the time the run's queries took together, so the shares of a run add up to 1."""

    name: str
    runs: int
    p50: float
    p95: float
    share: float


@dataclass(frozen=True)
class LatencyReport:
    """Seconds per query over a run, and per stage, in the order the stages ran."""

    queries: int
    p50: float
    p95: float
    stages: tuple[StageLatency, ...]


@dataclass(frozen=True)
class Machine:
    """What the numbers were measured on. `cpu` is None when the system does not say."""

    cpu: str | None
    logical_cpus: int
    torch_threads: int
    os: str
    python: str
    torch: str


def percentile(values: Sequence[float], q: float) -> float:
    """The q-th percentile, interpolating linearly between the two nearest values.

    The default method of numpy and of spreadsheets' PERCENTILE.INC, so a reader can check
    a published number. Raises ValueError for no values, or q outside 0 to 100.
    """
    if not values:
        raise ValueError("no values to take a percentile of")
    if not 0 <= q <= 100:
        raise ValueError(f"a percentile is between 0 and 100, not {q}")
    ordered = sorted(values)
    position = (len(ordered) - 1) * q / 100
    below = int(position)
    above = min(below + 1, len(ordered) - 1)
    return ordered[below] + (ordered[above] - ordered[below]) * (position - below)


def latency_report(runs: Sequence[Sequence[Stage]]) -> LatencyReport | None:
    """Summarise the stages of every query of one run. None for a run with no queries,
    which has no latency: zeros would read as instant."""
    if not runs:
        return None
    totals = [sum(stage.seconds for stage in stages) for stages in runs]
    by_stage: dict[str, list[float]] = {}
    for stages in runs:
        for stage in stages:
            by_stage.setdefault(stage.name, []).append(stage.seconds)
    everything = sum(totals)
    return LatencyReport(
        queries=len(runs),
        p50=percentile(totals, 50),
        p95=percentile(totals, 95),
        stages=tuple(
            StageLatency(
                name=name,
                runs=len(seconds),
                p50=percentile(seconds, 50),
                p95=percentile(seconds, 95),
                share=sum(seconds) / everything,
            )
            for name, seconds in by_stage.items()
        ),
    )


def describe_machine() -> Machine:
    """The hardware and software a run's timings depend on."""
    import torch

    return Machine(
        cpu=_cpu_name(),
        logical_cpus=os.cpu_count() or 1,
        torch_threads=torch.get_num_threads(),
        os=platform.platform(),
        python=platform.python_version(),
        torch=torch.__version__,
    )


def _cpu_name() -> str | None:
    """The CPU's marketing name. `platform.processor()` gives only a family and model
    number on Windows, and nothing on most Linux systems."""
    if sys.platform == "linux":
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            return _cpu_from_cpuinfo(f.read())
    if sys.platform == "win32":
        import winreg

        key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
            return str(winreg.QueryValueEx(handle, "ProcessorNameString")[0]).strip()
    return platform.processor() or None


def _cpu_from_cpuinfo(text: str) -> str | None:
    """The first `model name` in Linux's /proc/cpuinfo, or None when there is none."""
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "model name":
            return value.strip()
    return None
