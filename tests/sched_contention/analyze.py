#!/usr/bin/env python3
"""Validate and summarize PulseOS scheduler contention runs.

Each run directory contains ``result.json`` produced by ``run.py``.  The
analyzer keeps application throughput, host interference, and scheduler trace
attribution as separate fields.  It never treats missing diagnostics as zero.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import statistics
import sys

ARCHES = {"riscv64", "loongarch64"}
THREADS = {1, 8}
LOCKS = {1, 8}
AFFINITIES = {"single", "multi"}
REQUIRED_RESULT = {
    "arch", "case", "threads", "locks", "affinity", "round", "command",
    "kernel_sha256", "image_sha256", "qemu_version", "host", "sysbench",
    "actual_thread_count",
    "actual_threads",
    "identity_observation_complete",
    "cpu_observation_complete",
    "actual_cpus",
    "started_ns",
    "stopped_ns",
    "wall_ns",
}


def load_result(path: Path) -> dict:
    value = json.loads(path.read_text())
    missing = REQUIRED_RESULT - value.keys()
    if missing:
        raise ValueError(f"{path}: missing fields {sorted(missing)}")
    if value["arch"] not in ARCHES or value["threads"] not in THREADS or value["locks"] not in LOCKS:
        raise ValueError(f"{path}: unsupported matrix dimensions")
    if value["affinity"] not in AFFINITIES or not isinstance(value["round"], int) or value["round"] < 1:
        raise ValueError(f"{path}: invalid affinity or round")
    thread_yields = value.get("thread_yields", 100)
    if type(thread_yields) is not int or thread_yields < 0:
        raise ValueError(f"{path}: invalid thread-yields control")
    value["thread_yields"] = thread_yields
    for field in ("started_ns", "stopped_ns", "wall_ns"):
        if type(value[field]) is not int or value[field] <= 0:
            raise ValueError(f"{path}: invalid {field}")
    if value["stopped_ns"] - value["started_ns"] != value["wall_ns"]:
        raise ValueError(f"{path}: wall_ns does not match timestamps")
    if type(value["actual_thread_count"]) is not int or value["actual_thread_count"] < value["threads"]:
        raise ValueError(f"{path}: actual thread count is below requested count")
    proc_thread_counts = value.get("proc_thread_counts", [])
    if not isinstance(proc_thread_counts, list) or any(
        type(count) is not int or count <= 0 for count in proc_thread_counts
    ):
        raise ValueError(f"{path}: procfs thread counts are invalid")
    proc_observation_complete = value.get(
        "proc_observation_complete", value["identity_observation_complete"]
    )
    if not isinstance(proc_observation_complete, bool):
        raise ValueError(f"{path}: procfs observation completeness is invalid")
    if value["identity_observation_complete"] and not proc_observation_complete:
        raise ValueError(f"{path}: complete thread identity lacks procfs observation")
    actual_threads = value["actual_threads"]
    if not isinstance(actual_threads, list) or not actual_threads:
        raise ValueError(f"{path}: actual thread identity observation is missing")
    if any(not isinstance(thread, dict) or type(thread.get("tid")) is not int or thread["tid"] <= 0
           for thread in actual_threads):
        raise ValueError(f"{path}: actual thread identity is missing")
    if not isinstance(value["identity_observation_complete"], bool):
        raise ValueError(f"{path}: thread identity completeness is invalid")
    if value["identity_observation_complete"] and len(actual_threads) < value["actual_thread_count"]:
        raise ValueError(f"{path}: complete thread identity observation has too few TIDs")
    if not isinstance(value["cpu_observation_complete"], bool):
        raise ValueError(f"{path}: CPU observation completeness is invalid")
    if value["cpu_observation_complete"] and not value["identity_observation_complete"]:
        raise ValueError(f"{path}: CPU observation is complete without complete thread identity")
    if not isinstance(value["actual_cpus"], list) or any(
        type(cpu) is not int or cpu < 0 for cpu in value["actual_cpus"]
    ):
        raise ValueError(f"{path}: CPU observation contains invalid IDs")
    if value["cpu_observation_complete"] and not value["actual_cpus"]:
        raise ValueError(f"{path}: complete CPU observation lacks CPU IDs")
    sysbench = value["sysbench"]
    if sysbench.get("threads") != value["threads"]:
        raise ValueError(f"{path}: sysbench thread count does not match matrix dimension")
    for field in ("events_per_second", "p95_ms", "total_events", "elapsed_s"):
        if (
            field not in sysbench
            or not isinstance(sysbench[field], (int, float))
            or not math.isfinite(sysbench[field])
        ):
            raise ValueError(f"{path}: invalid sysbench {field}")
    if (
        sysbench["events_per_second"] <= 0
        or sysbench["p95_ms"] < 0
        or sysbench["total_events"] <= 0
        or sysbench["elapsed_s"] <= 0
    ):
        raise ValueError(f"{path}: non-positive sysbench measurement")
    trace = value.get("scheduler_trace")
    if trace is not None:
        validate_trace(path, trace)
    return value


def validate_trace(path: Path, trace: dict) -> None:
    required = {
        "capture_incomplete",
        "complete_attribution",
        "summary",
        "diagnostics",
        "wake_latencies",
        "blocked_waits",
        "unfinished",
    }
    missing = required - trace.keys()
    if missing:
        raise ValueError(f"{path}: scheduler trace missing {sorted(missing)}")
    if not isinstance(trace["capture_incomplete"], bool) or not isinstance(
        trace["complete_attribution"], bool
    ):
        raise ValueError(f"{path}: scheduler completeness flags must be boolean")
    if trace["capture_incomplete"] and trace["complete_attribution"]:
        raise ValueError(f"{path}: incomplete scheduler capture claimed complete attribution")
    summary = trace["summary"]
    samples = trace["wake_latencies"]
    values = [sample["wake_to_switch_ns"] for sample in samples]
    if summary["count"] != len(values):
        raise ValueError(f"{path}: scheduler summary count mismatch")
    if values:
        if summary["min_ns"] != min(values) or summary["max_ns"] != max(values):
            raise ValueError(f"{path}: scheduler summary bounds mismatch")
        ordered = sorted(values)
        for percentile in (50, 95, 99):
            expected = ordered[(len(values) * percentile + 99) // 100 - 1]
            if summary[f"p{percentile}_ns"] != expected:
                raise ValueError(f"{path}: scheduler p{percentile} mismatch")
    diagnostics = trace["diagnostics"]
    if any(type(diagnostics.get(field)) is not int or diagnostics[field] < 0 for field in diagnostics):
        raise ValueError(f"{path}: invalid scheduler diagnostics")


def median(rows: list[dict], field: str):
    return statistics.median(row[field] for row in rows)


def summarize(rows: list[dict]) -> dict:
    groups: dict[tuple, list[dict]] = {}
    for row in rows:
        key = (
            row["arch"], row["threads"], row["locks"], row["affinity"], row["thread_yields"]
        )
        groups.setdefault(key, []).append(row)
    expected_rounds = {row["round"] for row in rows}
    if not expected_rounds:
        raise ValueError("no runs supplied")
    summary = []
    for key, group in sorted(groups.items()):
        rounds = {row["round"] for row in group}
        if len(group) != len(rounds):
            raise ValueError(f"{key}: duplicate interleaved round")
        if rounds != expected_rounds:
            raise ValueError(f"{key}: missing interleaved rounds {sorted(expected_rounds - rounds)}")
        kernel_ids = {row["kernel_sha256"] for row in group}
        image_ids = {row["image_sha256"] for row in group}
        qemu_ids = {row["qemu_version"] for row in group}
        if len(kernel_ids) != 1 or len(image_ids) != 1 or len(qemu_ids) != 1:
            raise ValueError(f"{key}: provenance differs across rounds")
        trace_values = [row["scheduler_trace"] for row in group if row.get("scheduler_trace") is not None]
        summary.append({
            "arch": key[0], "threads": key[1], "locks": key[2], "affinity": key[3],
            "thread_yields": key[4],
            "rounds": len(group), "events_per_second_median": median(group, "_eps"),
            "p95_ms_median": median(group, "_p95"), "wall_s_median": median(group, "_wall_s"),
            "actual_thread_count": sorted({row["actual_thread_count"] for row in group}),
            "proc_thread_counts": sorted({
                count for row in group for count in row.get("proc_thread_counts", [])
            }),
            "observed_task_count": sorted({row.get("observed_task_count", 0) for row in group}),
            "actual_threads": sorted({thread["tid"] for row in group for thread in row["actual_threads"]}),
            "actual_cpus": sorted({cpu for row in group for cpu in row["actual_cpus"]}),
            "proc_observation_complete": all(
                row.get("proc_observation_complete", row["identity_observation_complete"])
                for row in group
            ),
            "identity_observation_complete": all(row["identity_observation_complete"] for row in group),
            "cpu_observation_complete": all(row["cpu_observation_complete"] for row in group),
            "host_interference": sorted({row["host"]["qemu_processes"] for row in group}),
            "host_loadavg_1m": sorted(
                {
                    round(
                        max(
                            row["host"]["before"]["loadavg"][0],
                            row["host"]["after"]["loadavg"][0],
                        ),
                        3,
                    )
                    for row in group
                }
            ),
            "trace_complete": bool(trace_values)
            and all(trace["capture_incomplete"] is False for trace in trace_values),
            "trace_runs": len(trace_values),
        })
    return {"rounds": sorted(expected_rounds), "groups": summary}


def render_markdown(report: dict, *, source: str) -> str:
    lines = [
        "# Scheduler contention matrix",
        "",
        f"Source: `{source}`",
        "",
        "Each cell is the median of the retained interleaved rounds. "
        "Application throughput, host interference, and scheduler attribution remain separate.",
        "",
        "| Arch | Threads | Locks | Affinity | Yields | Rounds | Events/s | P95 ms | Wall s | "
        "Actual threads | TID complete | CPUs observed | CPU complete | Host QEMU counts | "
        "Host load 1m | Trace runs |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | "
        "--- | --- | --- | --- | ---: |",
    ]
    for row in report["groups"]:
        lines.append(
            f"| {row['arch']} | {row['threads']} | {row['locks']} | {row['affinity']} | "
            f"{row['thread_yields']} | {row['rounds']} | {row['events_per_second_median']:.2f} | "
            f"{row['p95_ms_median']:.3f} | {row['wall_s_median']:.3f} | "
            f"{','.join(map(str, row['actual_thread_count']))} | "
            f"{str(row['identity_observation_complete']).lower()} | "
            f"{','.join(map(str, row['actual_cpus'])) or 'unknown'} | "
            f"{str(row['cpu_observation_complete']).lower()} | "
            f"{','.join(map(str, row['host_interference']))} | "
            f"{','.join(map(str, row['host_loadavg_1m']))} | {row['trace_runs']} |"
        )
    lines += [
        "",
        "## Retained rounds",
        "",
        "| Arch | Round | Threads | Locks | Affinity | Yields | Events/s | P95 ms | Wall s | "
        "Actual threads | Observed tasks | TID complete | CPU complete |",
        "| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for row in report["measurements"]:
        lines.append(
            f"| {row['arch']} | {row['round']} | {row['threads']} | {row['locks']} | "
            f"{row['affinity']} | {row['thread_yields']} | {row['events_per_second']:.2f} | "
            f"{row['p95_ms']:.3f} | {row['wall_s']:.3f} | {row['actual_thread_count']} | "
            f"{row['observed_task_count']} | {str(row['identity_observation_complete']).lower()} | "
            f"{str(row['cpu_observation_complete']).lower()} |"
        )
    lines += [
        "",
        "CPU observations marked incomplete retain the requested matrix row but do not "
        "claim per-thread CPU placement. Trace attribution is observational. "
        "`capture_incomplete`, unfinished episodes, and loss diagnostics must be inspected "
        "before using a trace to justify an optimization.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path, help="run directories or result.json files")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args(argv)
    try:
        rows = []
        for path in args.runs:
            result = path / "result.json" if path.is_dir() else path
            row = load_result(result)
            row["_eps"] = float(row["sysbench"]["events_per_second"])
            row["_p95"] = float(row["sysbench"]["p95_ms"])
            row["_wall_s"] = row["wall_ns"] / 1e9
            rows.append(row)
        report = summarize(rows)
        report["runs"] = len(rows)
        report["measurements"] = [
            {
                "arch": row["arch"], "round": row["round"], "threads": row["threads"],
                "locks": row["locks"], "affinity": row["affinity"],
                "thread_yields": row["thread_yields"],
                "events_per_second": row["sysbench"]["events_per_second"],
                "p95_ms": row["sysbench"]["p95_ms"], "wall_s": row["wall_ns"] / 1e9,
                "actual_thread_count": row["actual_thread_count"],
                "observed_task_count": row.get("observed_task_count", 0),
                "identity_observation_complete": row["identity_observation_complete"],
                "cpu_observation_complete": row["cpu_observation_complete"],
            }
            for row in sorted(
                rows,
                key=lambda item: (
                    item["arch"], item["round"], item["threads"], item["locks"],
                    item["affinity"], item["thread_yields"],
                ),
            )
        ]
        report["source"] = [str(path) for path in args.runs]
        encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(encoded)
        if args.markdown:
            args.markdown.write_text(render_markdown(report, source=", ".join(map(str, args.runs))))
        if not args.output and not args.markdown:
            print(encoded, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"sched-contention analysis failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
