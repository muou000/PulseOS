import json
import tempfile
import unittest
from pathlib import Path

from analyze import load_result, summarize


def result(*, round_number=1, threads=1, locks=1, affinity="single", trace=None):
    return {
        "arch": "riscv64", "case": f"r{round_number}-{threads}t-{locks}l-{affinity}",
        "threads": threads, "locks": locks, "affinity": affinity,
        "round": round_number, "thread_yields": 100, "command": ["sysbench"],
        "kernel_sha256": "kernel", "image_sha256": "image", "qemu_version": "qemu",
        "host": {"qemu_processes": 2, "before": {"loadavg": [0.1, 0.1, 0.1]}, "after": {"loadavg": [0.2, 0.1, 0.1]}},
        "sysbench": {"threads": threads, "events_per_second": 1000 + round_number, "p95_ms": 2.5,
                      "total_events": 1000, "elapsed_s": 1.0},
        "actual_thread_count": threads, "proc_thread_counts": [threads],
        "proc_observation_complete": True,
        "actual_threads": [{"tid": 10, "cpus": [0]}],
        "identity_observation_complete": threads == 1, "cpu_observation_complete": threads == 1,
        "actual_cpus": [0] if threads == 1 else [], "started_ns": 10, "stopped_ns": 1_000_000_010,
        "wall_ns": 1_000_000_000, "scheduler_trace": trace,
    }


class AnalyzeTests(unittest.TestCase):
    def test_load_result_requires_observed_thread_cpu_identity(self):
        value = result()
        value["actual_threads"] = []
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text(json.dumps(value))
            with self.assertRaises(ValueError):
                load_result(path)

    def test_summary_requires_every_interleaved_round(self):
        rows = [result(round_number=1), result(round_number=2)]
        for row in rows:
            row["_eps"], row["_p95"], row["_wall_s"] = 1000.0, 2.5, 1.0
        self.assertEqual(summarize(rows)["rounds"], [1, 2])
        missing = result(round_number=1)
        missing["_eps"], missing["_p95"], missing["_wall_s"] = 1000.0, 2.5, 1.0
        with self.assertRaises(ValueError):
            summarize([missing, result(round_number=2, threads=8)])

    def test_summary_rejects_duplicate_rounds(self):
        first = result(round_number=1)
        duplicate = result(round_number=1)
        for row in (first, duplicate):
            row["_eps"], row["_p95"], row["_wall_s"] = 1000.0, 2.5, 1.0
        with self.assertRaises(ValueError):
            summarize([first, duplicate])

    def test_yield_controls_remain_separate_summary_cells(self):
        high = result()
        low = result()
        low["thread_yields"] = 1
        for row in (high, low):
            row["_eps"], row["_p95"], row["_wall_s"] = 1000.0, 2.5, 1.0
        report = summarize([high, low])
        self.assertEqual({row["thread_yields"] for row in report["groups"]}, {1, 100})

    def test_incomplete_trace_is_retained_as_observation(self):
        trace = {
            "capture_incomplete": True, "complete_attribution": False,
            "summary": {"count": 1, "min_ns": 5, "max_ns": 5, "p50_ns": 5,
                         "p95_ns": 5, "p99_ns": 5},
            "diagnostics": {"missing_wakes": 1}, "wake_latencies": [{"wake_to_switch_ns": 5}],
            "blocked_waits": [], "unfinished": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text(json.dumps(result(trace=trace)))
            loaded = load_result(path)
            self.assertTrue(loaded["scheduler_trace"]["capture_incomplete"])


if __name__ == "__main__":
    unittest.main()
