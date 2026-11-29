import unittest

from run import parse_guest, shell_case


class RunTests(unittest.TestCase):
    def test_parse_guest_retains_reported_threads_when_procfs_has_no_task_rows(self):
        text = """SCHED_TARGET pid=42
SCHED_THREAD_COUNT count=1
sysbench 1.1.0
Number of threads: 8
Throughput:
    events/s (eps):                      10.0
    time elapsed:                        1.0000s
    total number of events:              10
Latency (ms):
         95th percentile:                      2.00
SCHED_PROCESS_EXIT status=0
SCHED_RESULT start_ns=10 stop_ns=20 rc=0
"""
        parsed, threads = parse_guest(text, "multi")
        self.assertEqual(parsed["actual_thread_count"], 8)
        self.assertEqual(parsed["proc_thread_counts"], [1])
        self.assertFalse(parsed["proc_observation_complete"])
        self.assertEqual(parsed["pid"], 42)
        self.assertEqual(threads, [{"tid": 42, "cpus": []}])

    def test_shell_case_pins_single_core_and_emits_observation_markers(self):
        command = shell_case(8, 1, "single", 2, "case")
        self.assertIn("/bin/taskset -c 0", command)
        self.assertIn("--thread-yields=100", command)
        self.assertIn("SCHED_THREAD_COUNT", command)
        self.assertIn("SCHED_RESULT", command)


if __name__ == "__main__":
    unittest.main()
