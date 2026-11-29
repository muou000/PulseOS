#!/usr/bin/env python3
"""Run reproducible sysbench scheduler-contention cases under PulseOS QEMU.

The runner uses a private snapshot of the supplied test image and retains the
exact guest command, kernel/image identities, host interference observations,
and raw console output for every case. It does not claim scheduler attribution
without an independently supplied per-case scheduler report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import os
import re
import selectors
import signal
import shutil
import subprocess
import sys
import time

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[1]
ARCHES = ("riscv64", "loongarch64")
THREADS = {1, 8}
LOCKS = {1, 8}


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def host_snapshot() -> dict:
    qemu = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            command = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        if "qemu-system-" in command:
            qemu += 1
    return {"qemu_processes": qemu, "logical_cpus": os.cpu_count() or 0,
            "loadavg": list(os.getloadavg())}


def qemu_command(arch: str, kernel: Path, image: Path) -> list[str]:
    qemu = shutil.which("qemu-system-" + arch)
    if not qemu:
        raise ValueError(f"missing QEMU for {arch}")
    command = [qemu, "-machine", "virt", "-kernel", str(kernel), "-m", "8G", "-nographic", "-smp", "8"]
    if arch == "riscv64":
        command += ["-cpu", "max", "-bios", "default"]
    command += ["-drive", f"file={image},if=none,format=raw,id=x0,snapshot=on"]
    if arch == "riscv64":
        command += ["-device", "virtio-blk-device,drive=x0,bus=virtio-mmio-bus.0", "-no-reboot",
                    "-device", "virtio-net-device,netdev=net", "-netdev", "user,id=net"]
    else:
        command += ["-device", "virtio-blk-pci,drive=x0", "-no-reboot",
                    "-device", "virtio-net-pci,netdev=net0", "-netdev", "user,id=net0"]
    return command + ["-rtc", "base=utc", "-monitor", "none", "-serial", "stdio"]


def make_private_image(image: Path, directory: Path) -> Path:
    private = directory / "disk.img"
    subprocess.run(["cp", "--reflink=auto", "--sparse=always", "--", str(image), str(private)], check=True)
    private.chmod(private.stat().st_mode | 0o600)
    return private


def shell_case(
    threads: int, locks: int, affinity: str, duration: int, token: str, thread_yields: int = 100
) -> str:
    prefix = "/bin/taskset -c 0 " if affinity == "single" else ""
    command = (
        f"{prefix}/usr/bin/sysbench --threads={threads} --events=0 "
        f"--time={duration} threads --thread-yields={thread_yields} "
        f"--thread-locks={locks} run"
    )
    output = f"/tmp/sched-{token}.out"
    status = f"/tmp/sched-{token}.status"
    return f"""set -u
start=$(date +%s%N)
{{ {command} >{output} 2>&1; status=$?; echo $status >{status}; }} &
target=$!
echo SCHED_TARGET pid=$target
while kill -0 $target 2>/dev/null; do
    thread_count=$(awk '/^Threads:/{{print $2}}' /proc/$target/status 2>/dev/null)
    if [ -n "$thread_count" ]; then
        echo SCHED_THREAD_COUNT count=$thread_count
    fi
    cpu=$(awk '{{print $39}}' /proc/$target/stat 2>/dev/null)
    if [ -n "$cpu" ]; then
        echo SCHED_THREAD tid=$target cpu=$cpu
    fi
    for tid in $(ls /proc/$target/task 2>/dev/null); do
        cpu=$(awk '{{print $39}}' /proc/$target/task/$tid/stat 2>/dev/null)
        if [ -n "$cpu" ]; then
            echo SCHED_THREAD tid=$tid cpu=$cpu
        fi
    done
    sleep 0.05
done
stop=$(date +%s%N)
exit_status=$(cat {status} 2>/dev/null)
if [ -z "$exit_status" ]; then
    exit_status=1
fi
cat {output}
echo SCHED_PROCESS_EXIT status=$exit_status
echo SCHED_RESULT start_ns=$start stop_ns=$stop rc=$exit_status
printf '\nSCHED_HOST_EXIT {token} %s\n' "$exit_status"
"""


def drive(
    command: list[str], script: str, token: str, log: Path, timeout: float
) -> tuple[str, int, str, int]:
    process = subprocess.Popen(
        command,
        cwd=REPO,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        bufsize=0,
    )
    output = bytearray()
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    sent = False
    reason = ""
    max_qemu = 0
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            max_qemu = max(max_qemu, host_snapshot()["qemu_processes"])
            if not selector.select(0.2):
                if process.poll() is not None:
                    reason = "QEMU exited before workload marker"
                    break
                continue
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                reason = "QEMU closed output before workload marker"
                break
            output.extend(chunk)
            text = output.decode(errors="replace").replace("\r", "")
            if not sent and re.search(r"(?m)[#$] ?$", text):
                process.stdin.write(script.encode())
                process.stdin.flush()
                sent = True
                deadline = time.monotonic() + timeout
            if re.search(rf"SCHED_HOST_EXIT {re.escape(token)} \d+\s*$", text):
                break
            if re.search(r"panicked at|kernel panic|fatal trap", text, re.I):
                reason = "kernel panic/fatal trap"
                break
        if not sent and not reason:
            reason = "boot/shell prompt timeout"
        if (
            sent
            and not re.search(
                rf"SCHED_HOST_EXIT {re.escape(token)} ",
                output.decode(errors="replace").replace("\r", ""),
            )
            and not reason
        ):
            reason = "workload timeout"
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
        log.write_bytes(output)
        selector.close()
    return output.decode(errors="replace").replace("\r", ""), process.returncode, reason, max_qemu


def parse_guest(text: str, affinity: str) -> tuple[dict, list[dict]]:
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text).replace("\r", "")
    target = re.findall(r"SCHED_TARGET pid=(\d+)", text)
    result = re.findall(r"SCHED_RESULT start_ns=(\d+) stop_ns=(\d+) rc=(\d+)", text)
    process_status = [int(status) for status in re.findall(r"SCHED_PROCESS_EXIT status=(\d+)", text)]
    threads = [{"tid": int(tid), "cpu": int(cpu)} for tid, cpu in re.findall(r"SCHED_THREAD tid=(\d+) cpu=(\d+)", text)]
    thread_counts = [int(count) for count in re.findall(r"SCHED_THREAD_COUNT count=(\d+)", text)]
    if len(result) != 1:
        raise ValueError(f"guest output lacks unique workload result marker (found {len(result)})")
    start, stop, rc = map(int, result[0])
    if rc != 0 or stop <= start or process_status != [rc]:
        raise ValueError(f"guest workload failed start={start} stop={stop} rc={rc} process_status={process_status}")
    groups: dict[int, set[int]] = {}
    for row in threads:
        groups.setdefault(row["tid"], set()).add(row["cpu"])
    actual = [{"tid": tid, "cpus": sorted(cpus)} for tid, cpus in sorted(groups.items())]
    proc_observation_complete = bool(actual)
    if not actual and target:
        actual = [{"tid": int(target[-1]), "cpus": [0] if affinity == "single" else []}]
    block = text[text.rfind("sysbench "):]
    reported_threads = [int(count) for count in re.findall(r"Number of threads:\s+(\d+)", block)]
    eps = re.search(r"events/s \(eps\):\s+([0-9.]+)", block)
    elapsed = re.search(r"time elapsed:\s+([0-9.]+)s", block)
    total = re.search(r"total number of events:\s+(\d+)", block)
    p95 = re.search(r"95th percentile:\s+([0-9.]+)", block)
    if not all((reported_threads, eps, elapsed, total, p95)):
        raise ValueError("sysbench output lacks thread count, throughput, runtime, total-event or P95 fields")
    if len(set(reported_threads)) != 1:
        raise ValueError(f"sysbench output has inconsistent thread counts {reported_threads}")
    return {"pid": int(target[-1]) if target else None,
            "actual_thread_count": reported_threads[-1],
            "proc_thread_counts": sorted(set(thread_counts)),
            "proc_observation_complete": proc_observation_complete,
            "observed_task_count": len(actual),
            "started_ns": start, "stopped_ns": stop,
            "wall_ns": stop - start, "sysbench": {
                "threads": reported_threads[-1],
                "events_per_second": float(eps[1]), "elapsed_s": float(elapsed[1]),
                "total_events": int(total[1]), "p95_ms": float(p95[1]),
            }}, actual


def run_case(args, arch: str, round_number: int, threads: int, locks: int, affinity: str, output: Path) -> Path:
    kernel = (args.kernel or REPO / ("kernel-rv" if arch == "riscv64" else "kernel-la")).resolve(strict=True)
    image = (args.image or REPO / ("disk.img" if arch == "riscv64" else "disk-la.img")).resolve(strict=True)
    run = output / (
        f"{arch}-r{round_number}-{threads}t-{locks}l-{affinity}-y{args.thread_yields}"
    )
    run.mkdir(parents=True, exist_ok=False)
    private_image = make_private_image(image, run)
    token = run.name
    command = qemu_command(arch, kernel, private_image)
    host_before = host_snapshot()
    text, exit_code, reason, max_qemu = drive(
        command,
        shell_case(threads, locks, affinity, args.duration, token, args.thread_yields),
        token,
        run / "guest.log",
        args.timeout,
    )
    parsed, actual = parse_guest(text, affinity)
    if parsed["actual_thread_count"] < threads:
        raise ValueError(f"{run}: observed {parsed['actual_thread_count']} threads for requested {threads}")
    host_after = host_snapshot()
    result = {
        "arch": arch, "case": run.name, "threads": threads, "locks": locks, "affinity": affinity,
        "round": round_number,
        "thread_yields": args.thread_yields,
        "command": command,
        "guest_command": shell_case(threads, locks, affinity, args.duration, token, args.thread_yields),
        "kernel_sha256": digest(kernel),
        "image_sha256": digest(image),
        "boot_image_sha256": digest(private_image),
        "qemu_version": subprocess.check_output([command[0], "--version"], text=True).splitlines()[0],
        "host": {"before": host_before, "after": host_after, "qemu_processes": max_qemu,
                 "logical_cpus": host_before["logical_cpus"]},
        "pid": parsed["pid"], "actual_thread_count": parsed["actual_thread_count"],
        "proc_thread_counts": parsed["proc_thread_counts"],
        "observed_task_count": parsed["observed_task_count"], "actual_threads": actual,
        "proc_observation_complete": parsed["proc_observation_complete"],
        "identity_observation_complete": (
            parsed["proc_observation_complete"]
            and len(actual) >= parsed["actual_thread_count"]
        ),
        "cpu_observation_complete": (
            parsed["proc_observation_complete"]
            and len(actual) >= parsed["actual_thread_count"]
            and all(row["cpus"] for row in actual)
        ),
        "actual_cpus": sorted({cpu for row in actual for cpu in row["cpus"]}),
        "started_ns": parsed["started_ns"],
        "stopped_ns": parsed["stopped_ns"],
        "wall_ns": parsed["wall_ns"],
        "sysbench": parsed["sysbench"], "qemu_exit": exit_code, "error": reason or None,
        "scheduler_trace": None,
    }
    if args.scheduler_report_dir:
        report_path = args.scheduler_report_dir / f"{run.name}.json"
        if report_path.is_file():
            result["scheduler_trace"] = json.loads(report_path.read_text())
            result["scheduler_trace_source"] = str(report_path)
    (run / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if reason or exit_code:
        raise RuntimeError(f"{run}: {reason or f'QEMU exit {exit_code}'}")
    return run


def matrix(args) -> list[tuple[str, int, int, int, str]]:
    configs = [
        (threads, locks, affinity)
        for threads in sorted(THREADS)
        for locks in sorted(LOCKS)
        for affinity in ("single", "multi")
    ]
    order = []
    for round_number in range(1, args.rounds + 1):
        # A deterministic rotation changes the first case each round without
        # changing the matrix or allowing host drift to align with one case.
        shift = (round_number - 1) % len(configs)
        order.extend((round_number, *configs[(shift + index) % len(configs)]) for index in range(len(configs)))
    arches = ARCHES if args.arch == "all" else (args.arch,)
    return [
        (arch, round_number, threads, locks, affinity)
        for round_number, threads, locks, affinity in order
        for arch in arches
    ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("riscv64", "loongarch64", "all"), default="all")
    parser.add_argument("--kernel", type=Path)
    parser.add_argument("--image", type=Path)
    parser.add_argument("--output", type=Path, default=BASE / "runs")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--duration", type=int, default=2)
    parser.add_argument("--thread-yields", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--scheduler-report-dir", type=Path,
                        help="directory containing per-case <case-name>.json scheduler reports")
    parser.add_argument("--analyze", action="store_true")
    args = parser.parse_args(argv)
    if args.rounds < 1 or args.duration < 1 or args.thread_yields < 0:
        parser.error("--rounds and --duration must be positive, thread-yields non-negative")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    runs = []
    for arch, round_number, threads, locks, affinity in matrix(args):
        runs.append(run_case(args, arch, round_number, threads, locks, affinity, args.output))
    if args.analyze:
        analyzer = BASE / "analyze.py"
        subprocess.run(
            [
                sys.executable,
                str(analyzer),
                *map(str, runs),
                "--output",
                str(args.output / "summary.json"),
                "--markdown",
                str(args.output / "summary.md"),
            ],
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
