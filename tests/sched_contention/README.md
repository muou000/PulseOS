# Scheduler contention matrix

This harness runs the release-disk sysbench `threads` workload under a fixed eight-vCPU QEMU topology. It interleaves the 1/8-thread by 1/8-lock matrix for single-core and multi-core affinity, records host interference, and keeps scheduler trace attribution separate from application throughput.

Run one architecture with three retained rounds and write a report outside the repository. The default workload uses 100 yields per event.

```sh
python3 tests/sched_contention/run.py \
  --arch riscv64 --rounds 3 --duration 2 \
  --output /tmp/pulseos-sched-300-rv --analyze
```

Run the low-yield control with the same matrix and a separate output directory.

```sh
python3 tests/sched_contention/run.py \
  --arch riscv64 --rounds 3 --duration 2 --thread-yields 1 \
  --output /tmp/pulseos-sched-300-rv-y1 --analyze
```

Use `--arch loongarch64` for the LoongArch64 image, or `--arch all` to run both architectures serially. Set `--thread-yields 1` for the low-yield control. The runner copies each image into the run directory with a private snapshot and records the source hashes, boot command, guest command, QEMU version, host QEMU count, sysbench throughput, P95, elapsed time, yield control, reported thread count, observed task IDs, and CPU observation completeness.

The optional `--scheduler-report-dir` attaches an independently captured `bpf-analyzer --sched-report --json` document when `<case-name>.json` exists in that directory. The analyzer validates loss and unfinished-episode diagnostics and retains incomplete captures as observations. It does not infer scheduler cost from throughput alone.

The guest sysbench report supplies the requested worker count. The runner also records TIDs and CPU samples exposed by procfs. When procfs exposes only a representative task, `identity_observation_complete` and `cpu_observation_complete` stay false and the report retains the gap.

Each run keeps `guest.log` and `result.json`. The generated summary contains a per-round measurement table, medians by matrix cell, and explicit incomplete CPU observations or absent scheduler traces.

The repository's scheduler baseline also includes hackbench and lmbench `lat_ctx` pipe handoffs plus cyclictest timer wakeups in `records/scheduler-20261125.md`. Those probes remain separate from this sysbench matrix so IPC and timer wakeups are not folded into its lock-contention medians.
