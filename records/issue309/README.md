# Issue #309 socket timeout evidence

The probe exercises `SO_RCVTIMEO` and `SO_SNDTIMEO` through `SOL_SOCKET`,
including nonzero values, clearing, short and zero-length `getsockopt` buffers,
invalid `timeval` input, TCP-level isolation, `dup` aliases, separate sockets,
blocking timeout duration, and nonblocking `EAGAIN` behavior.

## Host Linux

```text
$ cc -std=c11 -O2 -Wall -Wextra -Werror -static socket_probe.c -o probe
$ ./probe
PASS issue309 socket timeout probe
```

## RV64 QEMU

```text
$ riscv64-linux-gnu-gcc -march=rv64gc -mabi=lp64d -std=c11 -O2 \
    -Wall -Wextra -Werror -static socket_probe.c -o probe-rv
$ /root/socket_probe309
PASS issue309 socket timeout probe
PROBE_RC=0
```

The kernel was built with `make rv`. The booted ELF SHA-256 was
`78ff87e9c709652359089d3c97b716cf33d98eccfc7288c882f4bc31d55ea955`.

## LA64 QEMU

The probe was built with the Ubuntu `gcc-14-loongarch64-linux-gnu` toolchain
and the `libc6-dev-loong64-cross` sysroot.

```text
$ /tmp/la-cross-309/root/usr/bin/loongarch64-linux-gnu-gcc-14 \
    -march=loongarch64 -mabi=lp64d --sysroot=/tmp/la-cross-309/root/usr \
    -B/tmp/la-cross-309/root/usr/lib/gcc-cross/loongarch64-linux-gnu/14/ \
    -std=c11 -O2 -Wall -Wextra -Werror -static socket_probe.c -o probe-la
$ /root/socket_probe309
PASS issue309 socket timeout probe
PROBE_RC=0
```

The kernel was built with `make la`. The booted ELF SHA-256 was
`8549dbf81cde45cf0aec89c54c7bfd8af4f687182054dbdaae5416fb2b886d6c`.

## Repository tests

`cargo check -p pulse_syscalls` passed. `cargo test -p pulse_syscalls --lib`
ran 246 tests with 238 passing and eight pre-existing runtime BPF sampling
failures in `validation::bpf_link`. The failure count varies with the existing
sampling-test races. The issue #309 probe is independent of those failures and
passes on Linux, RV64 QEMU, and LA64 QEMU.
