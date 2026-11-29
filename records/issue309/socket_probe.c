/*
 * SO_RCVTIMEO/SO_SNDTIMEO ABI and I/O behavior probe for issue #309.
 *
 * Host build:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -static socket_probe.c -o probe
 * RV64 build:
 *   riscv64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -Werror -static socket_probe.c -o probe-rv
 * LA64 build:
 *   loongarch64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -Werror -static socket_probe.c -o probe-la
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *name)
{
    if (!condition) {
        fprintf(stderr, "FAIL %s (errno=%d)\n", name, errno);
        ++failures;
    }
}

static int set_timeout(int fd, int option, long sec, long usec)
{
    struct timeval tv = {.tv_sec = sec, .tv_usec = usec};
    return setsockopt(fd, SOL_SOCKET, option, &tv, sizeof(tv));
}

static int set_option(int fd, int level, int option, const struct timeval *tv, socklen_t length)
{
    return setsockopt(fd, level, option, tv, length);
}

static int get_timeout(int fd, int level, int option, struct timeval *tv, socklen_t *length)
{
    memset(tv, 0, sizeof(*tv));
    return getsockopt(fd, level, option, tv, length);
}

static void check_timeout(int fd, int option, long sec, long usec, const char *name)
{
    struct timeval tv;
    socklen_t length = sizeof(tv);
    check(set_timeout(fd, option, sec, usec) == 0, name);
    check(get_timeout(fd, SOL_SOCKET, option, &tv, &length) == 0, "getsockopt timeout");
    check(length == sizeof(tv), "timeout length");
    if (tv.tv_sec != sec || tv.tv_usec != usec) {
        fprintf(stderr, "timeout value expected=%ld,%ld got=%ld,%ld\n", sec, usec,
                (long)tv.tv_sec, (long)tv.tv_usec);
        check(0, "timeout value");
    }
}

static void check_partial_get(int fd)
{
    unsigned char bytes[sizeof(struct timeval)];
    memset(bytes, 0x7f, sizeof(bytes));
    socklen_t length = 8;
    check(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, bytes, &length) == 0, "short timeout get");
    check(length == 8, "short timeout length");
    check(bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 0,
          "short timeout prefix");
    check(bytes[8] == 0x7f, "short timeout guard");

    length = 0;
    check(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, NULL, &length) == 0, "zero timeout get");
    check(length == 0, "zero timeout length");
}

static void check_alias_and_isolation(void)
{
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    check(tcp >= 0 && udp >= 0, "socket pair");
    if (tcp < 0 || udp < 0)
        return;

    check_timeout(tcp, SO_RCVTIMEO, 0, 100000, "TCP receive timeout");
    check_timeout(tcp, SO_SNDTIMEO, 0, 200000, "TCP send timeout");
    check_partial_get(tcp);

    int alias = dup(tcp);
    check(alias >= 0, "dup timeout socket");
    if (alias >= 0) {
        struct timeval tv;
        socklen_t length = sizeof(tv);
        check(get_timeout(alias, SOL_SOCKET, SO_RCVTIMEO, &tv, &length) == 0,
              "dup timeout get");
        check(tv.tv_sec == 0 && tv.tv_usec == 100000, "dup timeout value");
        check(set_timeout(alias, SO_RCVTIMEO, 0, 0) == 0, "clear timeout through dup");
        length = sizeof(tv);
        check(get_timeout(tcp, SOL_SOCKET, SO_RCVTIMEO, &tv, &length) == 0,
              "original timeout after dup clear");
        check(tv.tv_sec == 0 && tv.tv_usec == 0, "original observes dup clear");
        check_timeout(tcp, SO_SNDTIMEO, 0, 0, "clear send timeout");
        close(alias);
    }

    struct timeval tv;
    socklen_t length = sizeof(tv);
    check(get_timeout(udp, SOL_SOCKET, SO_RCVTIMEO, &tv, &length) == 0,
          "different socket timeout get");
    check(tv.tv_sec == 0 && tv.tv_usec == 0, "different socket remains clear");
    check_timeout(udp, SO_RCVTIMEO, 0, 100000, "UDP receive timeout");
    check_timeout(udp, SO_RCVTIMEO, 0, 0, "clear UDP receive timeout");

    length = sizeof(tv);
    errno = 0;
    check(get_timeout(tcp, IPPROTO_TCP, SO_RCVTIMEO, &tv, &length) < 0,
          "TCP level timeout isolation");
    errno = 0;
    check(get_timeout(tcp, IPPROTO_TCP, SO_SNDTIMEO, &tv, &length) < 0,
          "TCP send level timeout isolation");
    errno = 0;
    struct timeval requested = {.tv_sec = 0, .tv_usec = 100000};
    check(set_option(tcp, IPPROTO_TCP, SO_RCVTIMEO, &requested, sizeof(requested)) < 0,
          "TCP level timeout setter isolation");
    check(set_option(tcp, IPPROTO_TCP, SO_SNDTIMEO, &requested, sizeof(requested)) < 0,
          "TCP send level timeout setter isolation");

    struct timeval invalid = {.tv_sec = 0, .tv_usec = 1000000};
    errno = 0;
    check(setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &invalid, sizeof(invalid)) < 0,
          "invalid timeval");
    check(errno == EDOM, "invalid timeval errno");
    errno = 0;
    check(setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &invalid, sizeof(invalid) - 1) < 0,
          "short timeval setter");
    check(errno == EINVAL, "short timeval errno");

    close(udp);
    close(tcp);
}

static int connected_pair(int *client, int *peer)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    *client = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || *client < 0)
        return -1;
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    socklen_t length = sizeof(address);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        getsockname(listener, (struct sockaddr *)&address, &length) < 0 ||
        listen(listener, 1) < 0 || connect(*client, (struct sockaddr *)&address, sizeof(address)) < 0) {
        close(listener);
        close(*client);
        return -1;
    }
    *peer = accept(listener, NULL, NULL);
    close(listener);
    return *peer < 0 ? -1 : 0;
}

static uint64_t monotonic_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void check_blocking_behavior(void)
{
    int client = -1;
    int peer = -1;
    check(connected_pair(&client, &peer) == 0, "connected timeout pair");
    if (client < 0 || peer < 0)
        return;

    check(set_timeout(peer, SO_RCVTIMEO, 0, 100000) == 0, "blocking timeout setup");
    char byte;
    uint64_t start = monotonic_ns();
    errno = 0;
    ssize_t result = recv(peer, &byte, sizeof(byte), 0);
    uint64_t elapsed = monotonic_ns() - start;
    check(result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK), "blocking timeout errno");
    check(elapsed >= 50 * 1000000ULL && elapsed < 1000 * 1000000ULL,
          "blocking timeout duration");

    int flags = fcntl(peer, F_GETFL, 0);
    check(flags >= 0 && fcntl(peer, F_SETFL, flags | O_NONBLOCK) == 0, "nonblocking setup");
    start = monotonic_ns();
    errno = 0;
    result = recv(peer, &byte, sizeof(byte), 0);
    elapsed = monotonic_ns() - start;
    check(result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK), "nonblocking timeout errno");
    check(elapsed < 50 * 1000000ULL, "nonblocking does not wait");
    close(peer);
    close(client);
}

int main(int argc, char **argv)
{
    (void)argv;
    check_alias_and_isolation();
    if (argc == 1)
        check_blocking_behavior();
    if (failures != 0)
        fprintf(stderr, "FAIL issue309 failures=%d\n", failures);
    else
        puts("PASS issue309 socket timeout probe");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
