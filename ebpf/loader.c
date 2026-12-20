/*
 * loader.c — minimal raw-syscall eBPF loader / capability probe for
 * pqc-ast's tls_uprobe program. No libbpf dependency: it issues
 * bpf(2) syscalls directly.
 *
 * What it does, in order, printing the exact errno of each step:
 *   1. BPF_MAP_CREATE  (array map)          — needs CAP_BPF/CAP_SYS_ADMIN
 *   2. BPF_PROG_LOAD   (kprobe program, r0=0; return) with GPL license
 *   3. perf_event_open uprobe attach attempt on a target function
 *      (default: this binary's own `target_function`), then triggers
 *      it and reports whether an event path was established.
 *
 * On a privileged host (root with CAP_BPF + CAP_PERFMON, or
 * kernel.unprivileged_bpf_disabled=0) steps 1-2 succeed; full
 * tls_uprobe.o loading (ELF relocations, ringbuf map, 6 uprobes on
 * libssl) is normally done with a libbpf skeleton — see README.md.
 * This loader exists to (a) prove exactly which step is blocked in
 * restricted environments and (b) provide a dependency-free starting
 * point.
 *
 * Build:  cc -O2 -Wall -o loader loader.c
 * Run:    ./loader [--self-test]
 *         --self-test prints PASS/FAIL lines per step and exits 0
 *         only if map creation AND program load succeeded (used by
 *         the ebpf-test CI job on a real kernel with sudo).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static long bpf(enum bpf_cmd cmd, union bpf_attr *attr) {
    return syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

__attribute__((noinline)) int target_function(int x) { return x + 1; }

/* File offset of `addr` within /proc/self/exe, for perf_event_open
 * uprobe config2 (must be a file offset, not a virtual address;
 * matters for PIE binaries). Returns 0 if it cannot be resolved. */
static uint64_t exe_file_offset(const void *addr) {
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n < 0)
        return 0;
    exe[n] = '\0';
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return 0;
    char line[8192];
    uint64_t result = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long start, end, off;
        char perms[8];
        char path[4096] = {0};
        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s %4095[^\n]", &start, &end,
                   perms, &off, path) < 5)
            continue;
        /* path may have leading spaces */
        char *pp = path;
        while (*pp == ' ')
            pp++;
        if (strcmp(pp, exe) != 0)
            continue;
        uintptr_t a = (uintptr_t)addr;
        if (a >= start && a < end) {
            result = (uint64_t)(a - start + off);
            break;
        }
    }
    fclose(f);
    return result;
}

int main(int argc, char **argv) {
    int self_test = (argc > 1 && strcmp(argv[1], "--self-test") == 0);
    printf("euid=%d\n", geteuid());

    /* 1. Create an array map. */
    union bpf_attr map_attr;
    memset(&map_attr, 0, sizeof(map_attr));
    map_attr.map_type = BPF_MAP_TYPE_ARRAY;
    map_attr.key_size = 4;
    map_attr.value_size = 8;
    map_attr.max_entries = 1;
    long map_fd = bpf(BPF_MAP_CREATE, &map_attr);
    if (map_fd < 0) {
        printf("BPF_MAP_CREATE failed: errno=%d (%s)\n", errno, strerror(errno));
        if (self_test)
            printf("FAIL map-created\n");
    } else {
        printf("BPF_MAP_CREATE ok: fd=%ld\n", map_fd);
        if (self_test)
            printf("PASS map-created\n");
    }

    /* 2. Load a minimal kprobe program: r0 = 0; exit. */
    struct bpf_insn insns[] = {
        {.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0},
        {.code = BPF_JMP | BPF_EXIT},
    };
    char license[] = "GPL";
    char log_buf[8192];
    union bpf_attr prog_attr;
    memset(&prog_attr, 0, sizeof(prog_attr));
    prog_attr.prog_type = BPF_PROG_TYPE_KPROBE;
    prog_attr.insns = (uint64_t)(uintptr_t)insns;
    prog_attr.insn_cnt = sizeof(insns) / sizeof(insns[0]);
    prog_attr.license = (uint64_t)(uintptr_t)license;
    prog_attr.log_buf = (uint64_t)(uintptr_t)log_buf;
    prog_attr.log_size = sizeof(log_buf);
    prog_attr.log_level = 1;
    long prog_fd = bpf(BPF_PROG_LOAD, &prog_attr);
    if (prog_fd < 0) {
        printf("BPF_PROG_LOAD failed: errno=%d (%s)\n", errno, strerror(errno));
        if (log_buf[0])
            printf("verifier log: %s\n", log_buf);
        if (self_test)
            printf("FAIL program-loaded\n");
    } else {
        printf("BPF_PROG_LOAD ok: fd=%ld\n", prog_fd);
        if (self_test)
            printf("PASS program-loaded\n");
    }

    /* 3. perf_event_open uprobe on target_function in /proc/self/exe.
     * config1 = path, config2 = file offset of the function. */
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_TRACEPOINT; /* placeholder; uprobe PMU type is
                                      dynamic (/sys/bus/event_source/
                                      devices/uprobe/type) */
    pe.size = sizeof(pe);
    /* Read the real uprobe PMU type when available. */
    int type_fd = open("/sys/bus/event_source/devices/uprobe/type", O_RDONLY);
    if (type_fd >= 0) {
        char buf[32] = {0};
        if (read(type_fd, buf, sizeof(buf) - 1) > 0)
            pe.type = (uint32_t)atoi(buf);
        close(type_fd);
    }
    pe.config1 = (uint64_t)(uintptr_t)"/proc/self/exe";
    pe.config2 = exe_file_offset((const void *)&target_function);
    pe.sample_period = 1;
    pe.wakeup_events = 1;
    long pe_fd = syscall(SYS_perf_event_open, &pe, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (pe_fd < 0) {
        printf("perf_event_open(uprobe) failed: errno=%d (%s)\n", errno,
               strerror(errno));
        if (self_test)
            printf("FAIL uprobe-attached\n");
    } else {
        printf("perf_event_open(uprobe) ok: fd=%ld\n", pe_fd);
        if (prog_fd >= 0) {
            if (ioctl((int)pe_fd, PERF_EVENT_IOC_SET_BPF, (int)prog_fd) < 0)
                printf("PERF_EVENT_IOC_SET_BPF failed: errno=%d (%s)\n", errno,
                       strerror(errno));
            else {
                printf("PERF_EVENT_IOC_SET_BPF ok \u2014 uprobe attached\n");
                if (self_test)
                    printf("PASS uprobe-attached\n");
            }
        }
        ioctl((int)pe_fd, PERF_EVENT_IOC_ENABLE, 0);
        volatile int sink = target_function(41);
        printf("triggered target_function -> %d\n", sink);
        ioctl((int)pe_fd, PERF_EVENT_IOC_DISABLE, 0);
        close((int)pe_fd);
    }

    if (self_test && map_fd >= 0 && prog_fd >= 0)
        printf("PASS ebpf-self-test\n");
    if (map_fd >= 0)
        close((int)map_fd);
    if (prog_fd >= 0)
        close((int)prog_fd);
    return (map_fd >= 0 && prog_fd >= 0) ? 0 : 1;
}
