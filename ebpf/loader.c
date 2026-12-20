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
 * Run:    ./loader [path-to-binary-with-target_function]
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

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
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
    } else {
        printf("BPF_MAP_CREATE ok: fd=%ld\n", map_fd);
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
    } else {
        printf("BPF_PROG_LOAD ok: fd=%ld\n", prog_fd);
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
    pe.config2 = (uint64_t)(uintptr_t)&target_function; /* offset approx:
        for PIE this must be the file offset; a real loader resolves
        it from the ELF symbol table */
    pe.sample_period = 1;
    pe.wakeup_events = 1;
    long pe_fd = syscall(SYS_perf_event_open, &pe, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (pe_fd < 0) {
        printf("perf_event_open(uprobe) failed: errno=%d (%s)\n", errno,
               strerror(errno));
    } else {
        printf("perf_event_open(uprobe) ok: fd=%ld\n", pe_fd);
        if (prog_fd >= 0) {
            if (ioctl((int)pe_fd, PERF_EVENT_IOC_SET_BPF, (int)prog_fd) < 0)
                printf("PERF_EVENT_IOC_SET_BPF failed: errno=%d (%s)\n", errno,
                       strerror(errno));
            else
                printf("PERF_EVENT_IOC_SET_BPF ok — uprobe attached\n");
        }
        ioctl((int)pe_fd, PERF_EVENT_IOC_ENABLE, 0);
        volatile int sink = target_function(41);
        printf("triggered target_function -> %d\n", sink);
        ioctl((int)pe_fd, PERF_EVENT_IOC_DISABLE, 0);
        close((int)pe_fd);
    }

    if (map_fd >= 0)
        close((int)map_fd);
    if (prog_fd >= 0)
        close((int)prog_fd);
    return (map_fd >= 0 && prog_fd >= 0) ? 0 : 1;
}
