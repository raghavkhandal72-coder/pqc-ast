/*
 * tls_uprobe.c — eBPF uprobes on OpenSSL to observe crypto actually
 * used at runtime, for correlation with pqc-ast static findings
 * (`pqc-ast scan . --runtime-log events.jsonl`).
 *
 * Hooks:
 *   SSL_write / SSL_read        — TLS application data path
 *   EVP_DigestInit_ex           — hash algorithm selection (arg2 = EVP_MD*)
 *   EVP_EncryptInit_ex          — cipher selection (arg2 = EVP_CIPHER*)
 *   RSA_generate_key_ex         — classical RSA key generation
 *   EVP_PKEY_keygen_init        — generic keygen entry
 *
 * Events go to a ring buffer; a userspace loader (libbpf skeleton or
 * bpftool) prints them as JSON lines:
 *   {"pid":1234,"comm":"app","algorithm":"RSA","func":"RSA_generate_key_ex"}
 *
 * Freestanding build (no libbpf headers required):
 *   clang -O2 -g -target bpf -c tls_uprobe.c -o tls_uprobe.o
 * Loading needs root/CAP_BPF and a libbpf-based loader; see README.md.
 * This file is compile-verified in CI/dev; it is NOT loaded by
 * pqc-ast itself.
 */

#include <linux/bpf.h>
#include <linux/types.h>

/* ---- minimal libbpf-style definitions (vendored, freestanding) ---- */

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

struct pt_regs_min {
    unsigned long r15, r14, r13, r12, rbp, rbx;
    unsigned long r11, r10, r9, r8, rax, rcx, rdx, rsi, rdi;
    unsigned long orig_rax, rip, cs, eflags, rsp, ss;
};
/* x86-64 SysV argument registers (uprobes on other arches need the
 * equivalent PT_REGS_PARM macros from libbpf's bpf_tracing.h). */
#define PARM1(ctx) ((ctx)->rdi)
#define PARM2(ctx) ((ctx)->rsi)

static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_submit;
static __u64 (*bpf_get_current_pid_tgid)(void) =
    (void *)BPF_FUNC_get_current_pid_tgid;
static long (*bpf_get_current_comm)(void *buf, __u32 size) =
    (void *)BPF_FUNC_get_current_comm;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size,
                                       const void *unsafe_ptr) =
    (void *)BPF_FUNC_probe_read_user_str;

/* Ring buffer map (libbpf BTF-style definition). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* Algorithm ids shared with the userspace printer; the printer maps
 * them to pqc-ast canonical names (RSA, SHA-1, ...). */
enum alg_id {
    ALG_UNKNOWN = 0,
    ALG_TLS_DATA = 1,   /* SSL_read/SSL_write: TLS in use */
    ALG_RSA = 2,
    ALG_EVP_DIGEST = 3, /* name resolved from EVP_MD pointer by loader */
    ALG_EVP_CIPHER = 4,
    ALG_KEYGEN = 5,
};

struct event {
    __u32 pid;
    __u32 alg;
    char comm[16];
    char detail[32]; /* e.g. EVP object name when readable */
};

static __always_inline int emit(__u32 alg, const void *name_ptr)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->alg = alg;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    e->detail[0] = '\0';
    if (name_ptr)
        bpf_probe_read_user_str(e->detail, sizeof(e->detail), name_ptr);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("uprobe/SSL_write")
int BPF_KPROBE_SSL_write(struct pt_regs_min *ctx)
{
    (void)ctx;
    return emit(ALG_TLS_DATA, 0);
}

SEC("uprobe/SSL_read")
int BPF_KPROBE_SSL_read(struct pt_regs_min *ctx)
{
    (void)ctx;
    return emit(ALG_TLS_DATA, 0);
}

/* EVP_MD / EVP_CIPHER objects start with a nid int; the printable
 * name is not at a fixed offset across OpenSSL versions, so we emit
 * the event and let the loader resolve the pointer via
 * OBJ_nid2sn(EVP_MD_nid(...)) in the target's symbol space, or
 * correlate by timestamp with the app's own logs. Honest limit:
 * algorithm *names* for EVP hooks need loader-side resolution. */
SEC("uprobe/EVP_DigestInit_ex")
int BPF_KPROBE_EVP_DigestInit_ex(struct pt_regs_min *ctx)
{
    (void)PARM2(ctx);
    return emit(ALG_EVP_DIGEST, 0);
}

SEC("uprobe/EVP_EncryptInit_ex")
int BPF_KPROBE_EVP_EncryptInit_ex(struct pt_regs_min *ctx)
{
    (void)PARM2(ctx);
    return emit(ALG_EVP_CIPHER, 0);
}

SEC("uprobe/RSA_generate_key_ex")
int BPF_KPROBE_RSA_generate_key_ex(struct pt_regs_min *ctx)
{
    (void)ctx;
    return emit(ALG_RSA, 0);
}

SEC("uprobe/EVP_PKEY_keygen_init")
int BPF_KPROBE_EVP_PKEY_keygen_init(struct pt_regs_min *ctx)
{
    (void)ctx;
    return emit(ALG_KEYGEN, 0);
}

char LICENSE[] SEC("license") = "GPL";
