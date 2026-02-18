#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

// 1. Unified Event Struct for both Exec & Network
struct tartarus_event {
    u8 event_type;   // 1 = EXEC, 2 = NET
    u8 _pad[7];      // Memory alignment for Rust
    u64 ts;
    u32 pid;
    u32 ppid;
    u8 comm[16];
    u8 filename[128];
    u32 daddr;       // IPv4 Destination
    u16 dport;       // Destination Port
    u16 _pad2;
};

// 2. High-Speed Telemetry Ring Buffer
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} telemetry_ringbuf SEC(".maps");

// 3. The Kill Switch: Shared Blocklist Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, u8);
    __uint(max_entries, 1024);
} blocklist SEC(".maps");

// 4. Execution Hook & Mitigation Engine
SEC("lsm/bprm_check_security")
int BPF_PROG(tartarus_bprm_check, struct linux_binprm *bprm)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    u32 tgid = id;
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u32 ppid = BPF_CORE_READ(task, real_parent, tgid);

    // --- ACTIVE MITIGATION ---
    // Check if the Parent PID or PID is in our blocklist. 
    // If it is, kill the execution instantly with -EPERM.
    u8 *blocked = bpf_map_lookup_elem(&blocklist, &pid);
    if (blocked && *blocked == 1) return -1; 
    
    blocked = bpf_map_lookup_elem(&blocklist, &ppid);
    if (blocked && *blocked == 1) return -1; 

    // --- TELEMETRY ---
    struct tartarus_event *e = bpf_ringbuf_reserve(&telemetry_ringbuf, sizeof(*e), 0);
    if (!e) return 0;

    e->event_type = 1; // EXEC
    e->ts = bpf_ktime_get_ns();
    e->pid = pid;
    e->ppid = ppid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), bprm->filename);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// 5. Network Hook (Outbound TCP)
SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tartarus_tcp_connect, struct sock *sk)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    u32 tgid = id;
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u32 ppid = BPF_CORE_READ(task, real_parent, tgid);

    struct tartarus_event *e = bpf_ringbuf_reserve(&telemetry_ringbuf, sizeof(*e), 0);
    if (!e) return 0;

    e->event_type = 2; // NET
    e->ts = bpf_ktime_get_ns();
    e->pid = pid;
    e->ppid = ppid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // Extract IP and Port from kernel socket struct
    e->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    e->dport = BPF_CORE_READ(sk, __sk_common.skc_dport);

    bpf_ringbuf_submit(e, 0);
    return 0;
}
