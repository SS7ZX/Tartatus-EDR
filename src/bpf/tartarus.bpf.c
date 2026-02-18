#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

volatile const u32 agent_pid = 0;

struct event {
    u32 pid;
    char comm[16];
    char filename[128];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} telemetry SEC(".maps");

SEC("tp/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == agent_pid) return 0;

    char filename[128];
    bpf_probe_read_user_str(&filename, sizeof(filename), (char *)ctx->args[1]);

    // Detection Logic: Sniper accuracy for sensitive system files
    bool is_critical = false;
    if (filename[0] == '/' && filename[1] == 'e' && filename[2] == 't' && filename[3] == 'c') {
        if (filename[5] == 's' || filename[5] == 'p' || filename[5] == 'r') is_critical = true;
    }

    if (is_critical) {
        bpf_send_signal(9); // Immediate SIGKILL

        struct event *e = bpf_ringbuf_reserve(&telemetry, sizeof(*e), 0);
        if (e) {
            e->pid = pid;
            bpf_get_current_comm(&e->comm, sizeof(e->comm));
            bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), filename);
            bpf_ringbuf_submit(e, 0);
        }
    }
    return 0;
}
