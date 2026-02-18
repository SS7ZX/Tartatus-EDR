#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

// The Kernel Kill-Switch Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, u8);
} blocklist SEC(".maps");

// Telemetry Ring Buffer
struct event_t {
    u32 pid;
    u32 event_type; // 1 = EXEC, 2 = NET, 3 = FILE
    u64 ts;
    char comm[16];
    char filename[32]; 
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} telemetry SEC(".maps");


// --- 1. PROCESS VELOCITY GUARD ---
SEC("lsm/bprm_check_security")
int BPF_PROG(tartarus_bprm_check, struct linux_binprm *bprm)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u8 *blocked = bpf_map_lookup_elem(&blocklist, &pid);
    
    if (blocked) return -1; // -EPERM: Execution Denied

    struct event_t *e = bpf_ringbuf_reserve(&telemetry, sizeof(*e), 0);
    if (e) {
        e->event_type = 1;
        e->pid = pid;
        e->ts = bpf_ktime_get_ns();
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}

// --- 2. FILE INTEGRITY MONITORING (FIM) ---
SEC("lsm/file_open")
int BPF_PROG(tartarus_file_open, struct file *file)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    int flags;
    
    // Read the file access flags (O_ACCMODE = 3)
    bpf_core_read(&flags, sizeof(flags), &file->f_flags);

    // If it's Read-Only (0), we don't care. Let it pass.
    if ((flags & 3) == 0) return 0; 

    // Extract the dentry (filename) being opened
    struct dentry *dentry;
    struct qstr d_name;
    bpf_core_read(&dentry, sizeof(dentry), &file->f_path.dentry);
    bpf_core_read(&d_name, sizeof(d_name), &dentry->d_name);
    
    char fname[32] = {0};
    bpf_probe_read_kernel_str(&fname, sizeof(fname), d_name.name);

    // Check if the filename matches our protected list (shadow / passwd)
    bool block = false;
    if (fname[0] == 's' && fname[1] == 'h' && fname[2] == 'a' && fname[3] == 'd' && fname[4] == 'o' && fname[5] == 'w' && fname[6] == '\0') block = true;
    if (fname[0] == 'p' && fname[1] == 'a' && fname[2] == 's' && fname[3] == 's' && fname[4] == 'w' && fname[5] == 'd' && fname[6] == '\0') block = true;

    if (block) {
        struct event_t *e = bpf_ringbuf_reserve(&telemetry, sizeof(*e), 0);
        if (e) {
            e->event_type = 3;
            e->pid = pid;
            e->ts = bpf_ktime_get_ns();
            bpf_get_current_comm(&e->comm, sizeof(e->comm));
            __builtin_memcpy(e->filename, fname, sizeof(e->filename));
            bpf_ringbuf_submit(e, 0);
        }
        return -1; // -EPERM: File Access Denied
    }
    return 0;
}
