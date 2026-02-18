# Tartarus EDR 🛡️

**Tartarus** is a kernel-level Endpoint Detection and Response (EDR) agent built with **Rust** and **eBPF**. It operates within the Linux kernel to provide real-time monitoring and active intervention against unauthorized file access.

## 🚀 Features
* **Kernel-Space Monitoring:** Leverages eBPF tracepoints on `sys_enter_openat` for zero-latency syscall interception.
* **Active Intervention:** Issues immediate `SIGKILL` signals to processes attempting to access sensitive system files.
* **Discord Telemetry:** Forwards rich-embed alerts to a Discord Forum via webhooks, providing real-time visibility into threats.
* **Self-Defense:** Built-in PID-awareness to prevent the agent from intercepting its own operations.

## 🛡️ Protected Targets
The agent currently monitors and protects:
- `/etc/shadow` (User Passwords)
- `/etc/passwd` (User Information)
- `/etc/sudoers` (Privilege Escalation)
- `~/.ssh/*` (Private Keys)

## 🛠️ Technical Stack
- **C (eBPF):** Kernel-side logic and tracepoint hooks.
- **Rust:** User-space control plane, telemetry management, and Discord integration.
- **libbpf-rs:** For loading and managing BPF objects.
- **Tokio:** Asynchronous runtime for high-performance network uplink.

## 📦 Installation & Usage
1. **Prerequisites:** Ensure you have `clang`, `libbpf-dev`, and the Rust toolchain installed.
2. **Build:**
   \`\`\`bash
   cargo build --release
   \`\`\`
3. **Run:**
   \`\`\`bash
   sudo ./target/release/tartarus-agent
   \`\`\`

## 📝 Disclaimer
This project is for educational and research purposes only. Unauthorized use on systems you do not own is strictly prohibited.
