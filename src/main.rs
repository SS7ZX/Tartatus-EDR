use libbpf_rs::skel::{SkelBuilder, OpenSkel, Skel};
use libbpf_rs::RingBufferBuilder;
use anyhow::Result;
use std::time::Duration;

include!(concat!(env!("OUT_DIR"), "/tartarus.skel.rs"));

const DISCORD_WEBHOOK: &str = "https://discord.com/api/webhooks/1473712032044945499/F-poGqG0Ex5IlZKYKPD19jv6O7NfWrwphdJZMdno-DOdIMcTJoOB7_LQFu-CyXPPY6gi";

#[repr(C)]
struct Event {
    pid: u32,
    comm: [u8; 16],
    filename: [u8; 128],
}

#[tokio::main]
async fn main() -> Result<()> {
    println!("\x1b[1;35m[SYSTEM] TARTARUS EDR v3.1.0 - INITIALIZING\x1b[0m");

    let skel_builder = TartarusSkelBuilder::default();
    let mut open_skel = skel_builder.open()?;

    let my_pid = std::process::id();
    open_skel.rodata_mut().agent_pid = my_pid;

    let mut skel = open_skel.load()?;
    skel.attach()?;

    println!("\x1b[1;32m[+] KERNEL SHIELD ACTIVE (PID: {})\x1b[0m", my_pid);

    let telemetry_map = skel.obj.map("telemetry").expect("telemetry map not found");
    let http_client = reqwest::Client::new();
    let mut rb_builder = RingBufferBuilder::new();

    rb_builder.add(&telemetry_map, move |data| {
        let event = unsafe { &*(data.as_ptr() as *const Event) };
        let comm = std::str::from_utf8(&event.comm).unwrap_or("???").trim_matches(char::from(0)).to_string();
        let file = std::str::from_utf8(&event.filename).unwrap_or("???").trim_matches(char::from(0)).to_string();
        
        println!("\x1b[1;31m[!] THREAT NEUTRALIZED: {} (PID {}) -> {}\x1b[0m", comm, event.pid, file);

        let client = http_client.clone();
        
        // Professional Rich Embed Payload
        let payload = serde_json::json!({
            "thread_name": "Tartarus-Security-Alerts",
            "embeds": [{
                "title": "🚨 Tartarus Intervention",
                "color": 15548997, // Red
                "description": "Kernel-level block triggered by unauthorized file access.",
                "fields": [
                    { "name": "Process Name", "value": format!("`{}`", comm), "inline": true },
                    { "name": "Process PID", "value": format!("`{}`", event.pid), "inline": true },
                    { "name": "Target File", "value": format!("`{}`", file), "inline": false }
                ],
                "footer": { "text": "Tartarus EDR • Operational" },
                "timestamp": chrono::Utc::now().to_rfc3339()
            }]
        });

        tokio::spawn(async move {
            let _ = client.post(DISCORD_WEBHOOK).json(&payload).send().await;
        });
        0
    })?;

    let rb = rb_builder.build()?;
    loop {
        rb.poll(Duration::from_millis(100))?;
    }
}
