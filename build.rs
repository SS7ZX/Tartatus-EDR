use libbpf_cargo::SkeletonBuilder;
use std::env;
use std::path::PathBuf;

fn main() {
    let mut out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    out.push("tartarus.skel.rs");

    let bpf_src = "src/bpf/tartarus.bpf.c";
    
    // Tell Cargo to recompile if the C file changes
    println!("cargo:rerun-if-changed={}", bpf_src);

    SkeletonBuilder::new()
        .source(bpf_src)
        .build_and_generate(&out)
        .expect("\n\n[!!!] eBPF COMPILATION FAILED [!!!]\nCheck if vmlinux.h is missing in src/bpf/ or if there is a C syntax error.\n");
}
