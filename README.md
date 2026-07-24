# Writing a Linux Kernel Module in Rust for Kernel Access

This guide provides a minimal, safe example of a Linux kernel module written in Rust using the official **Rust for Linux** project. The module runs in kernel space and demonstrates basic kernel access. LET'S START.

## Prerequisites

- Linux kernel (≥ 6.1) built with `CONFIG_RUST=y` and `CONFIG_SAMPLE_RUST_MINIMAL=m`
- Rust nightly toolchain (`rustc`, `cargo`) and `bindgen`
- Kernel source tree with Rust support enabled
- LLVM/Clang (for `LLVM=1` build)

## Code: `kernel_access_module.rs`

Place the following code in `samples/rust/` within the kernel source tree:

```rust
// SPDX-License-Identifier: GPL-2.0

//! A simple kernel module that demonstrates kernel access from Rust.

use kernel::prelude::*;

module! {
    type: KernelAccessModule,
    name: b"kernel_access",
    author: b"Your Name",
    description: b"Example of kernel access using Rust",
    license: b"GPL",
}

struct KernelAccessModule;

impl kernel::Module for KernelAccessModule {
    fn init(_name: &'static CStr, _module: &'static ThisModule) -> Result<Self> {
        pr_info!("Rust kernel module loaded: Accessing kernel space from Rust!");
        pr_info!("Current PID: {}", kernel::current().pid().to_i32());
        pr_info!("Jiffies: {}", kernel::jiffies());
        Ok(KernelAccessModule)
    }
}

impl Drop for KernelAccessModule {
    fn drop(&mut self) {
        pr_info!("Rust kernel module unloaded: Goodbye from kernel space.");
    }
}
