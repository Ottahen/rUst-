// SPDX-License-Identifier: GPL-2.0

//! Full kernel access demonstration: proc file, task walk, memory read, allocation.

use kernel::{
    alloc::{flags::GFP_KERNEL, KBox, KValloc},
    c_str, file, fs, io_buffer::{IoBufferReader, IoBufferWriter},
    prelude::*,
    sync::{Arc, ArcBorrow},
    task::Task,
    Error, ThisModule,
};

module! {
    type: KernelAccessModule,
    name: b"kernel_access_full",
    author: b"Security Researcher",
    description: b"Full kernel access: read memory, walk tasks, allocate memory",
    license: b"GPL",
}

struct ProcFileData {
    dummy: u32,
}

struct KernelAccessModule {
    _proc_file: Arc<fs::ProcFile<ProcFileData>>,
}

impl kernel::Module for KernelAccessModule {
    fn init(_name: &'static CStr, _module: &'static ThisModule) -> Result<Self> {
        pr_info!("[full] Kernel access module loaded (Rust)");

        let data = Arc::try_new(ProcFileData { dummy: 0xdeadc0de }, GFP_KERNEL)?;
        let proc = fs::ProcFile::create(
            c_str!("kernel_access"),
            file::Operations::new(data.clone()),
            &fs::ProcFileOptions::default(),
        )?;

        pr_info!("[full] Created /proc/kernel_access");
        Ok(KernelAccessModule { _proc_file: proc })
    }
}

impl Drop for KernelAccessModule {
    fn drop(&mut self) {
        pr_info!("[full] Kernel access module unloaded");
    }
}

impl file::Operations for ProcFileData {
    type OpenData = ();
    type LockData = ();

    fn open(_ctx: &(), _file: &file::File) -> Result<Self::OpenData> {
        Ok(())
    }

    fn write(
        this: ArcBorrow<'_, Self>,
        _file: &file::File,
        reader: &mut impl IoBufferReader,
        _offset: u64,
    ) -> Result<usize> {
        let mut buf = KBox::new_uninit(reader.len(), GFP_KERNEL)?;
        let buf = buf.write(reader.read_all()?);
        let cmd_str = core::str::from_utf8(buf.as_ref()).map_err(|_| Error::EINVAL)?;

        let parts: Vec<&str> = cmd_str.trim().split_whitespace().collect();
        if parts.is_empty() {
            return Ok(0);
        }

        match parts[0] {
            "read" => handle_read(parts.get(1), parts.get(2)),
            "walk" => handle_walk(),
            "alloc" => handle_alloc(),
            _ => pr_warn!("[full] Unknown command: {}", parts[0]),
        }
        Ok(reader.len())
    }

    fn read(
        this: ArcBorrow<'_, Self>,
        _file: &file::File,
        writer: &mut impl IoBufferWriter,
        offset: u64,
    ) -> Result<usize> {
        let help = format!(
            "Kernel access commands:\n  read <hex_addr> <len>\n  walk\n  alloc\nState: {:x}\n",
            this.dummy,
        );
        let bytes = help.as_bytes();
        let start = offset as usize;
        if start >= bytes.len() {
            return Ok(0);
        }
        let len = core::cmp::min(writer.len(), bytes.len() - start);
        writer.write_slice(&bytes[start..start + len])?;
        Ok(len)
    }
}

fn handle_read(addr_opt: Option<&&str>, len_opt: Option<&&str>) {
    let addr_str = match addr_opt {
        Some(s) => s,
        None => return pr_err!("[full] Missing address"),
    };
    let len_str = match len_opt {
        Some(s) => s,
        None => return pr_err!("[full] Missing length"),
    };
    let addr = usize::from_str_radix(addr_str.trim_start_matches("0x"), 16).map_err(|_| ());
    let addr = match addr {
        Ok(a) => a,
        Err(_) => return pr_err!("[full] Invalid address: {}", addr_str),
    };
    let len = match len_str.parse::<usize>() {
        Ok(l) if l > 0 && l <= 4096 => l,
        _ => return pr_err!("[full] Length must be 1..4096"),
    };

    // Basic kernel space check (x86_64)
    if addr < 0xffff800000000000 {
        return pr_err!("[full] Address not in kernel space");
    }

    pr_info!("[full] Reading {} bytes from {:#x}", len, addr);
    let ptr = addr as *const u8;
    let mut out = Vec::new();
    for i in 0..len {
        // SAFETY: Address assumed valid kernel mapping – demonstration only.
        let byte = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        out.push(byte);
    }
    pr_info!("[full] Data (hex, first 64): {:02x?}", &out[..out.len().min(64)]);
}

fn handle_walk() {
    pr_info!("[full] Process list:");
    let current = kernel::current();
    pr_info!("[full] Current: PID {} ({})", current.pid().to_i32(), current.comm());

    let mut count = 0;
    kernel::tasks::for_each_process(|task: &Task| {
        if count < 20 {
            pr_info!("[full]   PID {}: {}", task.pid().to_i32(), task.comm());
        }
        count += 1;
    });
    pr_info!("[full] ... ({} total tasks)", count);
}

fn handle_alloc() {
    const SIZE: usize = 256;
    match KValloc::new(SIZE, GFP_KERNEL) {
        Ok(alloc) => {
            let ptr = alloc.as_ptr();
            pr_info!("[full] Allocated {} bytes at {:#p}", SIZE, ptr);
            for i in 0..SIZE {
                unsafe { (ptr as *mut u8).add(i).write((i & 0xff) as u8) };
            }
            // Memory freed when `alloc` drops
        }
        Err(e) => pr_err!("[full] Allocation failed: {}", e),
    }
}