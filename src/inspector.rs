use std::collections::HashSet;

use crate::json::json_str;

#[derive(Debug, Clone)]
pub struct SegmentInfo {
    pub p_type: String,
    pub flags: String,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub sh_type: String,
    pub category: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub pct: f64,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone)]
pub struct HardeningMatrix {
    pub pie: String,
    pub nx: String,
    pub relro: String,
    pub canary: String,
    pub fortify: String,
    pub stripped: String,
}

#[derive(Debug, Clone)]
pub struct CategoryBreakdown {
    pub code_bytes: u64,
    pub rodata_bytes: u64,
    pub data_bytes: u64,
    pub dynamic_bytes: u64,
    pub debug_sym_bytes: u64,
    pub other_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ElfReport {
    pub filename: String,
    pub file_size: u64,
    pub score: u32,
    pub verdict: String,
    pub elf_class: String,
    pub endianness: String,
    pub elf_type: String,
    pub machine: String,
    pub entry_point: String,
    pub interpreter: String,
    pub hardening: HardeningMatrix,
    pub needed_libs: Vec<String>,
    pub rpath: String,
    pub runpath: String,
    pub unsafe_symbols: Vec<String>,
    pub reclaimable_bytes: u64,
    pub breakdown: CategoryBreakdown,
    pub segments: Vec<SegmentInfo>,
    pub sections: Vec<SectionInfo>,
    pub findings: Vec<Finding>,
    pub layout_svg: String,
    pub hardening_script: String,
    pub markdown_report: String,
}

fn read_u16(data: &[u8], off: usize, le: bool) -> Result<u16, String> {
    if off + 2 > data.len() {
        return Err("Unexpected EOF reading u16".to_string());
    }
    let arr = [data[off], data[off + 1]];
    Ok(if le { u16::from_le_bytes(arr) } else { u16::from_be_bytes(arr) })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Result<u32, String> {
    if off + 4 > data.len() {
        return Err("Unexpected EOF reading u32".to_string());
    }
    let arr = [data[off], data[off + 1], data[off + 2], data[off + 3]];
    Ok(if le { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) })
}

fn read_u64(data: &[u8], off: usize, le: bool) -> Result<u64, String> {
    if off + 8 > data.len() {
        return Err("Unexpected EOF reading u64".to_string());
    }
    let arr = [
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ];
    Ok(if le { u64::from_le_bytes(arr) } else { u64::from_be_bytes(arr) })
}

fn read_cstr(data: &[u8], start: usize) -> String {
    if start >= data.len() {
        return String::new();
    }
    let mut end = start;
    while end < data.len() && data[end] != 0 && end - start < 256 {
        end += 1;
    }
    String::from_utf8_lossy(&data[start..end]).to_string()
}

fn p_type_name(pt: u32) -> String {
    match pt {
        0 => "PT_NULL".to_string(),
        1 => "PT_LOAD".to_string(),
        2 => "PT_DYNAMIC".to_string(),
        3 => "PT_INTERP".to_string(),
        4 => "PT_NOTE".to_string(),
        6 => "PT_PHDR".to_string(),
        7 => "PT_TLS".to_string(),
        0x6474e550 => "PT_GNU_EH_FRAME".to_string(),
        0x6474e551 => "PT_GNU_STACK".to_string(),
        0x6474e552 => "PT_GNU_RELRO".to_string(),
        0x6474e553 => "PT_GNU_PROPERTY".to_string(),
        other => format!("0x{:x}", other),
    }
}

fn sh_type_name(st: u32) -> String {
    match st {
        0 => "NULL".to_string(),
        1 => "PROGBITS".to_string(),
        2 => "SYMTAB".to_string(),
        3 => "STRTAB".to_string(),
        4 => "RELA".to_string(),
        5 => "HASH".to_string(),
        6 => "DYNAMIC".to_string(),
        7 => "NOTE".to_string(),
        8 => "NOBITS".to_string(),
        11 => "DYNSYM".to_string(),
        14 => "INIT_ARRAY".to_string(),
        15 => "FINI_ARRAY".to_string(),
        0x6ffffff6 => "GNU_HASH".to_string(),
        0x6ffffffe => "VERNEED".to_string(),
        0x6fffffff => "VERSYM".to_string(),
        other => format!("0x{:x}", other),
    }
}

fn classify_section(name: &str, sh_type: u32) -> &'static str {
    if name.starts_with(".debug") || name == ".symtab" || name == ".strtab" || name.starts_with(".zdebug") {
        "Debug & Symbols"
    } else if name == ".text" || name == ".init" || name == ".fini" || name.starts_with(".plt") {
        "Code"
    } else if name == ".rodata" || name == ".eh_frame" || name == ".eh_frame_hdr" || name == ".gcc_except_table" {
        "RoData"
    } else if name == ".dynsym" || name == ".dynstr" || name == ".dynamic" || name.starts_with(".rela") || name.starts_with(".got") || name == ".gnu.hash" || name == ".interp" {
        "Dynamic Linker"
    } else if name == ".data" || name == ".bss" || name.starts_with(".data.") || name == ".tdata" || name == ".tbss" || sh_type == 8 {
        "Writable Data"
    } else {
        "Other"
    }
}

fn p_flags_str(flags: u32) -> String {
    let r = if flags & 4 != 0 { 'R' } else { '-' };
    let w = if flags & 2 != 0 { 'W' } else { '-' };
    let x = if flags & 1 != 0 { 'X' } else { '-' };
    format!("{}{}{}", r, w, x)
}

pub fn inspect_elf64(filename: &str, data: &[u8]) -> Result<ElfReport, String> {
    if data.len() < 64 {
        return Err("File is smaller than 64-byte ELF64 header.".to_string());
    }
    if &data[0..4] != b"\x7fELF" {
        return Err("Invalid magic bytes: expected 0x7F 'E' 'L' 'F'. Please upload a compiled Linux ELF64 binary.".to_string());
    }
    if data[4] != 2 {
        return Err(format!("Unsupported ELF class ({}): only 64-bit ELF64 binaries are supported.", data[4]));
    }
    let le = match data[5] {
        1 => true,
        2 => false,
        other => return Err(format!("Invalid ELF endianness byte: {}", other)),
    };

    let e_type_raw = read_u16(data, 16, le)?;
    let e_machine_raw = read_u16(data, 18, le)?;
    let e_entry = read_u64(data, 24, le)?;
    let e_phoff = read_u64(data, 32, le)? as usize;
    let e_shoff = read_u64(data, 40, le)? as usize;
    let e_phentsize = read_u16(data, 54, le)? as usize;
    let e_phnum = read_u16(data, 56, le)? as usize;
    let e_shentsize = read_u16(data, 58, le)? as usize;
    let e_shnum = read_u16(data, 60, le)? as usize;
    let e_shstrndx = read_u16(data, 62, le)? as usize;

    let elf_type = match e_type_raw {
        1 => "ET_REL (Relocatable)",
        2 => "ET_EXEC (Static/No-PIE Executable)",
        3 => "ET_DYN (PIE / Shared Object)",
        4 => "ET_CORE (Core Dump)",
        _ => "Unknown",
    }
    .to_string();

    let machine = match e_machine_raw {
        62 => "x86_64 (AMD64)",
        183 => "AArch64 (ARM64)",
        243 => "RISC-V",
        3 => "x86 (32-bit)",
        other => {
            return Ok(build_fallback_machine_report(filename, data, other));
        }
    }
    .to_string();

    let mut segments: Vec<SegmentInfo> = Vec::new();
    let mut has_gnu_stack = false;
    let mut stack_executable = false;
    let mut has_gnu_relro = false;
    let mut interpreter = String::new();
    let mut dyn_seg_range: Option<(usize, usize)> = None;

    if e_phoff > 0 && e_phentsize >= 56 {
        for i in 0..e_phnum.min(128) {
            let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
            if off + 56 > data.len() {
                break;
            }
            let p_type = read_u32(data, off, le)?;
            let p_flags = read_u32(data, off + 4, le)?;
            let p_offset = read_u64(data, off + 8, le)?;
            let p_vaddr = read_u64(data, off + 16, le)?;
            let p_filesz = read_u64(data, off + 32, le)?;
            let p_memsz = read_u64(data, off + 40, le)?;

            if p_type == 3 {
                let s = p_offset as usize;
                let e = s.saturating_add(p_filesz as usize).min(data.len());
                if s < e {
                    interpreter = read_cstr(&data[s..e], 0);
                }
            } else if p_type == 0x6474e551 {
                has_gnu_stack = true;
                if p_flags & 1 != 0 {
                    stack_executable = true;
                }
            } else if p_type == 0x6474e552 {
                has_gnu_relro = true;
            } else if p_type == 2 {
                dyn_seg_range = Some((p_offset as usize, p_filesz as usize));
            }

            segments.push(SegmentInfo {
                p_type: p_type_name(p_type),
                flags: p_flags_str(p_flags),
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
                memsz: p_memsz,
            });
        }
    }

    let mut raw_sections: Vec<(u32, u32, u64, u64, u64, u32, u64)> = Vec::new();
    if e_shoff > 0 && e_shentsize >= 64 {
        for i in 0..e_shnum.min(512) {
            let off = e_shoff.saturating_add(i.saturating_mul(e_shentsize));
            if off + 64 > data.len() {
                break;
            }
            let sh_name = read_u32(data, off, le)?;
            let sh_type = read_u32(data, off + 4, le)?;
            let sh_addr = read_u64(data, off + 16, le)?;
            let sh_offset = read_u64(data, off + 24, le)?;
            let sh_size = read_u64(data, off + 32, le)?;
            let sh_link = read_u32(data, off + 40, le)?;
            let sh_entsize = read_u64(data, off + 56, le)?;
            raw_sections.push((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize));
        }
    }

    let shstrtab_slice: &[u8] = if e_shstrndx < raw_sections.len() {
        let (_, _, _, off, sz, _, _) = raw_sections[e_shstrndx];
        let s = off as usize;
        let e = s.saturating_add(sz as usize).min(data.len());
        if s < e { &data[s..e] } else { &[] }
    } else {
        &[]
    };

    let file_size = data.len() as u64;
    let mut sections: Vec<SectionInfo> = Vec::new();
    let mut breakdown = CategoryBreakdown {
        code_bytes: 0,
        rodata_bytes: 0,
        data_bytes: 0,
        dynamic_bytes: 0,
        debug_sym_bytes: 0,
        other_bytes: 0,
    };

    let mut has_symtab = false;
    let mut has_debug = false;
    let mut dynstr_slice: &[u8] = &[];
    let mut dynsym_sec: Option<(usize, usize, usize)> = None;
    let mut symtab_sec: Option<(usize, usize, usize, usize)> = None;

    for (idx, &(sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize)) in raw_sections.iter().enumerate() {
        if idx == 0 && sh_type == 0 {
            continue;
        }
        let name = read_cstr(shstrtab_slice, sh_name as usize);
        let cat = classify_section(&name, sh_type);
        if name == ".symtab" || sh_type == 2 {
            has_symtab = true;
            symtab_sec = Some((sh_offset as usize, sh_size as usize, sh_entsize.max(24) as usize, sh_link as usize));
        }
        if name.starts_with(".debug") || name.starts_with(".zdebug") {
            has_debug = true;
        }
        if name == ".dynstr" {
            let s = sh_offset as usize;
            let e = s.saturating_add(sh_size as usize).min(data.len());
            if s < e {
                dynstr_slice = &data[s..e];
            }
        }
        if name == ".dynsym" || sh_type == 11 {
            dynsym_sec = Some((sh_offset as usize, sh_size as usize, sh_entsize.max(24) as usize));
            if (sh_link as usize) < raw_sections.len() && dynstr_slice.is_empty() {
                let (_, _, _, loff, lsz, _, _) = raw_sections[sh_link as usize];
                let s = loff as usize;
                let e = s.saturating_add(lsz as usize).min(data.len());
                if s < e {
                    dynstr_slice = &data[s..e];
                }
            }
        }
        if name == ".dynamic" || sh_type == 6 {
            if dyn_seg_range.is_none() {
                dyn_seg_range = Some((sh_offset as usize, sh_size as usize));
            }
        }

        let counted_size = if sh_type == 8 { 0 } else { sh_size };
        match cat {
            "Code" => breakdown.code_bytes += counted_size,
            "RoData" => breakdown.rodata_bytes += counted_size,
            "Writable Data" => breakdown.data_bytes += counted_size,
            "Dynamic Linker" => breakdown.dynamic_bytes += counted_size,
            "Debug & Symbols" => breakdown.debug_sym_bytes += counted_size,
            _ => breakdown.other_bytes += counted_size,
        }

        let pct = if file_size > 0 {
            (sh_size as f64 / file_size as f64) * 100.0
        } else {
            0.0
        };

        sections.push(SectionInfo {
            name: if name.is_empty() { format!("section_{}", idx) } else { name },
            sh_type: sh_type_name(sh_type),
            category: cat.to_string(),
            addr: sh_addr,
            offset: sh_offset,
            size: sh_size,
            pct,
        });
    }

    sections.sort_by(|a, b| b.size.cmp(&a.size));

    let mut needed_libs: Vec<String> = Vec::new();
    let mut rpath = String::new();
    let mut runpath = String::new();
    let mut bind_now = false;
    let mut df_1_pie = false;

    if let Some((doff, dlen)) = dyn_seg_range {
        let end = doff.saturating_add(dlen).min(data.len());
        let mut cur = doff;
        while cur + 16 <= end {
            let tag = read_u64(data, cur, le)?;
            let val = read_u64(data, cur + 8, le)?;
            cur += 16;
            if tag == 0 {
                break;
            }
            match tag {
                1 => {
                    let lib = read_cstr(dynstr_slice, val as usize);
                    if !lib.is_empty() {
                        needed_libs.push(lib);
                    }
                }
                15 => {
                    rpath = read_cstr(dynstr_slice, val as usize);
                }
                29 => {
                    runpath = read_cstr(dynstr_slice, val as usize);
                }
                24 => {
                    bind_now = true;
                }
                30 => {
                    if val & 0x8 != 0 {
                        bind_now = true;
                    }
                }
                0x6ffffffb => {
                    if val & 0x1 != 0 {
                        bind_now = true;
                    }
                    if val & 0x0800_0000 != 0 {
                        df_1_pie = true;
                    }
                }
                _ => {}
            }
        }
    }

    let mut all_syms: HashSet<String> = HashSet::new();
    if let Some((soff, slen, entsz)) = dynsym_sec {
        collect_symbol_names(data, soff, slen, entsz, dynstr_slice, le, &mut all_syms);
    }
    if let Some((soff, slen, entsz, link)) = symtab_sec {
        let str_slice = if link < raw_sections.len() {
            let (_, _, _, loff, lsz, _, _) = raw_sections[link];
            let s = loff as usize;
            let e = s.saturating_add(lsz as usize).min(data.len());
            if s < e { &data[s..e] } else { &[] }
        } else {
            &[]
        };
        collect_symbol_names(data, soff, slen, entsz, str_slice, le, &mut all_syms);
    }

    let has_canary = all_syms.iter().any(|s| s.contains("__stack_chk_fail") || s.contains("__stack_chk_guard"));
    let has_fortify = all_syms.iter().any(|s| s.starts_with("__") && s.ends_with("_chk") && !s.contains("stack_chk"));

    let unsafe_candidates = ["gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "mktemp"];
    let mut unsafe_symbols: Vec<String> = Vec::new();
    for cand in &unsafe_candidates {
        if all_syms.iter().any(|s| s == cand || s.starts_with(&format!("{}@", cand))) {
            unsafe_symbols.push((*cand).to_string());
        }
    }

    let is_pie = e_type_raw == 3 || df_1_pie;
    let is_static = interpreter.is_empty() && needed_libs.is_empty();
    let nx_ok = has_gnu_stack && !stack_executable;
    let relro_status = if has_gnu_relro && bind_now {
        "Full RELRO"
    } else if has_gnu_relro {
        "Partial RELRO"
    } else {
        "No RELRO"
    };
    let is_stripped = !has_symtab && !has_debug;

    let hardening = HardeningMatrix {
        pie: if is_pie { "Enabled (PIE)".to_string() } else { "Disabled (ET_EXEC)".to_string() },
        nx: if nx_ok {
            "Enabled (NX)".to_string()
        } else if stack_executable {
            "Disabled (RWE Stack)".to_string()
        } else {
            "Implicit".to_string()
        },
        relro: relro_status.to_string(),
        canary: if has_canary { "Found".to_string() } else { "Not Detected".to_string() },
        fortify: if has_fortify { "Found".to_string() } else { "Not Detected".to_string() },
        stripped: if is_stripped { "Stripped".to_string() } else { "Unstripped".to_string() },
    };

    let mut findings: Vec<Finding> = Vec::new();

    if stack_executable {
        findings.push(Finding {
            rule_id: "ELF-01".to_string(),
            severity: "CRITICAL".to_string(),
            category: "Memory Safety".to_string(),
            title: "Executable Stack Enabled (PT_GNU_STACK has PF_X)".to_string(),
            detail: "Stack memory is marked Read-Write-Execute (RWE), allowing classic stack shellcode injection if a buffer overflow occurs.".to_string(),
            remediation: "Link with '-Wl,-z,noexecstack' (or ensure assembly objects include '.section .note.GNU-stack,\"\",@progbits').".to_string(),
        });
    }

    if !is_pie {
        findings.push(Finding {
            rule_id: "ELF-02".to_string(),
            severity: "HIGH".to_string(),
            category: "ASLR / Exploit Mitigation".to_string(),
            title: "Position-Independent Executable (PIE) Disabled (ET_EXEC)".to_string(),
            detail: "Code segment loads at a fixed virtual address, neutralizing kernel ASLR and simplifying ROP gadget chains.".to_string(),
            remediation: "Compile with '-fPIE -pie' (C/C++) or default Rust relocation-model=pic.".to_string(),
        });
    }

    if !has_gnu_relro {
        findings.push(Finding {
            rule_id: "ELF-03".to_string(),
            severity: "HIGH".to_string(),
            category: "GOT Integrity".to_string(),
            title: "No RELRO Protection (PT_GNU_RELRO missing)".to_string(),
            detail: "Global Offset Table (.got / .got.plt) remains writable at runtime, exposing function pointers to arbitrary-write hijacking.".to_string(),
            remediation: "Add linker flags '-Wl,-z,relro,-z,now' for Full RELRO.".to_string(),
        });
    } else if !bind_now && !is_static {
        findings.push(Finding {
            rule_id: "ELF-03".to_string(),
            severity: "MEDIUM".to_string(),
            category: "GOT Integrity".to_string(),
            title: "Partial RELRO Only (DT_BIND_NOW missing)".to_string(),
            detail: "Lazy PLT binding keeps .got.plt writable after startup; Full RELRO resolves all symbols eagerly and marks GOT read-only.".to_string(),
            remediation: "Add '-Wl,-z,relro,-z,now' (or RUSTFLAGS=\"-C link-arg=-Wl,-z,relro,-z,now\").".to_string(),
        });
    }

    if !has_canary && !needed_libs.is_empty() {
        findings.push(Finding {
            rule_id: "ELF-04".to_string(),
            severity: "HIGH".to_string(),
            category: "Stack Protection".to_string(),
            title: "Stack Canary (__stack_chk_fail) Not Detected".to_string(),
            detail: "No stack smash protector symbol was found in .dynsym or .symtab; stack buffer overflows may overwrite saved return addresses silently.".to_string(),
            remediation: "Compile C/C++ with '-fstack-protector-strong' (Rust binaries rely on bounds-checked safe code, or '-Z stack-protector=strong' on nightly).".to_string(),
        });
    }

    if !rpath.is_empty() {
        findings.push(Finding {
            rule_id: "ELF-05".to_string(),
            severity: "HIGH".to_string(),
            category: "Dynamic Linker Hijack".to_string(),
            title: format!("Deprecated DT_RPATH Present ('{}')", rpath),
            detail: "DT_RPATH takes precedence over LD_LIBRARY_PATH and can load attacker-controlled shared libraries from writable or relative directories.".to_string(),
            remediation: "Remove '-Wl,-rpath' pointing to relative/writable paths, or use '--enable-new-dtags' with immutable system paths.".to_string(),
        });
    } else if runpath.contains("/tmp") || runpath.contains(":.") || runpath == "." {
        findings.push(Finding {
            rule_id: "ELF-05".to_string(),
            severity: "HIGH".to_string(),
            category: "Dynamic Linker Hijack".to_string(),
            title: format!("Insecure DT_RUNPATH ('{}')", runpath),
            detail: "DT_RUNPATH includes a relative or world-writable directory, enabling shared-object preload hijacking.".to_string(),
            remediation: "Restrict RUNPATH to immutable root-owned installation directories.".to_string(),
        });
    }

    if !unsafe_symbols.is_empty() {
        findings.push(Finding {
            rule_id: "ELF-06".to_string(),
            severity: "MEDIUM".to_string(),
            category: "Unsafe Libc API".to_string(),
            title: format!("Unsafe Legacy C Functions Referenced ({})", unsafe_symbols.join(", ")),
            detail: "Unbounded string/command functions (gets, strcpy, sprintf, system) are top causes of memory corruption and command injection.".to_string(),
            remediation: "Replace with bounded alternatives (fgets, strncpy/strlcpy, snprintf, execve) or memory-safe Rust equivalents.".to_string(),
        });
    }

    let reclaimable_bytes = breakdown.debug_sym_bytes;
    if !is_stripped && reclaimable_bytes > 0 {
        let pct = if file_size > 0 {
            (reclaimable_bytes as f64 / file_size as f64) * 100.0
        } else {
            0.0
        };
        let sev = if pct >= 30.0 { "MEDIUM" } else { "LOW" };
        findings.push(Finding {
            rule_id: "ELF-07".to_string(),
            severity: sev.to_string(),
            category: "Binary Bloat & Info Leak".to_string(),
            title: format!("Unstripped Symbols / DWARF Debug Info ({} bytes, {:.1}% of binary)", reclaimable_bytes, pct),
            detail: "Shipping .symtab and .debug_* sections bloats container images and leaks internal source file paths and function names.".to_string(),
            remediation: "Enable 'strip = true' in Cargo.toml [profile.release] or run 'strip --strip-all' (after archiving separate .debug symbols if needed).".to_string(),
        });
    }

    if !has_fortify && needed_libs.iter().any(|l| l.starts_with("libc.so")) {
        findings.push(Finding {
            rule_id: "ELF-08".to_string(),
            severity: "LOW".to_string(),
            category: "Compile-Time Bounds".to_string(),
            title: "FORTIFY_SOURCE Wrappers (__*_chk) Not Detected".to_string(),
            detail: "Standard glibc calls are not using compile-time buffer-size checked wrappers (__memcpy_chk, __snprintf_chk).".to_string(),
            remediation: "Build C/C++ code with '-O2 -D_FORTIFY_SOURCE=2' (or =3 on GCC 12+).".to_string(),
        });
    }

    let mut penalty: u32 = 0;
    for f in &findings {
        penalty = penalty.saturating_add(match f.severity.as_str() {
            "CRITICAL" => 30,
            "HIGH" => 16,
            "MEDIUM" => 9,
            _ => 4,
        });
    }
    let score = 100u32.saturating_sub(penalty).max(5);
    let verdict = if score >= 85 && !findings.iter().any(|f| f.severity == "CRITICAL") {
        "HARDENED_PASS".to_string()
    } else if score >= 55 && !findings.iter().any(|f| f.severity == "CRITICAL") {
        "NEEDS_HARDENING".to_string()
    } else {
        "HIGH_EXPLOIT_SURFACE".to_string()
    };

    let layout_svg = render_layout_svg(file_size, &breakdown, &segments);
    let hardening_script = generate_hardening_script(filename, is_pie, nx_ok, has_gnu_relro && bind_now, is_stripped, reclaimable_bytes);
    let markdown_report = generate_markdown_report(
        filename,
        file_size,
        score,
        &verdict,
        &elf_type,
        &machine,
        &hardening,
        &needed_libs,
        reclaimable_bytes,
        &findings,
    );

    Ok(ElfReport {
        filename: filename.to_string(),
        file_size,
        score,
        verdict,
        elf_class: "ELF64".to_string(),
        endianness: if le { "Little Endian (LSB)".to_string() } else { "Big Endian (MSB)".to_string() },
        elf_type,
        machine,
        entry_point: format!("0x{:x}", e_entry),
        interpreter: if interpreter.is_empty() { "Static (no PT_INTERP)".to_string() } else { interpreter },
        hardening,
        needed_libs,
        rpath,
        runpath,
        unsafe_symbols,
        reclaimable_bytes,
        breakdown,
        segments,
        sections,
        findings,
        layout_svg,
        hardening_script,
        markdown_report,
    })
}

fn collect_symbol_names(
    data: &[u8],
    soff: usize,
    slen: usize,
    entsz: usize,
    strtab: &[u8],
    le: bool,
    out: &mut HashSet<String>,
) {
    if entsz < 24 || strtab.is_empty() {
        return;
    }
    let end = soff.saturating_add(slen).min(data.len());
    let mut cur = soff;
    let mut count = 0usize;
    while cur + entsz <= end && count < 4096 {
        if let Ok(st_name) = read_u32(data, cur, le) {
            if st_name > 0 {
                let s = read_cstr(strtab, st_name as usize);
                if !s.is_empty() {
                    out.insert(s);
                }
            }
        }
        cur += entsz;
        count += 1;
    }
}

fn build_fallback_machine_report(filename: &str, data: &[u8], machine_id: u16) -> ElfReport {
    ElfReport {
        filename: filename.to_string(),
        file_size: data.len() as u64,
        score: 50,
        verdict: "NEEDS_HARDENING".to_string(),
        elf_class: "ELF64".to_string(),
        endianness: "Little Endian".to_string(),
        elf_type: "ELF64".to_string(),
        machine: format!("Machine 0x{:x}", machine_id),
        entry_point: "0x0".to_string(),
        interpreter: "Unknown".to_string(),
        hardening: HardeningMatrix {
            pie: "Unknown".to_string(),
            nx: "Unknown".to_string(),
            relro: "Unknown".to_string(),
            canary: "Unknown".to_string(),
            fortify: "Unknown".to_string(),
            stripped: "Unknown".to_string(),
        },
        needed_libs: Vec::new(),
        rpath: String::new(),
        runpath: String::new(),
        unsafe_symbols: Vec::new(),
        reclaimable_bytes: 0,
        breakdown: CategoryBreakdown {
            code_bytes: 0,
            rodata_bytes: 0,
            data_bytes: 0,
            dynamic_bytes: 0,
            debug_sym_bytes: 0,
            other_bytes: data.len() as u64,
        },
        segments: Vec::new(),
        sections: Vec::new(),
        findings: Vec::new(),
        layout_svg: String::new(),
        hardening_script: String::new(),
        markdown_report: String::new(),
    }
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_layout_svg(file_size: u64, b: &CategoryBreakdown, segments: &[SegmentInfo]) -> String {
    let total = (b.code_bytes + b.rodata_bytes + b.data_bytes + b.dynamic_bytes + b.debug_sym_bytes + b.other_bytes).max(1);
    let w = 860usize;
    let bar_x = 20usize;
    let bar_w = w - 40;
    let bar_y = 42usize;
    let bar_h = 34usize;

    let buckets = [
        ("Code (.text)", b.code_bytes, "#2346FF"),
        ("RoData", b.rodata_bytes, "#0EA5E9"),
        ("Dynamic", b.dynamic_bytes, "#059669"),
        ("Data", b.data_bytes, "#8B5CF6"),
        ("Debug & Sym", b.debug_sym_bytes, "#DC2626"),
        ("Other", b.other_bytes, "#94A3B8"),
    ];

    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {} 170\" width=\"100%\" height=\"170\" role=\"img\" aria-label=\"ELF64 Section Size Breakdown and Segment Permissions\">",
        w
    ));
    svg.push_str(&format!("<rect x=\"0\" y=\"0\" width=\"{}\" height=\"170\" rx=\"6\" fill=\"#F8FAFC\"/>", w));
    svg.push_str(&format!(
        "<text x=\"20\" y=\"25\" font-family=\"Inter, sans-serif\" font-size=\"11\" font-weight=\"600\" fill=\"#475569\">ELF64 Section Size Distribution ({} bytes total across {} program segments)</text>",
        file_size,
        segments.len()
    ));

    let mut cur_x = bar_x as f64;
    for (label, bytes, color) in &buckets {
        if *bytes == 0 {
            continue;
        }
        let seg_w = ((*bytes as f64) / (total as f64)) * (bar_w as f64);
        if seg_w >= 1.5 {
            svg.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{}\" width=\"{:.1}\" height=\"{}\" fill=\"{}\"><title>{}: {} bytes</title></rect>",
                cur_x, bar_y, seg_w, bar_h, color, xml_esc(label), bytes
            ));
            if seg_w > 64.0 {
                let pct = (*bytes as f64 / total as f64) * 100.0;
                svg.push_str(&format!(
                    "<text x=\"{:.1}\" y=\"{}\" font-family=\"JetBrains Mono, monospace\" font-size=\"10\" font-weight=\"600\" fill=\"#FFFFFF\">{:.0}%</text>",
                    cur_x + 6.0,
                    bar_y + 21,
                    pct
                ));
            }
            cur_x += seg_w;
        }
    }

    let mut lx = 20usize;
    for (label, bytes, color) in &buckets {
        let pct = (*bytes as f64 / total as f64) * 100.0;
        svg.push_str(&format!("<rect x=\"{}\" y=\"92\" width=\"10\" height=\"10\" rx=\"2\" fill=\"{}\"/>", lx, color));
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"101\" font-family=\"Inter, sans-serif\" font-size=\"10.5\" fill=\"#334155\">{} ({:.1}%)</text>",
            lx + 15,
            xml_esc(label),
            pct
        ));
        lx += 138;
    }

    svg.push_str("<text x=\"20\" y=\"128\" font-family=\"Inter, sans-serif\" font-size=\"10.5\" font-weight=\"600\" fill=\"#475569\">Program Header Segments:</text>");
    let mut sx = 175usize;
    for seg in segments.iter().take(6) {
        let is_rwe = seg.flags.contains('W') && seg.flags.contains('X');
        let (bg, border, fg) = if is_rwe {
            ("#FEF2F2", "#DC2626", "#DC2626")
        } else if seg.p_type == "PT_GNU_RELRO" {
            ("#ECFDF5", "#059669", "#059669")
        } else {
            ("#FFFFFF", "#CBD5E1", "#0B0E14")
        };
        let label = format!("{} [{}]", seg.p_type.trim_start_matches("PT_"), seg.flags);
        let pill_w = (label.len() * 6 + 16).max(86);
        if sx + pill_w > w - 16 {
            break;
        }
        svg.push_str(&format!(
            "<rect x=\"{}\" y=\"138\" width=\"{}\" height=\"22\" rx=\"4\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
            sx, pill_w, bg, border
        ));
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"153\" font-family=\"JetBrains Mono, monospace\" font-size=\"9.5\" font-weight=\"600\" fill=\"{}\">{}</text>",
            sx + 8, fg, xml_esc(&label)
        ));
        sx += pill_w + 8;
    }

    svg.push_str("</svg>");
    svg
}

fn generate_hardening_script(
    filename: &str,
    is_pie: bool,
    nx_ok: bool,
    full_relro: bool,
    is_stripped: bool,
    reclaimable_bytes: u64,
) -> String {
    let mut s = String::new();
    s.push_str(&format!("# Hardening & Size-Reduction Flags for '{}'\n", filename));
    s.push_str("# Generated by elf-binary-xray (Zero-Dependency Rust 2021)\n\n");

    s.push_str("# 1. Rust (Cargo.toml + RUSTFLAGS)\n");
    s.push_str("# [profile.release]\n");
    s.push_str("# opt-level = 3\n# lto = true\n# codegen-units = 1\n# strip = true\n");
    s.push_str("export RUSTFLAGS=\"-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack\"\n");
    s.push_str("cargo build --release\n\n");

    s.push_str("# 2. C / C++ (GCC / Clang Full Hardening)\n");
    s.push_str("export CFLAGS=\"-O2 -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Werror=format-security\"\n");
    s.push_str("export LDFLAGS=\"-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack\"\n\n");

    if !is_stripped && reclaimable_bytes > 0 {
        s.push_str(&format!("# 3. Reclaim ~{} bytes of debug/symbol bloat (preserve split debuginfo first)\n", reclaimable_bytes));
        s.push_str(&format!("objcopy --only-keep-debug {} {}.debug\n", filename, filename));
        s.push_str(&format!("strip --strip-all {}\n", filename));
        s.push_str(&format!("objcopy --add-gnu-debuglink={}.debug {}\n\n", filename, filename));
    }

    s.push_str("# 4. Verify Mitigations Locally\n");
    s.push_str(&format!("readelf -h -l -d {} | grep -E 'Type:|GNU_STACK|GNU_RELRO|BIND_NOW|RPATH'\n", filename));
    let _ = (is_pie, nx_ok, full_relro);
    s
}

#[allow(clippy::too_many_arguments)]
fn generate_markdown_report(
    filename: &str,
    file_size: u64,
    score: u32,
    verdict: &str,
    elf_type: &str,
    machine: &str,
    h: &HardeningMatrix,
    needed: &[String],
    reclaimable_bytes: u64,
    findings: &[Finding],
) -> String {
    let mut md = String::new();
    md.push_str(&format!("# ELF64 Binary Hardening Audit: `{}`\n\n", filename));
    md.push_str(&format!("- **Security Score**: **{}/100** (`{}`)\n", score, verdict));
    md.push_str(&format!("- **Binary**: `{}` · `{}` · {} bytes\n", elf_type, machine, file_size));
    md.push_str(&format!("- **Mitigations**: PIE=`{}` | NX=`{}` | RELRO=`{}` | Canary=`{}` | Fortify=`{}` | Stripped=`{}`\n",
        h.pie, h.nx, h.relro, h.canary, h.fortify, h.stripped));
    md.push_str(&format!("- **Shared Libraries (`DT_NEEDED`)**: {}\n",
        if needed.is_empty() { "None (static)".to_string() } else { needed.join(", ") }));
    md.push_str(&format!("- **Reclaimable Debug/Symbol Bloat**: {} bytes\n\n", reclaimable_bytes));
    md.push_str("## Findings\n\n");
    if findings.is_empty() {
        md.push_str("All binary hardening and hygiene checks passed.\n");
    } else {
        for f in findings {
            md.push_str(&format!(
                "- **[{}] `{}`**: {}\n  - *Detail*: {}\n  - *Remediation*: {}\n",
                f.severity, f.rule_id, f.title, f.detail, f.remediation
            ));
        }
    }
    md
}

impl ElfReport {
    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        out.push_str(&format!("\"filename\":{},", json_str(&self.filename)));
        out.push_str(&format!("\"fileSize\":{},", self.file_size));
        out.push_str(&format!("\"score\":{},", self.score));
        out.push_str(&format!("\"verdict\":{},", json_str(&self.verdict)));
        out.push_str(&format!("\"elfClass\":{},", json_str(&self.elf_class)));
        out.push_str(&format!("\"endianness\":{},", json_str(&self.endianness)));
        out.push_str(&format!("\"elfType\":{},", json_str(&self.elf_type)));
        out.push_str(&format!("\"machine\":{},", json_str(&self.machine)));
        out.push_str(&format!("\"entryPoint\":{},", json_str(&self.entry_point)));
        out.push_str(&format!("\"interpreter\":{},", json_str(&self.interpreter)));

        out.push_str(&format!(
            "\"hardening\":{{\"pie\":{},\"nx\":{},\"relro\":{},\"canary\":{},\"fortify\":{},\"stripped\":{}}},",
            json_str(&self.hardening.pie),
            json_str(&self.hardening.nx),
            json_str(&self.hardening.relro),
            json_str(&self.hardening.canary),
            json_str(&self.hardening.fortify),
            json_str(&self.hardening.stripped)
        ));

        out.push_str("\"neededLibs\":[");
        for (i, lib) in self.needed_libs.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&json_str(lib));
        }
        out.push_str("],");

        out.push_str(&format!("\"rpath\":{},", json_str(&self.rpath)));
        out.push_str(&format!("\"runpath\":{},", json_str(&self.runpath)));

        out.push_str("\"unsafeSymbols\":[");
        for (i, sym) in self.unsafe_symbols.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&json_str(sym));
        }
        out.push_str("],");

        out.push_str(&format!("\"reclaimableBytes\":{},", self.reclaimable_bytes));
        out.push_str(&format!(
            "\"breakdown\":{{\"codeBytes\":{},\"rodataBytes\":{},\"dataBytes\":{},\"dynamicBytes\":{},\"debugSymBytes\":{},\"otherBytes\":{}}},",
            self.breakdown.code_bytes,
            self.breakdown.rodata_bytes,
            self.breakdown.data_bytes,
            self.breakdown.dynamic_bytes,
            self.breakdown.debug_sym_bytes,
            self.breakdown.other_bytes
        ));

        out.push_str("\"segments\":[");
        for (i, s) in self.segments.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!(
                "{{\"type\":{},\"flags\":{},\"offset\":{},\"vaddr\":{},\"filesz\":{},\"memsz\":{}}}",
                json_str(&s.p_type),
                json_str(&s.flags),
                s.offset,
                s.vaddr,
                s.filesz,
                s.memsz
            ));
        }
        out.push_str("],");

        out.push_str("\"sections\":[");
        for (i, s) in self.sections.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!(
                "{{\"name\":{},\"type\":{},\"category\":{},\"addr\":{},\"offset\":{},\"size\":{},\"pct\":{:.2}}}",
                json_str(&s.name),
                json_str(&s.sh_type),
                json_str(&s.category),
                s.addr,
                s.offset,
                s.size,
                s.pct
            ));
        }
        out.push_str("],");

        out.push_str("\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!(
                "{{\"ruleId\":{},\"severity\":{},\"category\":{},\"title\":{},\"detail\":{},\"remediation\":{}}}",
                json_str(&f.rule_id),
                json_str(&f.severity),
                json_str(&f.category),
                json_str(&f.title),
                json_str(&f.detail),
                json_str(&f.remediation)
            ));
        }
        out.push_str("],");

        out.push_str(&format!("\"layoutSvg\":{},", json_str(&self.layout_svg)));
        out.push_str(&format!("\"hardeningScript\":{},", json_str(&self.hardening_script)));
        out.push_str(&format!("\"markdownReport\":{}", json_str(&self.markdown_report)));
        out.push('}');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_builder::all_presets;

    #[test]
    fn test_legacy_c_service_detects_exec_stack_no_pie_rpath_and_unsafe_symbols() {
        let p = all_presets().into_iter().find(|x| x.id == "legacy-c-service").unwrap();
        let rep = inspect_elf64(p.filename, &p.bytes).expect("inspect failed");
        assert_eq!(rep.verdict, "HIGH_EXPLOIT_SURFACE");
        assert!(rep.findings.iter().any(|f| f.rule_id == "ELF-01" && f.severity == "CRITICAL"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "ELF-02"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "ELF-03"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "ELF-05"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "ELF-06"));
        assert!(rep.unsafe_symbols.contains(&"gets".to_string()));
        assert!(rep.layout_svg.contains("<svg"));
    }

    #[test]
    fn test_bloated_debug_agent_detects_debug_bloat_and_partial_relro() {
        let p = all_presets().into_iter().find(|x| x.id == "bloated-debug-agent").unwrap();
        let rep = inspect_elf64(p.filename, &p.bytes).expect("inspect failed");
        assert_eq!(rep.hardening.relro, "Partial RELRO");
        assert!(rep.reclaimable_bytes > 80_000);
        assert!(rep.findings.iter().any(|f| f.rule_id == "ELF-07"));
        assert!(rep.hardening_script.contains("strip --strip-all"));
    }

    #[test]
    fn test_hardened_rust_musl_scores_100_pass() {
        let p = all_presets().into_iter().find(|x| x.id == "hardened-rust-musl").unwrap();
        let rep = inspect_elf64(p.filename, &p.bytes).expect("inspect failed");
        assert_eq!(rep.verdict, "HARDENED_PASS");
        assert_eq!(rep.score, 100);
        assert_eq!(rep.findings.len(), 0);
        assert_eq!(rep.hardening.relro, "Full RELRO");
        assert_eq!(rep.hardening.stripped, "Stripped");
    }

    #[test]
    fn test_rejects_non_elf_or_truncated_input() {
        assert!(inspect_elf64("tiny.bin", b"hello").is_err());
        assert!(inspect_elf64("not_elf.bin", &[0u8; 128]).is_err());
    }

    #[test]
    fn test_inspects_real_host_elf_binary() {
        if let Ok(bytes) = std::fs::read("/bin/sh") {
            let rep = inspect_elf64("sh", &bytes).expect("should parse real /bin/sh ELF64");
            assert_eq!(rep.elf_class, "ELF64");
            assert!(!rep.segments.is_empty());
        }
    }
}
