pub struct PresetBinary {
    pub id: &'static str,
    pub name: &'static str,
    pub tag: &'static str,
    pub filename: &'static str,
    pub description: &'static str,
    pub bytes: Vec<u8>,
}

struct SectionSpec<'a> {
    name: &'a str,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_entsize: u64,
    data: Vec<u8>,
}

struct ElfSpec<'a> {
    e_type: u16,
    e_machine: u16,
    interp: Option<&'a str>,
    nx_stack: bool,
    has_relro: bool,
    bind_now: bool,
    rpath: Option<&'a str>,
    needed: Vec<&'a str>,
    dyn_symbols: Vec<&'a str>,
    text_size: usize,
    rodata_size: usize,
    data_size: usize,
    debug_info_size: usize,
    debug_line_size: usize,
    include_symtab: bool,
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn build_strtab(strings: &[&str]) -> (Vec<u8>, Vec<u32>) {
    let mut tab = vec![0u8];
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(tab.len() as u32);
        tab.extend_from_slice(s.as_bytes());
        tab.push(0);
    }
    (tab, offsets)
}

fn build_elf64(spec: &ElfSpec) -> Vec<u8> {
    let mut dyn_strings: Vec<&str> = Vec::new();
    for lib in &spec.needed {
        dyn_strings.push(lib);
    }
    let rpath_idx = if let Some(rp) = spec.rpath {
        let idx = dyn_strings.len();
        dyn_strings.push(rp);
        Some(idx)
    } else {
        None
    };
    let sym_start_idx = dyn_strings.len();
    for sym in &spec.dyn_symbols {
        dyn_strings.push(sym);
    }
    let (dynstr_bytes, dynstr_offs) = build_strtab(&dyn_strings);

    let mut dynsym_bytes = vec![0u8; 24];
    for i in 0..spec.dyn_symbols.len() {
        let st_name = dynstr_offs[sym_start_idx + i];
        push_u32(&mut dynsym_bytes, st_name);
        dynsym_bytes.push(0x12);
        dynsym_bytes.push(0);
        push_u16(&mut dynsym_bytes, 0);
        push_u64(&mut dynsym_bytes, 0);
        push_u64(&mut dynsym_bytes, 0);
    }

    let mut dynamic_bytes = Vec::new();
    for i in 0..spec.needed.len() {
        push_u64(&mut dynamic_bytes, 1);
        push_u64(&mut dynamic_bytes, dynstr_offs[i] as u64);
    }
    if let Some(rp_i) = rpath_idx {
        push_u64(&mut dynamic_bytes, 15);
        push_u64(&mut dynamic_bytes, dynstr_offs[rp_i] as u64);
    }
    if spec.bind_now {
        push_u64(&mut dynamic_bytes, 24);
        push_u64(&mut dynamic_bytes, 0);
        push_u64(&mut dynamic_bytes, 0x6ffffffb);
        push_u64(&mut dynamic_bytes, 0x00000001 | 0x08000000);
    }
    push_u64(&mut dynamic_bytes, 0);
    push_u64(&mut dynamic_bytes, 0);

    let mut sections: Vec<SectionSpec> = Vec::new();
    if let Some(interp) = spec.interp {
        let mut d = interp.as_bytes().to_vec();
        d.push(0);
        sections.push(SectionSpec {
            name: ".interp",
            sh_type: 1,
            sh_flags: 2,
            sh_addr: 0x400200,
            sh_entsize: 0,
            data: d,
        });
    }
    sections.push(SectionSpec {
        name: ".dynsym",
        sh_type: 11,
        sh_flags: 2,
        sh_addr: 0x400300,
        sh_entsize: 24,
        data: dynsym_bytes,
    });
    sections.push(SectionSpec {
        name: ".dynstr",
        sh_type: 3,
        sh_flags: 2,
        sh_addr: 0x400800,
        sh_entsize: 0,
        data: dynstr_bytes,
    });
    sections.push(SectionSpec {
        name: ".text",
        sh_type: 1,
        sh_flags: 6,
        sh_addr: 0x401000,
        sh_entsize: 0,
        data: vec![0x90; spec.text_size],
    });
    sections.push(SectionSpec {
        name: ".rodata",
        sh_type: 1,
        sh_flags: 2,
        sh_addr: 0x410000,
        sh_entsize: 0,
        data: vec![0x41; spec.rodata_size],
    });
    sections.push(SectionSpec {
        name: ".dynamic",
        sh_type: 6,
        sh_flags: 3,
        sh_addr: 0x600000,
        sh_entsize: 16,
        data: dynamic_bytes,
    });
    sections.push(SectionSpec {
        name: ".data",
        sh_type: 1,
        sh_flags: 3,
        sh_addr: 0x601000,
        sh_entsize: 0,
        data: vec![0x00; spec.data_size],
    });
    if spec.debug_info_size > 0 {
        sections.push(SectionSpec {
            name: ".debug_info",
            sh_type: 1,
            sh_flags: 0,
            sh_addr: 0,
            sh_entsize: 0,
            data: vec![0xde; spec.debug_info_size],
        });
    }
    if spec.debug_line_size > 0 {
        sections.push(SectionSpec {
            name: ".debug_line",
            sh_type: 1,
            sh_flags: 0,
            sh_addr: 0,
            sh_entsize: 0,
            data: vec![0xad; spec.debug_line_size],
        });
    }
    if spec.include_symtab {
        sections.push(SectionSpec {
            name: ".symtab",
            sh_type: 2,
            sh_flags: 0,
            sh_addr: 0,
            sh_entsize: 24,
            data: vec![0x00; 24 * 96],
        });
        sections.push(SectionSpec {
            name: ".strtab",
            sh_type: 3,
            sh_flags: 0,
            sh_addr: 0,
            sh_entsize: 0,
            data: vec![0x61; 3072],
        });
    }

    let mut sh_names: Vec<&str> = sections.iter().map(|s| s.name).collect();
    sh_names.push(".shstrtab");
    let (shstrtab_bytes, shstrtab_offs) = build_strtab(&sh_names);
    sections.push(SectionSpec {
        name: ".shstrtab",
        sh_type: 3,
        sh_flags: 0,
        sh_addr: 0,
        sh_entsize: 0,
        data: shstrtab_bytes,
    });

    let mut ph_count: u16 = 4;
    if spec.interp.is_some() {
        ph_count += 1;
    }
    if spec.has_relro {
        ph_count += 1;
    }

    let ehdr_size: usize = 64;
    let phdr_size: usize = 56;
    let shdr_size: usize = 64;
    let phoff: u64 = ehdr_size as u64;
    let data_start: usize = ehdr_size + (ph_count as usize) * phdr_size;

    let mut cursor = data_start;
    let mut sec_offsets = Vec::with_capacity(sections.len());
    let mut dyn_off = 0u64;
    let mut dyn_len = 0u64;
    let mut interp_off = 0u64;
    let mut interp_len = 0u64;
    let mut dynsym_idx = 0usize;
    let mut dynstr_idx = 0usize;

    for (i, sec) in sections.iter().enumerate() {
        while cursor % 8 != 0 {
            cursor += 1;
        }
        sec_offsets.push(cursor as u64);
        if sec.name == ".dynamic" {
            dyn_off = cursor as u64;
            dyn_len = sec.data.len() as u64;
        } else if sec.name == ".interp" {
            interp_off = cursor as u64;
            interp_len = sec.data.len() as u64;
        } else if sec.name == ".dynsym" {
            dynsym_idx = i + 1;
        } else if sec.name == ".dynstr" {
            dynstr_idx = i + 1;
        }
        cursor += sec.data.len();
    }
    while cursor % 8 != 0 {
        cursor += 1;
    }
    let shoff: u64 = cursor as u64;
    let shnum: u16 = (sections.len() + 1) as u16;
    let shstrndx: u16 = sections.len() as u16;

    let mut out = Vec::with_capacity(cursor + (shnum as usize) * shdr_size);

    out.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    out.extend_from_slice(&[0u8; 8]);
    push_u16(&mut out, spec.e_type);
    push_u16(&mut out, spec.e_machine);
    push_u32(&mut out, 1);
    push_u64(&mut out, 0x401000);
    push_u64(&mut out, phoff);
    push_u64(&mut out, shoff);
    push_u32(&mut out, 0);
    push_u16(&mut out, ehdr_size as u16);
    push_u16(&mut out, phdr_size as u16);
    push_u16(&mut out, ph_count);
    push_u16(&mut out, shdr_size as u16);
    push_u16(&mut out, shnum);
    push_u16(&mut out, shstrndx);

    let mut write_phdr = |p_type: u32, p_flags: u32, p_offset: u64, p_vaddr: u64, p_filesz: u64, p_memsz: u64, p_align: u64| {
        push_u32(&mut out, p_type);
        push_u32(&mut out, p_flags);
        push_u64(&mut out, p_offset);
        push_u64(&mut out, p_vaddr);
        push_u64(&mut out, p_vaddr);
        push_u64(&mut out, p_filesz);
        push_u64(&mut out, p_memsz);
        push_u64(&mut out, p_align);
    };

    if spec.interp.is_some() {
        write_phdr(3, 4, interp_off, 0x400200, interp_len, interp_len, 1);
    }
    write_phdr(1, 5, 0, 0x400000, (spec.text_size + spec.rodata_size + 512) as u64, (spec.text_size + spec.rodata_size + 512) as u64, 0x1000);
    write_phdr(1, 6, dyn_off, 0x600000, (dyn_len as usize + spec.data_size) as u64, (dyn_len as usize + spec.data_size + 4096) as u64, 0x1000);
    write_phdr(2, 6, dyn_off, 0x600000, dyn_len, dyn_len, 8);
    let stack_flags = if spec.nx_stack { 6 } else { 7 };
    write_phdr(0x6474e551, stack_flags, 0, 0, 0, 0, 16);
    if spec.has_relro {
        write_phdr(0x6474e552, 4, dyn_off, 0x600000, dyn_len, dyn_len, 1);
    }

    for (i, sec) in sections.iter().enumerate() {
        let target = sec_offsets[i] as usize;
        while out.len() < target {
            out.push(0);
        }
        out.extend_from_slice(&sec.data);
    }
    while out.len() < shoff as usize {
        out.push(0);
    }

    out.extend_from_slice(&[0u8; 64]);
    for (i, sec) in sections.iter().enumerate() {
        let sh_link = if sec.name == ".dynsym" || sec.name == ".dynamic" {
            dynstr_idx as u32
        } else if sec.name == ".symtab" {
            (i + 2) as u32
        } else {
            0
        };
        let _ = dynsym_idx;
        push_u32(&mut out, shstrtab_offs[i]);
        push_u32(&mut out, sec.sh_type);
        push_u64(&mut out, sec.sh_flags);
        push_u64(&mut out, sec.sh_addr);
        push_u64(&mut out, sec_offsets[i]);
        push_u64(&mut out, sec.data.len() as u64);
        push_u32(&mut out, sh_link);
        push_u32(&mut out, 0);
        push_u64(&mut out, 8);
        push_u64(&mut out, sec.sh_entsize);
    }

    out
}

pub fn all_presets() -> Vec<PresetBinary> {
    let legacy = build_elf64(&ElfSpec {
        e_type: 2,
        e_machine: 62,
        interp: Some("/lib64/ld-linux-x86-64.so.2"),
        nx_stack: false,
        has_relro: false,
        bind_now: false,
        rpath: Some("/tmp/plugins:."),
        needed: vec!["libc.so.6", "libssl.so.1.1"],
        dyn_symbols: vec!["printf", "gets", "strcpy", "sprintf", "system", "malloc"],
        text_size: 14_400,
        rodata_size: 4_800,
        data_size: 2_048,
        debug_info_size: 18_432,
        debug_line_size: 6_144,
        include_symtab: true,
    });

    let bloated = build_elf64(&ElfSpec {
        e_type: 3,
        e_machine: 62,
        interp: Some("/lib64/ld-linux-x86-64.so.2"),
        nx_stack: true,
        has_relro: true,
        bind_now: false,
        rpath: None,
        needed: vec!["libc.so.6", "libssl.so.3", "libcrypto.so.3", "libpthread.so.0"],
        dyn_symbols: vec!["__stack_chk_fail", "strlen", "memcpy", "strcpy", "epoll_wait"],
        text_size: 22_000,
        rodata_size: 9_600,
        data_size: 3_200,
        debug_info_size: 64_000,
        debug_line_size: 24_000,
        include_symtab: true,
    });

    let hardened = build_elf64(&ElfSpec {
        e_type: 3,
        e_machine: 62,
        interp: Some("/lib/ld-musl-x86_64.so.1"),
        nx_stack: true,
        has_relro: true,
        bind_now: true,
        rpath: None,
        needed: vec!["libc.musl-x86_64.so.1"],
        dyn_symbols: vec!["__stack_chk_fail", "__memcpy_chk", "__snprintf_chk", "epoll_wait"],
        text_size: 28_672,
        rodata_size: 8_192,
        data_size: 1_536,
        debug_info_size: 0,
        debug_line_size: 0,
        include_symtab: false,
    });

    vec![
        PresetBinary {
            id: "legacy-c-service",
            name: "Legacy Unhardened C Daemon",
            tag: "Critical · No PIE + Exec Stack",
            filename: "legacy-authd",
            description: "ET_EXEC binary with executable stack (NX off), missing RELRO/Canary, insecure DT_RPATH (/tmp/plugins:.), unsafe gets/strcpy/system calls, and unstripped DWARF.",
            bytes: legacy,
        },
        PresetBinary {
            id: "bloated-debug-agent",
            name: "Unstripped Debug Telemetry Agent",
            tag: "High · 68% Debug Bloat",
            filename: "metrics-agent-debug",
            description: "PIE + NX enabled, but Partial RELRO only, missing FORTIFY_SOURCE, and massive unstripped .debug_info/.debug_line/.symtab sections inflating container image size.",
            bytes: bloated,
        },
        PresetBinary {
            id: "hardened-rust-musl",
            name: "Hardened Stripped Rust/Musl Proxy",
            tag: "Clean · Full RELRO + PIE",
            filename: "edge-proxy-musl",
            description: "Production-grade stripped PIE binary with NX stack, Full RELRO (BIND_NOW), Stack Canary, fortified memcpy/snprintf, and zero debug bloat.",
            bytes: hardened,
        },
    ]
}
