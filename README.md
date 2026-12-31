# ELF Binary X-Ray

**Zero-dependency Rust 2021 ELF64 binary hardening auditor, dynamic linker inspector, section bloat analyzer, and compiler flag generator.**

Inspect compiled Linux ELF64 executables and `.so` shared libraries in memory without external crates (`goblin`, `object`, `checksec`, or `readelf`). Drop any ELF64 binary up to 16 MB—or run one of three authentic built-in ELF64 presets—to audit exploit mitigations, uncover `DT_RPATH` hijack risks, measure reclaimable `.debug_*` / `.symtab` bloat, and export a tailored compiler hardening & split-debuginfo script (`.sh`), Markdown security brief, or JSON payload.

- **Live Demo**: `https://elf-binary-xray-demo.easyflowtech.com`
- **Container Image**: `ghcr.io/yhprojects02/elf-binary-xray:latest`
- **Stack**: Rust 2021 (pure standard library, zero external crates), HTML/CSS/JS frontend, multi-stage Alpine Docker (`510 KB` release binary)

---

## Core Capabilities

1. **Pure-Rust ELF64 Binary Decoder (`src/inspector.rs`)**
   - Decodes `Elf64_Ehdr` (magic, class, endianness, ELF type, machine ISA, entry point).
   - Walks `Elf64_Phdr` (`PT_LOAD`, `PT_INTERP`, `PT_DYNAMIC`, `PT_GNU_STACK`, `PT_GNU_RELRO`).
   - Parses `Elf64_Shdr` + `.shstrtab`, `Elf64_Dyn` (`DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, `DT_BIND_NOW`, `DT_FLAGS`, `DT_FLAGS_1`), `.dynsym` + `.dynstr`, and `.symtab` + `.strtab`.
2. **8-Rule Hardening & Bloat Audit Engine**
   - `ELF-01` (**CRITICAL**): Executable stack (`PT_GNU_STACK` with `PF_X`)
   - `ELF-02` (**HIGH**): Non-PIE static executable (`ET_EXEC` disables ASLR)
   - `ELF-03` (**HIGH**): Missing or Partial RELRO (GOT overwrite exposure)
   - `ELF-04` (**HIGH**): Missing Stack Canary (`__stack_chk_fail` absent)
   - `ELF-05` (**HIGH**): Dangerous `DT_RPATH` or relative/world-writable `DT_RUNPATH`
   - `ELF-06` (**MEDIUM**): Unsafe legacy C imports (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `system`)
   - `ELF-07` (**MEDIUM**): Unstripped `.debug_*` / `.symtab` bloat with exact reclaimable byte count
   - `ELF-08` (**LOW**): Missing `FORTIFY_SOURCE` (`__*_chk` wrappers absent)
3. **Authentic Built-in ELF64 Presets (`src/elf_builder.rs`)**
   - Synthesizes 3 byte-for-byte valid ELF64 binaries on the fly (`legacy-c-service`, `bloated-debug-agent`, `hardened-rust-musl`) for instant evaluation and testing.
4. **Actionable Exports**
   - Live SVG Section Size Distribution visualizer
   - Tailored `CFLAGS` / `LDFLAGS` / `RUSTFLAGS` + split-debuginfo `objcopy`/`strip` script (`.sh`)
   - One-click Markdown Security Brief (`.md`) and structured JSON (`.json`)

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health & engine metadata (`stateless-memory`) |
| `GET` | `/api/presets` | Lists the 3 built-in authentic ELF64 presets |
| `GET` | `/api/preset/{id}` | Inspects a built-in ELF64 preset (`legacy-c-service`, `bloated-debug-agent`, `hardened-rust-musl`) |
| `POST` | `/api/inspect` | Inspects an uploaded ELF64 binary (`multipart/form-data` field `file` or raw `application/octet-stream` with `X-Filename`, max 16 MB) |

---

## Quick Start

### Option 1: Docker (Fastest)

```bash
docker run --rm -p 8080:8080 ghcr.io/yhprojects02/elf-binary-xray:latest
```

Then open `http://localhost:8080` and drop any Linux binary (for example `/bin/ls` or a compiled Rust/Go/C binary).

### Option 2: Build & Run From Source

```bash
cp .env.example .env
cargo test
cargo run --release
```

Server starts at `http://localhost:8080` (override via `PORT` in `.env`).

## License

MIT
