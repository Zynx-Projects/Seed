//! Minimal deterministic static linker for `.o`/`.obj` and `.a`/`.lib`
//! archives across Mach-O ARM64, ELF64 x86-64, and COFF x86-64.

use std::path::{Path, PathBuf};

use crate::native::arm64_asm::{Arm64Image, ArmReloc, ArmRelocKind, ArmRelocTarget};
use crate::native::codes;
use crate::native::x64_asm::{DataReloc, NativeImage, RelocTarget};
use crate::span::{Diagnostic, Diagnostics, Result, Severity};

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn read_i64(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn read_cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let mut end = off;
    while end < b.len() && b[end] != 0 {
        end += 1;
    }
    String::from_utf8_lossy(&b[off..end]).into_owned()
}

fn link_err(code: &'static str, msg: impl Into<String>) -> Diagnostics {
    Diagnostics::single(Diagnostic {
        severity: Severity::Error,
        code: Some(code),
        message: msg.into(),
        span: None,
        notes: Vec::new(),
    })
}

/// Extract all object file payloads from a `!<arch>\n` archive, or return `[bytes]`
/// directly if `bytes` is a standalone object file.
pub fn extract_archive_members(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.len() < 8 || &bytes[0..8] != b"!<arch>\n" {
        return vec![bytes.to_vec()];
    }
    let mut members = Vec::new();
    let mut pos = 8usize;
    while pos + 60 <= bytes.len() {
        let name_raw = std::str::from_utf8(&bytes[pos..pos + 16])
            .unwrap_or("")
            .trim();
        let size_raw = std::str::from_utf8(&bytes[pos + 48..pos + 58])
            .unwrap_or("0")
            .trim();
        let size = size_raw.parse::<usize>().unwrap_or(0);
        let body_start = pos + 60;
        let body_end = (body_start + size).min(bytes.len());
        let is_symtab = name_raw == "/"
            || name_raw == "//"
            || name_raw.starts_with("__.SYMDEF")
            || name_raw == "/SYM64/";
        if !is_symtab && body_end > body_start {
            // Handle BSD extended `#1/<len>` names where the filename precedes the payload.
            let mut payload_start = body_start;
            if let Some(rest) = name_raw.strip_prefix("#1/") {
                if let Ok(nlen) = rest.parse::<usize>() {
                    let fname =
                        std::str::from_utf8(&bytes[body_start..(body_start + nlen).min(body_end)])
                            .unwrap_or("");
                    if fname.starts_with("__.SYMDEF") {
                        pos = align_up(body_end, 2);
                        continue;
                    }
                    payload_start = (body_start + nlen).min(body_end);
                }
            }
            members.push(bytes[payload_start..body_end].to_vec());
        }
        pos = align_up(body_end, 2);
    }
    members
}

/// Locate a library file for `lib` searching `lib_dirs` deterministically.
pub fn find_library_file(lib: &str, lib_dirs: &[PathBuf]) -> Option<PathBuf> {
    let direct = Path::new(lib);
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    let candidates = [
        format!("lib{lib}.a"),
        format!("{lib}.lib"),
        format!("{lib}.a"),
        format!("{lib}.o"),
        format!("{lib}.obj"),
    ];
    for dir in lib_dirs {
        for cand in &candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

// =========================================================================
// Parsed Object Representation (Format-Neutral)
// =========================================================================

#[derive(Clone, Debug)]
enum ParsedRelocKind {
    Arm64Branch26,
    Arm64Page21,
    Arm64PageOff12,
    X64Rel32,
}

#[derive(Clone, Debug)]
enum ParsedRelocTarget {
    Text(usize),
    Rodata(usize),
    Data(usize),
    Symbol(String),
}

#[derive(Clone, Debug)]
struct ParsedReloc {
    code_offset: usize,
    kind: ParsedRelocKind,
    target: ParsedRelocTarget,
    addend: i64,
}

#[derive(Clone, Debug)]
struct ParsedObject {
    text: Vec<u8>,
    rodata: Vec<u8>,
    data: Vec<u8>,
    /// Defined global symbols `(normalized_name, text_offset)`.
    exports: Vec<(String, usize)>,
    relocs: Vec<ParsedReloc>,
}

fn parse_macho_arm64_obj(b: &[u8]) -> Result<ParsedObject> {
    if b.len() < 32 || read_u32(b, 0) != 0xFEED_FACF || read_u32(b, 12) != 1 {
        return Err(link_err(
            codes::UNSUPPORTED_CONSTRUCT,
            "invalid Mach-O ARM64 object file",
        ));
    }
    let ncmds = read_u32(b, 16) as usize;
    let mut off = 32usize;
    let mut text = Vec::new();
    let mut rodata = Vec::new();
    let mut data = Vec::new();
    let mut text_sect_idx = 0u8;
    let mut rodata_sect_idx = 0u8;
    let mut data_sect_idx = 0u8;
    let mut text_vmaddr = 0u64;
    let mut rodata_vmaddr = 0u64;
    let mut data_vmaddr = 0u64;
    let mut reloff = 0usize;
    let mut nreloc = 0usize;
    let mut symoff = 0usize;
    let mut nsyms = 0usize;
    let mut stroff = 0usize;
    let mut strsize = 0usize;

    for _ in 0..ncmds {
        if off + 8 > b.len() {
            break;
        }
        let cmd = read_u32(b, off);
        let cmdsize = read_u32(b, off + 4) as usize;
        if cmd == 0x19 && off + 72 <= b.len() {
            let nsects = read_u32(b, off + 64) as usize;
            let mut soff = off + 72;
            for si in 0..nsects {
                if soff + 80 > b.len() {
                    break;
                }
                let sectname = read_cstr(&b[soff..soff + 16], 0);
                let segname = read_cstr(&b[soff + 16..soff + 32], 0);
                let addr = read_u64(b, soff + 32);
                let size = read_u64(b, soff + 40) as usize;
                let foff = read_u32(b, soff + 48) as usize;
                let s_reloff = read_u32(b, soff + 56) as usize;
                let s_nreloc = read_u32(b, soff + 60) as usize;
                let payload = if foff + size <= b.len() {
                    b[foff..foff + size].to_vec()
                } else {
                    Vec::new()
                };
                if sectname == "__text" && segname == "__TEXT" {
                    text = payload;
                    text_sect_idx = (si + 1) as u8;
                    text_vmaddr = addr;
                    reloff = s_reloff;
                    nreloc = s_nreloc;
                } else if (sectname == "__const" || sectname == "__cstring") && segname == "__TEXT"
                {
                    rodata = payload;
                    rodata_sect_idx = (si + 1) as u8;
                    rodata_vmaddr = addr;
                } else if sectname == "__data" && segname == "__DATA" {
                    data = payload;
                    data_sect_idx = (si + 1) as u8;
                    data_vmaddr = addr;
                }
                soff += 80;
            }
        } else if cmd == 0x02 && off + 24 <= b.len() {
            symoff = read_u32(b, off + 8) as usize;
            nsyms = read_u32(b, off + 12) as usize;
            stroff = read_u32(b, off + 16) as usize;
            strsize = read_u32(b, off + 20) as usize;
        }
        off += cmdsize;
    }

    let strtab = if stroff + strsize <= b.len() {
        &b[stroff..stroff + strsize]
    } else {
        &[]
    };

    #[derive(Clone)]
    struct SymRec {
        name: String,
        n_type: u8,
        n_sect: u8,
        n_value: u64,
    }
    let mut syms = Vec::with_capacity(nsyms);
    let mut exports = Vec::new();
    for i in 0..nsyms {
        let p = symoff + i * 16;
        if p + 16 > b.len() {
            break;
        }
        let strx = read_u32(b, p) as usize;
        let n_type = b[p + 4];
        let n_sect = b[p + 5];
        let n_value = read_u64(b, p + 8);
        let raw_name = read_cstr(strtab, strx);
        let norm_name = raw_name.strip_prefix('_').unwrap_or(&raw_name).to_string();
        if (n_type & 0x0E) == 0x0E && (n_type & 0x01) != 0 && n_sect == text_sect_idx {
            exports.push((norm_name.clone(), (n_value - text_vmaddr) as usize));
        }
        syms.push(SymRec {
            name: norm_name,
            n_type,
            n_sect,
            n_value,
        });
    }

    let mut relocs = Vec::new();
    let mut pending_addend = 0i64;
    for i in 0..nreloc {
        let p = reloff + i * 8;
        if p + 8 > b.len() {
            break;
        }
        let r_addr = read_i32(b, p) as usize;
        let r_info = read_u32(b, p + 4);
        let r_sym = (r_info & 0x00FF_FFFF) as usize;
        let r_extern = (r_info >> 27) & 1;
        let r_type = (r_info >> 28) & 0xF;
        if r_type == 10 {
            // ARM64_RELOC_ADDEND: sign-extend 24-bit addend
            let raw = (r_info & 0x00FF_FFFF) as i32;
            let sext = (raw << 8) >> 8;
            pending_addend = sext as i64;
            continue;
        }
        let kind = match r_type {
            2 => ParsedRelocKind::Arm64Branch26,
            3 => ParsedRelocKind::Arm64Page21,
            4 => ParsedRelocKind::Arm64PageOff12,
            _ => {
                pending_addend = 0;
                continue;
            }
        };
        let target = if r_extern == 1 {
            if let Some(s) = syms.get(r_sym) {
                if (s.n_type & 0x0E) == 0x0E {
                    if s.n_sect == text_sect_idx {
                        ParsedRelocTarget::Text((s.n_value - text_vmaddr) as usize)
                    } else if s.n_sect == rodata_sect_idx {
                        ParsedRelocTarget::Rodata((s.n_value - rodata_vmaddr) as usize)
                    } else if s.n_sect == data_sect_idx {
                        ParsedRelocTarget::Data((s.n_value - data_vmaddr) as usize)
                    } else {
                        ParsedRelocTarget::Symbol(s.name.clone())
                    }
                } else {
                    ParsedRelocTarget::Symbol(s.name.clone())
                }
            } else {
                pending_addend = 0;
                continue;
            }
        } else if r_sym as u8 == text_sect_idx {
            ParsedRelocTarget::Text(0)
        } else if r_sym as u8 == rodata_sect_idx {
            ParsedRelocTarget::Rodata(0)
        } else if r_sym as u8 == data_sect_idx {
            ParsedRelocTarget::Data(0)
        } else {
            pending_addend = 0;
            continue;
        };
        relocs.push(ParsedReloc {
            code_offset: r_addr,
            kind,
            target,
            addend: pending_addend,
        });
        pending_addend = 0;
    }

    Ok(ParsedObject {
        text,
        rodata,
        data,
        exports,
        relocs,
    })
}

fn parse_elf64_x64_obj(b: &[u8]) -> Result<ParsedObject> {
    if b.len() < 64 || &b[0..4] != b"\x7FELF" || read_u16(b, 16) != 1 {
        return Err(link_err(
            codes::UNSUPPORTED_CONSTRUCT,
            "invalid ELF64 x86-64 object file",
        ));
    }
    let shoff = read_u64(b, 40) as usize;
    let shentsize = read_u16(b, 58) as usize;
    let shnum = read_u16(b, 60) as usize;
    let shstrndx = read_u16(b, 62) as usize;

    let shstr_hdr = shoff + shstrndx * shentsize;
    let shstr_off = read_u64(b, shstr_hdr + 24) as usize;
    let shstr_sz = read_u64(b, shstr_hdr + 32) as usize;
    let shstrtab = &b[shstr_off..(shstr_off + shstr_sz).min(b.len())];

    let mut text = Vec::new();
    let mut rodata = Vec::new();
    let mut data = Vec::new();
    let mut text_shndx = 0u16;
    let mut rodata_shndx = 0u16;
    let mut data_shndx = 0u16;
    let mut rela_text_off = 0usize;
    let mut rela_text_sz = 0usize;
    let mut sym_off = 0usize;
    let mut sym_sz = 0usize;
    let mut str_off = 0usize;
    let mut str_sz = 0usize;

    for i in 0..shnum {
        let p = shoff + i * shentsize;
        if p + 64 > b.len() {
            break;
        }
        let name = read_cstr(shstrtab, read_u32(b, p) as usize);
        let shtype = read_u32(b, p + 4);
        let foff = read_u64(b, p + 24) as usize;
        let fsz = read_u64(b, p + 32) as usize;
        let payload = if shtype != 8 && foff + fsz <= b.len() {
            b[foff..foff + fsz].to_vec()
        } else {
            Vec::new()
        };
        if name == ".text" {
            text = payload;
            text_shndx = i as u16;
        } else if name == ".rodata" {
            rodata = payload;
            rodata_shndx = i as u16;
        } else if name == ".data" {
            data = payload;
            data_shndx = i as u16;
        } else if name == ".rela.text" {
            rela_text_off = foff;
            rela_text_sz = fsz;
        } else if name == ".symtab" {
            sym_off = foff;
            sym_sz = fsz;
        } else if name == ".strtab" {
            str_off = foff;
            str_sz = fsz;
        }
    }

    let strtab = &b[str_off..(str_off + str_sz).min(b.len())];
    let nsyms = sym_sz / 24;
    #[derive(Clone)]
    struct SymRec {
        name: String,
        shndx: u16,
        value: u64,
    }
    let mut syms = Vec::with_capacity(nsyms);
    let mut exports = Vec::new();
    for i in 0..nsyms {
        let p = sym_off + i * 24;
        if p + 24 > b.len() {
            break;
        }
        let name = read_cstr(strtab, read_u32(b, p) as usize);
        let info = b[p + 4];
        let shndx = read_u16(b, p + 6);
        let value = read_u64(b, p + 8);
        let bind = info >> 4;
        if bind == 1 && shndx == text_shndx && !name.is_empty() {
            exports.push((name.clone(), value as usize));
        }
        syms.push(SymRec { name, shndx, value });
    }

    let mut relocs = Vec::new();
    let nrela = rela_text_sz / 24;
    for i in 0..nrela {
        let p = rela_text_off + i * 24;
        if p + 24 > b.len() {
            break;
        }
        let r_offset = read_u64(b, p) as usize;
        let r_info = read_u64(b, p + 8);
        let r_addend = read_i64(b, p + 16);
        let r_sym = (r_info >> 32) as usize;
        let r_type = (r_info & 0xFFFF_FFFF) as u32;
        if r_type != 2 && r_type != 4 {
            continue;
        }
        let Some(sym) = syms.get(r_sym) else {
            continue;
        };
        let target = if sym.shndx == 0 {
            ParsedRelocTarget::Symbol(sym.name.clone())
        } else if sym.shndx == text_shndx {
            ParsedRelocTarget::Text(sym.value as usize)
        } else if sym.shndx == rodata_shndx {
            ParsedRelocTarget::Rodata(sym.value as usize)
        } else if sym.shndx == data_shndx {
            ParsedRelocTarget::Data(sym.value as usize)
        } else {
            continue;
        };
        relocs.push(ParsedReloc {
            code_offset: r_offset,
            kind: ParsedRelocKind::X64Rel32,
            target,
            addend: r_addend + 4, // normalize to offset-from-section-start
        });
    }

    Ok(ParsedObject {
        text,
        rodata,
        data,
        exports,
        relocs,
    })
}

fn parse_coff_x64_obj(b: &[u8]) -> Result<ParsedObject> {
    if b.len() < 20 || read_u16(b, 0) != 0x8664 {
        return Err(link_err(
            codes::UNSUPPORTED_CONSTRUCT,
            "invalid COFF x86-64 object file",
        ));
    }
    let nsects = read_u16(b, 2) as usize;
    let symtab_off = read_u32(b, 8) as usize;
    let nsyms = read_u32(b, 12) as usize;
    let strtab_off = symtab_off + nsyms * 18;
    let strtab = if strtab_off < b.len() {
        &b[strtab_off..]
    } else {
        &[]
    };

    let mut text = Vec::new();
    let mut rodata = Vec::new();
    let mut data = Vec::new();
    let mut text_sect = 0i16;
    let mut rodata_sect = 0i16;
    let mut data_sect = 0i16;
    let mut text_reloff = 0usize;
    let mut text_nreloc = 0usize;

    for i in 0..nsects {
        let p = 20 + i * 40;
        if p + 40 > b.len() {
            break;
        }
        let name = read_cstr(&b[p..p + 8], 0);
        let raw_sz = read_u32(b, p + 16) as usize;
        let raw_ptr = read_u32(b, p + 20) as usize;
        let rel_ptr = read_u32(b, p + 24) as usize;
        let nrel = read_u16(b, p + 32) as usize;
        let payload = if raw_ptr > 0 && raw_ptr + raw_sz <= b.len() {
            b[raw_ptr..raw_ptr + raw_sz].to_vec()
        } else {
            Vec::new()
        };
        if name == ".text" {
            text = payload;
            text_sect = (i + 1) as i16;
            text_reloff = rel_ptr;
            text_nreloc = nrel;
        } else if name == ".rdata" {
            rodata = payload;
            rodata_sect = (i + 1) as i16;
        } else if name == ".data" {
            data = payload;
            data_sect = (i + 1) as i16;
        }
    }

    #[derive(Clone)]
    struct SymRec {
        name: String,
        value: u32,
        sect: i16,
    }
    let mut syms: Vec<Option<SymRec>> = vec![None; nsyms];
    let mut exports = Vec::new();
    let mut i = 0usize;
    while i < nsyms {
        let p = symtab_off + i * 18;
        if p + 18 > b.len() {
            break;
        }
        let name = if read_u32(b, p) == 0 {
            read_cstr(strtab, read_u32(b, p + 4) as usize)
        } else {
            read_cstr(&b[p..p + 8], 0)
        };
        let value = read_u32(b, p + 8);
        let sect = read_u16(b, p + 12) as i16;
        let storage = b[p + 16];
        let aux = b[p + 17] as usize;
        if storage == 2 && sect == text_sect {
            exports.push((name.clone(), value as usize));
        }
        syms[i] = Some(SymRec { name, value, sect });
        i += 1 + aux;
    }

    let mut relocs = Vec::new();
    for ri in 0..text_nreloc {
        let p = text_reloff + ri * 10;
        if p + 10 > b.len() {
            break;
        }
        let vaddr = read_u32(b, p) as usize;
        let sym_idx = read_u32(b, p + 4) as usize;
        let rtype = read_u16(b, p + 8);
        if rtype != 4 {
            continue;
        }
        let Some(Some(sym)) = syms.get(sym_idx) else {
            continue;
        };
        let addend = if vaddr + 4 <= text.len() {
            read_i32(&text, vaddr) as i64
        } else {
            0
        };
        let target = if sym.sect == 0 {
            ParsedRelocTarget::Symbol(sym.name.clone())
        } else if sym.sect == text_sect {
            ParsedRelocTarget::Text(sym.value as usize)
        } else if sym.sect == rodata_sect {
            ParsedRelocTarget::Rodata(sym.value as usize)
        } else if sym.sect == data_sect {
            ParsedRelocTarget::Data(sym.value as usize)
        } else {
            continue;
        };
        relocs.push(ParsedReloc {
            code_offset: vaddr,
            kind: ParsedRelocKind::X64Rel32,
            target,
            addend,
        });
    }

    Ok(ParsedObject {
        text,
        rodata,
        data,
        exports,
        relocs,
    })
}

// =========================================================================
// Static Linker: Merge Objects into Executable Images
// =========================================================================

fn load_objects_for_libs(
    libs: &[String],
    lib_dirs: &[PathBuf],
    parser: fn(&[u8]) -> Result<ParsedObject>,
) -> Result<Vec<ParsedObject>> {
    let mut objs = Vec::new();
    for lib in libs {
        let Some(path) = find_library_file(lib, lib_dirs) else {
            return Err(link_err(
                codes::UNSUPPORTED_EXTERN,
                format!("cannot find library `{lib}` in library search paths"),
            ));
        };
        let bytes = std::fs::read(&path).map_err(|e| {
            link_err(
                codes::UNSUPPORTED_EXTERN,
                format!("failed to read library '{}': {e}", path.display()),
            )
        })?;
        for member in extract_archive_members(&bytes) {
            objs.push(parser(&member)?);
        }
    }
    Ok(objs)
}

/// Link static `.o`/`.a` libraries into an `Arm64Image` and patch all external `BL` calls.
pub fn link_arm64_static(
    image: &mut Arm64Image,
    libs: &[String],
    lib_dirs: &[PathBuf],
) -> Result<()> {
    if image.extern_calls.is_empty() {
        return Ok(());
    }
    let objs = load_objects_for_libs(libs, lib_dirs, parse_macho_arm64_obj)?;

    // Merge all objects deterministically and build global symbol table.
    let mut sym_table: Vec<(String, usize)> = image.exports.clone();
    let mut pending_sym_branches: Vec<(String, usize)> = std::mem::take(&mut image.extern_calls);

    for obj in &objs {
        let text_base = align_up(image.code.len(), 4);
        image.code.resize(text_base, 0);
        image.code.extend_from_slice(&obj.text);

        let rodata_base = align_up(image.rodata.len(), 8);
        image.rodata.resize(rodata_base, 0);
        image.rodata.extend_from_slice(&obj.rodata);

        let data_base = align_up(image.data.len(), 8);
        image.data.resize(data_base, 0);
        image.data.extend_from_slice(&obj.data);

        for (name, off) in &obj.exports {
            if sym_table.iter().any(|(n, _)| n == name) {
                return Err(link_err(
                    "E0410",
                    format!("duplicate strong symbol `{name}` during static linking"),
                ));
            }
            sym_table.push((name.clone(), text_base + *off));
        }

        for r in &obj.relocs {
            let abs_code_off = text_base + r.code_offset;
            match (&r.kind, &r.target) {
                (ParsedRelocKind::Arm64Branch26, ParsedRelocTarget::Symbol(name)) => {
                    pending_sym_branches.push((name.clone(), abs_code_off));
                }
                (ParsedRelocKind::Arm64Page21, ParsedRelocTarget::Text(off)) => {
                    image.relocs.push(ArmReloc {
                        code_offset: abs_code_off,
                        target: ArmRelocTarget::Code(
                            (text_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                        kind: ArmRelocKind::Adrp,
                    });
                }
                (ParsedRelocKind::Arm64PageOff12, ParsedRelocTarget::Text(off)) => {
                    image.relocs.push(ArmReloc {
                        code_offset: abs_code_off,
                        target: ArmRelocTarget::Code(
                            (text_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                        kind: ArmRelocKind::AddPageOff,
                    });
                }
                (ParsedRelocKind::Arm64Page21, ParsedRelocTarget::Rodata(off)) => {
                    image.relocs.push(ArmReloc {
                        code_offset: abs_code_off,
                        target: ArmRelocTarget::Rodata(
                            (rodata_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                        kind: ArmRelocKind::Adrp,
                    });
                }
                (ParsedRelocKind::Arm64PageOff12, ParsedRelocTarget::Rodata(off)) => {
                    image.relocs.push(ArmReloc {
                        code_offset: abs_code_off,
                        target: ArmRelocTarget::Rodata(
                            (rodata_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                        kind: ArmRelocKind::AddPageOff,
                    });
                }
                (ParsedRelocKind::Arm64Page21, ParsedRelocTarget::Data(off)) => {
                    image.relocs.push(ArmReloc {
                        code_offset: abs_code_off,
                        target: ArmRelocTarget::Data(
                            (data_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                        kind: ArmRelocKind::Adrp,
                    });
                }
                (ParsedRelocKind::Arm64PageOff12, ParsedRelocTarget::Data(off)) => {
                    image.relocs.push(ArmReloc {
                        code_offset: abs_code_off,
                        target: ArmRelocTarget::Data(
                            (data_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                        kind: ArmRelocKind::AddPageOff,
                    });
                }
                _ => {}
            }
        }
    }

    for (name, call_off) in pending_sym_branches {
        let Some((_, target_off)) = sym_table.iter().find(|(n, _)| n == &name) else {
            return Err(link_err(
                codes::UNSUPPORTED_EXTERN,
                format!("unresolved external symbol `{name}`"),
            ));
        };
        let disp_words = (*target_off as isize - call_off as isize) / 4;
        let imm26 = (disp_words as u32) & 0x03FF_FFFF;
        let insn = 0x9400_0000u32 | imm26;
        image.code[call_off..call_off + 4].copy_from_slice(&insn.to_le_bytes());
    }

    Ok(())
}

/// Link static `.o`/`.a`/`.obj`/`.lib` libraries into an x86-64 `NativeImage`.
pub fn link_x64_static(
    image: &mut NativeImage,
    libs: &[String],
    lib_dirs: &[PathBuf],
    is_windows: bool,
) -> Result<()> {
    if image.extern_calls.is_empty() {
        return Ok(());
    }
    let parser = if is_windows {
        parse_coff_x64_obj
    } else {
        parse_elf64_x64_obj
    };
    let objs = load_objects_for_libs(libs, lib_dirs, parser)?;

    let mut sym_table: Vec<(String, usize)> = image.exports.clone();
    let mut pending_calls: Vec<(String, usize)> = std::mem::take(&mut image.extern_calls);

    for obj in &objs {
        let text_base = align_up(image.code.len(), 16);
        image.code.resize(text_base, 0x90);
        image.code.extend_from_slice(&obj.text);

        let rodata_base = align_up(image.rodata.len(), 8);
        image.rodata.resize(rodata_base, 0);
        image.rodata.extend_from_slice(&obj.rodata);

        let data_base = align_up(image.data.len(), 8);
        image.data.resize(data_base, 0);
        image.data.extend_from_slice(&obj.data);

        for (name, off) in &obj.exports {
            if sym_table.iter().any(|(n, _)| n == name) {
                return Err(link_err(
                    "E0410",
                    format!("duplicate strong symbol `{name}` during static linking"),
                ));
            }
            sym_table.push((name.clone(), text_base + *off));
        }

        for r in &obj.relocs {
            let abs_off = text_base + r.code_offset;
            match &r.target {
                ParsedRelocTarget::Symbol(name) => {
                    pending_calls.push((name.clone(), abs_off));
                }
                ParsedRelocTarget::Rodata(off) => {
                    image.relocs.push(DataReloc {
                        code_offset: abs_off,
                        target: RelocTarget::Rodata(
                            (rodata_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                    });
                }
                ParsedRelocTarget::Data(off) => {
                    image.relocs.push(DataReloc {
                        code_offset: abs_off,
                        target: RelocTarget::Data(
                            (data_base as isize + *off as isize + r.addend as isize) as usize,
                        ),
                    });
                }
                ParsedRelocTarget::Text(off) => {
                    let target = (text_base as isize + *off as isize + r.addend as isize) as usize;
                    let disp = (target as isize - (abs_off + 4) as isize) as i32;
                    image.code[abs_off..abs_off + 4].copy_from_slice(&disp.to_le_bytes());
                }
            }
        }
    }

    for (name, patch_off) in pending_calls {
        let Some((_, target_off)) = sym_table.iter().find(|(n, _)| n == &name) else {
            return Err(link_err(
                codes::UNSUPPORTED_EXTERN,
                format!("unresolved external symbol `{name}`"),
            ));
        };
        let disp = (*target_off as isize - (patch_off + 4) as isize) as i32;
        image.code[patch_off..patch_off + 4].copy_from_slice(&disp.to_le_bytes());
    }

    Ok(())
}
