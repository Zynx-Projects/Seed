//! Relocatable object file writer (Mach-O ARM64 `.o`, ELF64 x86-64 `.o`,
//! COFF x86-64 `.obj`), deterministic static archiver (`.a` / `.lib`), and
//! C99 header generator (`--emit-header`) for `@export("c")` functions.

use crate::native::arm64_asm::{Arm64Image, ArmRelocKind, ArmRelocTarget};
use crate::native::x64_asm::{NativeImage, RelocTarget};
use crate::sema::{Analysis, Ty};

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_i32(buf: &mut Vec<u8>, v: i32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_fixed16(buf: &mut Vec<u8>, s: &str) {
    let mut b = [0u8; 16];
    let src = s.as_bytes();
    let n = src.len().min(16);
    b[..n].copy_from_slice(&src[..n]);
    buf.extend_from_slice(&b);
}

fn push_fixed8(buf: &mut Vec<u8>, s: &str) {
    let mut b = [0u8; 8];
    let src = s.as_bytes();
    let n = src.len().min(8);
    b[..n].copy_from_slice(&src[..n]);
    buf.extend_from_slice(&b);
}

// =========================================================================
// 1. Mach-O 64-bit ARM64 Relocatable Object (`MH_OBJECT` `.o`)
// =========================================================================

pub fn emit_macho_arm64_obj(image: &Arm64Image) -> Vec<u8> {
    let text = &image.code;
    let rodata = if image.rodata.is_empty() {
        &[0u8][..]
    } else {
        &image.rodata[..]
    };
    let data = if image.data.is_empty() {
        &[0u8][..]
    } else {
        &image.data[..]
    };

    // Build string table and symbol list:
    //   0: local section symbol `___zynx_text` (sect 1, val 0)
    //   1: local section symbol `___zynx_rodata` (sect 2, val text_aligned)
    //   2: local section symbol `___zynx_data` (sect 3, val rodata_end)
    //   3..3+exports.len(): global exported symbols (`_<name>`)
    //   followed by undefined external symbols (`_<name>`)
    let mut strtab = vec![0u8];
    let mut add_str = |s: &str| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    let text_addr = 0u64;
    let rodata_addr = align_up(text.len(), 8) as u64;
    let data_addr = align_up(rodata_addr as usize + rodata.len(), 8) as u64;

    struct NlistEntry {
        strx: u32,
        n_type: u8,
        n_sect: u8,
        n_value: u64,
    }
    let mut syms = Vec::new();
    let text_sym_idx = 0u32;
    syms.push(NlistEntry {
        strx: add_str("___zynx_text"),
        n_type: 0x0E, // N_SECT (local)
        n_sect: 1,
        n_value: text_addr,
    });
    let rodata_sym_idx = 1u32;
    syms.push(NlistEntry {
        strx: add_str("___zynx_rodata"),
        n_type: 0x0E,
        n_sect: 2,
        n_value: rodata_addr,
    });
    let data_sym_idx = 2u32;
    syms.push(NlistEntry {
        strx: add_str("___zynx_data"),
        n_type: 0x0E,
        n_sect: 3,
        n_value: data_addr,
    });

    for (name, off) in &image.exports {
        let mname = format!("_{name}");
        syms.push(NlistEntry {
            strx: add_str(&mname),
            n_type: 0x0F, // N_SECT | N_EXT
            n_sect: 1,
            n_value: *off as u64,
        });
    }

    let mut ext_names: Vec<String> = Vec::new();
    for (name, _) in &image.extern_calls {
        if !ext_names.contains(name) {
            ext_names.push(name.clone());
        }
    }
    let ext_sym_base = syms.len() as u32;
    for name in &ext_names {
        let mname = format!("_{name}");
        syms.push(NlistEntry {
            strx: add_str(&mname),
            n_type: 0x01, // N_UNDF | N_EXT
            n_sect: 0,
            n_value: 0,
        });
    }

    // Collect relocations for __text.
    // Mach-O relocation_info: { r_address: i32, r_info: u32 }
    // r_info = symbolnum(24) | pcrel(1) | length(2) | extern(1) | type(4)
    // ARM64_RELOC_BRANCH26 = 2, ARM64_RELOC_PAGE21 = 3, ARM64_RELOC_PAGEOFF12 = 4, ARM64_RELOC_ADDEND = 10
    let mut text_relocs: Vec<(i32, u32)> = Vec::new();
    for r in &image.relocs {
        let (sym_idx, addend) = match r.target {
            ArmRelocTarget::Code(off) => (text_sym_idx, off),
            ArmRelocTarget::Rodata(off) => (rodata_sym_idx, off),
            ArmRelocTarget::Data(off) => (data_sym_idx, off),
            ArmRelocTarget::Got(_) => continue,
        };
        let (rtype, pcrel) = match r.kind {
            ArmRelocKind::Adrp => (3u32, 1u32),       // ARM64_RELOC_PAGE21
            ArmRelocKind::AddPageOff => (4u32, 0u32), // ARM64_RELOC_PAGEOFF12
            ArmRelocKind::LdrPageOff8 => continue,
        };
        if addend != 0 {
            let add_info = ((addend as u32) & 0x00FF_FFFF) | (2u32 << 25) | (10u32 << 28);
            text_relocs.push((r.code_offset as i32, add_info));
        }
        let info = (sym_idx & 0x00FF_FFFF)
            | (pcrel << 24)
            | (2u32 << 25) // length = 4 bytes
            | (1u32 << 27) // r_extern = 1
            | (rtype << 28);
        text_relocs.push((r.code_offset as i32, info));
    }
    for (name, call_off) in &image.extern_calls {
        let pos = ext_names.iter().position(|n| n == name).unwrap() as u32;
        let sym_idx = ext_sym_base + pos;
        let info = (sym_idx & 0x00FF_FFFF)
            | (1u32 << 24) // pcrel
            | (2u32 << 25) // length = 4
            | (1u32 << 27) // extern
            | (2u32 << 28); // ARM64_RELOC_BRANCH26
        text_relocs.push((*call_off as i32, info));
    }

    // Header + Load commands:
    // mach_header_64 (32) + LC_SEGMENT_64 (72 + 3*80 = 312) + LC_SYMTAB (24) = 368 bytes
    let ncmds = 2u32;
    let sizeofcmds = (72 + 3 * 80 + 24) as u32;
    let data_start = align_up(32 + sizeofcmds as usize, 8);
    let text_fileoff = data_start;
    let rodata_fileoff = align_up(text_fileoff + text.len(), 8);
    let data_fileoff = align_up(rodata_fileoff + rodata.len(), 8);
    let seg_filesize = (data_fileoff + data.len()) - data_start;
    let reloc_fileoff = align_up(data_fileoff + data.len(), 8);
    let sym_fileoff = align_up(reloc_fileoff + text_relocs.len() * 8, 8);
    let str_fileoff = sym_fileoff + syms.len() * 16;

    let mut out = Vec::with_capacity(str_fileoff + strtab.len() + 16);
    // mach_header_64
    push_u32(&mut out, 0xFEED_FACF); // MH_MAGIC_64
    push_u32(&mut out, 0x0100_000C); // CPU_TYPE_ARM64
    push_u32(&mut out, 0); // CPU_SUBTYPE_ARM64_ALL
    push_u32(&mut out, 1); // MH_OBJECT
    push_u32(&mut out, ncmds);
    push_u32(&mut out, sizeofcmds);
    push_u32(&mut out, 0x2000); // MH_SUBSECTIONS_VIA_SYMBOLS
    push_u32(&mut out, 0);

    // LC_SEGMENT_64
    push_u32(&mut out, 0x19);
    push_u32(&mut out, (72 + 3 * 80) as u32);
    push_fixed16(&mut out, "");
    push_u64(&mut out, 0); // vmaddr
    push_u64(&mut out, seg_filesize as u64); // vmsize
    push_u64(&mut out, data_start as u64); // fileoff
    push_u64(&mut out, seg_filesize as u64); // filesize
    push_u32(&mut out, 7); // maxprot
    push_u32(&mut out, 7); // initprot
    push_u32(&mut out, 3); // nsects
    push_u32(&mut out, 0); // flags

    // Section 1: __TEXT,__text
    push_fixed16(&mut out, "__text");
    push_fixed16(&mut out, "__TEXT");
    push_u64(&mut out, text_addr);
    push_u64(&mut out, text.len() as u64);
    push_u32(&mut out, text_fileoff as u32);
    push_u32(&mut out, 2); // align 2^2 = 4
    push_u32(
        &mut out,
        if text_relocs.is_empty() {
            0
        } else {
            reloc_fileoff as u32
        },
    );
    push_u32(&mut out, text_relocs.len() as u32);
    push_u32(&mut out, 0x8000_0400); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);

    // Section 2: __TEXT,__const (rodata)
    push_fixed16(&mut out, "__const");
    push_fixed16(&mut out, "__TEXT");
    push_u64(&mut out, rodata_addr);
    push_u64(&mut out, rodata.len() as u64);
    push_u32(&mut out, rodata_fileoff as u32);
    push_u32(&mut out, 3); // align 2^3 = 8
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);

    // Section 3: __DATA,__data
    push_fixed16(&mut out, "__data");
    push_fixed16(&mut out, "__DATA");
    push_u64(&mut out, data_addr);
    push_u64(&mut out, data.len() as u64);
    push_u32(&mut out, data_fileoff as u32);
    push_u32(&mut out, 3); // align 2^3 = 8
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);

    // LC_SYMTAB
    push_u32(&mut out, 0x02);
    push_u32(&mut out, 24);
    push_u32(&mut out, sym_fileoff as u32);
    push_u32(&mut out, syms.len() as u32);
    push_u32(&mut out, str_fileoff as u32);
    push_u32(&mut out, strtab.len() as u32);

    out.resize(text_fileoff, 0);
    out.extend_from_slice(text);
    out.resize(rodata_fileoff, 0);
    out.extend_from_slice(rodata);
    out.resize(data_fileoff, 0);
    out.extend_from_slice(data);
    out.resize(reloc_fileoff, 0);
    for (addr, info) in &text_relocs {
        push_i32(&mut out, *addr);
        push_u32(&mut out, *info);
    }
    out.resize(sym_fileoff, 0);
    for s in &syms {
        push_u32(&mut out, s.strx);
        out.push(s.n_type);
        out.push(s.n_sect);
        push_u16(&mut out, 0);
        push_u64(&mut out, s.n_value);
    }
    out.extend_from_slice(&strtab);
    out
}

// =========================================================================
// 2. ELF64 x86-64 Relocatable Object (`ET_REL` `.o`)
// =========================================================================

pub fn emit_elf64_x64_obj(image: &NativeImage) -> Vec<u8> {
    let text = &image.code;
    let rodata = &image.rodata;
    let data = &image.data;

    let mut shstrtab = vec![0u8];
    let mut add_shstr = |s: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        off
    };
    let sh_text = add_shstr(".text");
    let sh_rodata = add_shstr(".rodata");
    let sh_data = add_shstr(".data");
    let sh_rela_text = add_shstr(".rela.text");
    let sh_symtab = add_shstr(".symtab");
    let sh_strtab = add_shstr(".strtab");
    let sh_shstrtab = add_shstr(".shstrtab");

    let mut strtab = vec![0u8];
    let mut add_str = |s: &str| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    // Sections:
    // 0: NULL
    // 1: .text
    // 2: .rodata
    // 3: .data
    // 4: .rela.text
    // 5: .symtab
    // 6: .strtab
    // 7: .shstrtab
    // Symbols (locals first, then globals!):
    // 0: NULL
    // 1: SECTION .text (shndx=1)
    // 2: SECTION .rodata (shndx=2)
    // 3: SECTION .data (shndx=3)
    // first_global = 4
    struct ElfSym {
        name: u32,
        info: u8,
        shndx: u16,
        value: u64,
    }
    let mut syms = vec![
        ElfSym {
            name: 0,
            info: 0,
            shndx: 0,
            value: 0,
        },
        ElfSym {
            name: 0,
            info: 3, // STB_LOCAL | STT_SECTION
            shndx: 1,
            value: 0,
        },
        ElfSym {
            name: 0,
            info: 3,
            shndx: 2,
            value: 0,
        },
        ElfSym {
            name: 0,
            info: 3,
            shndx: 3,
            value: 0,
        },
    ];
    let first_global = syms.len() as u32;

    for (name, off) in &image.exports {
        syms.push(ElfSym {
            name: add_str(name),
            info: (1 << 4) | 2, // STB_GLOBAL | STT_FUNC
            shndx: 1,
            value: *off as u64,
        });
    }

    let mut ext_names: Vec<String> = Vec::new();
    for (name, _) in &image.extern_calls {
        if !ext_names.contains(name) {
            ext_names.push(name.clone());
        }
    }
    let ext_sym_base = syms.len() as u32;
    for name in &ext_names {
        syms.push(ElfSym {
            name: add_str(name),
            info: 1 << 4, // STB_GLOBAL | STT_NOTYPE
            shndx: 0,     // SHN_UNDEF
            value: 0,
        });
    }

    // Build .rela.text entries (24 bytes each: r_offset, r_info, r_addend)
    let mut rela_bytes = Vec::new();
    for r in &image.relocs {
        let (sym_idx, addend) = match r.target {
            RelocTarget::Rodata(off) => (2u64, off as i64 - 4),
            RelocTarget::Data(off) => (3u64, off as i64 - 4),
            RelocTarget::Iat(_) => continue,
        };
        push_u64(&mut rela_bytes, r.code_offset as u64);
        push_u64(&mut rela_bytes, (sym_idx << 32) | 2); // R_X86_64_PC32
        push_i64(&mut rela_bytes, addend);
    }
    for (name, patch_off) in &image.extern_calls {
        let pos = ext_names.iter().position(|n| n == name).unwrap() as u32;
        let sym_idx = (ext_sym_base + pos) as u64;
        push_u64(&mut rela_bytes, *patch_off as u64);
        push_u64(&mut rela_bytes, (sym_idx << 32) | 4); // R_X86_64_PLT32
        push_i64(&mut rela_bytes, -4);
    }

    let mut sym_bytes = Vec::with_capacity(syms.len() * 24);
    for s in &syms {
        push_u32(&mut sym_bytes, s.name);
        sym_bytes.push(s.info);
        sym_bytes.push(0);
        push_u16(&mut sym_bytes, s.shndx);
        push_u64(&mut sym_bytes, s.value);
        push_u64(&mut sym_bytes, 0);
    }

    let text_off = 64usize;
    let rodata_off = align_up(text_off + text.len(), 8);
    let data_off = align_up(rodata_off + rodata.len(), 8);
    let rela_off = align_up(data_off + data.len(), 8);
    let sym_off = align_up(rela_off + rela_bytes.len(), 8);
    let str_off = sym_off + sym_bytes.len();
    let shstr_off = str_off + strtab.len();
    let shdr_off = align_up(shstr_off + shstrtab.len(), 8);

    let mut out = Vec::with_capacity(shdr_off + 8 * 64);
    // ELF64 header (64 bytes)
    out.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
    out.extend_from_slice(&[0u8; 8]);
    push_u16(&mut out, 1); // ET_REL
    push_u16(&mut out, 62); // EM_X86_64
    push_u32(&mut out, 1); // EV_CURRENT
    push_u64(&mut out, 0); // e_entry
    push_u64(&mut out, 0); // e_phoff
    push_u64(&mut out, shdr_off as u64); // e_shoff
    push_u32(&mut out, 0); // e_flags
    push_u16(&mut out, 64); // e_ehsize
    push_u16(&mut out, 0); // e_phentsize
    push_u16(&mut out, 0); // e_phnum
    push_u16(&mut out, 64); // e_shentsize
    push_u16(&mut out, 8); // e_shnum
    push_u16(&mut out, 7); // e_shstrndx

    out.resize(text_off, 0);
    out.extend_from_slice(text);
    out.resize(rodata_off, 0);
    out.extend_from_slice(rodata);
    out.resize(data_off, 0);
    out.extend_from_slice(data);
    out.resize(rela_off, 0);
    out.extend_from_slice(&rela_bytes);
    out.resize(sym_off, 0);
    out.extend_from_slice(&sym_bytes);
    out.extend_from_slice(&strtab);
    out.extend_from_slice(&shstrtab);
    out.resize(shdr_off, 0);

    let write_shdr = |buf: &mut Vec<u8>,
                      name: u32,
                      shtype: u32,
                      flags: u64,
                      off: usize,
                      size: usize,
                      link: u32,
                      info: u32,
                      align: u64,
                      entsize: u64| {
        push_u32(buf, name);
        push_u32(buf, shtype);
        push_u64(buf, flags);
        push_u64(buf, 0);
        push_u64(buf, off as u64);
        push_u64(buf, size as u64);
        push_u32(buf, link);
        push_u32(buf, info);
        push_u64(buf, align);
        push_u64(buf, entsize);
    };
    write_shdr(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    write_shdr(&mut out, sh_text, 1, 6, text_off, text.len(), 0, 0, 16, 0);
    write_shdr(
        &mut out,
        sh_rodata,
        1,
        2,
        rodata_off,
        rodata.len(),
        0,
        0,
        8,
        0,
    );
    write_shdr(&mut out, sh_data, 1, 3, data_off, data.len(), 0, 0, 8, 0);
    write_shdr(
        &mut out,
        sh_rela_text,
        4, // SHT_RELA
        0,
        rela_off,
        rela_bytes.len(),
        5, // link = .symtab
        1, // info = .text
        8,
        24,
    );
    write_shdr(
        &mut out,
        sh_symtab,
        2, // SHT_SYMTAB
        0,
        sym_off,
        sym_bytes.len(),
        6, // link = .strtab
        first_global,
        8,
        24,
    );
    write_shdr(&mut out, sh_strtab, 3, 0, str_off, strtab.len(), 0, 0, 1, 0);
    write_shdr(
        &mut out,
        sh_shstrtab,
        3,
        0,
        shstr_off,
        shstrtab.len(),
        0,
        0,
        1,
        0,
    );
    out
}

// =========================================================================
// 3. Windows COFF x86-64 Relocatable Object (`.obj`)
// =========================================================================

pub fn emit_coff_x64_obj(image: &NativeImage) -> Vec<u8> {
    let mut text = image.code.clone();
    let rodata = &image.rodata;
    let data = &image.data;

    let mut strtab: Vec<u8> = vec![0, 0, 0, 0]; // first 4 bytes = total size
    let mut syms: Vec<([u8; 8], u32, i16, u16, u8)> = Vec::new();
    let mut push_sym = |name: &str, value: u32, sect: i16, ty: u16, storage: u8| -> u32 {
        let idx = syms.len() as u32;
        let mut raw = [0u8; 8];
        if name.len() <= 8 {
            raw[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            raw[4..8].copy_from_slice(&off.to_le_bytes());
        }
        syms.push((raw, value, sect, ty, storage));
        idx
    };

    // Section symbols (1-based sections: 1=.text, 2=.rdata, 3=.data)
    let _text_sym = push_sym(".text", 0, 1, 0, 3);
    let rdata_sym = push_sym(".rdata", 0, 2, 0, 3);
    let data_sym = push_sym(".data", 0, 3, 0, 3);

    for (name, off) in &image.exports {
        push_sym(name, *off as u32, 1, 0x20, 2); // IMAGE_SYM_CLASS_EXTERNAL, function
    }

    let mut ext_names: Vec<String> = Vec::new();
    for (name, _) in &image.extern_calls {
        if !ext_names.contains(name) {
            ext_names.push(name.clone());
        }
    }
    let ext_sym_base = (3 + image.exports.len()) as u32;
    for name in &ext_names {
        push_sym(name, 0, 0, 0x20, 2); // undefined external
    }

    // Build COFF relocations for .text (10 bytes each: VirtualAddress, SymbolTableIndex, Type)
    let mut relocs: Vec<(u32, u32, u16)> = Vec::new();
    for r in &image.relocs {
        let (sym_idx, addend) = match r.target {
            RelocTarget::Rodata(off) => (rdata_sym, off as i32),
            RelocTarget::Data(off) => (data_sym, off as i32),
            RelocTarget::Iat(_) => continue,
        };
        if r.code_offset + 4 <= text.len() {
            text[r.code_offset..r.code_offset + 4].copy_from_slice(&addend.to_le_bytes());
        }
        relocs.push((r.code_offset as u32, sym_idx, 4)); // IMAGE_REL_AMD64_REL32
    }
    for (name, patch_off) in &image.extern_calls {
        let pos = ext_names.iter().position(|n| n == name).unwrap() as u32;
        relocs.push((*patch_off as u32, ext_sym_base + pos, 4));
    }

    let strtab_len = strtab.len() as u32;
    strtab[0..4].copy_from_slice(&strtab_len.to_le_bytes());

    let nsects = 3u16;
    let text_off = 20 + (nsects as usize) * 40;
    let reloc_off = text_off + text.len();
    let rdata_off = align_up(reloc_off + relocs.len() * 10, 4);
    let data_off = align_up(rdata_off + rodata.len(), 4);
    let symtab_off = align_up(data_off + data.len(), 4);

    let mut out = Vec::with_capacity(symtab_off + syms.len() * 18 + strtab.len());
    // COFF File Header (20 bytes)
    push_u16(&mut out, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    push_u16(&mut out, nsects);
    push_u32(&mut out, 0); // TimeDateStamp = 0 (deterministic)
    push_u32(&mut out, symtab_off as u32);
    push_u32(&mut out, syms.len() as u32);
    push_u16(&mut out, 0); // SizeOfOptionalHeader
    push_u16(&mut out, 0); // Characteristics

    // Section 1: .text
    push_fixed8(&mut out, ".text");
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, text.len() as u32);
    push_u32(&mut out, text_off as u32);
    push_u32(
        &mut out,
        if relocs.is_empty() {
            0
        } else {
            reloc_off as u32
        },
    );
    push_u32(&mut out, 0);
    push_u16(&mut out, relocs.len() as u16);
    push_u16(&mut out, 0);
    push_u32(&mut out, 0x6050_0020); // CNT_CODE | MEM_EXECUTE | MEM_READ | ALIGN_16BYTES

    // Section 2: .rdata
    push_fixed8(&mut out, ".rdata");
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, rodata.len() as u32);
    push_u32(
        &mut out,
        if rodata.is_empty() {
            0
        } else {
            rdata_off as u32
        },
    );
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u32(&mut out, 0x4040_0040); // CNT_INITIALIZED_DATA | MEM_READ | ALIGN_8BYTES

    // Section 3: .data
    push_fixed8(&mut out, ".data");
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, data.len() as u32);
    push_u32(&mut out, if data.is_empty() { 0 } else { data_off as u32 });
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u32(&mut out, 0xC040_0040); // CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE | ALIGN_8BYTES

    out.extend_from_slice(&text);
    for (vaddr, sym_idx, rtype) in &relocs {
        push_u32(&mut out, *vaddr);
        push_u32(&mut out, *sym_idx);
        push_u16(&mut out, *rtype);
    }
    out.resize(rdata_off, 0);
    out.extend_from_slice(rodata);
    out.resize(data_off, 0);
    out.extend_from_slice(data);
    out.resize(symtab_off, 0);
    for (raw, val, sect, ty, storage) in &syms {
        out.extend_from_slice(raw);
        push_u32(&mut out, *val);
        out.extend_from_slice(&sect.to_le_bytes());
        push_u16(&mut out, *ty);
        out.push(*storage);
        out.push(0); // NumberOfAuxSymbols
    }
    out.extend_from_slice(&strtab);
    out
}

// =========================================================================
// 4. Deterministic Static Archive (`!<arch>\n` `.a` / `.lib`)
// =========================================================================

fn push_ar_header(out: &mut Vec<u8>, name: &str, size: usize) {
    let mut hdr = [b' '; 60];
    let nb = name.as_bytes();
    hdr[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
    // mtime=0, uid=0, gid=0, mode=100644 (deterministic)
    hdr[16..17].copy_from_slice(b"0");
    hdr[28..29].copy_from_slice(b"0");
    hdr[34..35].copy_from_slice(b"0");
    hdr[40..46].copy_from_slice(b"100644");
    let sz_s = size.to_string();
    let sz_b = sz_s.as_bytes();
    hdr[48..48 + sz_b.len().min(10)].copy_from_slice(&sz_b[..sz_b.len().min(10)]);
    hdr[58] = b'`';
    hdr[59] = b'\n';
    out.extend_from_slice(&hdr);
}

pub fn emit_static_archive(
    member_name: &str,
    obj_bytes: &[u8],
    exported_symbols: &[String],
    macho_underscore: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"!<arch>\n");

    // SysV/GNU `/` symbol index member (accepted by GNU ld, lld, link.exe, and Zynx linker)
    if !exported_symbols.is_empty() {
        let mut sym_names = Vec::new();
        for s in exported_symbols {
            if macho_underscore {
                sym_names.push(b'_');
            }
            sym_names.extend_from_slice(s.as_bytes());
            sym_names.push(0);
        }
        let symtab_body_len = 4 + exported_symbols.len() * 4 + sym_names.len();
        let padded_symtab_len = align_up(symtab_body_len, 2);
        let member_offset = (8 + 60 + padded_symtab_len) as u32;

        push_ar_header(&mut out, "/", symtab_body_len);
        out.extend_from_slice(&(exported_symbols.len() as u32).to_be_bytes());
        for _ in exported_symbols {
            out.extend_from_slice(&member_offset.to_be_bytes());
        }
        out.extend_from_slice(&sym_names);
        if symtab_body_len % 2 == 1 {
            out.push(b'\n');
        }
    }

    let ar_member_name = format!("{member_name}/");
    push_ar_header(&mut out, &ar_member_name, obj_bytes.len());
    out.extend_from_slice(obj_bytes);
    if obj_bytes.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

// =========================================================================
// 5. C99 Header Generator (`--emit-header`) for `@export("c")`
// =========================================================================

fn ty_to_c(ty: &Ty) -> String {
    match ty {
        Ty::Void => "void".to_string(),
        Ty::Int => "int64_t".to_string(),
        Ty::U8 => "uint8_t".to_string(),
        Ty::Float => "double".to_string(),
        Ty::Bool => "bool".to_string(),
        Ty::Ptr(inner) => match inner.as_ref() {
            Ty::Void => "void*".to_string(),
            other => format!("{}*", ty_to_c(other)),
        },
        _ => "void*".to_string(),
    }
}

pub fn emit_c_header(analysis: &Analysis, header_name: &str) -> String {
    let mut guard = String::from("ZYNX_");
    for ch in header_name.chars() {
        if ch.is_ascii_alphanumeric() {
            guard.push(ch.to_ascii_uppercase());
        } else {
            guard.push('_');
        }
    }
    let mut s = String::new();
    s.push_str("/* Auto-generated by zynxc (--emit-header). Do not edit. */\n");
    s.push_str(&format!("#ifndef {guard}\n#define {guard}\n\n"));
    s.push_str("#include <stdint.h>\n#include <stdbool.h>\n\n");
    s.push_str("#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
    for func in &analysis.functions {
        if func.export_abi.as_deref() != Some("c") {
            continue;
        }
        let ret = ty_to_c(&func.ret);
        s.push_str(&format!("{ret} {}(", func.name));
        if func.param_types.is_empty() {
            s.push_str("void");
        } else {
            for (i, pty) in func.param_types.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                let pname = analysis
                    .symbols
                    .get(func.params[i].0 as usize)
                    .map(|sym| sym.name.as_str())
                    .unwrap_or("arg");
                s.push_str(&format!("{} {}", ty_to_c(pty), pname));
            }
        }
        s.push_str(");\n");
    }
    s.push_str("\n#ifdef __cplusplus\n}\n#endif\n\n");
    s.push_str(&format!("#endif /* {guard} */\n"));
    s
}
