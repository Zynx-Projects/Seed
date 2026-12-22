//! Deterministic macOS Apple Silicon (`macos-arm64`) Mach-O executable
//! emitter (zero external `ld`, zero external `codesign`).
//!
//! Emits a 16 KiB-page-aligned 64-bit `MH_EXECUTE` binary with:
//! - `__PAGEZERO` (`0x0000_0000 .. 0x0001_0000_0000`)
//! - `__TEXT` (`__text`, `__const`) mapped `R | X`
//! - `__DATA` (`__got`, `__data`) mapped `R | W`, with `LC_DYLD_CHAINED_FIXUPS`
//!   binding imported `/usr/lib/libSystem.B.dylib` symbols directly into `__got`
//! - `__LINKEDIT` carrying `LC_DYLD_CHAINED_FIXUPS` and an ad-hoc SHA-256
//!   `LC_CODE_SIGNATURE` (`CS_CodeDirectory` v0x20400 with `CS_EXECSEG_MAIN_BINARY`)
//!   required for direct execution on Apple Silicon.

use crate::native::arm64_asm::{Arm64Image, ArmRelocKind, ArmRelocTarget};
use crate::native::dwarf::{encode_dwarf_v4, DwarfSections};
use crate::native::layout::align_up;
use crate::native::sha256::sha256;

const PAGE_SIZE: usize = 0x4000; // Apple Silicon 16 KiB VM page
const CS_PAGE_SIZE: usize = 0x1000; // Code signature 4 KiB hash chunk (2^12)
const TEXT_VMADDR: u64 = 0x0000_0001_0000_0000;
const TEXT_FILE_OFF: usize = 0x1000;

// Mach-O header & load command constants
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
const MH_EXECUTE: u32 = 2;
const MH_FLAGS: u32 = 0x0020_0085; // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE

const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_SYMTAB: u32 = 0x02;
const LC_DYSYMTAB: u32 = 0x0B;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_LOAD_DYLINKER: u32 = 0x0E;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;

// Chained fixup constants (mach-o/fixup-chains.h)
const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
const DYLD_CHAINED_IMPORT: u32 = 1;
const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;

// Code signature blob constants (kern/cs_blobs.h, big-endian)
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CS_VERSION_EXECSEG: u32 = 0x0002_0400;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_HASHTYPE_SHA256: u8 = 2;
const CS_EXECSEG_MAIN_BINARY: u64 = 1;

const CS_IDENT: &[u8] = b"zynx\0";
const CS_CD_HEADER_SIZE: usize = 88; // Up to end_withExecSeg in CS_CodeDirectory
const CS_SUPERBLOB_HEADER_SIZE: usize = 12 + 8; // 1 BlobIndex entry

/// Emit a complete, deterministic, ad-hoc signed macOS ARM64 Mach-O executable.
pub fn emit_macho_arm64(image: &Arm64Image) -> Vec<u8> {
    let mut code = image.code.clone();
    if code.is_empty() {
        // ret
        code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
    }

    let mut rodata = image.rodata.clone();
    if rodata.is_empty() {
        rodata.push(0);
    }

    // --- Layout __TEXT ---
    let text_file_off = TEXT_FILE_OFF;
    let text_vaddr = TEXT_VMADDR + text_file_off as u64;
    let rodata_file_off = align_up(text_file_off + code.len(), 16);
    let rodata_vaddr = TEXT_VMADDR + rodata_file_off as u64;
    let text_seg_size = align_up(rodata_file_off + rodata.len(), PAGE_SIZE);

    // --- Layout __DATA (__got followed by zero-initialized __data) ---
    let data_seg_file_off = text_seg_size;
    let data_seg_vaddr = TEXT_VMADDR + data_seg_file_off as u64;
    let got_count = image.imports.len();
    let got_size = align_up((got_count * 8).max(8), 8);
    let data_sec_off = got_size;
    let data_sec_vaddr = data_seg_vaddr + data_sec_off as u64;
    let data_sec_size = image.data.len().max(8);
    let data_seg_size = align_up(data_sec_off + data_sec_size, PAGE_SIZE);

    // --- Patch ADRP / ADD / LDR PC-relative relocations in __text ---
    for reloc in &image.relocs {
        let pc_vaddr = text_vaddr + reloc.code_offset as u64;
        let target_vaddr = match reloc.target {
            ArmRelocTarget::Code(off) => text_vaddr + off as u64,
            ArmRelocTarget::Rodata(off) => rodata_vaddr + off as u64,
            ArmRelocTarget::Data(off) => data_sec_vaddr + off as u64,
            ArmRelocTarget::Got(idx) => data_seg_vaddr + (idx as u64) * 8,
        };
        let mut insn = u32::from_le_bytes([
            code[reloc.code_offset],
            code[reloc.code_offset + 1],
            code[reloc.code_offset + 2],
            code[reloc.code_offset + 3],
        ]);
        match reloc.kind {
            ArmRelocKind::Adrp => {
                let target_page = (target_vaddr >> 12) as i64;
                let pc_page = (pc_vaddr >> 12) as i64;
                let page_diff = target_page - pc_page;
                let immlo = ((page_diff as u32) & 0x3) << 29;
                let immhi = (((page_diff >> 2) as u32) & 0x7_FFFF) << 5;
                insn = (insn & 0x9F00_001F) | immlo | immhi;
            }
            ArmRelocKind::AddPageOff => {
                let pageoff = (target_vaddr & 0xFFF) as u32;
                insn = (insn & 0xFFC0_03FF) | (pageoff << 10);
            }
            ArmRelocKind::LdrPageOff8 => {
                let pageoff_scaled = ((target_vaddr & 0xFFF) >> 3) as u32;
                insn = (insn & 0xFFC0_03FF) | (pageoff_scaled << 10);
            }
        }
        code[reloc.code_offset..reloc.code_offset + 4].copy_from_slice(&insn.to_le_bytes());
    }

    // --- Build __got chained bind words ---
    let mut got_bytes = vec![0u8; got_size];
    for i in 0..got_count {
        let next: u64 = if i + 1 < got_count { 2 } else { 0 }; // 8-byte stride = 2 * 4B
        let word: u64 = (1u64 << 63) | (next << 51) | (i as u64);
        got_bytes[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }

    // --- Optional __DWARF segment + LC_SYMTAB ---
    let has_debug = image.debug.is_some();
    let dwarf_opt: Option<DwarfSections> = image
        .debug
        .as_ref()
        .map(|meta| encode_dwarf_v4(meta, text_vaddr, code.len() as u32, true));

    let dwarf_seg_file_off = data_seg_file_off + data_seg_size;
    let dwarf_seg_vaddr = TEXT_VMADDR + dwarf_seg_file_off as u64;
    let (d_info_off, d_abbrev_off, d_line_off, d_str_off, dwarf_seg_size) =
        if let Some(ref d) = dwarf_opt {
            let o0 = dwarf_seg_file_off;
            let o1 = o0 + d.debug_info.len();
            let o2 = o1 + d.debug_abbrev.len();
            let o3 = o2 + d.debug_line.len();
            let end = o3 + d.debug_str.len();
            let seg_sz = align_up((end - dwarf_seg_file_off).max(1), PAGE_SIZE);
            (o0, o1, o2, o3, seg_sz)
        } else {
            (0, 0, 0, 0, 0)
        };

    // Build LC_SYMTAB nlist_64 table + string table when debug is enabled.
    let mut nlist_bytes: Vec<u8> = Vec::new();
    let mut sym_strtab: Vec<u8> = Vec::new();
    let mut nsyms: u32 = 0;
    if let Some(ref meta) = image.debug {
        sym_strtab.push(0); // leading NUL
        for func in &meta.funcs {
            let strx = sym_strtab.len() as u32;
            sym_strtab.push(b'_');
            sym_strtab.extend_from_slice(func.name.as_bytes());
            sym_strtab.push(0);
            let mut ent = [0u8; 16];
            ent[0..4].copy_from_slice(&strx.to_le_bytes()); // n_strx
            ent[4] = 0x0F; // N_EXT | N_SECT
            ent[5] = 1; // n_sect = 1 (__text)
            ent[6..8].copy_from_slice(&0u16.to_le_bytes()); // n_desc
            let addr = text_vaddr + func.code_start as u64;
            ent[8..16].copy_from_slice(&addr.to_le_bytes()); // n_value
            nlist_bytes.extend_from_slice(&ent);
            nsyms += 1;
        }
        let aligned_str = align_up(sym_strtab.len().max(4), 8);
        sym_strtab.resize(aligned_str, 0);
    }

    // --- Build LC_DYLD_CHAINED_FIXUPS payload ---
    let data_pages = (data_seg_size / PAGE_SIZE).max(1);
    let fixups_blob = build_chained_fixups(
        &image.imports,
        data_seg_file_off as u64,
        data_pages,
        got_count > 0,
        if has_debug { 5 } else { 4 },
    );

    // --- Layout __LINKEDIT ---
    let linkedit_file_off = dwarf_seg_file_off + dwarf_seg_size;
    let linkedit_vaddr = TEXT_VMADDR + linkedit_file_off as u64;
    let fixups_file_off = linkedit_file_off;
    let fixups_size = fixups_blob.len();

    let symtab_file_off = if has_debug {
        align_up(fixups_file_off + fixups_size, 8)
    } else {
        0
    };
    let stroff_file_off = if has_debug {
        symtab_file_off + nlist_bytes.len()
    } else {
        0
    };
    let linkedit_after_syms = if has_debug {
        stroff_file_off + sym_strtab.len()
    } else {
        fixups_file_off + fixups_size
    };

    let codesig_file_off = align_up(linkedit_after_syms, 16);
    let code_limit = codesig_file_off;
    let n_code_slots = code_limit.div_ceil(CS_PAGE_SIZE);
    let cd_length = CS_CD_HEADER_SIZE + CS_IDENT.len() + n_code_slots * 32;
    let codesig_size = CS_SUPERBLOB_HEADER_SIZE + cd_length;

    let linkedit_file_size = (codesig_file_off + codesig_size) - linkedit_file_off;
    let linkedit_vmsize = align_up(linkedit_file_size, PAGE_SIZE);
    let total_file_size = linkedit_file_off + linkedit_file_size;

    let mut out = vec![0u8; total_file_size];

    // --- Mach-O Header (32 bytes) & Load Commands ---
    let ncmds: u32 = if has_debug { 13 } else { 12 };
    let sizeofcmds: u32 = if has_debug { 880 + 392 } else { 880 };
    put_u32(&mut out, 0, MH_MAGIC_64);
    put_u32(&mut out, 4, CPU_TYPE_ARM64);
    put_u32(&mut out, 8, CPU_SUBTYPE_ARM64_ALL);
    put_u32(&mut out, 12, MH_EXECUTE);
    put_u32(&mut out, 16, ncmds);
    put_u32(&mut out, 20, sizeofcmds);
    put_u32(&mut out, 24, MH_FLAGS);
    put_u32(&mut out, 28, 0);

    let mut cur = 32usize;

    // 1. LC_SEGMENT_64 __PAGEZERO (72 bytes)
    write_segment_cmd(
        &mut out,
        cur,
        72,
        b"__PAGEZERO",
        0,
        TEXT_VMADDR,
        0,
        0,
        0,
        0,
        0,
    );
    cur += 72;

    // 2. LC_SEGMENT_64 __TEXT (232 bytes: __text + __const)
    write_segment_cmd(
        &mut out,
        cur,
        232,
        b"__TEXT",
        TEXT_VMADDR,
        text_seg_size as u64,
        0,
        text_seg_size as u64,
        5, // R | X
        5,
        2,
    );
    cur += 72;
    write_section_64(
        &mut out,
        cur,
        b"__text",
        b"__TEXT",
        text_vaddr,
        code.len() as u64,
        text_file_off as u32,
        2,           // 4-byte align
        0x8000_0400, // S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    );
    cur += 80;
    write_section_64(
        &mut out,
        cur,
        b"__const",
        b"__TEXT",
        rodata_vaddr,
        rodata.len() as u64,
        rodata_file_off as u32,
        4, // 16-byte align
        0,
    );
    cur += 80;

    // 3. LC_SEGMENT_64 __DATA (232 bytes: __got + __data)
    write_segment_cmd(
        &mut out,
        cur,
        232,
        b"__DATA",
        data_seg_vaddr,
        data_seg_size as u64,
        data_seg_file_off as u64,
        data_seg_size as u64,
        3, // R | W
        3,
        2,
    );
    cur += 72;
    write_section_64(
        &mut out,
        cur,
        b"__got",
        b"__DATA",
        data_seg_vaddr,
        got_size as u64,
        data_seg_file_off as u32,
        3, // 8-byte align
        0, // S_REGULAR (bound via chained fixups)
    );
    cur += 80;
    write_section_64(
        &mut out,
        cur,
        b"__data",
        b"__DATA",
        data_sec_vaddr,
        data_sec_size as u64,
        (data_seg_file_off + data_sec_off) as u32,
        3, // 8-byte align
        0,
    );
    cur += 80;

    // 3b. Optional LC_SEGMENT_64 __DWARF (392 bytes: 4 DWARF v4 sections)
    if let Some(ref d) = dwarf_opt {
        write_segment_cmd(
            &mut out,
            cur,
            392,
            b"__DWARF",
            dwarf_seg_vaddr,
            dwarf_seg_size as u64,
            dwarf_seg_file_off as u64,
            dwarf_seg_size as u64,
            1, // R
            1,
            4,
        );
        cur += 72;
        let secs: [(&[u8], usize, usize); 4] = [
            (b"__debug_info", d_info_off, d.debug_info.len()),
            (b"__debug_abbrev", d_abbrev_off, d.debug_abbrev.len()),
            (b"__debug_line", d_line_off, d.debug_line.len()),
            (b"__debug_str", d_str_off, d.debug_str.len()),
        ];
        for (sname, foff, sz) in secs {
            let vaddr = dwarf_seg_vaddr + (foff - dwarf_seg_file_off) as u64;
            write_section_64(
                &mut out,
                cur,
                sname,
                b"__DWARF",
                vaddr,
                sz as u64,
                foff as u32,
                0,
                0x0200_0000, // S_ATTR_DEBUG
            );
            cur += 80;
        }
    }

    // 4. LC_SEGMENT_64 __LINKEDIT (72 bytes)
    write_segment_cmd(
        &mut out,
        cur,
        72,
        b"__LINKEDIT",
        linkedit_vaddr,
        linkedit_vmsize as u64,
        linkedit_file_off as u64,
        linkedit_file_size as u64,
        1, // R
        1,
        0,
    );
    cur += 72;

    // 5. LC_DYLD_CHAINED_FIXUPS (16 bytes)
    put_u32(&mut out, cur, LC_DYLD_CHAINED_FIXUPS);
    put_u32(&mut out, cur + 4, 16);
    put_u32(&mut out, cur + 8, fixups_file_off as u32);
    put_u32(&mut out, cur + 12, fixups_size as u32);
    cur += 16;

    // 6. LC_SYMTAB (24 bytes)
    put_u32(&mut out, cur, LC_SYMTAB);
    put_u32(&mut out, cur + 4, 24);
    if has_debug {
        put_u32(&mut out, cur + 8, symtab_file_off as u32);
        put_u32(&mut out, cur + 12, nsyms);
        put_u32(&mut out, cur + 16, stroff_file_off as u32);
        put_u32(&mut out, cur + 20, sym_strtab.len() as u32);
    }
    cur += 24;

    // 7. LC_DYSYMTAB (80 bytes)
    put_u32(&mut out, cur, LC_DYSYMTAB);
    put_u32(&mut out, cur + 4, 80);
    if has_debug {
        put_u32(&mut out, cur + 16, 0); // iextdefsym
        put_u32(&mut out, cur + 20, nsyms); // nextdefsym
    }
    cur += 80;

    // 8. LC_LOAD_DYLINKER (32 bytes): "/usr/lib/dyld\0"
    put_u32(&mut out, cur, LC_LOAD_DYLINKER);
    put_u32(&mut out, cur + 4, 32);
    put_u32(&mut out, cur + 8, 12);
    let dyld_path = b"/usr/lib/dyld\0";
    out[cur + 12..cur + 12 + dyld_path.len()].copy_from_slice(dyld_path);
    cur += 32;

    // 9. LC_BUILD_VERSION (24 bytes): macOS 13.0.0
    put_u32(&mut out, cur, LC_BUILD_VERSION);
    put_u32(&mut out, cur + 4, 24);
    put_u32(&mut out, cur + 8, 1); // PLATFORM_MACOS
    put_u32(&mut out, cur + 12, 0x000D_0000); // minos 13.0.0
    put_u32(&mut out, cur + 16, 0x000D_0000); // sdk 13.0.0
    put_u32(&mut out, cur + 20, 0); // ntools
    cur += 24;

    // 10. LC_MAIN (24 bytes)
    put_u32(&mut out, cur, LC_MAIN);
    put_u32(&mut out, cur + 4, 24);
    put_u64(
        &mut out,
        cur + 8,
        (text_file_off + image.entry_offset) as u64,
    );
    put_u64(&mut out, cur + 16, 0);
    cur += 24;

    // 11. LC_LOAD_DYLIB (56 bytes): "/usr/lib/libSystem.B.dylib\0"
    put_u32(&mut out, cur, LC_LOAD_DYLIB);
    put_u32(&mut out, cur + 4, 56);
    put_u32(&mut out, cur + 8, 24); // name offset
    put_u32(&mut out, cur + 12, 2); // deterministic timestamp
    put_u32(&mut out, cur + 16, 0x054B_0000); // current_version
    put_u32(&mut out, cur + 20, 0x0001_0000); // compatibility_version
    let libsystem = b"/usr/lib/libSystem.B.dylib\0";
    out[cur + 24..cur + 24 + libsystem.len()].copy_from_slice(libsystem);
    cur += 56;

    // 12. LC_CODE_SIGNATURE (16 bytes)
    put_u32(&mut out, cur, LC_CODE_SIGNATURE);
    put_u32(&mut out, cur + 4, 16);
    put_u32(&mut out, cur + 8, codesig_file_off as u32);
    put_u32(&mut out, cur + 12, codesig_size as u32);
    cur += 16;
    debug_assert_eq!(cur, 32 + sizeofcmds as usize);

    // --- Copy sections ---
    out[text_file_off..text_file_off + code.len()].copy_from_slice(&code);
    out[rodata_file_off..rodata_file_off + rodata.len()].copy_from_slice(&rodata);
    out[data_seg_file_off..data_seg_file_off + got_bytes.len()].copy_from_slice(&got_bytes);
    out[data_seg_file_off + data_sec_off..data_seg_file_off + data_sec_off + image.data.len()]
        .copy_from_slice(&image.data);
    out[fixups_file_off..fixups_file_off + fixups_size].copy_from_slice(&fixups_blob);
    if let Some(ref d) = dwarf_opt {
        out[d_info_off..d_info_off + d.debug_info.len()].copy_from_slice(&d.debug_info);
        out[d_abbrev_off..d_abbrev_off + d.debug_abbrev.len()].copy_from_slice(&d.debug_abbrev);
        out[d_line_off..d_line_off + d.debug_line.len()].copy_from_slice(&d.debug_line);
        out[d_str_off..d_str_off + d.debug_str.len()].copy_from_slice(&d.debug_str);
        out[symtab_file_off..symtab_file_off + nlist_bytes.len()].copy_from_slice(&nlist_bytes);
        out[stroff_file_off..stroff_file_off + sym_strtab.len()].copy_from_slice(&sym_strtab);
    }

    // --- Compute & emit ad-hoc SHA-256 LC_CODE_SIGNATURE over 0..code_limit ---
    write_adhoc_code_signature(&mut out, codesig_file_off, code_limit, text_seg_size as u64);

    out
}

fn build_chained_fixups(
    imports: &[&'static str],
    data_seg_offset: u64,
    data_pages: usize,
    has_got_binds: bool,
    seg_count: u32,
) -> Vec<u8> {
    // dyld_chained_fixups_header (28 bytes) -> align to 8 = 32
    let starts_offset = 32usize;

    // dyld_chained_starts_in_image: seg_count(4) + up to 5 offsets(20) = 24
    let seg_starts_rel = 24usize;
    let seg_starts_raw_size = 22 + data_pages * 2;
    let seg_starts_size = align_up(seg_starts_raw_size, 8);
    let starts_total_size = seg_starts_rel + seg_starts_size;

    let imports_offset = align_up(starts_offset + starts_total_size, 4);
    let imports_table_size = imports.len() * 4;
    let symbols_offset = imports_offset + imports_table_size;

    // Symbol table starts with a leading NUL byte so every valid offset >= 1.
    let mut syms = vec![0u8];
    let mut sym_offs = Vec::with_capacity(imports.len());
    for &name in imports {
        sym_offs.push(syms.len());
        syms.extend_from_slice(name.as_bytes());
        syms.push(0);
    }

    let total = align_up(symbols_offset + syms.len(), 8);
    let mut buf = vec![0u8; total];

    // Header
    put_u32(&mut buf, 0, 0); // fixups_version
    put_u32(&mut buf, 4, starts_offset as u32);
    put_u32(&mut buf, 8, imports_offset as u32);
    put_u32(&mut buf, 12, symbols_offset as u32);
    put_u32(&mut buf, 16, imports.len() as u32);
    put_u32(&mut buf, 20, DYLD_CHAINED_IMPORT);
    put_u32(&mut buf, 24, 0); // uncompressed symbols

    // dyld_chained_starts_in_image (4 or 5 segments: __PAGEZERO, __TEXT, __DATA, [__DWARF,] __LINKEDIT)
    put_u32(&mut buf, starts_offset, seg_count);
    put_u32(&mut buf, starts_offset + 4, 0); // __PAGEZERO
    put_u32(&mut buf, starts_offset + 8, 0); // __TEXT
    put_u32(&mut buf, starts_offset + 12, seg_starts_rel as u32); // __DATA
    put_u32(&mut buf, starts_offset + 16, 0); // __DWARF or __LINKEDIT
    if seg_count >= 5 {
        put_u32(&mut buf, starts_offset + 20, 0); // __LINKEDIT
    }

    // dyld_chained_starts_in_segment for __DATA
    let ss = starts_offset + seg_starts_rel;
    put_u32(&mut buf, ss, seg_starts_size as u32);
    put_u16(&mut buf, ss + 4, PAGE_SIZE as u16);
    put_u16(&mut buf, ss + 6, DYLD_CHAINED_PTR_64_OFFSET);
    put_u64(&mut buf, ss + 8, data_seg_offset);
    put_u32(&mut buf, ss + 16, 0); // max_valid_pointer
    put_u16(&mut buf, ss + 20, data_pages as u16);
    for p in 0..data_pages {
        let start_val = if p == 0 && has_got_binds {
            0u16
        } else {
            DYLD_CHAINED_PTR_START_NONE
        };
        put_u16(&mut buf, ss + 22 + p * 2, start_val);
    }

    // dyld_chained_import entries (lib_ordinal = 1 -> libSystem.B.dylib)
    for (i, &sym_off) in sym_offs.iter().enumerate() {
        let word: u32 = ((sym_off as u32) << 9) | 1;
        put_u32(&mut buf, imports_offset + i * 4, word);
    }

    buf[symbols_offset..symbols_offset + syms.len()].copy_from_slice(&syms);
    buf
}

fn write_adhoc_code_signature(
    out: &mut [u8],
    codesig_off: usize,
    code_limit: usize,
    exec_seg_limit: u64,
) {
    let n_code_slots = code_limit.div_ceil(CS_PAGE_SIZE);
    let cd_off = codesig_off + CS_SUPERBLOB_HEADER_SIZE;
    let hash_rel_off = CS_CD_HEADER_SIZE + CS_IDENT.len();
    let cd_len = hash_rel_off + n_code_slots * 32;
    let total_len = CS_SUPERBLOB_HEADER_SIZE + cd_len;

    // SuperBlob (big-endian)
    put_u32_be(out, codesig_off, CSMAGIC_EMBEDDED_SIGNATURE);
    put_u32_be(out, codesig_off + 4, total_len as u32);
    put_u32_be(out, codesig_off + 8, 1); // count = 1
    put_u32_be(out, codesig_off + 12, CSSLOT_CODEDIRECTORY);
    put_u32_be(out, codesig_off + 16, CS_SUPERBLOB_HEADER_SIZE as u32);

    // CodeDirectory v0x20400 (big-endian)
    put_u32_be(out, cd_off, CSMAGIC_CODEDIRECTORY);
    put_u32_be(out, cd_off + 4, cd_len as u32);
    put_u32_be(out, cd_off + 8, CS_VERSION_EXECSEG);
    put_u32_be(out, cd_off + 12, CS_ADHOC);
    put_u32_be(out, cd_off + 16, hash_rel_off as u32);
    put_u32_be(out, cd_off + 20, CS_CD_HEADER_SIZE as u32);
    put_u32_be(out, cd_off + 24, 0); // nSpecialSlots
    put_u32_be(out, cd_off + 28, n_code_slots as u32);
    put_u32_be(out, cd_off + 32, code_limit as u32);
    out[cd_off + 36] = 32; // hashSize = SHA-256
    out[cd_off + 37] = CS_HASHTYPE_SHA256;
    out[cd_off + 38] = 0; // platform
    out[cd_off + 39] = 12; // pageSize = 2^12 = 4096
    put_u32_be(out, cd_off + 40, 0); // spare2
    put_u32_be(out, cd_off + 44, 0); // scatterOffset
    put_u32_be(out, cd_off + 48, 0); // teamOffset
    put_u32_be(out, cd_off + 52, 0); // spare3
    put_u64_be(out, cd_off + 56, 0); // codeLimit64
    put_u64_be(out, cd_off + 64, 0); // execSegBase
    put_u64_be(out, cd_off + 72, exec_seg_limit);
    put_u64_be(out, cd_off + 80, CS_EXECSEG_MAIN_BINARY);

    let ident_pos = cd_off + CS_CD_HEADER_SIZE;
    out[ident_pos..ident_pos + CS_IDENT.len()].copy_from_slice(CS_IDENT);

    let hashes_pos = cd_off + hash_rel_off;
    for slot in 0..n_code_slots {
        let page_start = slot * CS_PAGE_SIZE;
        let page_end = (page_start + CS_PAGE_SIZE).min(code_limit);
        let digest = sha256(&out[page_start..page_end]);
        out[hashes_pos + slot * 32..hashes_pos + (slot + 1) * 32].copy_from_slice(&digest);
    }
}

#[allow(clippy::too_many_arguments)]
fn write_segment_cmd(
    out: &mut [u8],
    off: usize,
    cmdsize: u32,
    name: &[u8],
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
) {
    put_u32(out, off, LC_SEGMENT_64);
    put_u32(out, off + 4, cmdsize);
    let len = name.len().min(16);
    out[off + 8..off + 8 + len].copy_from_slice(&name[..len]);
    put_u64(out, off + 24, vmaddr);
    put_u64(out, off + 32, vmsize);
    put_u64(out, off + 40, fileoff);
    put_u64(out, off + 48, filesize);
    put_u32(out, off + 56, maxprot);
    put_u32(out, off + 60, initprot);
    put_u32(out, off + 64, nsects);
    put_u32(out, off + 68, 0);
}

#[allow(clippy::too_many_arguments)]
fn write_section_64(
    out: &mut [u8],
    off: usize,
    sectname: &[u8],
    segname: &[u8],
    addr: u64,
    size: u64,
    offset: u32,
    align: u32,
    flags: u32,
) {
    let slen = sectname.len().min(16);
    out[off..off + slen].copy_from_slice(&sectname[..slen]);
    let glen = segname.len().min(16);
    out[off + 16..off + 16 + glen].copy_from_slice(&segname[..glen]);
    put_u64(out, off + 32, addr);
    put_u64(out, off + 40, size);
    put_u32(out, off + 48, offset);
    put_u32(out, off + 52, align);
    put_u32(out, off + 56, 0); // reloff
    put_u32(out, off + 60, 0); // nreloc
    put_u32(out, off + 64, flags);
    put_u32(out, off + 68, 0);
    put_u32(out, off + 72, 0);
    put_u32(out, off + 76, 0);
}

fn put_u16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_u32_be(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn put_u64_be(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_be_bytes());
}
