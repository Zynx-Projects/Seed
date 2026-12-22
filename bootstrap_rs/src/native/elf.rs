//! Deterministic Linux x86-64 static ELF64 executable emitter (zero external
//! linker, zero dynamic libraries, direct kernel `syscall`).
//!
//! Emits 3 `PT_LOAD` segments plus a full Section Header Table (`.text`,
//! `.rodata`, `.data`, `.shstrtab`) so standard ELF tools (`readelf`, `objdump`)
//! can inspect and disassemble every section cleanly.

use crate::native::dwarf::encode_dwarf_v4;
use crate::native::layout::align_up;
use crate::native::x64_asm::{NativeImage, RelocTarget};

const VADDR_BASE: u64 = 0x0000_0000_0040_0000;
const PAGE_SIZE: usize = 0x1000;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const SHDR_SIZE: usize = 64;
const TEXT_FILE_OFF: usize = 0x100;

/// Emit a complete Linux x86-64 static ELF64 executable.
pub fn emit_elf64(image: &NativeImage) -> Vec<u8> {
    let mut code = image.code.clone();
    if code.is_empty() {
        code.push(0xC3);
    }

    let mut rodata = image.rodata.clone();
    if rodata.is_empty() {
        rodata.push(0);
    }

    let mut data = image.data.clone();
    if data.is_empty() {
        data.resize(8, 0);
    }

    let text_vaddr = VADDR_BASE + TEXT_FILE_OFF as u64;
    let text_end = TEXT_FILE_OFF + code.len();

    let rodata_off = align_up(text_end, PAGE_SIZE);
    let rodata_vaddr = VADDR_BASE + rodata_off as u64;
    let rodata_end = rodata_off + rodata.len();

    let data_off = align_up(rodata_end, PAGE_SIZE);
    let data_vaddr = VADDR_BASE + data_off as u64;
    let data_end = data_off + data.len();

    // Patch RIP-relative relocations in `.text`.
    for reloc in &image.relocs {
        let rip_vaddr = text_vaddr + reloc.code_offset as u64 + 4;
        let target_vaddr = match reloc.target {
            RelocTarget::Rodata(off) => rodata_vaddr + off as u64,
            RelocTarget::Data(off) => data_vaddr + off as u64,
            RelocTarget::Iat(_) => text_vaddr, // Never emitted for Linux targets
        };
        let disp = (target_vaddr as i64 - rip_vaddr as i64) as i32;
        code[reloc.code_offset..reloc.code_offset + 4].copy_from_slice(&disp.to_le_bytes());
    }

    if let Some(meta) = &image.debug {
        let dwarf = encode_dwarf_v4(meta, text_vaddr, code.len() as u32, false);

        // Build .symtab (Elf64_Sym = 24 bytes each) + .strtab
        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24]; // STN_UNDEF
        for func in &meta.funcs {
            let name_off = strtab.len() as u32;
            strtab.extend_from_slice(func.name.as_bytes());
            strtab.push(0);
            let mut sym = [0u8; 24];
            sym[0..4].copy_from_slice(&name_off.to_le_bytes());
            sym[4] = 0x12; // STB_GLOBAL | STT_FUNC
            sym[5] = 0; // STV_DEFAULT
            sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // .text section index
            let val = text_vaddr + func.code_start as u64;
            let sz = func.code_end.saturating_sub(func.code_start) as u64;
            sym[8..16].copy_from_slice(&val.to_le_bytes());
            sym[16..24].copy_from_slice(&sz.to_le_bytes());
            symtab.extend_from_slice(&sym);
        }

        let shstrtab: &[u8] = b"\0.text\0.rodata\0.data\0.symtab\0.strtab\0.debug_info\0.debug_abbrev\0.debug_line\0.debug_str\0.shstrtab\0";
        // Offsets in shstrtab:
        // .text=1, .rodata=7, .data=15, .symtab=21, .strtab=29,
        // .debug_info=37, .debug_abbrev=49, .debug_line=63, .debug_str=75, .shstrtab=86
        let symtab_off = align_up(data_end, 8);
        let strtab_off = symtab_off + symtab.len();
        let d_info_off = align_up(strtab_off + strtab.len(), 4);
        let d_abbrev_off = d_info_off + dwarf.debug_info.len();
        let d_line_off = d_abbrev_off + dwarf.debug_abbrev.len();
        let d_str_off = d_line_off + dwarf.debug_line.len();
        let shstr_off = d_str_off + dwarf.debug_str.len();
        let shdr_off = align_up(shstr_off + shstrtab.len(), 8);
        let total_size = shdr_off + 11 * SHDR_SIZE;

        let mut out = vec![0u8; total_size];

        // --- ELF64 Header (0..64) ---
        out[0..4].copy_from_slice(b"\x7FELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[7] = 0;
        put_u16(&mut out, 16, 2);
        put_u16(&mut out, 18, 62);
        put_u32(&mut out, 20, 1);
        put_u64(&mut out, 24, text_vaddr + image.entry_offset as u64);
        put_u64(&mut out, 32, EHDR_SIZE as u64);
        put_u64(&mut out, 40, shdr_off as u64);
        put_u32(&mut out, 48, 0);
        put_u16(&mut out, 52, EHDR_SIZE as u16);
        put_u16(&mut out, 54, PHDR_SIZE as u16);
        put_u16(&mut out, 56, 3);
        put_u16(&mut out, 58, SHDR_SIZE as u16);
        put_u16(&mut out, 60, 11); // e_shnum
        put_u16(&mut out, 62, 10); // e_shstrndx

        write_phdr(
            &mut out,
            EHDR_SIZE,
            1,
            5,
            0,
            VADDR_BASE,
            text_end as u64,
            text_end as u64,
            PAGE_SIZE as u64,
        );
        write_phdr(
            &mut out,
            EHDR_SIZE + PHDR_SIZE,
            1,
            4,
            rodata_off as u64,
            rodata_vaddr,
            rodata.len() as u64,
            rodata.len() as u64,
            PAGE_SIZE as u64,
        );
        write_phdr(
            &mut out,
            EHDR_SIZE + 2 * PHDR_SIZE,
            1,
            6,
            data_off as u64,
            data_vaddr,
            data.len() as u64,
            data.len() as u64,
            PAGE_SIZE as u64,
        );

        out[TEXT_FILE_OFF..TEXT_FILE_OFF + code.len()].copy_from_slice(&code);
        out[rodata_off..rodata_off + rodata.len()].copy_from_slice(&rodata);
        out[data_off..data_off + data.len()].copy_from_slice(&data);
        out[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
        out[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
        out[d_info_off..d_info_off + dwarf.debug_info.len()].copy_from_slice(&dwarf.debug_info);
        out[d_abbrev_off..d_abbrev_off + dwarf.debug_abbrev.len()]
            .copy_from_slice(&dwarf.debug_abbrev);
        out[d_line_off..d_line_off + dwarf.debug_line.len()].copy_from_slice(&dwarf.debug_line);
        out[d_str_off..d_str_off + dwarf.debug_str.len()].copy_from_slice(&dwarf.debug_str);
        out[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

        write_shdr(
            &mut out,
            shdr_off + SHDR_SIZE,
            1,
            1,
            6,
            text_vaddr,
            TEXT_FILE_OFF as u64,
            code.len() as u64,
            16,
        );
        write_shdr(
            &mut out,
            shdr_off + 2 * SHDR_SIZE,
            7,
            1,
            2,
            rodata_vaddr,
            rodata_off as u64,
            rodata.len() as u64,
            8,
        );
        write_shdr(
            &mut out,
            shdr_off + 3 * SHDR_SIZE,
            15,
            1,
            3,
            data_vaddr,
            data_off as u64,
            data.len() as u64,
            8,
        );
        // [4] .symtab (SHT_SYMTAB=2, sh_link=5, sh_info=1, sh_entsize=24)
        let sym_sh = shdr_off + 4 * SHDR_SIZE;
        write_shdr(
            &mut out,
            sym_sh,
            21,
            2,
            0,
            0,
            symtab_off as u64,
            symtab.len() as u64,
            8,
        );
        put_u32(&mut out, sym_sh + 40, 5); // sh_link = .strtab
        put_u32(&mut out, sym_sh + 44, 1); // sh_info = first global
        put_u64(&mut out, sym_sh + 56, 24); // sh_entsize
                                            // [5] .strtab
        write_shdr(
            &mut out,
            shdr_off + 5 * SHDR_SIZE,
            29,
            3,
            0,
            0,
            strtab_off as u64,
            strtab.len() as u64,
            1,
        );
        // [6..9] DWARF sections (SHT_PROGBITS=1, flags=0)
        write_shdr(
            &mut out,
            shdr_off + 6 * SHDR_SIZE,
            37,
            1,
            0,
            0,
            d_info_off as u64,
            dwarf.debug_info.len() as u64,
            1,
        );
        write_shdr(
            &mut out,
            shdr_off + 7 * SHDR_SIZE,
            49,
            1,
            0,
            0,
            d_abbrev_off as u64,
            dwarf.debug_abbrev.len() as u64,
            1,
        );
        write_shdr(
            &mut out,
            shdr_off + 8 * SHDR_SIZE,
            63,
            1,
            0,
            0,
            d_line_off as u64,
            dwarf.debug_line.len() as u64,
            1,
        );
        write_shdr(
            &mut out,
            shdr_off + 9 * SHDR_SIZE,
            75,
            1,
            0,
            0,
            d_str_off as u64,
            dwarf.debug_str.len() as u64,
            1,
        );
        // [10] .shstrtab
        write_shdr(
            &mut out,
            shdr_off + 10 * SHDR_SIZE,
            86,
            3,
            0,
            0,
            shstr_off as u64,
            shstrtab.len() as u64,
            1,
        );

        return out;
    }

    let shstrtab: &[u8] = b"\0.text\0.rodata\0.data\0.shstrtab\0";
    let shstr_off = align_up(data_end, 8);
    let shdr_off = align_up(shstr_off + shstrtab.len(), 8);
    let total_size = shdr_off + 5 * SHDR_SIZE;

    let mut out = vec![0u8; total_size];

    // --- ELF64 Header (0..64) ---
    out[0..4].copy_from_slice(b"\x7FELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[7] = 0; // ELFOSABI_NONE (System V)
    put_u16(&mut out, 16, 2); // ET_EXEC
    put_u16(&mut out, 18, 62); // EM_X86_64
    put_u32(&mut out, 20, 1); // EV_CURRENT
    put_u64(&mut out, 24, text_vaddr + image.entry_offset as u64); // e_entry
    put_u64(&mut out, 32, EHDR_SIZE as u64); // e_phoff
    put_u64(&mut out, 40, shdr_off as u64); // e_shoff
    put_u32(&mut out, 48, 0); // e_flags
    put_u16(&mut out, 52, EHDR_SIZE as u16);
    put_u16(&mut out, 54, PHDR_SIZE as u16);
    put_u16(&mut out, 56, 3); // e_phnum
    put_u16(&mut out, 58, SHDR_SIZE as u16);
    put_u16(&mut out, 60, 5); // e_shnum
    put_u16(&mut out, 62, 4); // e_shstrndx = .shstrtab

    // --- Program Headers (3 * PT_LOAD) ---
    // Segment 0: ELF header + `.text` (PF_R | PF_X = 5)
    write_phdr(
        &mut out,
        EHDR_SIZE,
        1,
        5,
        0,
        VADDR_BASE,
        text_end as u64,
        text_end as u64,
        PAGE_SIZE as u64,
    );
    // Segment 1: `.rodata` (PF_R = 4)
    write_phdr(
        &mut out,
        EHDR_SIZE + PHDR_SIZE,
        1,
        4,
        rodata_off as u64,
        rodata_vaddr,
        rodata.len() as u64,
        rodata.len() as u64,
        PAGE_SIZE as u64,
    );
    // Segment 2: `.data` (PF_R | PF_W = 6)
    write_phdr(
        &mut out,
        EHDR_SIZE + 2 * PHDR_SIZE,
        1,
        6,
        data_off as u64,
        data_vaddr,
        data.len() as u64,
        data.len() as u64,
        PAGE_SIZE as u64,
    );

    // --- Payloads ---
    out[TEXT_FILE_OFF..TEXT_FILE_OFF + code.len()].copy_from_slice(&code);
    out[rodata_off..rodata_off + rodata.len()].copy_from_slice(&rodata);
    out[data_off..data_off + data.len()].copy_from_slice(&data);
    out[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    // --- Section Headers ---
    // [0] Null section (already zeroed)
    // [1] .text (name offset 1, SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
    write_shdr(
        &mut out,
        shdr_off + SHDR_SIZE,
        1,
        1,
        6,
        text_vaddr,
        TEXT_FILE_OFF as u64,
        code.len() as u64,
        16,
    );
    // [2] .rodata (name offset 7, SHT_PROGBITS=1, SHF_ALLOC=2)
    write_shdr(
        &mut out,
        shdr_off + 2 * SHDR_SIZE,
        7,
        1,
        2,
        rodata_vaddr,
        rodata_off as u64,
        rodata.len() as u64,
        8,
    );
    // [3] .data (name offset 15, SHT_PROGBITS=1, SHF_WRITE|SHF_ALLOC=3)
    write_shdr(
        &mut out,
        shdr_off + 3 * SHDR_SIZE,
        15,
        1,
        3,
        data_vaddr,
        data_off as u64,
        data.len() as u64,
        8,
    );
    // [4] .shstrtab (name offset 21, SHT_STRTAB=3, flags=0)
    write_shdr(
        &mut out,
        shdr_off + 4 * SHDR_SIZE,
        21,
        3,
        0,
        0,
        shstr_off as u64,
        shstrtab.len() as u64,
        1,
    );

    out
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    buf: &mut [u8],
    off: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    put_u32(buf, off, p_type);
    put_u32(buf, off + 4, p_flags);
    put_u64(buf, off + 8, p_offset);
    put_u64(buf, off + 16, p_vaddr);
    put_u64(buf, off + 24, p_vaddr); // p_paddr
    put_u64(buf, off + 32, p_filesz);
    put_u64(buf, off + 40, p_memsz);
    put_u64(buf, off + 48, p_align);
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(
    buf: &mut [u8],
    off: usize,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) {
    put_u32(buf, off, sh_name);
    put_u32(buf, off + 4, sh_type);
    put_u64(buf, off + 8, sh_flags);
    put_u64(buf, off + 16, sh_addr);
    put_u64(buf, off + 24, sh_offset);
    put_u64(buf, off + 32, sh_size);
    put_u64(buf, off + 48, sh_addralign);
}

#[inline]
fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
