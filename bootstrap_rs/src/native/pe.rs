//! Deterministic Windows x86-64 PE32+ executable emitter (zero external linker).
//!
//! Emits a minimal, valid console `.exe` with 3 sections:
//! - `.text`  (`R | X`): entry stub, native runtime, Zynx functions & Lambdas
//! - `.rdata` (`R`)    : string/float constants + `kernel32.dll` Import Table & IAT
//! - `.data`  (`R | W`): runtime handles & mutable global variables
//!
//! `TimeDateStamp` is always `0` and all addresses use RIP-relative encoding,
//! guaranteeing reproducible byte-for-byte identical executables.

use crate::native::dwarf::encode_dwarf_v4;
use crate::native::layout::align_up;
use crate::native::x64_asm::{NativeImage, RelocTarget};

const IMAGE_BASE: u64 = 0x0000_0001_4000_0000;
const SECTION_ALIGN: usize = 0x1000;
const FILE_ALIGN: usize = 0x200;
const HEADERS_RAW_SIZE: usize = 0x200;

/// Emit a complete Windows x86-64 PE32+ console executable.
pub fn emit_pe32_plus(image: &NativeImage) -> Vec<u8> {
    let mut code = image.code.clone();
    if code.is_empty() {
        code.push(0xC3); // ret
    }

    let has_debug = image.debug.is_some();
    let headers_raw_size: usize = if has_debug { 0x400 } else { HEADERS_RAW_SIZE };

    let text_rva: usize = SECTION_ALIGN;
    let text_vsize = code.len();
    let text_raw_size = align_up(text_vsize, FILE_ALIGN);
    let text_raw_off = headers_raw_size;

    let rdata_rva = align_up(text_rva + text_vsize, SECTION_ALIGN);

    // Build `.rdata`: [rodata constants] [IAT] [ILT] [Import Dir] [dll name] [Hint/Names]
    let mut rdata = image.rodata.clone();
    let pad_iat = align_up(rdata.len(), 8);
    rdata.resize(pad_iat, 0);

    let import_count = image.imports.len();
    let iat_off = rdata.len();
    let iat_rva = rdata_rva + iat_off;
    let iat_size = (import_count + 1) * 8;
    rdata.resize(iat_off + iat_size, 0);

    let ilt_off = rdata.len();
    let ilt_rva = rdata_rva + ilt_off;
    rdata.resize(ilt_off + iat_size, 0);

    let import_dir_off = align_up(rdata.len(), 4);
    rdata.resize(import_dir_off, 0);
    let import_dir_rva = rdata_rva + import_dir_off;
    let import_dir_size = 40; // 1 descriptor (20 bytes) + 1 zero terminator (20 bytes)
    rdata.resize(import_dir_off + import_dir_size, 0);

    let dll_name_off = rdata.len();
    let dll_name_rva = rdata_rva + dll_name_off;
    rdata.extend_from_slice(b"kernel32.dll\0");

    let mut hint_name_rvas = Vec::with_capacity(import_count);
    for &func_name in &image.imports {
        let aligned = align_up(rdata.len(), 2);
        rdata.resize(aligned, 0);
        let hn_rva = (rdata_rva + rdata.len()) as u64;
        hint_name_rvas.push(hn_rva);
        rdata.extend_from_slice(&0u16.to_le_bytes()); // Hint = 0
        rdata.extend_from_slice(func_name.as_bytes());
        rdata.push(0);
    }

    // Fill IAT and ILT with Hint/Name RVAs.
    for (i, &hn_rva) in hint_name_rvas.iter().enumerate() {
        let bytes = hn_rva.to_le_bytes();
        rdata[iat_off + i * 8..iat_off + i * 8 + 8].copy_from_slice(&bytes);
        rdata[ilt_off + i * 8..ilt_off + i * 8 + 8].copy_from_slice(&bytes);
    }

    // Fill IMAGE_IMPORT_DESCRIPTOR (20 bytes) for kernel32.dll.
    rdata[import_dir_off..import_dir_off + 4].copy_from_slice(&(ilt_rva as u32).to_le_bytes());
    // TimeDateStamp (4) = 0, ForwarderChain (4) = 0
    rdata[import_dir_off + 12..import_dir_off + 16]
        .copy_from_slice(&(dll_name_rva as u32).to_le_bytes());
    rdata[import_dir_off + 16..import_dir_off + 20]
        .copy_from_slice(&(iat_rva as u32).to_le_bytes());

    let rdata_vsize = rdata.len().max(1);
    let rdata_raw_size = align_up(rdata.len().max(1), FILE_ALIGN);
    let rdata_raw_off = text_raw_off + text_raw_size;

    let mut data = image.data.clone();
    if data.is_empty() {
        data.resize(8, 0);
    }
    let data_rva = align_up(rdata_rva + rdata_vsize, SECTION_ALIGN);
    let data_vsize = data.len();
    let data_raw_size = align_up(data_vsize, FILE_ALIGN);
    let data_raw_off = rdata_raw_off + rdata_raw_size;

    // Patch all RIP-relative relocations in `.text`.
    for reloc in &image.relocs {
        let rip_rva = text_rva + reloc.code_offset + 4;
        let target_rva = match reloc.target {
            RelocTarget::Rodata(off) => rdata_rva + off,
            RelocTarget::Data(off) => data_rva + off,
            RelocTarget::Iat(idx) => iat_rva + idx * 8,
        };
        let disp = (target_rva as i64 - rip_rva as i64) as i32;
        code[reloc.code_offset..reloc.code_offset + 4].copy_from_slice(&disp.to_le_bytes());
    }

    // Optional DWARF-in-PE sections (.debug_info, .debug_abbrev, .debug_line, .debug_str)
    // plus COFF symbol table + string table for long section names ("/4", "/16", ...).
    struct PeDwarfSec {
        short: [u8; 8],
        payload: Vec<u8>,
        vsize: usize,
        rva: usize,
        raw_size: usize,
        raw_off: usize,
    }
    let mut coff_strtab: Vec<u8> = Vec::new();
    let mut coff_symtab: Vec<u8> = Vec::new();
    let mut dwarf_secs: Vec<PeDwarfSec> = Vec::new();

    let mut next_rva = align_up(data_rva + data_vsize, SECTION_ALIGN);
    let mut next_raw_off = data_raw_off + data_raw_size;

    if let Some(meta) = &image.debug {
        let dwarf = encode_dwarf_v4(meta, IMAGE_BASE + text_rva as u64, code.len() as u32, false);
        coff_strtab.extend_from_slice(&0u32.to_le_bytes()); // total size patched below

        let sec_inputs = [
            (".debug_info", dwarf.debug_info),
            (".debug_abbrev", dwarf.debug_abbrev),
            (".debug_line", dwarf.debug_line),
            (".debug_str", dwarf.debug_str),
        ];
        for (sname, payload) in sec_inputs {
            let str_off = coff_strtab.len();
            coff_strtab.extend_from_slice(sname.as_bytes());
            coff_strtab.push(0);
            let mut short = [0u8; 8];
            let label = format!("/{str_off}");
            let lb = label.as_bytes();
            short[..lb.len()].copy_from_slice(lb);

            let vsize = payload.len().max(1);
            let raw_size = align_up(vsize, FILE_ALIGN);
            let rva = next_rva;
            let raw_off = next_raw_off;
            dwarf_secs.push(PeDwarfSec {
                short,
                payload,
                vsize,
                rva,
                raw_size,
                raw_off,
            });
            next_rva = align_up(rva + vsize, SECTION_ALIGN);
            next_raw_off = raw_off + raw_size;
        }

        // Emit 18-byte COFF IMAGE_SYMBOL entries for Zynx functions.
        for func in &meta.funcs {
            let mut sym = [0u8; 18];
            let nb = func.name.as_bytes();
            if nb.len() <= 8 {
                sym[..nb.len()].copy_from_slice(nb);
            } else {
                let soff = coff_strtab.len() as u32;
                coff_strtab.extend_from_slice(nb);
                coff_strtab.push(0);
                sym[4..8].copy_from_slice(&soff.to_le_bytes());
            }
            sym[8..12].copy_from_slice(&func.code_start.to_le_bytes());
            sym[12..14].copy_from_slice(&1i16.to_le_bytes()); // SectionNumber = .text (1)
            sym[14..16].copy_from_slice(&0x0020u16.to_le_bytes()); // DT_FUNCTION
            sym[16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
            sym[17] = 0; // NumberOfAuxSymbols
            coff_symtab.extend_from_slice(&sym);
        }

        let strtab_sz = coff_strtab.len() as u32;
        coff_strtab[0..4].copy_from_slice(&strtab_sz.to_le_bytes());
    }

    let num_sections = 3 + dwarf_secs.len();
    let symtab_off = if has_debug { next_raw_off } else { 0 };
    let num_symbols = coff_symtab.len() / 18;
    let size_of_image = next_rva;
    let total_file_size = next_raw_off + coff_symtab.len() + coff_strtab.len();
    let mut out = vec![0u8; total_file_size];

    // --- DOS Header (0x00..0x40) ---
    out[0..2].copy_from_slice(b"MZ");
    put_u16(&mut out, 0x02, 0x0090);
    put_u16(&mut out, 0x04, 0x0003);
    put_u16(&mut out, 0x08, 0x0004);
    put_u16(&mut out, 0x0C, 0xFFFF);
    put_u16(&mut out, 0x10, 0x00B8);
    put_u16(&mut out, 0x18, 0x0040);
    put_u32(&mut out, 0x3C, 0x80); // e_lfanew = 0x80

    // --- PE Signature (0x80..0x84) ---
    out[0x80..0x84].copy_from_slice(b"PE\0\0");

    // --- COFF File Header (0x84..0x98, 20 bytes) ---
    put_u16(&mut out, 0x84, 0x8664); // Machine = AMD64
    put_u16(&mut out, 0x86, num_sections as u16); // NumberOfSections
    put_u32(&mut out, 0x88, 0); // TimeDateStamp = 0 (deterministic!)
    put_u32(&mut out, 0x8C, symtab_off as u32); // PointerToSymbolTable
    put_u32(&mut out, 0x90, num_symbols as u32); // NumberOfSymbols
    put_u16(&mut out, 0x94, 0x00F0); // SizeOfOptionalHeader = 240
    put_u16(&mut out, 0x96, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // --- Optional Header PE32+ (0x98..0x188, 240 bytes) ---
    let opt = 0x98;
    put_u16(&mut out, opt, 0x020B); // Magic = PE32+
    out[opt + 2] = 14; // MajorLinkerVersion
    out[opt + 3] = 0; // MinorLinkerVersion
    put_u32(&mut out, opt + 4, text_raw_size as u32);
    put_u32(&mut out, opt + 8, (rdata_raw_size + data_raw_size) as u32);
    put_u32(&mut out, opt + 12, 0); // SizeOfUninitializedData
    put_u32(&mut out, opt + 16, (text_rva + image.entry_offset) as u32);
    put_u32(&mut out, opt + 20, text_rva as u32); // BaseOfCode
    put_u64(&mut out, opt + 24, IMAGE_BASE);
    put_u32(&mut out, opt + 32, SECTION_ALIGN as u32);
    put_u32(&mut out, opt + 36, FILE_ALIGN as u32);
    put_u16(&mut out, opt + 40, 6); // MajorOperatingSystemVersion
    put_u16(&mut out, opt + 42, 0);
    put_u16(&mut out, opt + 44, 0);
    put_u16(&mut out, opt + 46, 0);
    put_u16(&mut out, opt + 48, 6); // MajorSubsystemVersion
    put_u16(&mut out, opt + 50, 0);
    put_u32(&mut out, opt + 52, 0); // Win32VersionValue
    put_u32(&mut out, opt + 56, size_of_image as u32);
    put_u32(&mut out, opt + 60, headers_raw_size as u32);
    put_u32(&mut out, opt + 64, 0); // CheckSum
    put_u16(&mut out, opt + 68, 3); // Subsystem = Windows CUI (Console)
    put_u16(&mut out, opt + 70, 0x8100); // NX_COMPAT | TERMINAL_SERVER_AWARE
    put_u64(&mut out, opt + 72, 0x0020_0000); // SizeOfStackReserve (2 MiB)
    put_u64(&mut out, opt + 80, 0x0010_0000); // SizeOfStackCommit (1 MiB)
    put_u64(&mut out, opt + 88, 0x0010_0000); // SizeOfHeapReserve (1 MiB)
    put_u64(&mut out, opt + 96, 0x0001_0000); // SizeOfHeapCommit (64 KiB)
    put_u32(&mut out, opt + 104, 0); // LoaderFlags
    put_u32(&mut out, opt + 108, 16); // NumberOfRvaAndSizes

    // Data Directories start at opt + 112 (each 8 bytes: RVA, Size).
    let dd = opt + 112;
    // [1] Import Table
    put_u32(&mut out, dd + 8, import_dir_rva as u32);
    put_u32(&mut out, dd + 12, import_dir_size as u32);
    // [12] IAT
    put_u32(&mut out, dd + 12 * 8, iat_rva as u32);
    put_u32(&mut out, dd + 12 * 8 + 4, iat_size as u32);

    // --- Section Headers (0x188..0x200, 3 * 40 = 120 bytes) ---
    write_section_header(
        &mut out,
        0x188,
        b".text\0\0\0",
        text_vsize as u32,
        text_rva as u32,
        text_raw_size as u32,
        text_raw_off as u32,
        0x6000_0020,
    );
    write_section_header(
        &mut out,
        0x188 + 40,
        b".rdata\0\0",
        rdata_vsize as u32,
        rdata_rva as u32,
        rdata_raw_size as u32,
        rdata_raw_off as u32,
        0x4000_0040,
    );
    write_section_header(
        &mut out,
        0x188 + 80,
        b".data\0\0\0",
        data_vsize as u32,
        data_rva as u32,
        data_raw_size as u32,
        data_raw_off as u32,
        0xC000_0040,
    );
    for (idx, sec) in dwarf_secs.iter().enumerate() {
        write_section_header(
            &mut out,
            0x188 + (3 + idx) * 40,
            &sec.short,
            sec.vsize as u32,
            sec.rva as u32,
            sec.raw_size as u32,
            sec.raw_off as u32,
            0x4200_0040, // IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE | IMAGE_SCN_CNT_INITIALIZED_DATA
        );
    }

    // --- Section Payloads ---
    out[text_raw_off..text_raw_off + code.len()].copy_from_slice(&code);
    out[rdata_raw_off..rdata_raw_off + rdata.len()].copy_from_slice(&rdata);
    out[data_raw_off..data_raw_off + data.len()].copy_from_slice(&data);
    for sec in &dwarf_secs {
        out[sec.raw_off..sec.raw_off + sec.payload.len()].copy_from_slice(&sec.payload);
    }
    if has_debug {
        out[symtab_off..symtab_off + coff_symtab.len()].copy_from_slice(&coff_symtab);
        let str_off = symtab_off + coff_symtab.len();
        out[str_off..str_off + coff_strtab.len()].copy_from_slice(&coff_strtab);
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn write_section_header(
    buf: &mut [u8],
    off: usize,
    name: &[u8; 8],
    vsize: u32,
    rva: u32,
    raw_size: u32,
    raw_off: u32,
    characteristics: u32,
) {
    buf[off..off + 8].copy_from_slice(name);
    put_u32(buf, off + 8, vsize);
    put_u32(buf, off + 12, rva);
    put_u32(buf, off + 16, raw_size);
    put_u32(buf, off + 20, raw_off);
    put_u32(buf, off + 36, characteristics);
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
