//! Deterministic dynamic shared library emitters (zero external linkers):
//! - macOS ARM64 `.dylib` (`MH_DYLIB`, `LC_DYLD_EXPORTS_TRIE`, ad-hoc SHA-256 signed)
//! - Linux x86-64 `.so` (`ET_DYN`, `.dynsym`, `.dynstr`, SysV `.hash`, `PT_DYNAMIC`)
//! - Windows x86-64 `.dll` (PE32+ `IMAGE_FILE_DLL` + `.edata` export directory)

use crate::native::arm64_asm::{Arm64Image, ArmRelocKind, ArmRelocTarget};
use crate::native::layout::align_up;
use crate::native::sha256::sha256;
use crate::native::x64_asm::{NativeImage, RelocTarget};

fn push_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_u32_be(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn push_u64_be(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn push_fixed16(b: &mut Vec<u8>, s: &str) {
    let mut arr = [0u8; 16];
    let bytes = s.as_bytes();
    let n = bytes.len().min(16);
    arr[..n].copy_from_slice(&bytes[..n]);
    b.extend_from_slice(&arr);
}
fn push_fixed8(b: &mut Vec<u8>, s: &str) {
    let mut arr = [0u8; 8];
    let bytes = s.as_bytes();
    let n = bytes.len().min(8);
    arr[..n].copy_from_slice(&bytes[..n]);
    b.extend_from_slice(&arr);
}
fn push_uleb128(b: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        b.push(byte);
        if v == 0 {
            break;
        }
    }
}

// =========================================================================
// 1. macOS ARM64 Dynamic Library (`.dylib`, `MH_DYLIB`, ad-hoc SHA-256)
// =========================================================================

fn build_dyld_exports_trie(exports: &[(String, u64)]) -> Vec<u8> {
    if exports.is_empty() {
        return vec![0u8; 8];
    }
    // Build a simple 2-level trie: root -> child terminal node per exported symbol.
    // Two-pass fixed-point over child node offsets (guaranteed to converge in <= 3 passes).
    let mut child_offs = vec![0u64; exports.len()];
    for _ in 0..4 {
        let mut root = Vec::new();
        root.push(0u8); // terminal size = 0
        root.push(exports.len() as u8); // child count
        for (i, (name, _)) in exports.iter().enumerate() {
            root.push(b'_');
            root.extend_from_slice(name.as_bytes());
            root.push(0);
            push_uleb128(&mut root, child_offs[i]);
        }
        let mut cur = root.len() as u64;
        let mut new_offs = Vec::with_capacity(exports.len());
        let mut children = Vec::new();
        for (_, sym_off) in exports {
            new_offs.push(cur);
            let mut info = Vec::new();
            push_uleb128(&mut info, 0); // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
            push_uleb128(&mut info, *sym_off);
            let start = children.len();
            push_uleb128(&mut children, info.len() as u64);
            children.extend_from_slice(&info);
            children.push(0); // 0 children
            cur += (children.len() - start) as u64;
        }
        if new_offs == child_offs {
            let mut trie = root;
            trie.extend_from_slice(&children);
            let padded = align_up(trie.len(), 8);
            trie.resize(padded, 0);
            return trie;
        }
        child_offs = new_offs;
    }
    vec![0u8; 8]
}

fn patch_arm64_reloc(code: &mut [u8], code_off: usize, pc: u64, target: u64, kind: ArmRelocKind) {
    let word = u32::from_le_bytes([
        code[code_off],
        code[code_off + 1],
        code[code_off + 2],
        code[code_off + 3],
    ]);
    let patched = match kind {
        ArmRelocKind::Adrp => {
            let pc_page = pc & !0xFFF;
            let tgt_page = target & !0xFFF;
            let delta = ((tgt_page as i64 - pc_page as i64) >> 12) as u32;
            let immlo = (delta & 3) << 29;
            let immhi = ((delta >> 2) & 0x7FFFF) << 5;
            (word & 0x9F00_001F) | immlo | immhi
        }
        ArmRelocKind::AddPageOff => {
            let imm12 = ((target & 0xFFF) as u32) << 10;
            (word & 0xFFC0_03FF) | imm12
        }
        ArmRelocKind::LdrPageOff8 => {
            let imm12 = (((target & 0xFFF) >> 3) as u32) << 10;
            (word & 0xFFC0_03FF) | imm12
        }
    };
    code[code_off..code_off + 4].copy_from_slice(&patched.to_le_bytes());
}

pub fn emit_macho_arm64_dylib(image: &Arm64Image, lib_name: &str) -> Vec<u8> {
    const PAGE_SIZE: usize = 0x4000;
    const CS_PAGE_SIZE: usize = 0x1000;

    let mut code = image.code.clone();
    if code.is_empty() {
        code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
    }
    let rodata = if image.rodata.is_empty() {
        vec![0u8; 8]
    } else {
        image.rodata.clone()
    };
    let data = if image.data.is_empty() {
        vec![0u8; 8]
    } else {
        image.data.clone()
    };

    let id_path = format!("@rpath/{lib_name}\0");
    let id_cmdsize = align_up(24 + id_path.len(), 8);
    let sys_path = "/usr/lib/libSystem.B.dylib\0";
    let sys_cmdsize = align_up(24 + sys_path.len(), 8);

    // Load commands:
    // 1. LC_SEGMENT_64 __TEXT (72 + 2*80 = 232)
    // 2. LC_SEGMENT_64 __DATA (72 + 1*80 = 152)
    // 3. LC_SEGMENT_64 __LINKEDIT (72)
    // 4. LC_ID_DYLIB (id_cmdsize)
    // 5. LC_DYLD_EXPORTS_TRIE (16)
    // 6. LC_SYMTAB (24)
    // 7. LC_DYSYMTAB (80)
    // 8. LC_LOAD_DYLIB libSystem (sys_cmdsize)
    // 9. LC_BUILD_VERSION (24)
    // 10. LC_CODE_SIGNATURE (16)
    let ncmds = 10u32;
    let sizeofcmds = (232 + 152 + 72 + id_cmdsize + 16 + 24 + 80 + sys_cmdsize + 24 + 16) as u32;

    let text_file_off = 0x1000usize;
    let text_vmaddr = text_file_off as u64;
    let rodata_file_off = align_up(text_file_off + code.len(), 16);
    let rodata_vmaddr = rodata_file_off as u64;
    let text_seg_size = align_up(rodata_file_off + rodata.len(), PAGE_SIZE);

    let data_file_off = text_seg_size;
    let data_vmaddr = data_file_off as u64;
    let data_seg_size = align_up(data.len(), PAGE_SIZE);

    // Patch all internal ARM64 relocations relative to base 0.
    for r in &image.relocs {
        let target = match r.target {
            ArmRelocTarget::Code(off) => text_vmaddr + off as u64,
            ArmRelocTarget::Rodata(off) => rodata_vmaddr + off as u64,
            ArmRelocTarget::Data(off) => data_vmaddr + off as u64,
            ArmRelocTarget::Got(_) => continue,
        };
        let pc = text_vmaddr + r.code_offset as u64;
        patch_arm64_reloc(&mut code, r.code_offset, pc, target, r.kind);
    }

    // Build exports trie (offsets are relative to __TEXT vmaddr = 0).
    let trie_entries: Vec<(String, u64)> = image
        .exports
        .iter()
        .map(|(n, off)| (n.clone(), text_vmaddr + *off as u64))
        .collect();
    let exports_trie = build_dyld_exports_trie(&trie_entries);

    // Build LC_SYMTAB nlist_64 + strtab
    let mut strtab = vec![0u8];
    let mut nlists = Vec::new();
    for (name, off) in &image.exports {
        let strx = strtab.len() as u32;
        strtab.push(b'_');
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        push_u32(&mut nlists, strx);
        nlists.push(0x0F); // N_SECT | N_EXT
        nlists.push(1); // __text
        push_u16(&mut nlists, 0);
        push_u64(&mut nlists, text_vmaddr + *off as u64);
    }
    let strtab_aligned = align_up(strtab.len(), 8);
    strtab.resize(strtab_aligned, 0);

    let linkedit_file_off = data_file_off + data_seg_size;
    let linkedit_vmaddr = linkedit_file_off as u64;
    let exports_off = linkedit_file_off;
    let sym_off = align_up(exports_off + exports_trie.len(), 8);
    let str_off = sym_off + nlists.len();
    let cs_off = align_up(str_off + strtab.len(), 16);

    // Ad-hoc SHA-256 CodeDirectory sizing
    let n_code_slots = cs_off.div_ceil(CS_PAGE_SIZE);
    let ident = b"zynx_dylib\0";
    let cd_hdr_size = 88usize;
    let cd_size = cd_hdr_size + ident.len() + n_code_slots * 32;
    let sb_size = 20 + cd_size;
    let linkedit_filesize = (cs_off + sb_size) - linkedit_file_off;
    let linkedit_vmsize = align_up(linkedit_filesize, PAGE_SIZE);

    let mut out = Vec::with_capacity(cs_off + sb_size);
    // mach_header_64
    push_u32(&mut out, 0xFEED_FACF);
    push_u32(&mut out, 0x0100_000C);
    push_u32(&mut out, 0);
    push_u32(&mut out, 6); // MH_DYLIB
    push_u32(&mut out, ncmds);
    push_u32(&mut out, sizeofcmds);
    push_u32(&mut out, 0x0010_0085); // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_NO_REEXPORTED_DYLIBS
    push_u32(&mut out, 0);

    // 1. LC_SEGMENT_64 __TEXT
    push_u32(&mut out, 0x19);
    push_u32(&mut out, 232);
    push_fixed16(&mut out, "__TEXT");
    push_u64(&mut out, 0);
    push_u64(&mut out, text_seg_size as u64);
    push_u64(&mut out, 0);
    push_u64(&mut out, text_seg_size as u64);
    push_u32(&mut out, 5); // r-x
    push_u32(&mut out, 5);
    push_u32(&mut out, 2);
    push_u32(&mut out, 0);
    // __text
    push_fixed16(&mut out, "__text");
    push_fixed16(&mut out, "__TEXT");
    push_u64(&mut out, text_vmaddr);
    push_u64(&mut out, code.len() as u64);
    push_u32(&mut out, text_file_off as u32);
    push_u32(&mut out, 2);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0x8000_0400);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    // __const
    push_fixed16(&mut out, "__const");
    push_fixed16(&mut out, "__TEXT");
    push_u64(&mut out, rodata_vmaddr);
    push_u64(&mut out, rodata.len() as u64);
    push_u32(&mut out, rodata_file_off as u32);
    push_u32(&mut out, 4);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);

    // 2. LC_SEGMENT_64 __DATA
    push_u32(&mut out, 0x19);
    push_u32(&mut out, 152);
    push_fixed16(&mut out, "__DATA");
    push_u64(&mut out, data_vmaddr);
    push_u64(&mut out, data_seg_size as u64);
    push_u64(&mut out, data_file_off as u64);
    push_u64(&mut out, data_seg_size as u64);
    push_u32(&mut out, 3); // rw-
    push_u32(&mut out, 3);
    push_u32(&mut out, 1);
    push_u32(&mut out, 0);
    // __data
    push_fixed16(&mut out, "__data");
    push_fixed16(&mut out, "__DATA");
    push_u64(&mut out, data_vmaddr);
    push_u64(&mut out, data.len() as u64);
    push_u32(&mut out, data_file_off as u32);
    push_u32(&mut out, 3);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);

    // 3. LC_SEGMENT_64 __LINKEDIT
    push_u32(&mut out, 0x19);
    push_u32(&mut out, 72);
    push_fixed16(&mut out, "__LINKEDIT");
    push_u64(&mut out, linkedit_vmaddr);
    push_u64(&mut out, linkedit_vmsize as u64);
    push_u64(&mut out, linkedit_file_off as u64);
    push_u64(&mut out, linkedit_filesize as u64);
    push_u32(&mut out, 1); // r--
    push_u32(&mut out, 1);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);

    // 4. LC_ID_DYLIB
    push_u32(&mut out, 0x0D);
    push_u32(&mut out, id_cmdsize as u32);
    push_u32(&mut out, 24);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0x0001_0000);
    push_u32(&mut out, 0x0001_0000);
    out.extend_from_slice(id_path.as_bytes());
    out.resize(align_up(out.len(), 8), 0);

    // 5. LC_DYLD_EXPORTS_TRIE
    push_u32(&mut out, 0x8000_0033);
    push_u32(&mut out, 16);
    push_u32(&mut out, exports_off as u32);
    push_u32(&mut out, exports_trie.len() as u32);

    // 6. LC_SYMTAB
    push_u32(&mut out, 0x02);
    push_u32(&mut out, 24);
    push_u32(&mut out, sym_off as u32);
    push_u32(&mut out, image.exports.len() as u32);
    push_u32(&mut out, str_off as u32);
    push_u32(&mut out, strtab.len() as u32);

    // 7. LC_DYSYMTAB
    push_u32(&mut out, 0x0B);
    push_u32(&mut out, 80);
    push_u32(&mut out, 0); // ilocalsym
    push_u32(&mut out, 0); // nlocalsym
    push_u32(&mut out, 0); // iextdefsym
    push_u32(&mut out, image.exports.len() as u32); // nextdefsym
    push_u32(&mut out, image.exports.len() as u32); // iundefsym
    push_u32(&mut out, 0); // nundefsym
    for _ in 0..12 {
        push_u32(&mut out, 0);
    }

    // 8. LC_LOAD_DYLIB libSystem
    push_u32(&mut out, 0x0C);
    push_u32(&mut out, sys_cmdsize as u32);
    push_u32(&mut out, 24);
    push_u32(&mut out, 2);
    push_u32(&mut out, 0x0527_0000);
    push_u32(&mut out, 0x0001_0000);
    out.extend_from_slice(sys_path.as_bytes());
    out.resize(align_up(out.len(), 8), 0);

    // 9. LC_BUILD_VERSION
    push_u32(&mut out, 0x32);
    push_u32(&mut out, 24);
    push_u32(&mut out, 1); // PLATFORM_MACOS
    push_u32(&mut out, 0x000B_0000); // 11.0
    push_u32(&mut out, 0x000B_0000);
    push_u32(&mut out, 0);

    // 10. LC_CODE_SIGNATURE
    push_u32(&mut out, 0x1D);
    push_u32(&mut out, 16);
    push_u32(&mut out, cs_off as u32);
    push_u32(&mut out, sb_size as u32);

    out.resize(text_file_off, 0);
    out.extend_from_slice(&code);
    out.resize(rodata_file_off, 0);
    out.extend_from_slice(&rodata);
    out.resize(data_file_off, 0);
    out.extend_from_slice(&data);
    out.resize(exports_off, 0);
    out.extend_from_slice(&exports_trie);
    out.resize(sym_off, 0);
    out.extend_from_slice(&nlists);
    out.extend_from_slice(&strtab);
    out.resize(cs_off, 0);

    // Ad-hoc SHA-256 SuperBlob + CodeDirectory (big-endian)
    let mut sig = Vec::with_capacity(sb_size);
    push_u32_be(&mut sig, 0xFADE_0CC0); // CSMAGIC_EMBEDDED_SIGNATURE
    push_u32_be(&mut sig, sb_size as u32);
    push_u32_be(&mut sig, 1);
    push_u32_be(&mut sig, 0); // CSSLOT_CODEDIRECTORY
    push_u32_be(&mut sig, 20);

    push_u32_be(&mut sig, 0xFADE_0C02); // CSMAGIC_CODEDIRECTORY
    push_u32_be(&mut sig, cd_size as u32);
    push_u32_be(&mut sig, 0x0002_0400); // CS_VERSION_EXECSEG
    push_u32_be(&mut sig, 0x0000_0002); // CS_ADHOC
    push_u32_be(&mut sig, (cd_hdr_size + ident.len()) as u32); // hashOffset
    push_u32_be(&mut sig, cd_hdr_size as u32); // identOffset
    push_u32_be(&mut sig, 0); // nSpecialSlots
    push_u32_be(&mut sig, n_code_slots as u32);
    push_u32_be(&mut sig, cs_off as u32); // codeLimit
    sig.push(32); // hashSize
    sig.push(2); // CS_HASHTYPE_SHA256
    sig.push(0); // platform
    sig.push(12); // pageSize = 2^12 = 4096
    push_u32_be(&mut sig, 0); // spare2
    push_u32_be(&mut sig, 0); // scatterOffset
    push_u32_be(&mut sig, 0); // teamOffset
    push_u32_be(&mut sig, 0); // spare3
    push_u64_be(&mut sig, 0); // codeLimit64
    push_u64_be(&mut sig, 0); // execSegBase
    push_u64_be(&mut sig, text_seg_size as u64); // execSegLimit
    push_u64_be(&mut sig, 0); // execSegFlags (0 for dylib)
    sig.extend_from_slice(ident);

    for page in 0..n_code_slots {
        let start = page * CS_PAGE_SIZE;
        let end = (start + CS_PAGE_SIZE).min(cs_off);
        let digest = sha256(&out[start..end]);
        sig.extend_from_slice(&digest);
    }
    out.extend_from_slice(&sig);
    out
}

// =========================================================================
// 2. Linux x86-64 Shared Object (`.so`, `ET_DYN`)
// =========================================================================

fn elf_sysv_hash(name: &str) -> u32 {
    let mut h = 0u32;
    for b in name.bytes() {
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

pub fn emit_elf64_x64_so(image: &NativeImage, soname: &str) -> Vec<u8> {
    let mut code = image.code.clone();
    if code.is_empty() {
        code.push(0xC3);
    }
    let rodata = &image.rodata;
    let data = &image.data;

    // Build .dynstr & .dynsym & SysV .hash
    let mut dynstr = vec![0u8];
    let soname_off = dynstr.len() as u32;
    dynstr.extend_from_slice(soname.as_bytes());
    dynstr.push(0);

    // 3 Phdrs: PT_LOAD(RX), PT_LOAD(RW), PT_DYNAMIC
    let phnum = 3u16;
    let headers_end = 64 + (phnum as usize) * 56;
    let hash_off = align_up(headers_end, 8);
    let nsyms = 1 + image.exports.len();
    let nbuckets = image.exports.len().max(1);
    let hash_sz = (2 + nbuckets + nsyms) * 4;
    let dynsym_off = align_up(hash_off + hash_sz, 8);
    let dynsym_sz = nsyms * 24;
    let dynstr_off = dynsym_off + dynsym_sz;

    let mut sym_name_offs = Vec::with_capacity(image.exports.len());
    for (name, _) in &image.exports {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(name.as_bytes());
        dynstr.push(0);
        sym_name_offs.push(off);
    }
    let text_off = align_up(dynstr_off + dynstr.len(), 16);
    let rodata_off = align_up(text_off + code.len(), 8);
    let rx_end = rodata_off + rodata.len();

    let rw_file_off = align_up(rx_end, 0x1000);
    let rw_vaddr = rw_file_off;
    let dynamic_off = rw_file_off;
    let dynamic_sz = 9 * 16; // DT_SONAME, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT, DT_NULL (+pad)
    let data_off = align_up(dynamic_off + dynamic_sz, 8);
    let rw_end = data_off + data.len();

    // Patch internal RIP-relative relocations in `.text`.
    for r in &image.relocs {
        let target_vaddr = match r.target {
            RelocTarget::Rodata(off) => rodata_off + off,
            RelocTarget::Data(off) => data_off + off,
            RelocTarget::Iat(_) => continue,
        };
        let next_ip = text_off + r.code_offset + 4;
        let disp = (target_vaddr as isize - next_ip as isize) as i32;
        code[r.code_offset..r.code_offset + 4].copy_from_slice(&disp.to_le_bytes());
    }

    // Build SysV hash table
    let mut buckets = vec![0u32; nbuckets];
    let mut chains = vec![0u32; nsyms];
    for (i, (name, _)) in image.exports.iter().enumerate() {
        let sym_idx = (i + 1) as u32;
        let b = (elf_sysv_hash(name) as usize) % nbuckets;
        chains[sym_idx as usize] = buckets[b];
        buckets[b] = sym_idx;
    }

    let mut out = Vec::with_capacity(rw_end);
    // ELF64 header
    out.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
    out.extend_from_slice(&[0u8; 8]);
    push_u16(&mut out, 3); // ET_DYN
    push_u16(&mut out, 62); // EM_X86_64
    push_u32(&mut out, 1);
    push_u64(&mut out, 0);
    push_u64(&mut out, 64); // e_phoff
    push_u64(&mut out, 0);
    push_u32(&mut out, 0);
    push_u16(&mut out, 64);
    push_u16(&mut out, 56);
    push_u16(&mut out, phnum);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);

    // Phdr 0: PT_LOAD RX
    push_u32(&mut out, 1);
    push_u32(&mut out, 5);
    push_u64(&mut out, 0);
    push_u64(&mut out, 0);
    push_u64(&mut out, 0);
    push_u64(&mut out, rx_end as u64);
    push_u64(&mut out, rx_end as u64);
    push_u64(&mut out, 0x1000);

    // Phdr 1: PT_LOAD RW
    push_u32(&mut out, 1);
    push_u32(&mut out, 6);
    push_u64(&mut out, rw_file_off as u64);
    push_u64(&mut out, rw_vaddr as u64);
    push_u64(&mut out, rw_vaddr as u64);
    push_u64(&mut out, (rw_end - rw_file_off) as u64);
    push_u64(&mut out, (rw_end - rw_file_off) as u64);
    push_u64(&mut out, 0x1000);

    // Phdr 2: PT_DYNAMIC
    push_u32(&mut out, 2);
    push_u32(&mut out, 6);
    push_u64(&mut out, dynamic_off as u64);
    push_u64(&mut out, dynamic_off as u64);
    push_u64(&mut out, dynamic_off as u64);
    push_u64(&mut out, dynamic_sz as u64);
    push_u64(&mut out, dynamic_sz as u64);
    push_u64(&mut out, 8);

    // .hash
    out.resize(hash_off, 0);
    push_u32(&mut out, nbuckets as u32);
    push_u32(&mut out, nsyms as u32);
    for b in &buckets {
        push_u32(&mut out, *b);
    }
    for c in &chains {
        push_u32(&mut out, *c);
    }

    // .dynsym
    out.resize(dynsym_off, 0);
    out.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for (i, (_, off)) in image.exports.iter().enumerate() {
        push_u32(&mut out, sym_name_offs[i]);
        out.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        out.push(0);
        push_u16(&mut out, 1);
        push_u64(&mut out, (text_off + *off) as u64);
        push_u64(&mut out, 0);
    }

    // .dynstr
    out.extend_from_slice(&dynstr);
    out.resize(text_off, 0);
    out.extend_from_slice(&code);
    out.resize(rodata_off, 0);
    out.extend_from_slice(rodata);

    // .dynamic
    out.resize(dynamic_off, 0);
    let mut push_dyn = |tag: u64, val: u64| {
        push_u64(&mut out, tag);
        push_u64(&mut out, val);
    };
    push_dyn(14, soname_off as u64); // DT_SONAME
    push_dyn(4, hash_off as u64); // DT_HASH
    push_dyn(5, dynstr_off as u64); // DT_STRTAB
    push_dyn(6, dynsym_off as u64); // DT_SYMTAB
    push_dyn(10, dynstr.len() as u64); // DT_STRSZ
    push_dyn(11, 24); // DT_SYMENT
    push_dyn(0, 0); // DT_NULL
    push_dyn(0, 0);
    push_dyn(0, 0);

    out.resize(data_off, 0);
    out.extend_from_slice(data);
    out
}

// =========================================================================
// 3. Windows x86-64 Dynamic Library (`.dll`, PE32+ with `.edata`)
// =========================================================================

pub fn emit_pe32_plus_dll(image: &NativeImage, dll_name: &str) -> Vec<u8> {
    const IMAGE_BASE: u64 = 0x0000_0001_8000_0000;
    const SECT_ALIGN: usize = 0x1000;
    const FILE_ALIGN: usize = 0x200;

    // Prepend minimal `DllMain` (`mov eax, 1; ret` = 6 bytes padded to 16 bytes)
    let mut code = vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
    code.resize(16, 0x90);
    let user_code_base = code.len();
    code.extend_from_slice(&image.code);

    let rodata = if image.rodata.is_empty() {
        vec![0u8; 8]
    } else {
        image.rodata.clone()
    };
    let data = if image.data.is_empty() {
        vec![0u8; 8]
    } else {
        image.data.clone()
    };

    let text_rva = SECT_ALIGN;
    let text_raw_sz = align_up(code.len(), FILE_ALIGN);
    let rdata_rva = align_up(text_rva + code.len(), SECT_ALIGN);
    let rdata_raw_sz = align_up(rodata.len(), FILE_ALIGN);
    let data_rva = align_up(rdata_rva + rodata.len(), SECT_ALIGN);
    let data_raw_sz = align_up(data.len(), FILE_ALIGN);
    let edata_rva = align_up(data_rva + data.len(), SECT_ALIGN);

    // Patch internal relocations
    for r in &image.relocs {
        let target_rva = match r.target {
            RelocTarget::Rodata(off) => rdata_rva + off,
            RelocTarget::Data(off) => data_rva + off,
            RelocTarget::Iat(_) => continue,
        };
        let patch_pos = user_code_base + r.code_offset;
        let next_rva = text_rva + patch_pos + 4;
        let disp = (target_rva as isize - next_rva as isize) as i32;
        code[patch_pos..patch_pos + 4].copy_from_slice(&disp.to_le_bytes());
    }

    // Build `.edata` (exports sorted lexicographically as required by PE loader)
    let mut sorted_exports: Vec<(String, usize)> = image.exports.clone();
    sorted_exports.sort_by(|a, b| a.0.cmp(&b.0));
    let nexp = sorted_exports.len();

    let mut edata = Vec::new();
    let eat_off = 40usize;
    let names_off = eat_off + nexp * 4;
    let ords_off = names_off + nexp * 4;
    let mut strings_off = ords_off + nexp * 2;
    let dll_name_rva = (edata_rva + strings_off) as u32;
    let mut str_blob = Vec::new();
    str_blob.extend_from_slice(dll_name.as_bytes());
    str_blob.push(0);
    strings_off += dll_name.len() + 1;
    let mut name_rvas = Vec::with_capacity(nexp);
    for (name, _) in &sorted_exports {
        name_rvas.push((edata_rva + strings_off) as u32);
        str_blob.extend_from_slice(name.as_bytes());
        str_blob.push(0);
        strings_off += name.len() + 1;
    }

    // IMAGE_EXPORT_DIRECTORY (40 bytes)
    push_u32(&mut edata, 0); // Characteristics
    push_u32(&mut edata, 0); // TimeDateStamp
    push_u16(&mut edata, 0); // MajorVersion
    push_u16(&mut edata, 0); // MinorVersion
    push_u32(&mut edata, dll_name_rva);
    push_u32(&mut edata, 1); // Base ordinal
    push_u32(&mut edata, nexp as u32); // NumberOfFunctions
    push_u32(&mut edata, nexp as u32); // NumberOfNames
    push_u32(&mut edata, (edata_rva + eat_off) as u32);
    push_u32(&mut edata, (edata_rva + names_off) as u32);
    push_u32(&mut edata, (edata_rva + ords_off) as u32);
    for (_, off) in &sorted_exports {
        push_u32(&mut edata, (text_rva + user_code_base + *off) as u32);
    }
    for rva in &name_rvas {
        push_u32(&mut edata, *rva);
    }
    for i in 0..nexp {
        push_u16(&mut edata, i as u16);
    }
    edata.extend_from_slice(&str_blob);
    let edata_raw_sz = align_up(edata.len(), FILE_ALIGN);
    let size_of_image = align_up(edata_rva + edata.len(), SECT_ALIGN);

    let text_foff = FILE_ALIGN;
    let rdata_foff = text_foff + text_raw_sz;
    let data_foff = rdata_foff + rdata_raw_sz;
    let edata_foff = data_foff + data_raw_sz;

    let mut out = Vec::with_capacity(edata_foff + edata_raw_sz);
    // DOS header (64 bytes)
    out.extend_from_slice(b"MZ");
    out.resize(60, 0);
    push_u32(&mut out, 64); // e_lfanew = 64

    // PE signature + COFF header (24 bytes)
    out.extend_from_slice(b"PE\0\0");
    push_u16(&mut out, 0x8664); // AMD64
    push_u16(&mut out, 4); // 4 sections
    push_u32(&mut out, 0); // deterministic timestamp
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u16(&mut out, 240); // OptionalHeader size
    push_u16(&mut out, 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

    // Optional Header PE32+ (240 bytes)
    push_u16(&mut out, 0x020B);
    out.push(0);
    out.push(1);
    push_u32(&mut out, text_raw_sz as u32);
    push_u32(&mut out, (rdata_raw_sz + data_raw_sz + edata_raw_sz) as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, text_rva as u32); // AddressOfEntryPoint -> DllMain
    push_u32(&mut out, text_rva as u32);
    push_u64(&mut out, IMAGE_BASE);
    push_u32(&mut out, SECT_ALIGN as u32);
    push_u32(&mut out, FILE_ALIGN as u32);
    push_u16(&mut out, 6);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, 6);
    push_u16(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, size_of_image as u32);
    push_u32(&mut out, FILE_ALIGN as u32);
    push_u32(&mut out, 0);
    push_u16(&mut out, 3); // CUI
    push_u16(&mut out, 0x0160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
    push_u64(&mut out, 0x100000);
    push_u64(&mut out, 0x1000);
    push_u64(&mut out, 0x100000);
    push_u64(&mut out, 0x1000);
    push_u32(&mut out, 0);
    push_u32(&mut out, 16); // NumberOfRvaAndSizes

    // DataDirectory[0] = Export Table
    push_u32(&mut out, edata_rva as u32);
    push_u32(&mut out, edata.len() as u32);
    for _ in 1..16 {
        push_u32(&mut out, 0);
        push_u32(&mut out, 0);
    }

    // Section headers (4 * 40 = 160 bytes)
    let write_sect = |buf: &mut Vec<u8>,
                      name: &str,
                      vsz: usize,
                      rva: usize,
                      rsz: usize,
                      foff: usize,
                      chars: u32| {
        push_fixed8(buf, name);
        push_u32(buf, vsz as u32);
        push_u32(buf, rva as u32);
        push_u32(buf, rsz as u32);
        push_u32(buf, foff as u32);
        push_u32(buf, 0);
        push_u32(buf, 0);
        push_u16(buf, 0);
        push_u16(buf, 0);
        push_u32(buf, chars);
    };
    write_sect(
        &mut out,
        ".text",
        code.len(),
        text_rva,
        text_raw_sz,
        text_foff,
        0x6000_0020,
    );
    write_sect(
        &mut out,
        ".rdata",
        rodata.len(),
        rdata_rva,
        rdata_raw_sz,
        rdata_foff,
        0x4000_0040,
    );
    write_sect(
        &mut out,
        ".data",
        data.len(),
        data_rva,
        data_raw_sz,
        data_foff,
        0xC000_0040,
    );
    write_sect(
        &mut out,
        ".edata",
        edata.len(),
        edata_rva,
        edata_raw_sz,
        edata_foff,
        0x4000_0040,
    );

    out.resize(text_foff, 0);
    out.extend_from_slice(&code);
    out.resize(rdata_foff, 0);
    out.extend_from_slice(&rodata);
    out.resize(data_foff, 0);
    out.extend_from_slice(&data);
    out.resize(edata_foff, 0);
    out.extend_from_slice(&edata);
    out.resize(edata_foff + edata_raw_sz, 0);
    out
}
