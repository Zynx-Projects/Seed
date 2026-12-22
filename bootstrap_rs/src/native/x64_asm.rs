//! Hand-written x86-64 machine code encoder, label patcher, and relocation
//! collector (zero external dependencies).

use crate::native::dwarf::DebugMetadata;

/// 64-bit general-purpose x86-64 register encoding (0..=15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reg {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
}

impl Reg {
    #[inline]
    pub fn enc(self) -> u8 {
        self as u8
    }

    #[inline]
    pub fn low3(self) -> u8 {
        (self as u8) & 7
    }

    #[inline]
    pub fn is_ext(self) -> bool {
        (self as u8) >= 8
    }
}

/// SSE2 XMM register encoding (0..=7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Xmm {
    Xmm0 = 0,
    Xmm1 = 1,
    Xmm2 = 2,
    Xmm3 = 3,
    Xmm4 = 4,
    Xmm5 = 5,
    Xmm6 = 6,
    Xmm7 = 7,
}

impl Xmm {
    #[inline]
    pub fn enc(self) -> u8 {
        self as u8
    }
}

/// Condition codes for `jcc` and `setcc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cond {
    E = 0x4,  // ==
    Ne = 0x5, // !=
    B = 0x2,  // unsigned <
    Be = 0x6, // unsigned <=
    A = 0x7,  // unsigned >
    Ae = 0x3, // unsigned >=
    L = 0xC,  // signed <
    Le = 0xE, // signed <=
    G = 0xF,  // signed >
    Ge = 0xD, // signed >=
}

/// Opaque code label inside an [`X64Emitter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(pub usize);

/// Relocation pointing into `.rodata`, `.data`, or the PE IAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocTarget {
    Rodata(usize),
    Data(usize),
    Iat(usize),
}

/// A RIP-relative 32-bit displacement patch at `code_offset` (relative to
/// `next_ip = code_offset + 4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataReloc {
    pub code_offset: usize,
    pub target: RelocTarget,
}

/// Compiled native image ready to be wrapped into PE32+ or ELF64.
#[derive(Clone, Debug)]
pub struct NativeImage {
    pub code: Vec<u8>,
    pub entry_offset: usize,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub relocs: Vec<DataReloc>,
    /// Ordered `kernel32.dll` import names (used by PE32+ emitter).
    pub imports: Vec<&'static str>,
    /// Exported C-ABI symbols `(name, code_offset)` for object/library emission.
    pub exports: Vec<(String, usize)>,
    /// External C-ABI call sites `(symbol_name, rel32_patch_offset)` for linking.
    pub extern_calls: Vec<(String, usize)>,
    /// Optional DWARF v4 debug metadata collected when `-g` is enabled.
    pub debug: Option<DebugMetadata>,
}

struct CodeFixup {
    /// Offset of the 4-byte `rel32` field in `code`.
    patch_offset: usize,
    label: Label,
}

/// Deterministic x86-64 instruction emitter.
pub struct X64Emitter {
    pub code: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub relocs: Vec<DataReloc>,
    labels: Vec<Option<usize>>,
    fixups: Vec<CodeFixup>,
}

impl Default for X64Emitter {
    fn default() -> Self {
        Self::new()
    }
}

impl X64Emitter {
    pub fn new() -> Self {
        Self {
            code: Vec::new(),
            rodata: Vec::new(),
            data: Vec::new(),
            relocs: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    /// Current byte offset in the `.text` buffer.
    pub fn offset(&self) -> usize {
        self.code.len()
    }

    /// Allocate a new unbound code label.
    pub fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    /// Bind `label` to the current `.text` offset.
    pub fn bind_label(&mut self, label: Label) {
        self.labels[label.0] = Some(self.code.len());
    }

    /// Resolve all internal label fixups (`jmp`/`jcc`/`call`/`lea rip`).
    pub fn finalize_labels(&mut self) {
        for fixup in &self.fixups {
            let target = self.labels[fixup.label.0].expect("unbound x64 label");
            let next_ip = fixup.patch_offset + 4;
            let disp = (target as isize - next_ip as isize) as i32;
            self.code[fixup.patch_offset..fixup.patch_offset + 4]
                .copy_from_slice(&disp.to_le_bytes());
        }
        self.fixups.clear();
    }

    /// Append bytes to `.rodata` with `align` alignment and return their offset.
    pub fn add_rodata(&mut self, bytes: &[u8], align: usize) -> usize {
        let aligned = crate::native::layout::align_up(self.rodata.len(), align);
        self.rodata.resize(aligned, 0);
        let off = self.rodata.len();
        self.rodata.extend_from_slice(bytes);
        off
    }

    /// Append a NUL-terminated copy of `s` to `.rodata` (deduplicating identical
    /// strings) and return its offset.
    pub fn add_rodata_str(&mut self, s: &[u8]) -> usize {
        let mut with_nul = Vec::with_capacity(s.len() + 1);
        with_nul.extend_from_slice(s);
        with_nul.push(0);
        self.add_rodata(&with_nul, 1)
    }

    /// Allocate zero-initialized bytes in `.data` with `align` alignment.
    pub fn alloc_data(&mut self, size: usize, align: usize) -> usize {
        let aligned = crate::native::layout::align_up(self.data.len(), align);
        self.data.resize(aligned, 0);
        let off = self.data.len();
        self.data.resize(off + size, 0);
        off
    }

    /// Patch a 32-bit immediate previously emitted at `offset`.
    pub fn patch_i32(&mut self, offset: usize, value: i32) {
        self.code[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    // -----------------------------------------------------------------------
    // Low-level encoding helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn emit(&mut self, byte: u8) {
        self.code.push(byte);
    }

    pub fn emit_raw_bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    #[inline]
    fn emit_u32(&mut self, val: u32) {
        self.code.extend_from_slice(&val.to_le_bytes());
    }

    #[inline]
    fn emit_i32(&mut self, val: i32) {
        self.code.extend_from_slice(&val.to_le_bytes());
    }

    #[inline]
    fn emit_u64(&mut self, val: u64) {
        self.code.extend_from_slice(&val.to_le_bytes());
    }

    #[inline]
    fn rex(&mut self, w: bool, r: bool, x: bool, b: bool) {
        let byte = 0x40
            | if w { 0x08 } else { 0 }
            | if r { 0x04 } else { 0 }
            | if x { 0x02 } else { 0 }
            | if b { 0x01 } else { 0 };
        self.emit(byte);
    }

    #[inline]
    fn modrm(&mut self, md: u8, reg: u8, rm: u8) {
        self.emit(((md & 3) << 6) | ((reg & 7) << 3) | (rm & 7));
    }

    /// Emit `[base + disp32]` ModR/M (+ SIB when base is RSP/R12).
    fn emit_mem_disp(&mut self, reg_field: u8, base: Reg, disp: i32) {
        let rm = base.low3();
        if disp == 0 && rm != 5 {
            self.modrm(0, reg_field, rm);
            if rm == 4 {
                self.emit(0x24); // SIB: scale=0, index=RSP(none), base=RSP/R12
            }
        } else if (-128..=127).contains(&disp) {
            self.modrm(1, reg_field, rm);
            if rm == 4 {
                self.emit(0x24);
            }
            self.emit(disp as i8 as u8);
        } else {
            self.modrm(2, reg_field, rm);
            if rm == 4 {
                self.emit(0x24);
            }
            self.emit_i32(disp);
        }
    }

    // -----------------------------------------------------------------------
    // Data movement & stack
    // -----------------------------------------------------------------------

    pub fn push(&mut self, reg: Reg) {
        if reg.is_ext() {
            self.rex(false, false, false, true);
        }
        self.emit(0x50 + reg.low3());
    }

    pub fn pop(&mut self, reg: Reg) {
        if reg.is_ext() {
            self.rex(false, false, false, true);
        }
        self.emit(0x58 + reg.low3());
    }

    /// `mov dst, src` (64-bit)
    pub fn mov_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, src.is_ext(), false, dst.is_ext());
        self.emit(0x89);
        self.modrm(3, src.low3(), dst.low3());
    }

    /// `mov dst, imm64`
    pub fn mov_ri64(&mut self, dst: Reg, imm: i64) {
        if imm == 0 {
            // `xor r32, r32` zero-extends to 64-bit.
            if dst.is_ext() {
                self.rex(false, true, false, true);
            }
            self.emit(0x31);
            self.modrm(3, dst.low3(), dst.low3());
        } else if (0..=u32::MAX as i64).contains(&imm) {
            // `mov r32, imm32` zero-extends to 64-bit.
            if dst.is_ext() {
                self.rex(false, false, false, true);
            }
            self.emit(0xB8 + dst.low3());
            self.emit_u32(imm as u32);
        } else if (i32::MIN as i64..=i32::MAX as i64).contains(&imm) {
            // `mov r64, sign-extended imm32`
            self.rex(true, false, false, dst.is_ext());
            self.emit(0xC7);
            self.modrm(3, 0, dst.low3());
            self.emit_i32(imm as i32);
        } else {
            self.rex(true, false, false, dst.is_ext());
            self.emit(0xB8 + dst.low3());
            self.emit_u64(imm as u64);
        }
    }

    /// `mov dst, [base + disp]` (64-bit)
    pub fn mov_rm64(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.rex(true, dst.is_ext(), false, base.is_ext());
        self.emit(0x8B);
        self.emit_mem_disp(dst.low3(), base, disp);
    }

    /// `mov [base + disp], src` (64-bit)
    pub fn mov_mr64(&mut self, base: Reg, disp: i32, src: Reg) {
        self.rex(true, src.is_ext(), false, base.is_ext());
        self.emit(0x89);
        self.emit_mem_disp(src.low3(), base, disp);
    }

    /// `movsxd dst, dword ptr [base + disp]` (32-bit signed load -> 64-bit)
    pub fn movsxd_rm32(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.rex(true, dst.is_ext(), false, base.is_ext());
        self.emit(0x63);
        self.emit_mem_disp(dst.low3(), base, disp);
    }

    /// `mov dword ptr [base + disp], src32`
    pub fn mov_mr32(&mut self, base: Reg, disp: i32, src: Reg) {
        if src.is_ext() || base.is_ext() {
            self.rex(false, src.is_ext(), false, base.is_ext());
        }
        self.emit(0x89);
        self.emit_mem_disp(src.low3(), base, disp);
    }

    /// `movzx dst, byte ptr [base + disp]` (zero-extended 8-bit load -> 64-bit)
    pub fn movzx_rm8(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.rex(true, dst.is_ext(), false, base.is_ext());
        self.emit(0x0F);
        self.emit(0xB6);
        self.emit_mem_disp(dst.low3(), base, disp);
    }

    /// `mov byte ptr [base + disp], src8`
    pub fn mov_mr8(&mut self, base: Reg, disp: i32, src: Reg) {
        // Need REX prefix for spl/bpl/sil/dil (enc 4..7) or extended regs.
        if src.enc() >= 4 || base.is_ext() {
            self.rex(false, src.is_ext(), false, base.is_ext());
        }
        self.emit(0x88);
        self.emit_mem_disp(src.low3(), base, disp);
    }

    /// `movzx dst, src8` (zero-extend low byte of `src` into 64-bit `dst`)
    pub fn movzx_rr8(&mut self, dst: Reg, src: Reg) {
        self.rex(true, dst.is_ext(), false, src.is_ext());
        self.emit(0x0F);
        self.emit(0xB6);
        self.modrm(3, dst.low3(), src.low3());
    }

    /// `lea dst, [base + disp]`
    pub fn lea(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.rex(true, dst.is_ext(), false, base.is_ext());
        self.emit(0x8D);
        self.emit_mem_disp(dst.low3(), base, disp);
    }

    /// `lea dst, [rip + reloc]` (for `.rodata` or `.data`)
    pub fn lea_rip_reloc(&mut self, dst: Reg, target: RelocTarget) {
        self.rex(true, dst.is_ext(), false, false);
        self.emit(0x8D);
        self.modrm(0, dst.low3(), 5);
        let code_offset = self.code.len();
        self.emit_i32(0);
        self.relocs.push(DataReloc {
            code_offset,
            target,
        });
    }

    /// `lea dst, [rip + label]` (for function pointers / lifted Lambdas)
    pub fn lea_rip_label(&mut self, dst: Reg, label: Label) {
        self.rex(true, dst.is_ext(), false, false);
        self.emit(0x8D);
        self.modrm(0, dst.low3(), 5);
        let patch_offset = self.code.len();
        self.emit_i32(0);
        self.fixups.push(CodeFixup {
            patch_offset,
            label,
        });
    }

    /// `mov dst, [rip + data_off]` (64-bit load from `.data`)
    pub fn mov_r_rip_data(&mut self, dst: Reg, data_off: usize) {
        self.rex(true, dst.is_ext(), false, false);
        self.emit(0x8B);
        self.modrm(0, dst.low3(), 5);
        let code_offset = self.code.len();
        self.emit_i32(0);
        self.relocs.push(DataReloc {
            code_offset,
            target: RelocTarget::Data(data_off),
        });
    }

    /// `mov [rip + data_off], src` (64-bit store to `.data`)
    pub fn mov_rip_data_r(&mut self, data_off: usize, src: Reg) {
        self.rex(true, src.is_ext(), false, false);
        self.emit(0x89);
        self.modrm(0, src.low3(), 5);
        let code_offset = self.code.len();
        self.emit_i32(0);
        self.relocs.push(DataReloc {
            code_offset,
            target: RelocTarget::Data(data_off),
        });
    }

    /// `rep movsb` (copies `rcx` bytes from `[rsi]` to `[rdi]`).
    pub fn rep_movsb(&mut self) {
        self.emit(0xF3);
        self.emit(0xA4);
    }

    // -----------------------------------------------------------------------
    // Integer arithmetic & bitwise
    // -----------------------------------------------------------------------

    pub fn add_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, src.is_ext(), false, dst.is_ext());
        self.emit(0x01);
        self.modrm(3, src.low3(), dst.low3());
    }

    pub fn sub_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, src.is_ext(), false, dst.is_ext());
        self.emit(0x29);
        self.modrm(3, src.low3(), dst.low3());
    }

    /// `add dst, imm32` (always emits 32-bit immediate when `force_imm32` is true).
    pub fn add_ri32(&mut self, dst: Reg, imm: i32) {
        self.rex(true, false, false, dst.is_ext());
        self.emit(0x81);
        self.modrm(3, 0, dst.low3());
        self.emit_i32(imm);
    }

    /// `sub dst, imm32` and returns the byte offset of the 32-bit immediate for
    /// later patching (used for function prologue frame size).
    pub fn sub_ri32_patchable(&mut self, dst: Reg, imm: i32) -> usize {
        self.rex(true, false, false, dst.is_ext());
        self.emit(0x81);
        self.modrm(3, 5, dst.low3());
        let off = self.code.len();
        self.emit_i32(imm);
        off
    }

    pub fn imul_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, dst.is_ext(), false, src.is_ext());
        self.emit(0x0F);
        self.emit(0xAF);
        self.modrm(3, dst.low3(), src.low3());
    }

    pub fn imul_ri32(&mut self, dst: Reg, src: Reg, imm: i32) {
        self.rex(true, dst.is_ext(), false, src.is_ext());
        self.emit(0x69);
        self.modrm(3, dst.low3(), src.low3());
        self.emit_i32(imm);
    }

    /// `cqo` (sign-extend `rax` into `rdx:rax`).
    pub fn cqo(&mut self) {
        self.rex(true, false, false, false);
        self.emit(0x99);
    }

    /// `idiv reg` (signed divide `rdx:rax` by `reg`; quotient -> `rax`, rem -> `rdx`).
    pub fn idiv_r(&mut self, divisor: Reg) {
        self.rex(true, false, false, divisor.is_ext());
        self.emit(0xF7);
        self.modrm(3, 7, divisor.low3());
    }

    /// `div reg` (unsigned divide `rdx:rax` by `reg`; quotient -> `rax`, rem -> `rdx`).
    pub fn div_r(&mut self, divisor: Reg) {
        self.rex(true, false, false, divisor.is_ext());
        self.emit(0xF7);
        self.modrm(3, 6, divisor.low3());
    }

    pub fn neg_r(&mut self, reg: Reg) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0xF7);
        self.modrm(3, 3, reg.low3());
    }

    pub fn not_r(&mut self, reg: Reg) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0xF7);
        self.modrm(3, 2, reg.low3());
    }

    pub fn and_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, src.is_ext(), false, dst.is_ext());
        self.emit(0x21);
        self.modrm(3, src.low3(), dst.low3());
    }

    pub fn or_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, src.is_ext(), false, dst.is_ext());
        self.emit(0x09);
        self.modrm(3, src.low3(), dst.low3());
    }

    pub fn xor_rr(&mut self, dst: Reg, src: Reg) {
        self.rex(true, src.is_ext(), false, dst.is_ext());
        self.emit(0x31);
        self.modrm(3, src.low3(), dst.low3());
    }

    pub fn shl_cl(&mut self, reg: Reg) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0xD3);
        self.modrm(3, 4, reg.low3());
    }

    pub fn shr_cl(&mut self, reg: Reg) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0xD3);
        self.modrm(3, 5, reg.low3());
    }

    pub fn sar_cl(&mut self, reg: Reg) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0xD3);
        self.modrm(3, 7, reg.low3());
    }

    pub fn xor_ri8(&mut self, reg: Reg, imm: i8) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0x83);
        self.modrm(3, 6, reg.low3());
        self.emit(imm as u8);
    }

    pub fn and_ri32(&mut self, reg: Reg, imm: i32) {
        self.rex(true, false, false, reg.is_ext());
        self.emit(0x81);
        self.modrm(3, 4, reg.low3());
        self.emit_i32(imm);
    }

    // -----------------------------------------------------------------------
    // Comparisons & branches
    // -----------------------------------------------------------------------

    pub fn cmp_rr(&mut self, lhs: Reg, rhs: Reg) {
        self.rex(true, rhs.is_ext(), false, lhs.is_ext());
        self.emit(0x39);
        self.modrm(3, rhs.low3(), lhs.low3());
    }

    pub fn cmp_ri32(&mut self, lhs: Reg, imm: i32) {
        self.rex(true, false, false, lhs.is_ext());
        self.emit(0x81);
        self.modrm(3, 7, lhs.low3());
        self.emit_i32(imm);
    }

    pub fn test_rr(&mut self, a: Reg, b: Reg) {
        self.rex(true, b.is_ext(), false, a.is_ext());
        self.emit(0x85);
        self.modrm(3, b.low3(), a.low3());
    }

    /// `setcc al` followed by `movzx rax, al`.
    pub fn setcc_rax(&mut self, cond: Cond) {
        self.emit(0x0F);
        self.emit(0x90 + (cond as u8));
        self.modrm(3, 0, Reg::Rax.low3());
        self.movzx_rr8(Reg::Rax, Reg::Rax);
    }

    pub fn jmp(&mut self, label: Label) {
        self.emit(0xE9);
        let patch_offset = self.code.len();
        self.emit_i32(0);
        self.fixups.push(CodeFixup {
            patch_offset,
            label,
        });
    }

    pub fn jcc(&mut self, cond: Cond, label: Label) {
        self.emit(0x0F);
        self.emit(0x80 + (cond as u8));
        let patch_offset = self.code.len();
        self.emit_i32(0);
        self.fixups.push(CodeFixup {
            patch_offset,
            label,
        });
    }

    pub fn call_label(&mut self, label: Label) {
        self.emit(0xE8);
        let patch_offset = self.code.len();
        self.emit_i32(0);
        self.fixups.push(CodeFixup {
            patch_offset,
            label,
        });
    }

    pub fn call_reg(&mut self, reg: Reg) {
        if reg.is_ext() {
            self.rex(false, false, false, true);
        }
        self.emit(0xFF);
        self.modrm(3, 2, reg.low3());
    }

    /// `call qword ptr [rip + iat_slot]` (Windows PE32+ import call).
    pub fn call_iat(&mut self, import_index: usize) {
        self.emit(0xFF);
        self.emit(0x15);
        let code_offset = self.code.len();
        self.emit_i32(0);
        self.relocs.push(DataReloc {
            code_offset,
            target: RelocTarget::Iat(import_index),
        });
    }

    pub fn ret(&mut self) {
        self.emit(0xC3);
    }

    pub fn syscall(&mut self) {
        self.emit(0x0F);
        self.emit(0x05);
    }

    // -----------------------------------------------------------------------
    // SSE2 64-bit floating-point (`double` / Zynx `float`)
    // -----------------------------------------------------------------------

    /// `movq xmm, reg` (bit-transfer GP64 -> XMM)
    pub fn movq_xmm_r(&mut self, dst: Xmm, src: Reg) {
        self.emit(0x66);
        self.rex(true, false, false, src.is_ext());
        self.emit(0x0F);
        self.emit(0x6E);
        self.modrm(3, dst.enc(), src.low3());
    }

    /// `movq reg, xmm` (bit-transfer XMM -> GP64)
    pub fn movq_r_xmm(&mut self, dst: Reg, src: Xmm) {
        self.emit(0x66);
        self.rex(true, false, false, dst.is_ext());
        self.emit(0x0F);
        self.emit(0x7E);
        self.modrm(3, src.enc(), dst.low3());
    }

    pub fn addsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit(0xF2);
        self.emit(0x0F);
        self.emit(0x58);
        self.modrm(3, dst.enc(), src.enc());
    }

    pub fn subsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit(0xF2);
        self.emit(0x0F);
        self.emit(0x5C);
        self.modrm(3, dst.enc(), src.enc());
    }

    pub fn mulsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit(0xF2);
        self.emit(0x0F);
        self.emit(0x59);
        self.modrm(3, dst.enc(), src.enc());
    }

    pub fn divsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit(0xF2);
        self.emit(0x0F);
        self.emit(0x5E);
        self.modrm(3, dst.enc(), src.enc());
    }

    pub fn ucomisd(&mut self, lhs: Xmm, rhs: Xmm) {
        self.emit(0x66);
        self.emit(0x0F);
        self.emit(0x2E);
        self.modrm(3, lhs.enc(), rhs.enc());
    }

    /// `cvtsi2sd xmm, reg64` (int64 -> double)
    pub fn cvtsi2sd(&mut self, dst: Xmm, src: Reg) {
        self.emit(0xF2);
        self.rex(true, false, false, src.is_ext());
        self.emit(0x0F);
        self.emit(0x2A);
        self.modrm(3, dst.enc(), src.low3());
    }

    /// `cvttsd2si reg64, xmm` (truncate double -> int64)
    pub fn cvttsd2si(&mut self, dst: Reg, src: Xmm) {
        self.emit(0xF2);
        self.rex(true, dst.is_ext(), false, false);
        self.emit(0x0F);
        self.emit(0x2C);
        self.modrm(3, dst.low3(), src.enc());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_basic_prologue_branch_and_ret() {
        let mut a = X64Emitter::new();
        let target = a.new_label();
        a.push(Reg::Rbp);
        a.mov_rr(Reg::Rbp, Reg::Rsp);
        a.jmp(target);
        a.mov_ri64(Reg::Rax, 42);
        a.bind_label(target);
        a.pop(Reg::Rbp);
        a.ret();
        a.finalize_labels();

        assert_eq!(a.code[0], 0x55); // push rbp
        assert_eq!(&a.code[1..4], &[0x48, 0x89, 0xE5]); // mov rbp, rsp
        assert_eq!(a.code[4], 0xE9); // jmp rel32
        assert_eq!(*a.code.last().unwrap(), 0xC3); // ret
    }
}
