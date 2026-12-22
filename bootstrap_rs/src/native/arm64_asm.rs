//! Hand-written AArch64 (ARM64) machine code encoder, label patcher, and
//! relocation collector (zero external dependencies).

use crate::native::dwarf::DebugMetadata;
use crate::native::layout::align_up;

/// 64-bit AArch64 register encoding.
/// `X31` behaves as `XZR` or `SP` depending on the instruction encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AReg {
    X0 = 0,
    X1 = 1,
    X2 = 2,
    X3 = 3,
    X4 = 4,
    X5 = 5,
    X6 = 6,
    X7 = 7,
    X8 = 8,
    X9 = 9,
    X10 = 10,
    X11 = 11,
    X12 = 12,
    X13 = 13,
    X14 = 14,
    X15 = 15,
    X16 = 16,
    X17 = 17,
    X29 = 29,
    X30 = 30,
    Sp = 31,
    Xzr = 32,
}

impl AReg {
    #[inline]
    pub fn enc(self) -> u32 {
        match self {
            AReg::Xzr => 31,
            _ => self as u32,
        }
    }

    #[inline]
    pub fn is_sp(self) -> bool {
        matches!(self, AReg::Sp)
    }
}

/// 64-bit scalar SIMD/FP register encoding (`D0..D7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VReg {
    D0 = 0,
    D1 = 1,
    D2 = 2,
    D3 = 3,
    D4 = 4,
    D5 = 5,
    D6 = 6,
    D7 = 7,
}

impl VReg {
    #[inline]
    pub fn enc(self) -> u32 {
        self as u32
    }
}

/// AArch64 condition codes (NZCV flags).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ArmCond {
    Eq = 0x0, // ==
    Ne = 0x1, // !=
    Cs = 0x2, // unsigned >=
    Cc = 0x3, // unsigned <
    Mi = 0x4, // float < (N == 1 after FCMP)
    Hi = 0x8, // unsigned >
    Ls = 0x9, // unsigned <= / float <=
    Ge = 0xA, // signed >= / float >=
    Lt = 0xB, // signed <
    Gt = 0xC, // signed > / float >
    Le = 0xD, // signed <=
}

/// Opaque code label inside an [`Arm64Emitter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmLabel(pub usize);

/// Target section/slot of a Mach-O PC-relative relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmRelocTarget {
    Code(usize),
    Rodata(usize),
    Data(usize),
    Got(usize),
}

/// Relocation kind for an emitted 32-bit AArch64 instruction word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmRelocKind {
    /// `ADRP Xd, page` at `code_offset`.
    Adrp,
    /// `ADD Xd, Xd, #pageoff` (unscaled low 12 bits) at `code_offset`.
    AddPageOff,
    /// `LDR Xd, [Xd, #pageoff]` (8-byte scaled low 12 bits) at `code_offset`.
    LdrPageOff8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmReloc {
    pub code_offset: usize,
    pub target: ArmRelocTarget,
    pub kind: ArmRelocKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BranchKind {
    B26,
    Bl26,
    BCond19,
    Cbz19,
    Cbnz19,
}

/// Return an error when a branch displacement cannot be encoded.
///
/// `B`/`BL` carry a signed 26-bit word offset (±128 MiB); conditional and
/// compare-and-branch forms carry a signed 19-bit word offset (±1 MiB).
fn check_branch_disp(kind: BranchKind, disp_words: isize) -> Result<(), String> {
    let in_range = match kind {
        BranchKind::B26 | BranchKind::Bl26 => (-0x200_0000..0x200_0000).contains(&disp_words),
        BranchKind::BCond19 | BranchKind::Cbz19 | BranchKind::Cbnz19 => {
            (-0x4_0000..0x4_0000).contains(&disp_words)
        }
    };
    if in_range {
        Ok(())
    } else {
        Err("native backend: arm64 branch target out of range".to_string())
    }
}

#[derive(Clone, Copy, Debug)]
struct BranchFixup {
    code_offset: usize,
    label: ArmLabel,
    kind: BranchKind,
    cond_or_reg: u32,
}

#[derive(Clone, Copy, Debug)]
struct CodeRelocPending {
    code_offset: usize,
    label: ArmLabel,
    kind: ArmRelocKind,
}

/// Assembled sections + metadata handed off to the Mach-O emitter.
pub struct Arm64Image {
    pub code: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub relocs: Vec<ArmReloc>,
    pub imports: Vec<&'static str>,
    pub entry_offset: usize,
    pub exports: Vec<(String, usize)>,
    pub extern_calls: Vec<(String, usize)>,
    pub debug: Option<DebugMetadata>,
}

/// Hand-written AArch64 machine code emitter.
pub struct Arm64Emitter {
    pub code: Vec<u8>,
    rodata: Vec<u8>,
    data_size: usize,
    labels: Vec<Option<usize>>,
    fixups: Vec<BranchFixup>,
    relocs: Vec<ArmReloc>,
    code_relocs: Vec<CodeRelocPending>,
    imports: Vec<&'static str>,
}

impl Default for Arm64Emitter {
    fn default() -> Self {
        Self::new()
    }
}

impl Arm64Emitter {
    pub fn new() -> Self {
        Self {
            code: Vec::with_capacity(64 * 1024),
            rodata: Vec::with_capacity(8192),
            data_size: 0,
            labels: Vec::new(),
            fixups: Vec::new(),
            relocs: Vec::new(),
            code_relocs: Vec::new(),
            imports: Vec::new(),
        }
    }

    pub fn set_imports(&mut self, imports: &[&'static str]) {
        self.imports = imports.to_vec();
    }

    pub fn code_len(&self) -> usize {
        self.code.len()
    }

    pub fn new_label(&mut self) -> ArmLabel {
        let id = self.labels.len();
        self.labels.push(None);
        ArmLabel(id)
    }

    pub fn bind_label(&mut self, label: ArmLabel) {
        self.labels[label.0] = Some(self.code.len());
    }

    pub fn pos(&self) -> usize {
        self.code.len()
    }

    #[inline]
    fn emit_u32(&mut self, insn: u32) {
        self.code.extend_from_slice(&insn.to_le_bytes());
    }

    pub fn emit_raw_u32(&mut self, insn: u32) {
        self.emit_u32(insn);
    }

    #[inline]
    fn patch_u32(&mut self, off: usize, insn: u32) {
        self.code[off..off + 4].copy_from_slice(&insn.to_le_bytes());
    }

    #[inline]
    fn read_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.code[off],
            self.code[off + 1],
            self.code[off + 2],
            self.code[off + 3],
        ])
    }

    pub fn add_rodata(&mut self, bytes: &[u8], align: usize) -> usize {
        let off = align_up(self.rodata.len(), align);
        self.rodata.resize(off, 0);
        self.rodata.extend_from_slice(bytes);
        off
    }

    pub fn add_rodata_cstr(&mut self, bytes: &[u8]) -> usize {
        let off = self.rodata.len();
        self.rodata.extend_from_slice(bytes);
        self.rodata.push(0);
        off
    }

    pub fn alloc_data(&mut self, size: usize, align: usize) -> usize {
        let off = align_up(self.data_size, align);
        self.data_size = off + size;
        off
    }

    // -----------------------------------------------------------------------
    // PC-relative addressing (`ADRP` + `ADD`/`LDR`) & branches
    // -----------------------------------------------------------------------

    /// Emit `ADRP Xd, target` + `ADD Xd, Xd, #pageoff`.
    pub fn load_addr(&mut self, dst: AReg, target: ArmRelocTarget) {
        let rd = dst.enc();
        let adrp_off = self.code.len();
        self.emit_u32(0x9000_0000 | rd);
        let add_off = self.code.len();
        self.emit_u32(0x9100_0000 | (rd << 5) | rd);
        self.relocs.push(ArmReloc {
            code_offset: adrp_off,
            target,
            kind: ArmRelocKind::Adrp,
        });
        self.relocs.push(ArmReloc {
            code_offset: add_off,
            target,
            kind: ArmRelocKind::AddPageOff,
        });
    }

    /// Load the runtime address of `label` in `__text` into `dst` via `ADRP`+`ADD`.
    pub fn adr_label(&mut self, dst: AReg, label: ArmLabel) {
        let rd = dst.enc();
        let adrp_off = self.code.len();
        self.emit_u32(0x9000_0000 | rd);
        let add_off = self.code.len();
        self.emit_u32(0x9100_0000 | (rd << 5) | rd);
        self.code_relocs.push(CodeRelocPending {
            code_offset: adrp_off,
            label,
            kind: ArmRelocKind::Adrp,
        });
        self.code_relocs.push(CodeRelocPending {
            code_offset: add_off,
            label,
            kind: ArmRelocKind::AddPageOff,
        });
    }

    /// Call an imported Mach-O symbol via GOT (`ADRP X16; LDR X16, [X16, #off]; BLR X16`).
    pub fn call_got(&mut self, got_index: usize) {
        let r = AReg::X16.enc();
        let adrp_off = self.code.len();
        self.emit_u32(0x9000_0000 | r);
        let ldr_off = self.code.len();
        self.emit_u32(0xF940_0000 | (r << 5) | r);
        self.relocs.push(ArmReloc {
            code_offset: adrp_off,
            target: ArmRelocTarget::Got(got_index),
            kind: ArmRelocKind::Adrp,
        });
        self.relocs.push(ArmReloc {
            code_offset: ldr_off,
            target: ArmRelocTarget::Got(got_index),
            kind: ArmRelocKind::LdrPageOff8,
        });
        self.blr(AReg::X16);
    }

    pub fn b(&mut self, label: ArmLabel) {
        let off = self.code.len();
        self.emit_u32(0x1400_0000);
        self.fixups.push(BranchFixup {
            code_offset: off,
            label,
            kind: BranchKind::B26,
            cond_or_reg: 0,
        });
    }

    pub fn bl(&mut self, label: ArmLabel) {
        let off = self.code.len();
        self.emit_u32(0x9400_0000);
        self.fixups.push(BranchFixup {
            code_offset: off,
            label,
            kind: BranchKind::Bl26,
            cond_or_reg: 0,
        });
    }

    pub fn b_cond(&mut self, cond: ArmCond, label: ArmLabel) {
        let off = self.code.len();
        self.emit_u32(0x5400_0000 | (cond as u32));
        self.fixups.push(BranchFixup {
            code_offset: off,
            label,
            kind: BranchKind::BCond19,
            cond_or_reg: cond as u32,
        });
    }

    pub fn cbz(&mut self, rt: AReg, label: ArmLabel) {
        let off = self.code.len();
        self.emit_u32(0xB400_0000 | rt.enc());
        self.fixups.push(BranchFixup {
            code_offset: off,
            label,
            kind: BranchKind::Cbz19,
            cond_or_reg: rt.enc(),
        });
    }

    pub fn cbnz(&mut self, rt: AReg, label: ArmLabel) {
        let off = self.code.len();
        self.emit_u32(0xB500_0000 | rt.enc());
        self.fixups.push(BranchFixup {
            code_offset: off,
            label,
            kind: BranchKind::Cbnz19,
            cond_or_reg: rt.enc(),
        });
    }

    pub fn blr(&mut self, rn: AReg) {
        self.emit_u32(0xD63F_0000 | (rn.enc() << 5));
    }

    pub fn ret(&mut self) {
        self.emit_u32(0xD65F_03C0);
    }

    pub fn nop(&mut self) {
        self.emit_u32(0xD503_201F);
    }

    // -----------------------------------------------------------------------
    // Moves & constants
    // -----------------------------------------------------------------------

    pub fn mov_rr(&mut self, dst: AReg, src: AReg) {
        if dst.is_sp() || src.is_sp() {
            // ADD Xd, Xn, #0 handles SP.
            self.emit_u32(0x9100_0000 | (src.enc() << 5) | dst.enc());
        } else {
            // ORR Xd, XZR, Xm.
            self.emit_u32(0xAA00_03E0 | (src.enc() << 16) | dst.enc());
        }
    }

    pub fn movz(&mut self, dst: AReg, imm16: u16, hw: u8) {
        self.emit_u32(0xD280_0000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | dst.enc());
    }

    pub fn movk(&mut self, dst: AReg, imm16: u16, hw: u8) {
        self.emit_u32(0xF280_0000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | dst.enc());
    }

    pub fn movn(&mut self, dst: AReg, imm16: u16, hw: u8) {
        self.emit_u32(0x9280_0000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | dst.enc());
    }

    /// Materialize any 64-bit constant cleanly in 1..=4 instructions.
    pub fn mov_ri64(&mut self, dst: AReg, val: i64) {
        let u = val as u64;
        if u <= 0xFFFF {
            self.movz(dst, u as u16, 0);
            return;
        }
        if val < 0 && (!u) <= 0xFFFF {
            self.movn(dst, (!u) as u16, 0);
            return;
        }
        let h0 = (u & 0xFFFF) as u16;
        let h1 = ((u >> 16) & 0xFFFF) as u16;
        let h2 = ((u >> 32) & 0xFFFF) as u16;
        let h3 = ((u >> 48) & 0xFFFF) as u16;

        let mut emitted = false;
        if h0 != 0 || (h1 == 0 && h2 == 0 && h3 == 0) {
            self.movz(dst, h0, 0);
            emitted = true;
        }
        if h1 != 0 {
            if !emitted {
                self.movz(dst, h1, 1);
                emitted = true;
            } else {
                self.movk(dst, h1, 1);
            }
        }
        if h2 != 0 {
            if !emitted {
                self.movz(dst, h2, 2);
                emitted = true;
            } else {
                self.movk(dst, h2, 2);
            }
        }
        if h3 != 0 {
            if !emitted {
                self.movz(dst, h3, 3);
            } else {
                self.movk(dst, h3, 3);
            }
        }
    }

    /// Reserve 2 instructions (`MOVZ X16, #lo; MOVK X16, #hi, LSL #16; SUB SP, SP, X16`)
    /// so any 16-byte aligned frame size up to 4 GiB can be patched cleanly.
    pub fn emit_sub_sp_patchable(&mut self) -> usize {
        let off = self.code.len();
        self.movz(AReg::X16, 0, 0);
        self.movk(AReg::X16, 0, 1);
        // SUB SP, SP, X16 (extended register: sf=1 op=1 S=0 01011 00 1 Rm=16 opt=011(UXTX) 000 Rn=31 Rd=31)
        self.emit_u32(0xCB20_63FF | (AReg::X16.enc() << 16));
        off
    }

    pub fn patch_sub_sp(&mut self, patch_off: usize, frame_size: u32) {
        let lo = (frame_size & 0xFFFF) as u16;
        let hi = ((frame_size >> 16) & 0xFFFF) as u16;
        let r = AReg::X16.enc();
        self.patch_u32(patch_off, 0xD280_0000 | ((lo as u32) << 5) | r);
        self.patch_u32(
            patch_off + 4,
            0xF280_0000 | (1 << 21) | ((hi as u32) << 5) | r,
        );
    }

    // -----------------------------------------------------------------------
    // Integer arithmetic, logic & comparisons
    // -----------------------------------------------------------------------

    pub fn add_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        if dst.is_sp() || lhs.is_sp() {
            // ADD Xd, SP, Xm (extended UXTX)
            self.emit_u32(0x8B20_6000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
        } else {
            self.emit_u32(0x8B00_0000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
        }
    }

    pub fn sub_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        if dst.is_sp() || lhs.is_sp() {
            self.emit_u32(0xCB20_6000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
        } else {
            self.emit_u32(0xCB00_0000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
        }
    }

    /// Add arbitrary signed offset to `base` into `dst` (never touches `X16`).
    pub fn add_ri64(&mut self, dst: AReg, base: AReg, imm: i64) {
        if (0..=4095).contains(&imm) {
            self.emit_u32(0x9100_0000 | ((imm as u32) << 10) | (base.enc() << 5) | dst.enc());
        } else if (-4095..0).contains(&imm) {
            self.emit_u32(0xD100_0000 | (((-imm) as u32) << 10) | (base.enc() << 5) | dst.enc());
        } else {
            self.mov_ri64(AReg::X17, imm);
            self.add_rr(dst, base, AReg::X17);
        }
    }

    pub fn mul_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0x9B00_7C00 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn sdiv_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0x9AC0_0C00 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn msub_rrrr(&mut self, dst: AReg, mul1: AReg, mul2: AReg, subend: AReg) {
        self.emit_u32(
            0x9B00_8000 | (mul2.enc() << 16) | (subend.enc() << 10) | (mul1.enc() << 5) | dst.enc(),
        );
    }

    pub fn neg_r(&mut self, dst: AReg, src: AReg) {
        self.emit_u32(0xCB00_03E0 | (src.enc() << 16) | dst.enc());
    }

    pub fn and_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0x8A00_0000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn orr_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0xAA00_0000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn eor_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0xCA00_0000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn mvn_r(&mut self, dst: AReg, src: AReg) {
        self.emit_u32(0xAA20_03E0 | (src.enc() << 16) | dst.enc());
    }

    pub fn lslv_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0x9AC0_2000 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn asrv_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0x9AC0_2800 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn lsrv_rr(&mut self, dst: AReg, lhs: AReg, rhs: AReg) {
        self.emit_u32(0x9AC0_2400 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    /// `ASR Xd, Xn, #shift` (`SBFM Xd, Xn, #shift, #63`, `1..=63`).
    pub fn asr_ri(&mut self, dst: AReg, src: AReg, shift: u32) {
        debug_assert!((1..=63).contains(&shift));
        self.emit_u32(0x9340_FC00 | (shift << 16) | (src.enc() << 5) | dst.enc());
    }

    /// `LSR Xd, Xn, #shift` (`UBFM Xd, Xn, #shift, #63`, `1..=63`).
    pub fn lsr_ri(&mut self, dst: AReg, src: AReg, shift: u32) {
        debug_assert!((1..=63).contains(&shift));
        self.emit_u32(0xD340_FC00 | (shift << 16) | (src.enc() << 5) | dst.enc());
    }

    /// `LSL Xd, Xn, #shift` (`UBFM Xd, Xn, #(64-shift), #(63-shift)`, `1..=63`).
    pub fn lsl_ri(&mut self, dst: AReg, src: AReg, shift: u32) {
        debug_assert!((1..=63).contains(&shift));
        self.emit_u32(
            0xD340_0000
                | ((64 - shift) << 16)
                | ((63 - shift) << 10)
                | (src.enc() << 5)
                | dst.enc(),
        );
    }

    /// `AND Xd, Xn, #0xFF` via zero-extend byte (`UXTB`: `UBFM Xd, Xn, #0, #7`).
    pub fn uxtb(&mut self, dst: AReg, src: AReg) {
        self.emit_u32(0xD340_1C00 | (src.enc() << 5) | dst.enc());
    }

    /// `SXTW Xd, Wn` (`SBFM Xd, Xn, #0, #31`).
    pub fn sxtw(&mut self, dst: AReg, src: AReg) {
        self.emit_u32(0x9340_7C00 | (src.enc() << 5) | dst.enc());
    }

    pub fn cmp_rr(&mut self, lhs: AReg, rhs: AReg) {
        self.emit_u32(0xEB00_001F | (rhs.enc() << 16) | (lhs.enc() << 5));
    }

    pub fn cmp_ri(&mut self, lhs: AReg, imm: i64) {
        if (0..=4095).contains(&imm) {
            self.emit_u32(0xF100_001F | ((imm as u32) << 10) | (lhs.enc() << 5));
        } else if (-4095..0).contains(&imm) {
            // CMN Xn, #(-imm) = ADDS XZR, Xn, #(-imm)
            self.emit_u32(0xB100_001F | (((-imm) as u32) << 10) | (lhs.enc() << 5));
        } else {
            self.mov_ri64(AReg::X17, imm);
            self.cmp_rr(lhs, AReg::X17);
        }
    }

    pub fn tst_rr(&mut self, lhs: AReg, rhs: AReg) {
        self.emit_u32(0xEA00_001F | (rhs.enc() << 16) | (lhs.enc() << 5));
    }

    pub fn cset(&mut self, dst: AReg, cond: ArmCond) {
        let inv_cond = (cond as u32) ^ 1;
        self.emit_u32(0x9A9F_07E0 | (inv_cond << 12) | dst.enc());
    }

    // -----------------------------------------------------------------------
    // Memory loads & stores (handles arbitrary signed byte offsets safely)
    // Uses X17 as internal address scratch register so X0..X16 are untouched.
    // -----------------------------------------------------------------------

    pub fn stp_fp_lr_pre(&mut self) {
        // STP X29, X30, [SP, #-16]!  (imm7 = -2 -> 0x7E)
        self.emit_u32(0xA9BF_7BFD);
    }

    pub fn ldp_fp_lr_post(&mut self) {
        // LDP X29, X30, [SP], #16  (imm7 = +2 -> 0x02)
        self.emit_u32(0xA8C1_7BFD);
    }

    pub fn ldr_64(&mut self, dst: AReg, base: AReg, off: i32) {
        if off >= 0 && off % 8 == 0 && (off / 8) < 4096 {
            let imm12 = (off / 8) as u32;
            self.emit_u32(0xF940_0000 | (imm12 << 10) | (base.enc() << 5) | dst.enc());
        } else if (-256..=255).contains(&off) && !base.is_sp() {
            let imm9 = (off as u32) & 0x1FF;
            self.emit_u32(0xF840_0000 | (imm9 << 12) | (base.enc() << 5) | dst.enc());
        } else if base.is_sp() {
            self.add_ri64(AReg::X17, base, off as i64);
            self.emit_u32(0xF940_0000 | (AReg::X17.enc() << 5) | dst.enc());
        } else {
            self.mov_ri64(AReg::X17, off as i64);
            self.emit_u32(0xF860_6800 | (AReg::X17.enc() << 16) | (base.enc() << 5) | dst.enc());
        }
    }

    pub fn str_64(&mut self, base: AReg, off: i32, src: AReg) {
        if off >= 0 && off % 8 == 0 && (off / 8) < 4096 {
            let imm12 = (off / 8) as u32;
            self.emit_u32(0xF900_0000 | (imm12 << 10) | (base.enc() << 5) | src.enc());
        } else if (-256..=255).contains(&off) && !base.is_sp() {
            let imm9 = (off as u32) & 0x1FF;
            self.emit_u32(0xF800_0000 | (imm9 << 12) | (base.enc() << 5) | src.enc());
        } else if base.is_sp() {
            self.add_ri64(AReg::X17, base, off as i64);
            self.emit_u32(0xF900_0000 | (AReg::X17.enc() << 5) | src.enc());
        } else {
            self.mov_ri64(AReg::X17, off as i64);
            self.emit_u32(0xF820_6800 | (AReg::X17.enc() << 16) | (base.enc() << 5) | src.enc());
        }
    }

    pub fn ldrs_32(&mut self, dst: AReg, base: AReg, off: i32) {
        if off >= 0 && off % 4 == 0 && (off / 4) < 4096 {
            let imm12 = (off / 4) as u32;
            self.emit_u32(0xB980_0000 | (imm12 << 10) | (base.enc() << 5) | dst.enc());
        } else if (-256..=255).contains(&off) && !base.is_sp() {
            let imm9 = (off as u32) & 0x1FF;
            self.emit_u32(0xB880_0000 | (imm9 << 12) | (base.enc() << 5) | dst.enc());
        } else if base.is_sp() {
            self.add_ri64(AReg::X17, base, off as i64);
            self.emit_u32(0xB980_0000 | (AReg::X17.enc() << 5) | dst.enc());
        } else {
            self.mov_ri64(AReg::X17, off as i64);
            self.emit_u32(0xB8A0_6800 | (AReg::X17.enc() << 16) | (base.enc() << 5) | dst.enc());
        }
    }

    pub fn str_32(&mut self, base: AReg, off: i32, src: AReg) {
        if off >= 0 && off % 4 == 0 && (off / 4) < 4096 {
            let imm12 = (off / 4) as u32;
            self.emit_u32(0xB900_0000 | (imm12 << 10) | (base.enc() << 5) | src.enc());
        } else if (-256..=255).contains(&off) && !base.is_sp() {
            let imm9 = (off as u32) & 0x1FF;
            self.emit_u32(0xB800_0000 | (imm9 << 12) | (base.enc() << 5) | src.enc());
        } else if base.is_sp() {
            self.add_ri64(AReg::X17, base, off as i64);
            self.emit_u32(0xB900_0000 | (AReg::X17.enc() << 5) | src.enc());
        } else {
            self.mov_ri64(AReg::X17, off as i64);
            self.emit_u32(0xB820_6800 | (AReg::X17.enc() << 16) | (base.enc() << 5) | src.enc());
        }
    }

    pub fn ldrb(&mut self, dst: AReg, base: AReg, off: i32) {
        if (0..4096).contains(&off) {
            self.emit_u32(0x3940_0000 | ((off as u32) << 10) | (base.enc() << 5) | dst.enc());
        } else if (-256..=255).contains(&off) && !base.is_sp() {
            let imm9 = (off as u32) & 0x1FF;
            self.emit_u32(0x3840_0000 | (imm9 << 12) | (base.enc() << 5) | dst.enc());
        } else if base.is_sp() {
            self.add_ri64(AReg::X17, base, off as i64);
            self.emit_u32(0x3940_0000 | (AReg::X17.enc() << 5) | dst.enc());
        } else {
            self.mov_ri64(AReg::X17, off as i64);
            self.emit_u32(0x3860_6800 | (AReg::X17.enc() << 16) | (base.enc() << 5) | dst.enc());
        }
    }

    pub fn strb(&mut self, base: AReg, off: i32, src: AReg) {
        if (0..4096).contains(&off) {
            self.emit_u32(0x3900_0000 | ((off as u32) << 10) | (base.enc() << 5) | src.enc());
        } else if (-256..=255).contains(&off) && !base.is_sp() {
            let imm9 = (off as u32) & 0x1FF;
            self.emit_u32(0x3800_0000 | (imm9 << 12) | (base.enc() << 5) | src.enc());
        } else if base.is_sp() {
            self.add_ri64(AReg::X17, base, off as i64);
            self.emit_u32(0x3900_0000 | (AReg::X17.enc() << 5) | src.enc());
        } else {
            self.mov_ri64(AReg::X17, off as i64);
            self.emit_u32(0x3820_6800 | (AReg::X17.enc() << 16) | (base.enc() << 5) | src.enc());
        }
    }

    // -----------------------------------------------------------------------
    // 64-bit IEEE-754 Floating-Point instructions
    // -----------------------------------------------------------------------

    pub fn fmov_gp_to_d(&mut self, dst: VReg, src: AReg) {
        self.emit_u32(0x9E67_0000 | (src.enc() << 5) | dst.enc());
    }

    pub fn fmov_d_to_gp(&mut self, dst: AReg, src: VReg) {
        self.emit_u32(0x9E66_0000 | (src.enc() << 5) | dst.enc());
    }

    pub fn fadd(&mut self, dst: VReg, lhs: VReg, rhs: VReg) {
        self.emit_u32(0x1E60_2800 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn fsub(&mut self, dst: VReg, lhs: VReg, rhs: VReg) {
        self.emit_u32(0x1E60_3800 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn fmul(&mut self, dst: VReg, lhs: VReg, rhs: VReg) {
        self.emit_u32(0x1E60_0800 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn fdiv(&mut self, dst: VReg, lhs: VReg, rhs: VReg) {
        self.emit_u32(0x1E60_1800 | (rhs.enc() << 16) | (lhs.enc() << 5) | dst.enc());
    }

    pub fn fneg(&mut self, dst: VReg, src: VReg) {
        self.emit_u32(0x1E61_4000 | (src.enc() << 5) | dst.enc());
    }

    pub fn fcmp(&mut self, lhs: VReg, rhs: VReg) {
        self.emit_u32(0x1E60_2000 | (rhs.enc() << 16) | (lhs.enc() << 5));
    }

    pub fn scvtf(&mut self, dst: VReg, src: AReg) {
        self.emit_u32(0x9E62_0000 | (src.enc() << 5) | dst.enc());
    }

    pub fn fcvtzs(&mut self, dst: AReg, src: VReg) {
        self.emit_u32(0x9E78_0000 | (src.enc() << 5) | dst.enc());
    }

    // -----------------------------------------------------------------------
    // Finalization: branch resolution
    // -----------------------------------------------------------------------

    pub fn finish(mut self, entry_label: ArmLabel) -> Result<Arm64Image, String> {
        let entry_offset = self.labels[entry_label.0]
            .ok_or_else(|| "internal: unbound arm64 entry label".to_string())?;

        let fixups = std::mem::take(&mut self.fixups);
        for fix in &fixups {
            let target = self.labels[fix.label.0]
                .ok_or_else(|| "internal: unbound arm64 branch target".to_string())?;
            let disp_bytes = target as isize - fix.code_offset as isize;
            let disp_words = disp_bytes >> 2;
            check_branch_disp(fix.kind, disp_words)?;
            match fix.kind {
                BranchKind::B26 => {
                    let imm26 = (disp_words as u32) & 0x03FF_FFFF;
                    self.patch_u32(fix.code_offset, 0x1400_0000 | imm26);
                }
                BranchKind::Bl26 => {
                    let imm26 = (disp_words as u32) & 0x03FF_FFFF;
                    self.patch_u32(fix.code_offset, 0x9400_0000 | imm26);
                }
                BranchKind::BCond19 => {
                    let imm19 = ((disp_words as u32) & 0x7_FFFF) << 5;
                    self.patch_u32(fix.code_offset, 0x5400_0000 | imm19 | fix.cond_or_reg);
                }
                BranchKind::Cbz19 => {
                    let imm19 = ((disp_words as u32) & 0x7_FFFF) << 5;
                    self.patch_u32(fix.code_offset, 0xB400_0000 | imm19 | fix.cond_or_reg);
                }
                BranchKind::Cbnz19 => {
                    let imm19 = ((disp_words as u32) & 0x7_FFFF) << 5;
                    self.patch_u32(fix.code_offset, 0xB500_0000 | imm19 | fix.cond_or_reg);
                }
            }
        }

        let code_relocs = std::mem::take(&mut self.code_relocs);
        for cr in &code_relocs {
            let target_off = self.labels[cr.label.0]
                .ok_or_else(|| "internal: unbound arm64 code reloc label".to_string())?;
            let _ = self.read_u32(cr.code_offset);
            self.relocs.push(ArmReloc {
                code_offset: cr.code_offset,
                target: ArmRelocTarget::Code(target_off),
                kind: cr.kind,
            });
        }

        let data = vec![0u8; self.data_size];
        Ok(Arm64Image {
            code: self.code,
            rodata: self.rodata,
            data,
            relocs: self.relocs,
            imports: self.imports,
            entry_offset,
            exports: Vec::new(),
            extern_calls: Vec::new(),
            debug: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_range_boundaries_are_enforced() {
        for kind in [BranchKind::B26, BranchKind::Bl26] {
            assert!(check_branch_disp(kind, 0x1FF_FFFF).is_ok());
            assert!(check_branch_disp(kind, -0x200_0000).is_ok());
            assert!(check_branch_disp(kind, 0x200_0000).is_err());
            assert!(check_branch_disp(kind, -0x200_0001).is_err());
        }
        for kind in [BranchKind::BCond19, BranchKind::Cbz19, BranchKind::Cbnz19] {
            assert!(check_branch_disp(kind, 0x3_FFFF).is_ok());
            assert!(check_branch_disp(kind, -0x4_0000).is_ok());
            assert!(check_branch_disp(kind, 0x4_0000).is_err());
            assert!(check_branch_disp(kind, -0x4_0001).is_err());
        }
    }
}
