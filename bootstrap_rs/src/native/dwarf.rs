//! Deterministic DWARF v4 debug info encoder (`.debug_info`, `.debug_abbrev`,
//! `.debug_line`, `.debug_str`).
//!
//! Used by `elf.rs` (Linux ELF64), `pe.rs` (Windows DWARF-in-PE), and
//! `macho.rs` (macOS `__DWARF` segment) when `-g` / `--debug` is enabled.

use crate::native::layout::{class_layout, enum_layout, struct_layout, tuple_layout, type_layout};
use crate::sema::{Analysis, ClassId, EnumId, StructId, Ty};

/// A recorded source line mapping (`code_offset` is relative to `.text` start).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugLineEntry {
    pub code_offset: u32,
    pub file_idx: u32, // 1-based into `DebugMetadata.files`
    pub line: u32,
    pub col: u32,
}

/// A local variable or formal parameter at a fixed frame-pointer offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugLocal {
    pub name: String,
    pub ty_idx: i32, // index into `DebugMetadata.types`, or -1 for opaque/void
    pub is_param: bool,
    pub fp_offset: i32,
}

/// A compiled Zynx function with code range and local frame layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugFunc {
    pub name: String,
    pub code_start: u32,
    pub code_end: u32,
    pub file_idx: u32,
    pub line: u32,
    pub ret_ty_idx: i32, // -1 for void
    pub locals: Vec<DebugLocal>,
}

/// Canonical DWARF type representation emitted into `.debug_info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebugTypeKind {
    Base {
        name: String,
        encoding: u8,
        byte_size: u8,
    },
    Ptr {
        target_ty: i32, // -1 for *void
    },
    Struct {
        name: String,
        byte_size: u32,
        /// `(field_name, field_ty_idx, byte_offset)`
        fields: Vec<(String, i32, u32)>,
    },
}

/// Collected debug metadata attached to a compiled native image when `-g` is active.
#[derive(Clone, Debug, Default)]
pub struct DebugMetadata {
    pub files: Vec<String>,
    pub types: Vec<DebugTypeKind>,
    pub funcs: Vec<DebugFunc>,
    pub lines: Vec<DebugLineEntry>,
    // Deduplication tables for type lowering (deterministic order).
    base_int: Option<i32>,
    base_u8: Option<i32>,
    base_float: Option<i32>,
    base_bool: Option<i32>,
    str_ty: Option<i32>,
    any_ty: Option<i32>,
    ptr_cache: Vec<(i32, i32)>,
    slice_cache: Vec<(i32, i32)>,
    struct_cache: Vec<(StructId, i32)>,
    class_cache: Vec<(ClassId, i32)>,
    enum_cache: Vec<(EnumId, i32)>,
}

/// Encoded DWARF v4 section payloads.
#[derive(Clone, Debug, Default)]
pub struct DwarfSections {
    pub debug_info: Vec<u8>,
    pub debug_abbrev: Vec<u8>,
    pub debug_line: Vec<u8>,
    pub debug_str: Vec<u8>,
}

const DW_TAG_FORMAL_PARAMETER: u64 = 0x05;
const DW_TAG_MEMBER: u64 = 0x0d;
const DW_TAG_POINTER_TYPE: u64 = 0x0f;
const DW_TAG_COMPILE_UNIT: u64 = 0x11;
const DW_TAG_STRUCTURE_TYPE: u64 = 0x13;
const DW_TAG_BASE_TYPE: u64 = 0x24;
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_TAG_VARIABLE: u64 = 0x34;

const DW_CHILDREN_NO: u8 = 0x00;
const DW_CHILDREN_YES: u8 = 0x01;

const DW_AT_LOCATION: u64 = 0x02;
const DW_AT_NAME: u64 = 0x03;
const DW_AT_BYTE_SIZE: u64 = 0x0b;
const DW_AT_STMT_LIST: u64 = 0x10;
const DW_AT_LOW_PC: u64 = 0x11;
const DW_AT_HIGH_PC: u64 = 0x12;
const DW_AT_LANGUAGE: u64 = 0x13;
const DW_AT_COMP_DIR: u64 = 0x1b;
const DW_AT_PRODUCER: u64 = 0x25;
const DW_AT_DATA_MEMBER_LOCATION: u64 = 0x38;
const DW_AT_DECL_FILE: u64 = 0x3a;
const DW_AT_DECL_LINE: u64 = 0x3b;
const DW_AT_ENCODING: u64 = 0x3e;
const DW_AT_FRAME_BASE: u64 = 0x40;
const DW_AT_TYPE: u64 = 0x49;

const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA4: u64 = 0x06;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_REF4: u64 = 0x13;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_EXPRLOC: u64 = 0x18;

const DW_ATE_BOOLEAN: u8 = 0x02;
const DW_ATE_FLOAT: u8 = 0x04;
const DW_ATE_SIGNED: u8 = 0x05;
const DW_ATE_UNSIGNED: u8 = 0x07;

const DW_LANG_C99: u16 = 0x000c;

const DW_OP_REG6: u8 = 0x56; // x86-64 RBP
const DW_OP_REG29: u8 = 0x6d; // ARM64 X29 (FP)
const DW_OP_FBREG: u8 = 0x91;

const DW_LNS_COPY: u8 = 0x01;
const DW_LNS_ADVANCE_PC: u8 = 0x02;
const DW_LNS_ADVANCE_LINE: u8 = 0x03;
const DW_LNS_SET_FILE: u8 = 0x04;
const DW_LNS_SET_COLUMN: u8 = 0x05;
const DW_LNE_END_SEQUENCE: u8 = 0x01;
const DW_LNE_SET_ADDRESS: u8 = 0x02;

impl DebugMetadata {
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern a source file name and return its 1-based DWARF file index.
    pub fn intern_file(&mut self, name: &str) -> u32 {
        let norm = if name.is_empty() { "main.zx" } else { name };
        for (i, existing) in self.files.iter().enumerate() {
            if existing == norm {
                return (i + 1) as u32;
            }
        }
        self.files.push(norm.to_string());
        self.files.len() as u32
    }

    pub fn add_line(&mut self, code_offset: u32, file_idx: u32, line: u32, col: u32) {
        if line == 0 {
            return;
        }
        if let Some(last) = self.lines.last_mut() {
            if last.code_offset == code_offset {
                last.file_idx = file_idx;
                last.line = line;
                last.col = col;
                return;
            }
            if last.file_idx == file_idx && last.line == line && last.col == col {
                return;
            }
        }
        self.lines.push(DebugLineEntry {
            code_offset,
            file_idx,
            line,
            col,
        });
    }

    fn push_type(&mut self, kind: DebugTypeKind) -> i32 {
        let id = self.types.len() as i32;
        self.types.push(kind);
        id
    }

    pub fn intern_int(&mut self) -> i32 {
        if let Some(id) = self.base_int {
            return id;
        }
        let id = self.push_type(DebugTypeKind::Base {
            name: "int".to_string(),
            encoding: DW_ATE_SIGNED,
            byte_size: 8,
        });
        self.base_int = Some(id);
        id
    }

    pub fn intern_u8(&mut self) -> i32 {
        if let Some(id) = self.base_u8 {
            return id;
        }
        let id = self.push_type(DebugTypeKind::Base {
            name: "u8".to_string(),
            encoding: DW_ATE_UNSIGNED,
            byte_size: 1,
        });
        self.base_u8 = Some(id);
        id
    }

    pub fn intern_float(&mut self) -> i32 {
        if let Some(id) = self.base_float {
            return id;
        }
        let id = self.push_type(DebugTypeKind::Base {
            name: "float".to_string(),
            encoding: DW_ATE_FLOAT,
            byte_size: 8,
        });
        self.base_float = Some(id);
        id
    }

    pub fn intern_bool(&mut self) -> i32 {
        if let Some(id) = self.base_bool {
            return id;
        }
        let id = self.push_type(DebugTypeKind::Base {
            name: "bool".to_string(),
            encoding: DW_ATE_BOOLEAN,
            byte_size: 1,
        });
        self.base_bool = Some(id);
        id
    }

    pub fn intern_ptr(&mut self, target_ty: i32) -> i32 {
        for &(t, id) in &self.ptr_cache {
            if t == target_ty {
                return id;
            }
        }
        let id = self.push_type(DebugTypeKind::Ptr { target_ty });
        self.ptr_cache.push((target_ty, id));
        id
    }

    pub fn intern_str(&mut self) -> i32 {
        if let Some(id) = self.str_ty {
            return id;
        }
        let u8_ty = self.intern_u8();
        let u8_ptr = self.intern_ptr(u8_ty);
        let int_ty = self.intern_int();
        let id = self.push_type(DebugTypeKind::Struct {
            name: "str".to_string(),
            byte_size: 16,
            fields: vec![
                ("ptr".to_string(), u8_ptr, 0),
                ("len".to_string(), int_ty, 8),
            ],
        });
        self.str_ty = Some(id);
        id
    }

    pub fn intern_any(&mut self) -> i32 {
        if let Some(id) = self.any_ty {
            return id;
        }
        let int_ty = self.intern_int();
        let id = self.push_type(DebugTypeKind::Struct {
            name: "any".to_string(),
            byte_size: 24,
            fields: vec![
                ("tag".to_string(), int_ty, 0),
                ("v0".to_string(), int_ty, 8),
                ("v1".to_string(), int_ty, 16),
            ],
        });
        self.any_ty = Some(id);
        id
    }

    pub fn intern_ty(&mut self, analysis: &Analysis, ty: &Ty) -> i32 {
        match ty {
            Ty::Void | Ty::Never | Ty::Error | Ty::Infer => -1,
            Ty::Int => self.intern_int(),
            Ty::U8 => self.intern_u8(),
            Ty::Float => self.intern_float(),
            Ty::Bool => self.intern_bool(),
            Ty::Str => self.intern_str(),
            Ty::Any => self.intern_any(),
            Ty::Null | Ty::Fn(_, _) | Ty::TypeParam(_) => self.intern_ptr(-1),
            Ty::Closure(_, _) => {
                let vptr = self.intern_ptr(-1);
                self.push_type(DebugTypeKind::Struct {
                    name: "Fn".to_string(),
                    byte_size: 16,
                    fields: vec![
                        ("fn_ptr".to_string(), vptr, 0),
                        ("env_ptr".to_string(), vptr, 8),
                    ],
                })
            }
            Ty::Ptr(inner) => {
                let inner_id = self.intern_ty(analysis, inner);
                self.intern_ptr(inner_id)
            }
            Ty::Slice(elem) => {
                let elem_id = self.intern_ty(analysis, elem);
                for &(e, id) in &self.slice_cache {
                    if e == elem_id {
                        return id;
                    }
                }
                let ptr_id = self.intern_ptr(elem_id);
                let int_ty = self.intern_int();
                let name = format!("[]{}", analysis.format_ty(elem));
                let id = self.push_type(DebugTypeKind::Struct {
                    name,
                    byte_size: 24,
                    fields: vec![
                        ("ptr".to_string(), ptr_id, 0),
                        ("len".to_string(), int_ty, 8),
                        ("cap".to_string(), int_ty, 16),
                    ],
                });
                self.slice_cache.push((elem_id, id));
                id
            }
            Ty::Struct(sid) => {
                for &(s, id) in &self.struct_cache {
                    if s == *sid {
                        return id;
                    }
                }
                let info = &analysis.structs[sid.0 as usize];
                let layout = struct_layout(analysis, *sid);
                // Reserve slot first so recursive `*Self` pointers break cycles cleanly.
                let placeholder_id = self.push_type(DebugTypeKind::Struct {
                    name: info.name.clone(),
                    byte_size: layout.size as u32,
                    fields: Vec::new(),
                });
                self.struct_cache.push((*sid, placeholder_id));
                let mut fields = Vec::with_capacity(info.fields.len());
                for (i, f) in info.fields.iter().enumerate() {
                    let fty = self.intern_ty(analysis, &f.ty);
                    fields.push((f.name.clone(), fty, layout.field_offsets[i] as u32));
                }
                if let DebugTypeKind::Struct {
                    fields: ref mut dst,
                    ..
                } = self.types[placeholder_id as usize]
                {
                    *dst = fields;
                }
                placeholder_id
            }
            Ty::Enum(eid) => {
                for &(e, id) in &self.enum_cache {
                    if e == *eid {
                        return id;
                    }
                }
                let info = &analysis.enums[eid.0 as usize];
                let layout = enum_layout(analysis, *eid);
                let int_ty = self.intern_int();
                let placeholder_id = self.push_type(DebugTypeKind::Struct {
                    name: info.name.clone(),
                    byte_size: layout.size as u32,
                    fields: Vec::new(),
                });
                self.enum_cache.push((*eid, placeholder_id));
                let mut fields = vec![("tag".to_string(), int_ty, 0)];
                if layout.size > layout.payload_offset {
                    fields.push(("payload".to_string(), int_ty, layout.payload_offset as u32));
                }
                if let DebugTypeKind::Struct {
                    fields: ref mut dst,
                    ..
                } = self.types[placeholder_id as usize]
                {
                    *dst = fields;
                }
                placeholder_id
            }
            Ty::Class(cid) => {
                for &(c, id) in &self.class_cache {
                    if c == *cid {
                        return id;
                    }
                }
                let info = &analysis.classes[cid.0 as usize];
                let layout = class_layout(analysis, *cid);
                let placeholder_id = self.push_type(DebugTypeKind::Struct {
                    name: info.name.clone(),
                    byte_size: layout.size as u32,
                    fields: Vec::new(),
                });
                self.class_cache.push((*cid, placeholder_id));
                let mut fields = Vec::new();
                if info.is_polymorphic {
                    let vptr_ty = self.intern_ptr(-1);
                    fields.push(("__vptr".to_string(), vptr_ty, 0));
                }
                for (i, f) in info.fields.iter().enumerate() {
                    let fty = self.intern_ty(analysis, &f.ty);
                    fields.push((f.name.clone(), fty, layout.field_offsets[i] as u32));
                }
                if let DebugTypeKind::Struct {
                    fields: ref mut dst,
                    ..
                } = self.types[placeholder_id as usize]
                {
                    *dst = fields;
                }
                placeholder_id
            }
            Ty::Interface(iid) => {
                let name = analysis.interfaces[iid.0 as usize].name.clone();
                let void_ptr = self.intern_ptr(-1);
                self.push_type(DebugTypeKind::Struct {
                    name,
                    byte_size: 16,
                    fields: vec![
                        ("data_ptr".to_string(), void_ptr, 0),
                        ("itable_ptr".to_string(), void_ptr, 8),
                    ],
                })
            }
            Ty::Tuple(elems) => {
                let layout = tuple_layout(analysis, elems);
                let mut fields = Vec::with_capacity(elems.len());
                for (i, elem) in elems.iter().enumerate() {
                    let ety = self.intern_ty(analysis, elem);
                    fields.push((format!("_{i}"), ety, layout.elem_offsets[i] as u32));
                }
                let l = type_layout(analysis, ty);
                self.push_type(DebugTypeKind::Struct {
                    name: analysis.format_ty(ty),
                    byte_size: l.size as u32,
                    fields,
                })
            }
        }
    }
}

struct StrTab {
    bytes: Vec<u8>,
    entries: Vec<(String, u32)>,
}

impl StrTab {
    fn new() -> Self {
        Self {
            bytes: vec![0],
            entries: Vec::new(),
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        for (existing, off) in &self.entries {
            if existing == s {
                return *off;
            }
        }
        let off = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        self.entries.push((s.to_string(), off));
        off
    }
}

/// Encode DWARF v4 `.debug_info`, `.debug_abbrev`, `.debug_line`, and `.debug_str`.
pub fn encode_dwarf_v4(
    meta: &DebugMetadata,
    text_vaddr: u64,
    code_len: u32,
    is_arm64: bool,
) -> DwarfSections {
    let mut strtab = StrTab::new();
    let debug_abbrev = build_abbrev_table();
    let debug_info = build_debug_info(meta, &mut strtab, text_vaddr, code_len, is_arm64);
    let debug_line = build_debug_line(meta, text_vaddr, code_len, is_arm64);

    DwarfSections {
        debug_info,
        debug_abbrev,
        debug_line,
        debug_str: strtab.bytes,
    }
}

fn push_uleb128(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_sleb128(buf: &mut Vec<u8>, mut val: i64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        buf.push(byte);
        if done {
            break;
        }
    }
}

fn push_abbrev(buf: &mut Vec<u8>, code: u64, tag: u64, has_children: u8, attrs: &[(u64, u64)]) {
    push_uleb128(buf, code);
    push_uleb128(buf, tag);
    buf.push(has_children);
    for &(attr, form) in attrs {
        push_uleb128(buf, attr);
        push_uleb128(buf, form);
    }
    buf.push(0);
    buf.push(0);
}

fn build_abbrev_table() -> Vec<u8> {
    let mut b = Vec::new();
    // 1: DW_TAG_compile_unit
    push_abbrev(
        &mut b,
        1,
        DW_TAG_COMPILE_UNIT,
        DW_CHILDREN_YES,
        &[
            (DW_AT_PRODUCER, DW_FORM_STRP),
            (DW_AT_LANGUAGE, DW_FORM_DATA2),
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_COMP_DIR, DW_FORM_STRP),
            (DW_AT_LOW_PC, DW_FORM_ADDR),
            (DW_AT_HIGH_PC, DW_FORM_DATA4),
            (DW_AT_STMT_LIST, DW_FORM_SEC_OFFSET),
        ],
    );
    // 2: DW_TAG_base_type
    push_abbrev(
        &mut b,
        2,
        DW_TAG_BASE_TYPE,
        DW_CHILDREN_NO,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_ENCODING, DW_FORM_DATA1),
            (DW_AT_BYTE_SIZE, DW_FORM_DATA1),
        ],
    );
    // 3: DW_TAG_pointer_type (typed)
    push_abbrev(
        &mut b,
        3,
        DW_TAG_POINTER_TYPE,
        DW_CHILDREN_NO,
        &[(DW_AT_BYTE_SIZE, DW_FORM_DATA1), (DW_AT_TYPE, DW_FORM_REF4)],
    );
    // 4: DW_TAG_pointer_type (void*)
    push_abbrev(
        &mut b,
        4,
        DW_TAG_POINTER_TYPE,
        DW_CHILDREN_NO,
        &[(DW_AT_BYTE_SIZE, DW_FORM_DATA1)],
    );
    // 5: DW_TAG_structure_type (with children)
    push_abbrev(
        &mut b,
        5,
        DW_TAG_STRUCTURE_TYPE,
        DW_CHILDREN_YES,
        &[(DW_AT_NAME, DW_FORM_STRP), (DW_AT_BYTE_SIZE, DW_FORM_UDATA)],
    );
    // 6: DW_TAG_member
    push_abbrev(
        &mut b,
        6,
        DW_TAG_MEMBER,
        DW_CHILDREN_NO,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_TYPE, DW_FORM_REF4),
            (DW_AT_DATA_MEMBER_LOCATION, DW_FORM_UDATA),
        ],
    );
    // 7: DW_TAG_subprogram (typed return)
    push_abbrev(
        &mut b,
        7,
        DW_TAG_SUBPROGRAM,
        DW_CHILDREN_YES,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_TYPE, DW_FORM_REF4),
            (DW_AT_LOW_PC, DW_FORM_ADDR),
            (DW_AT_HIGH_PC, DW_FORM_DATA4),
            (DW_AT_FRAME_BASE, DW_FORM_EXPRLOC),
        ],
    );
    // 8: DW_TAG_subprogram (void return)
    push_abbrev(
        &mut b,
        8,
        DW_TAG_SUBPROGRAM,
        DW_CHILDREN_YES,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_LOW_PC, DW_FORM_ADDR),
            (DW_AT_HIGH_PC, DW_FORM_DATA4),
            (DW_AT_FRAME_BASE, DW_FORM_EXPRLOC),
        ],
    );
    // 9: DW_TAG_formal_parameter
    push_abbrev(
        &mut b,
        9,
        DW_TAG_FORMAL_PARAMETER,
        DW_CHILDREN_NO,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_TYPE, DW_FORM_REF4),
            (DW_AT_LOCATION, DW_FORM_EXPRLOC),
        ],
    );
    // 10: DW_TAG_variable
    push_abbrev(
        &mut b,
        10,
        DW_TAG_VARIABLE,
        DW_CHILDREN_NO,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_TYPE, DW_FORM_REF4),
            (DW_AT_LOCATION, DW_FORM_EXPRLOC),
        ],
    );
    // 11: DW_TAG_structure_type (no children)
    push_abbrev(
        &mut b,
        11,
        DW_TAG_STRUCTURE_TYPE,
        DW_CHILDREN_NO,
        &[(DW_AT_NAME, DW_FORM_STRP), (DW_AT_BYTE_SIZE, DW_FORM_UDATA)],
    );
    // 12: DW_TAG_subprogram (typed return, no children)
    push_abbrev(
        &mut b,
        12,
        DW_TAG_SUBPROGRAM,
        DW_CHILDREN_NO,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_TYPE, DW_FORM_REF4),
            (DW_AT_LOW_PC, DW_FORM_ADDR),
            (DW_AT_HIGH_PC, DW_FORM_DATA4),
            (DW_AT_FRAME_BASE, DW_FORM_EXPRLOC),
        ],
    );
    // 13: DW_TAG_subprogram (void return, no children)
    push_abbrev(
        &mut b,
        13,
        DW_TAG_SUBPROGRAM,
        DW_CHILDREN_NO,
        &[
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_LOW_PC, DW_FORM_ADDR),
            (DW_AT_HIGH_PC, DW_FORM_DATA4),
            (DW_AT_FRAME_BASE, DW_FORM_EXPRLOC),
        ],
    );
    b.push(0); // End of abbreviation table
    b
}

fn build_debug_info(
    meta: &DebugMetadata,
    strtab: &mut StrTab,
    text_vaddr: u64,
    code_len: u32,
    is_arm64: bool,
) -> Vec<u8> {
    let mut b = Vec::new();
    // CU header: unit_length (4, patched at end), version (2), abbrev_off (4), addr_size (1)
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.push(8);

    // CU DIE (abbrev 1)
    let producer = strtab.intern("zynxc 0.1.0");
    let cu_name = strtab.intern(meta.files.first().map(|s| s.as_str()).unwrap_or("main.zx"));
    let comp_dir = strtab.intern(".");
    push_uleb128(&mut b, 1);
    b.extend_from_slice(&producer.to_le_bytes());
    b.extend_from_slice(&DW_LANG_C99.to_le_bytes());
    b.extend_from_slice(&cu_name.to_le_bytes());
    b.extend_from_slice(&comp_dir.to_le_bytes());
    b.extend_from_slice(&text_vaddr.to_le_bytes());
    b.extend_from_slice(&code_len.max(1).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // DW_AT_stmt_list = 0

    // Ensure at least one fallback void* type exists if a member/var needs a valid type ref.
    let mut type_die_offs: Vec<u32> = vec![0; meta.types.len()];
    let mut ref_patches: Vec<(usize, usize)> = Vec::new();

    for (idx, ty) in meta.types.iter().enumerate() {
        type_die_offs[idx] = b.len() as u32;
        match ty {
            DebugTypeKind::Base {
                name,
                encoding,
                byte_size,
            } => {
                let n = strtab.intern(name);
                push_uleb128(&mut b, 2);
                b.extend_from_slice(&n.to_le_bytes());
                b.push(*encoding);
                b.push(*byte_size);
            }
            DebugTypeKind::Ptr { target_ty } => {
                if *target_ty >= 0 && (*target_ty as usize) < meta.types.len() {
                    push_uleb128(&mut b, 3);
                    b.push(8);
                    ref_patches.push((b.len(), *target_ty as usize));
                    b.extend_from_slice(&0u32.to_le_bytes());
                } else {
                    push_uleb128(&mut b, 4);
                    b.push(8);
                }
            }
            DebugTypeKind::Struct {
                name,
                byte_size,
                fields,
            } => {
                let n = strtab.intern(name);
                let has_children = fields
                    .iter()
                    .any(|(_, fty, _)| *fty >= 0 && (*fty as usize) < meta.types.len());
                push_uleb128(&mut b, if has_children { 5 } else { 11 });
                b.extend_from_slice(&n.to_le_bytes());
                push_uleb128(&mut b, *byte_size as u64);
                if has_children {
                    for (fname, fty, foff) in fields {
                        if *fty >= 0 && (*fty as usize) < meta.types.len() {
                            let fn_off = strtab.intern(fname);
                            push_uleb128(&mut b, 6);
                            b.extend_from_slice(&fn_off.to_le_bytes());
                            ref_patches.push((b.len(), *fty as usize));
                            b.extend_from_slice(&0u32.to_le_bytes());
                            push_uleb128(&mut b, *foff as u64);
                        }
                    }
                    b.push(0); // end of struct children
                }
            }
        }
    }

    let fp_reg_op = if is_arm64 { DW_OP_REG29 } else { DW_OP_REG6 };

    for func in &meta.funcs {
        let fn_name = strtab.intern(&func.name);
        let low_pc = text_vaddr + func.code_start as u64;
        let size = func.code_end.saturating_sub(func.code_start).max(1);
        let has_ret = func.ret_ty_idx >= 0 && (func.ret_ty_idx as usize) < meta.types.len();
        let has_children = func
            .locals
            .iter()
            .any(|l| l.ty_idx >= 0 && (l.ty_idx as usize) < meta.types.len());
        if has_ret {
            push_uleb128(&mut b, if has_children { 7 } else { 12 });
            b.extend_from_slice(&fn_name.to_le_bytes());
            push_uleb128(&mut b, func.file_idx.max(1) as u64);
            push_uleb128(&mut b, func.line.max(1) as u64);
            ref_patches.push((b.len(), func.ret_ty_idx as usize));
            b.extend_from_slice(&0u32.to_le_bytes());
        } else {
            push_uleb128(&mut b, if has_children { 8 } else { 13 });
            b.extend_from_slice(&fn_name.to_le_bytes());
            push_uleb128(&mut b, func.file_idx.max(1) as u64);
            push_uleb128(&mut b, func.line.max(1) as u64);
        }
        b.extend_from_slice(&low_pc.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        // DW_AT_frame_base = exprloc [fp_reg_op]
        push_uleb128(&mut b, 1);
        b.push(fp_reg_op);

        if has_children {
            for local in &func.locals {
                if local.ty_idx < 0 || (local.ty_idx as usize) >= meta.types.len() {
                    continue;
                }
                let lname = strtab.intern(&local.name);
                push_uleb128(&mut b, if local.is_param { 9 } else { 10 });
                b.extend_from_slice(&lname.to_le_bytes());
                ref_patches.push((b.len(), local.ty_idx as usize));
                b.extend_from_slice(&0u32.to_le_bytes());
                let mut expr = Vec::new();
                expr.push(DW_OP_FBREG);
                push_sleb128(&mut expr, local.fp_offset as i64);
                push_uleb128(&mut b, expr.len() as u64);
                b.extend_from_slice(&expr);
            }
            b.push(0); // end of subprogram children
        }
    }

    b.push(0); // end of CU children

    // Backpatch all DW_FORM_ref4 CU-relative offsets.
    for (patch_off, ty_idx) in ref_patches {
        let target_off = type_die_offs[ty_idx];
        b[patch_off..patch_off + 4].copy_from_slice(&target_off.to_le_bytes());
    }

    // Patch CU unit_length.
    let unit_len = (b.len() - 4) as u32;
    b[0..4].copy_from_slice(&unit_len.to_le_bytes());
    b
}

fn build_debug_line(
    meta: &DebugMetadata,
    text_vaddr: u64,
    code_len: u32,
    is_arm64: bool,
) -> Vec<u8> {
    let min_insn_len: u8 = if is_arm64 { 4 } else { 1 };
    let mut b = Vec::new();
    // Header prefix
    b.extend_from_slice(&0u32.to_le_bytes()); // unit_length (patched at end)
    b.extend_from_slice(&4u16.to_le_bytes()); // version = 4
    let hdr_len_pos = b.len();
    b.extend_from_slice(&0u32.to_le_bytes()); // header_length (patched below)

    let hdr_start = b.len();
    b.push(min_insn_len); // minimum_instruction_length
    b.push(1); // maximum_operations_per_instruction
    b.push(1); // default_is_stmt
    b.push((-5i8) as u8); // line_base
    b.push(14); // line_range
    b.push(13); // opcode_base
    b.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // standard_opcode_lengths

    // include_directories (empty, terminated by 0)
    b.push(0);

    // file_names table (1-based)
    if meta.files.is_empty() {
        b.extend_from_slice(b"main.zx\0");
        b.push(0); // dir_idx
        b.push(0); // mtime
        b.push(0); // size
    } else {
        for f in &meta.files {
            b.extend_from_slice(f.as_bytes());
            b.push(0);
            b.push(0); // dir_idx = 0
            b.push(0); // mtime = 0
            b.push(0); // size = 0
        }
    }
    b.push(0); // end of file_names

    let hdr_len = (b.len() - hdr_start) as u32;
    b[hdr_len_pos..hdr_len_pos + 4].copy_from_slice(&hdr_len.to_le_bytes());

    // Sort lines by code_offset (stable) to guarantee monotonic PC advances.
    let mut lines = meta.lines.clone();
    lines.sort_by_key(|e| e.code_offset);

    if let Some(first) = lines.first() {
        let mut cur_addr = text_vaddr + first.code_offset as u64;
        let mut cur_file: u32 = 1;
        let mut cur_line: i64 = 1;
        let mut cur_col: u32 = 0;

        // DW_LNE_set_address (extended opcode: 0, len=9, op=2, u64 addr)
        b.push(0);
        push_uleb128(&mut b, 9);
        b.push(DW_LNE_SET_ADDRESS);
        b.extend_from_slice(&cur_addr.to_le_bytes());

        for entry in &lines {
            let target_addr = text_vaddr + entry.code_offset as u64;
            let fidx = entry.file_idx.max(1);
            if fidx != cur_file {
                b.push(DW_LNS_SET_FILE);
                push_uleb128(&mut b, fidx as u64);
                cur_file = fidx;
            }
            if entry.col != cur_col {
                b.push(DW_LNS_SET_COLUMN);
                push_uleb128(&mut b, entry.col as u64);
                cur_col = entry.col;
            }
            if target_addr > cur_addr {
                let delta = (target_addr - cur_addr) / (min_insn_len as u64);
                if delta > 0 {
                    b.push(DW_LNS_ADVANCE_PC);
                    push_uleb128(&mut b, delta);
                    cur_addr += delta * (min_insn_len as u64);
                }
            }
            let dline = (entry.line as i64) - cur_line;
            if dline != 0 {
                b.push(DW_LNS_ADVANCE_LINE);
                push_sleb128(&mut b, dline);
                cur_line = entry.line as i64;
            }
            b.push(DW_LNS_COPY);
        }

        let end_addr = text_vaddr + code_len.max(min_insn_len as u32) as u64;
        if end_addr > cur_addr {
            let delta = (end_addr - cur_addr) / (min_insn_len as u64);
            if delta > 0 {
                b.push(DW_LNS_ADVANCE_PC);
                push_uleb128(&mut b, delta);
            }
        }
        // DW_LNE_end_sequence (0, len=1, op=1)
        b.push(0);
        b.push(1);
        b.push(DW_LNE_END_SEQUENCE);
    }

    let unit_len = (b.len() - 4) as u32;
    b[0..4].copy_from_slice(&unit_len.to_le_bytes());
    b
}
