//! Deterministic ABI type layout engine for the x86-64 native backend.

use crate::sema::{Analysis, ClassId, EnumId, StructId, SymbolId, Ty};

/// Size and alignment in bytes of a concrete semantic type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeLayout {
    pub size: usize,
    pub align: usize,
}

/// Computed field offsets for a `struct`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructLayout {
    pub size: usize,
    pub align: usize,
    pub field_offsets: Vec<usize>,
}

/// Computed layout for a tagged `enum`: `i32` tag at offset 0, union payload at
/// `payload_offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnumLayout {
    pub size: usize,
    pub align: usize,
    pub payload_offset: usize,
}

/// Computed element offsets for a `tuple`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TupleLayout {
    pub size: usize,
    pub align: usize,
    pub elem_offsets: Vec<usize>,
}

/// Round `value` up to a power-of-two `align`.
pub fn align_up(value: usize, align: usize) -> usize {
    if align <= 1 {
        return value;
    }
    (value + (align - 1)) & !(align - 1)
}

/// Returns `true` if values of `ty` are passed/returned as aggregates via memory
/// slots and hidden `sret` pointers (all composite types, regardless of size).
pub fn is_aggregate(analysis: &Analysis, ty: &Ty) -> bool {
    matches!(
        ty,
        Ty::Str
            | Ty::Slice(_)
            | Ty::Struct(_)
            | Ty::Enum(_)
            | Ty::Tuple(_)
            | Ty::Any
            | Ty::Closure(_, _)
            | Ty::Class(_)
            | Ty::Interface(_)
    ) || type_layout(analysis, ty).size > 8
}

/// Compute size and alignment for any resolved [`Ty`].
pub fn type_layout(analysis: &Analysis, ty: &Ty) -> TypeLayout {
    match ty {
        Ty::Void | Ty::Never | Ty::Error | Ty::Infer | Ty::TypeParam(_) => {
            TypeLayout { size: 0, align: 1 }
        }
        // `any` = { tag: int64 @ 0, val_or_ptr: int64 @ 8, len: int64 @ 16 }
        Ty::Any => TypeLayout { size: 24, align: 8 },
        Ty::U8 | Ty::Bool => TypeLayout { size: 1, align: 1 },
        Ty::Int | Ty::Float | Ty::Null | Ty::Ptr(_) | Ty::Fn(_, _) => {
            TypeLayout { size: 8, align: 8 }
        }
        // `str` = { ptr: *u8 @ 0, len: int64 @ 8 }
        Ty::Str => TypeLayout { size: 16, align: 8 },
        // `Fn(...) => R` = { fn_ptr: *void @ 0, env_ptr: *void @ 8 }
        Ty::Closure(_, _) => TypeLayout { size: 16, align: 8 },
        // `interface I` = { data_ptr: *void @ 0, itable_ptr: *void @ 8 }
        Ty::Interface(_) => TypeLayout { size: 16, align: 8 },
        Ty::Class(id) => {
            let cl = class_layout(analysis, *id);
            TypeLayout {
                size: cl.size,
                align: cl.align,
            }
        }
        // `[]T` = { ptr: *T @ 0, len: int64 @ 8, cap: int64 @ 16 }
        Ty::Slice(_) => TypeLayout { size: 24, align: 8 },
        Ty::Struct(id) => {
            let sl = struct_layout(analysis, *id);
            TypeLayout {
                size: sl.size,
                align: sl.align,
            }
        }
        Ty::Enum(id) => {
            let el = enum_layout(analysis, *id);
            TypeLayout {
                size: el.size,
                align: el.align,
            }
        }
        Ty::Tuple(items) => {
            let tl = tuple_layout(analysis, items);
            TypeLayout {
                size: tl.size,
                align: tl.align,
            }
        }
    }
}

/// Compute closure environment layout:
/// header `{ rc: int64 @ 0, drop_fn: *void @ 8 }` followed by each capture slot
/// (`8`-byte heap cell pointer if `is_boxed`, otherwise inline value).
pub fn closure_env_layout(analysis: &Analysis, captures: &[SymbolId]) -> (usize, Vec<usize>) {
    let mut off = 16usize;
    let mut offsets = Vec::with_capacity(captures.len());
    for &sym in captures {
        let sinfo = &analysis.symbols[sym.0 as usize];
        let (sz, al) = if sinfo.is_boxed {
            (8usize, 8usize)
        } else {
            let l = type_layout(analysis, &sinfo.ty);
            (l.size.max(1), l.align.max(1))
        };
        off = align_up(off, al);
        offsets.push(off);
        off += sz;
    }
    (align_up(off, 8), offsets)
}

/// Compute size, alignment, and byte offsets for each field of `class_id`.
/// Polymorphic classes reserve offset 0..8 for the hidden `__vptr` pointer.
pub fn class_layout(analysis: &Analysis, class_id: ClassId) -> StructLayout {
    let info = &analysis.classes[class_id.0 as usize];
    let mut offset = if info.is_polymorphic { 8usize } else { 0usize };
    let mut max_align = if info.is_polymorphic { 8usize } else { 1usize };
    let mut field_offsets = Vec::with_capacity(info.fields.len());

    for field in &info.fields {
        let fl = type_layout(analysis, &field.ty);
        let a = fl.align.max(1);
        max_align = max_align.max(a);
        offset = align_up(offset, a);
        field_offsets.push(offset);
        offset += fl.size;
    }

    let size = align_up(offset, max_align).max(1);
    StructLayout {
        size,
        align: max_align,
        field_offsets,
    }
}

/// Compute size, alignment, and byte offsets for each field of `struct_id`.
pub fn struct_layout(analysis: &Analysis, struct_id: StructId) -> StructLayout {
    let info = &analysis.structs[struct_id.0 as usize];
    let mut offset = 0usize;
    let mut max_align = 1usize;
    let mut field_offsets = Vec::with_capacity(info.fields.len());

    for field in &info.fields {
        let fl = type_layout(analysis, &field.ty);
        let a = fl.align.max(1);
        max_align = max_align.max(a);
        offset = align_up(offset, a);
        field_offsets.push(offset);
        offset += fl.size;
    }

    let size = align_up(offset, max_align).max(1);
    StructLayout {
        size,
        align: max_align,
        field_offsets,
    }
}

/// Compute size, alignment, and payload offset for `enum_id`.
pub fn enum_layout(analysis: &Analysis, enum_id: EnumId) -> EnumLayout {
    let info = &analysis.enums[enum_id.0 as usize];
    let mut max_payload_size = 0usize;
    let mut max_payload_align = 1usize;

    for variant in &info.variants {
        if let Some(pty) = &variant.payload {
            let pl = type_layout(analysis, pty);
            max_payload_size = max_payload_size.max(pl.size);
            max_payload_align = max_payload_align.max(pl.align.max(1));
        }
    }

    let align = 4usize.max(max_payload_align);
    if max_payload_size == 0 {
        return EnumLayout {
            size: 4,
            align: 4,
            payload_offset: 4,
        };
    }

    let payload_offset = align_up(4, max_payload_align);
    let size = align_up(payload_offset + max_payload_size, align);
    EnumLayout {
        size,
        align,
        payload_offset,
    }
}

/// Compute size, alignment, and element byte offsets for a tuple type.
pub fn tuple_layout(analysis: &Analysis, items: &[Ty]) -> TupleLayout {
    let mut offset = 0usize;
    let mut max_align = 1usize;
    let mut elem_offsets = Vec::with_capacity(items.len());

    for item in items {
        let il = type_layout(analysis, item);
        let a = il.align.max(1);
        max_align = max_align.max(a);
        offset = align_up(offset, a);
        elem_offsets.push(offset);
        offset += il.size;
    }

    let size = align_up(offset, max_align).max(1);
    TupleLayout {
        size,
        align: max_align,
        elem_offsets,
    }
}

/// Stack slot size (multiple of 8 bytes) used by the internal calling convention
/// for passing one argument on the stack.
pub fn arg_slot_size(analysis: &Analysis, ty: &Ty) -> usize {
    let sz = type_layout(analysis, ty).size;
    if sz == 0 {
        0
    } else {
        align_up(sz, 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;
    use crate::sema;
    use crate::span::FileId;

    #[test]
    fn computes_canonical_struct_enum_and_slice_layouts() {
        let src = r#"
            struct Node {
                u8 tag;
                int value;
                *Node next;
            }
            enum Value {
                Nil,
                Int(int),
                Str(str),
            }
            fn main() => void {}
        "#;
        let program = parser::parse(FileId(0), src).unwrap();
        let analysis = sema::analyze(&program).unwrap();

        let sl = struct_layout(&analysis, StructId(0));
        assert_eq!(sl.field_offsets, vec![0, 8, 16]);
        assert_eq!(sl.size, 24);
        assert_eq!(sl.align, 8);

        let el = enum_layout(&analysis, EnumId(0));
        assert_eq!(el.payload_offset, 8);
        assert_eq!(el.size, 24);
        assert_eq!(el.align, 8);

        assert_eq!(
            type_layout(&analysis, &Ty::Str),
            TypeLayout { size: 16, align: 8 }
        );
        assert_eq!(
            type_layout(&analysis, &Ty::Slice(Box::new(Ty::U8))),
            TypeLayout { size: 24, align: 8 }
        );
    }
}
