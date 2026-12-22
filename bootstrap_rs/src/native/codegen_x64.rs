//! AST + [`crate::sema::Analysis`] to x86-64 machine code generator.
//!
//! Uses a uniform, OS-independent internal calling convention:
//! - Every argument occupies `align_up(size, 8)` bytes on the caller's stack.
//! - Aggregate return values (`size > 8`: `str`, `[]T`, `struct`, `enum`, `tuple`)
//!   receive a hidden destination pointer (`sret`) at `[rbp + 16]`, shifting
//!   parameters to `[rbp + 24..]`.
//! - Scalar/pointer/float return values (`size <= 8`) are returned in `rax`
//!   (floats as raw 64-bit IEEE-754 bits).
//! - Every local variable, temporary, and `defer` argument receives a fixed
//!   negative `[rbp - off]` stack slot; the single `sub rsp, frame_size` in each
//!   prologue is patched at function end to a 16-byte multiple.

use crate::ast::{
    AssignOp, BinaryOp, Block, ClassDecl, ElseBranch, Expr, ExprKind, FnBody, FnDecl, Item,
    LambdaBody, LambdaExpr, Literal, MatchArm, NodeId, Program, Stmt, StmtKind, UnaryOp,
};
use crate::native::codes;
use crate::native::dwarf::{DebugFunc, DebugLocal, DebugMetadata};
use crate::native::layout::{
    align_up, arg_slot_size, class_layout, closure_env_layout, enum_layout, is_aggregate,
    struct_layout, tuple_layout, type_layout,
};
use crate::native::runtime_x64::{emit_runtime, RuntimeLabels, WIN_IMPORTS};
use crate::native::x64_asm::{Cond, Label, NativeImage, Reg, RelocTarget, X64Emitter, Xmm};
use crate::native::NativeTarget;
use crate::sema::{
    Analysis, AssignResolution, BuiltinField, CallTarget, CastKind, ClassId, DeferExitKind,
    FieldKind, FnId, ForRangeMode, FunctionKind, InterfaceId, ResolvedPattern, ScopeCleanup,
    SymbolId, SymbolKind, Ty,
};
use crate::span::{Diagnostic, Diagnostics, Result, Severity, SourceMap, Span};

/// Compile a Zynx program directly into a [`NativeImage`] for `target`.
pub fn compile_x64(
    program: &Program,
    analysis: &Analysis,
    target: NativeTarget,
) -> Result<NativeImage> {
    compile_x64_with_debug(program, analysis, target, None, false)
}

/// Compile a Zynx program into a [`NativeImage`] with optional DWARF v4 debug info.
pub fn compile_x64_with_debug(
    program: &Program,
    analysis: &Analysis,
    target: NativeTarget,
    source_map: Option<&SourceMap>,
    emit_debug: bool,
) -> Result<NativeImage> {
    compile_x64_ex(
        program, analysis, target, source_map, emit_debug, false, false,
    )
}

/// Compile a Zynx program or library into a [`NativeImage`].
pub fn compile_x64_ex(
    program: &Program,
    analysis: &Analysis,
    target: NativeTarget,
    source_map: Option<&SourceMap>,
    emit_debug: bool,
    library_mode: bool,
    allow_external_c: bool,
) -> Result<NativeImage> {
    let mut compiler = X64Compiler::new(
        program,
        analysis,
        target,
        source_map,
        emit_debug,
        library_mode,
        allow_external_c,
    );
    compiler.compile()
}

struct LoopLabels {
    break_lbl: Label,
    continue_lbl: Label,
}

struct DeferSlotInfo {
    stmt_id: NodeId,
    callee_rbp_off: Option<i32>,
    arg_slots: Vec<(i32, Ty)>,
}

struct X64Compiler<'a> {
    program: &'a Program,
    analysis: &'a Analysis,
    target: NativeTarget,
    asm: X64Emitter,
    rt: RuntimeLabels,
    /// Label per `FnId` (normal, extern -> runtime stub, lifted lambda).
    fn_labels: Vec<Label>,
    /// `.data` byte offset per `GlobalId`.
    global_offsets: Vec<usize>,
    /// `.data` byte offset of `TypeInfo` per `InterfaceId`.
    iface_typeinfo_offsets: Vec<usize>,
    /// `.data` byte offset of `TypeInfo` per `ClassId` (when polymorphic).
    class_typeinfo_offsets: Vec<Option<usize>>,
    /// `.data` byte offset of `VTable` per `ClassId` (when polymorphic).
    class_vtable_offsets: Vec<Option<usize>>,
    /// `.data` byte offset of `ITableEntry[]` array per `ClassId`.
    class_ifaces_arr_offsets: Vec<Option<usize>>,
    /// `.data` byte offset of `ITable` per `(ClassId, InterfaceId)`.
    class_itable_offsets: Vec<(ClassId, InterfaceId, usize)>,
    /// Collected `(expr_id, &LambdaExpr)` in deterministic source pre-order.
    lambda_nodes: Vec<(NodeId, &'a LambdaExpr)>,
    /// Collected `(stmt_id, &Expr)` for `StmtKind::Defer`.
    defer_nodes: Vec<(NodeId, &'a Expr)>,
    /// Current function's `rbp` offset per `SymbolId` (`Some(off)`: positive for params, negative for locals).
    sym_rbp_offs: Vec<Option<i32>>,
    /// Current function's allocated downward frame bytes.
    frame_bytes: usize,
    /// Current function's return type.
    cur_ret_ty: Ty,
    /// Current function's `FnId` (None during `init_globals`).
    cur_fn_id: Option<FnId>,
    /// Positive `[rbp + off]` holding the trailing hidden `env_ptr` for capturing lambdas.
    cur_env_rbp_off: Option<i32>,
    /// Active loop stack for `break`/`continue`.
    loops: Vec<LoopLabels>,
    /// Pre-allocated function-local labels for `label:` / `goto label;`.
    fn_goto_labels: Vec<Label>,
    /// Active saved defer argument slots in the current function.
    defer_slots: Vec<DeferSlotInfo>,
    source_map: Option<&'a SourceMap>,
    debug: Option<DebugMetadata>,
    library_mode: bool,
    allow_external_c: bool,
    external_c_fns: Vec<FnId>,
    exports: Vec<(String, usize)>,
    extern_calls: Vec<(String, usize)>,
}

impl<'a> X64Compiler<'a> {
    fn new(
        program: &'a Program,
        analysis: &'a Analysis,
        target: NativeTarget,
        source_map: Option<&'a SourceMap>,
        emit_debug: bool,
        library_mode: bool,
        allow_external_c: bool,
    ) -> Self {
        let mut asm = X64Emitter::new();
        let rt = RuntimeLabels::allocate(&mut asm);
        Self {
            program,
            analysis,
            target,
            asm,
            rt,
            fn_labels: Vec::new(),
            global_offsets: Vec::new(),
            iface_typeinfo_offsets: Vec::new(),
            class_typeinfo_offsets: Vec::new(),
            class_vtable_offsets: Vec::new(),
            class_ifaces_arr_offsets: Vec::new(),
            class_itable_offsets: Vec::new(),
            lambda_nodes: Vec::new(),
            defer_nodes: Vec::new(),
            sym_rbp_offs: vec![None; analysis.symbols.len()],
            frame_bytes: 0,
            cur_ret_ty: Ty::Void,
            cur_fn_id: None,
            cur_env_rbp_off: None,
            loops: Vec::new(),
            fn_goto_labels: Vec::new(),
            defer_slots: Vec::new(),
            source_map,
            debug: if emit_debug {
                Some(DebugMetadata::new())
            } else {
                None
            },
            library_mode,
            allow_external_c,
            external_c_fns: Vec::new(),
            exports: Vec::new(),
            extern_calls: Vec::new(),
        }
    }

    fn debug_span_loc(&mut self, span: Span) -> (u32, u32, u32) {
        let Some(meta) = self.debug.as_mut() else {
            return (1, 1, 1);
        };
        if let Some(sm) = self.source_map {
            let fname = sm
                .get(span.file)
                .map(|f| f.name.as_str())
                .unwrap_or("main.zx");
            let file_idx = meta.intern_file(fname);
            if let Some(loc) = sm.location(span) {
                return (file_idx, loc.line, loc.column);
            }
            return (file_idx, 1, 1);
        }
        let file_idx = meta.intern_file("main.zx");
        (file_idx, 1, 1)
    }

    fn record_debug_line(&mut self, span: Span) {
        if self.debug.is_none() {
            return;
        }
        let code_off = self.asm.code.len() as u32;
        let (file_idx, line, col) = self.debug_span_loc(span);
        if let Some(meta) = self.debug.as_mut() {
            meta.add_line(code_off, file_idx, line, col);
        }
    }

    fn record_debug_func(&mut self, fn_id: FnId, code_start: u32, code_end: u32, span: Span) {
        if self.debug.is_none() {
            return;
        }
        let (file_idx, line, _) = self.debug_span_loc(span);
        let info = &self.analysis.functions[fn_id.0 as usize];
        let name = info.name.clone();
        let ret_ty = info.ret.clone();
        let param_syms = info.params.clone();
        let analysis = self.analysis;
        let sym_offs = &self.sym_rbp_offs;
        let Some(meta) = self.debug.as_mut() else {
            return;
        };
        let ret_ty_idx = meta.intern_ty(analysis, &ret_ty);
        let mut locals = Vec::new();
        for sym in &param_syms {
            if let Some(off) = sym_offs[sym.0 as usize] {
                let sinfo = &analysis.symbols[sym.0 as usize];
                let ty_idx = meta.intern_ty(analysis, &sinfo.ty);
                locals.push(DebugLocal {
                    name: sinfo.name.clone(),
                    ty_idx,
                    is_param: true,
                    fp_offset: off,
                });
            }
        }
        for (idx, opt_off) in sym_offs.iter().enumerate() {
            if let Some(off) = *opt_off {
                let sinfo = &analysis.symbols[idx];
                if matches!(sinfo.kind, SymbolKind::Local { .. }) {
                    let ty_idx = meta.intern_ty(analysis, &sinfo.ty);
                    locals.push(DebugLocal {
                        name: sinfo.name.clone(),
                        ty_idx,
                        is_param: false,
                        fp_offset: off,
                    });
                }
            }
        }
        meta.funcs.push(DebugFunc {
            name,
            code_start,
            code_end,
            file_idx,
            line,
            ret_ty_idx,
            locals,
        });
    }

    fn err(&self, code: &'static str, msg: impl Into<String>, span: Option<Span>) -> Diagnostics {
        Diagnostics::single(Diagnostic {
            severity: Severity::Error,
            code: Some(code),
            message: msg.into(),
            span,
            notes: Vec::new(),
        })
    }

    fn compile(&mut self) -> Result<NativeImage> {
        let entry_fn_id = if self.library_mode {
            self.analysis.entry_fn
        } else {
            let Some(id) = self.analysis.entry_fn else {
                return Err(self.err(
                    codes::INTERNAL_INVARIANT,
                    "missing entry function main",
                    None,
                ));
            };
            Some(id)
        };

        self.collect_ast_nodes();

        // Allocate labels for every function & validate `@extern` against native runtime.
        for func in &self.analysis.functions {
            match &func.kind {
                FunctionKind::Extern { abi, .. } => {
                    if let Some(rt_lbl) = self.rt.lookup_extern(&func.name) {
                        self.fn_labels.push(rt_lbl);
                    } else if abi == "c"
                        && (self.allow_external_c
                            || self.library_mode
                            || !self.analysis.link_libs.is_empty())
                    {
                        let stub_lbl = self.asm.new_label();
                        self.external_c_fns.push(func.id);
                        self.fn_labels.push(stub_lbl);
                    } else {
                        return Err(self.err(
                            codes::UNSUPPORTED_EXTERN,
                            format!(
                                "native backend does not support external symbol '{}'",
                                func.name
                            ),
                            Some(func.span),
                        ));
                    }
                }
                FunctionKind::Normal { .. }
                | FunctionKind::LiftedLambda { .. }
                | FunctionKind::Monomorphized { .. }
                | FunctionKind::ClassMethod { .. }
                | FunctionKind::ClassCtor { .. }
                | FunctionKind::ClassDtor { .. } => {
                    let lbl = self.asm.new_label();
                    self.fn_labels.push(lbl);
                }
            }
        }

        // Allocate `.data` space for all global variables in source order.
        for global in &self.analysis.globals {
            let layout = type_layout(self.analysis, &global.ty);
            let off = self.asm.alloc_data(layout.size.max(1), layout.align.max(1));
            self.global_offsets.push(off);
        }

        // Allocate `.data` space for interface TypeInfo, class TypeInfo, VTables, and ITables.
        for _ in &self.analysis.interfaces {
            let off = self.asm.alloc_data(48, 8);
            self.iface_typeinfo_offsets.push(off);
        }
        for cinfo in &self.analysis.classes {
            if cinfo.is_polymorphic {
                let ti_off = self.asm.alloc_data(48, 8);
                let vt_bytes = (2 + cinfo.vtable_methods.len()) * 8;
                let vt_off = self.asm.alloc_data(vt_bytes, 8);
                self.class_typeinfo_offsets.push(Some(ti_off));
                self.class_vtable_offsets.push(Some(vt_off));
                if !cinfo.interfaces.is_empty() {
                    let arr_off = self.asm.alloc_data(cinfo.interfaces.len() * 16, 8);
                    self.class_ifaces_arr_offsets.push(Some(arr_off));
                    for &iid in &cinfo.interfaces {
                        let mcnt = self.analysis.interfaces[iid.0 as usize]
                            .methods
                            .len()
                            .max(1);
                        let it_off = self.asm.alloc_data(mcnt * 8, 8);
                        self.class_itable_offsets.push((cinfo.id, iid, it_off));
                    }
                } else {
                    self.class_ifaces_arr_offsets.push(None);
                }
            } else {
                self.class_typeinfo_offsets.push(None);
                self.class_vtable_offsets.push(None);
                self.class_ifaces_arr_offsets.push(None);
            }
        }

        if !self.library_mode {
            let entry_fn_id = entry_fn_id.expect("entry_fn validated above");
            let init_globals_label = self.asm.new_label();
            let main_label = self.fn_labels[entry_fn_id.0 as usize];
            let main_returns_int = self.analysis.functions[entry_fn_id.0 as usize].ret == Ty::Int;

            // Emit `_start` + runtime stubs.
            let rt = self.rt;
            emit_runtime(
                &mut self.asm,
                self.target,
                &rt,
                init_globals_label,
                main_label,
                main_returns_int,
            );

            // Emit `init_globals` function (initializes globals PIC-safely before `main`).
            self.emit_init_globals(init_globals_label)?;
        }

        // Emit lifted Lambdas.
        let lambdas: Vec<(NodeId, &'a LambdaExpr)> = self.lambda_nodes.clone();
        for (expr_id, lambda) in lambdas {
            let fn_id = self.analysis.lifted_lambda(expr_id).ok_or_else(|| {
                self.err(codes::INTERNAL_INVARIANT, "missing lifted lambda id", None)
            })?;
            self.emit_lambda_fn(fn_id, lambda)?;
        }

        // Emit normal top-level functions (skipping generic templates).
        for func in &self.analysis.functions {
            if let FunctionKind::Normal { item_index } = func.kind {
                if func.is_generic_template() {
                    continue;
                }
                let Item::Fn(decl) = &self.program.items[item_index] else {
                    return Err(self.err(codes::INTERNAL_INVARIANT, "fn item mismatch", None));
                };
                self.emit_user_fn(func.id, decl)?;
            }
        }

        // Emit monomorphized generic specializations.
        for (fn_id, decl) in &self.analysis.monomorphized_bodies {
            self.emit_user_fn(*fn_id, decl)?;
        }

        // Emit class methods, constructors, and destructors.
        for func in &self.analysis.functions {
            match func.kind {
                FunctionKind::ClassMethod {
                    item_index,
                    method_index,
                    ..
                } => {
                    if let Item::Class(cdecl) = &self.program.items[item_index] {
                        self.emit_user_fn(func.id, &cdecl.methods[method_index].decl)?;
                    }
                }
                FunctionKind::ClassCtor {
                    class_id,
                    item_index,
                } => {
                    if let Item::Class(cdecl) = &self.program.items[item_index] {
                        self.emit_class_ctor(func.id, class_id, cdecl)?;
                    }
                }
                FunctionKind::ClassDtor {
                    class_id,
                    item_index,
                } => {
                    if let Item::Class(cdecl) = &self.program.items[item_index] {
                        self.emit_class_dtor(func.id, class_id, cdecl)?;
                    }
                }
                _ => {}
            }
        }

        // Emit external C-ABI import call stubs.
        let ext_fns = self.external_c_fns.clone();
        for fid in ext_fns {
            self.emit_extern_c_stub(fid);
        }

        // Emit C-ABI export wrapper stubs for `@export("c")` functions.
        for func in &self.analysis.functions {
            if func.export_abi.as_deref() == Some("c") {
                self.emit_export_c_wrapper(func.id);
            }
        }

        self.asm.finalize_labels();

        let imports = if self.library_mode {
            Vec::new()
        } else {
            match self.target {
                NativeTarget::WindowsX64 => WIN_IMPORTS.to_vec(),
                NativeTarget::LinuxX64 | NativeTarget::MacosArm64 => Vec::new(),
            }
        };

        Ok(NativeImage {
            code: std::mem::take(&mut self.asm.code),
            entry_offset: 0, // `_start` is bound at byte 0 of `.text`
            rodata: std::mem::take(&mut self.asm.rodata),
            data: std::mem::take(&mut self.asm.data),
            relocs: std::mem::take(&mut self.asm.relocs),
            imports,
            exports: std::mem::take(&mut self.exports),
            extern_calls: std::mem::take(&mut self.extern_calls),
            debug: self.debug.take(),
        })
    }

    fn emit_extern_c_stub(&mut self, fn_id: FnId) {
        let func = &self.analysis.functions[fn_id.0 as usize];
        let lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.bind_label(lbl);
        self.asm.push(Reg::Rbp);
        self.asm.mov_rr(Reg::Rbp, Reg::Rsp);

        if self.target == NativeTarget::WindowsX64 {
            let int_regs = [Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9];
            let fp_regs = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3];
            self.asm.add_ri32(Reg::Rsp, -32);
            let mut off = 16i32;
            for (i, pty) in func.param_types.iter().enumerate() {
                if i < 4 {
                    if *pty == Ty::Float {
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, off);
                        self.asm.movq_xmm_r(fp_regs[i], Reg::Rax);
                    } else {
                        self.asm.mov_rm64(int_regs[i], Reg::Rbp, off);
                    }
                }
                off += arg_slot_size(self.analysis, pty) as i32;
            }
        } else {
            let int_regs = [Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx, Reg::R8, Reg::R9];
            let fp_regs = [
                Xmm::Xmm0,
                Xmm::Xmm1,
                Xmm::Xmm2,
                Xmm::Xmm3,
                Xmm::Xmm4,
                Xmm::Xmm5,
                Xmm::Xmm6,
                Xmm::Xmm7,
            ];
            let mut int_i = 0usize;
            let mut fp_i = 0usize;
            let mut off = 16i32;
            for pty in &func.param_types {
                if *pty == Ty::Float {
                    if fp_i < fp_regs.len() {
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, off);
                        self.asm.movq_xmm_r(fp_regs[fp_i], Reg::Rax);
                        fp_i += 1;
                    }
                } else if int_i < int_regs.len() {
                    self.asm.mov_rm64(int_regs[int_i], Reg::Rbp, off);
                    int_i += 1;
                }
                off += arg_slot_size(self.analysis, pty) as i32;
            }
        }

        // `call rel32(0)` — patched by static linker or emitted as relocation.
        self.asm.code.push(0xE8);
        let patch_off = self.asm.code.len();
        self.asm.code.extend_from_slice(&0i32.to_le_bytes());
        self.extern_calls.push((func.name.clone(), patch_off));

        if func.ret == Ty::Float {
            self.asm.movq_r_xmm(Reg::Rax, Xmm::Xmm0);
        }
        self.asm.mov_rr(Reg::Rsp, Reg::Rbp);
        self.asm.pop(Reg::Rbp);
        self.asm.ret();
    }

    fn emit_export_c_wrapper(&mut self, fn_id: FnId) {
        let func = &self.analysis.functions[fn_id.0 as usize];
        let stub_off = self.asm.code.len();
        self.exports.push((func.name.clone(), stub_off));

        self.asm.push(Reg::Rbp);
        self.asm.mov_rr(Reg::Rbp, Reg::Rsp);
        let stack_bytes = align_up(func.param_types.len() * 8, 16).max(16);
        self.asm.add_ri32(Reg::Rsp, -(stack_bytes as i32));

        let mut off = 0i32;
        if self.target == NativeTarget::WindowsX64 {
            let int_regs = [Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9];
            let fp_regs = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3];
            for (i, pty) in func.param_types.iter().enumerate() {
                if i < 4 {
                    if *pty == Ty::Float {
                        self.asm.movq_r_xmm(Reg::Rax, fp_regs[i]);
                        self.asm.mov_mr64(Reg::Rsp, off, Reg::Rax);
                    } else {
                        self.asm.mov_mr64(Reg::Rsp, off, int_regs[i]);
                    }
                }
                off += arg_slot_size(self.analysis, pty) as i32;
            }
        } else {
            let int_regs = [Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx, Reg::R8, Reg::R9];
            let fp_regs = [
                Xmm::Xmm0,
                Xmm::Xmm1,
                Xmm::Xmm2,
                Xmm::Xmm3,
                Xmm::Xmm4,
                Xmm::Xmm5,
                Xmm::Xmm6,
                Xmm::Xmm7,
            ];
            let mut int_i = 0usize;
            let mut fp_i = 0usize;
            for pty in &func.param_types {
                if *pty == Ty::Float {
                    if fp_i < fp_regs.len() {
                        self.asm.movq_r_xmm(Reg::Rax, fp_regs[fp_i]);
                        self.asm.mov_mr64(Reg::Rsp, off, Reg::Rax);
                        fp_i += 1;
                    }
                } else if int_i < int_regs.len() {
                    self.asm.mov_mr64(Reg::Rsp, off, int_regs[int_i]);
                    int_i += 1;
                }
                off += arg_slot_size(self.analysis, pty) as i32;
            }
        }

        let target_lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.call_label(target_lbl);
        if func.ret == Ty::Float {
            self.asm.movq_xmm_r(Xmm::Xmm0, Reg::Rax);
        }
        self.asm.mov_rr(Reg::Rsp, Reg::Rbp);
        self.asm.pop(Reg::Rbp);
        self.asm.ret();
    }

    // -----------------------------------------------------------------------
    // AST pre-collection
    // -----------------------------------------------------------------------

    fn collect_ast_nodes(&mut self) {
        for item in &self.program.items {
            match item {
                Item::Fn(decl) if decl.type_params.is_empty() => match &decl.body {
                    FnBody::Block(b) => self.collect_block(b),
                    FnBody::Expr(e) => self.collect_expr(e),
                },
                Item::Fn(_) => {}
                Item::Global(decl) => self.collect_expr(&decl.init),
                Item::Class(cdecl) => {
                    for f in &cdecl.fields {
                        if let Some(init) = &f.init {
                            self.collect_expr(init);
                        }
                    }
                    if let Some(ctor) = &cdecl.ctor {
                        for a in &ctor.super_args {
                            self.collect_expr(a);
                        }
                        self.collect_block(&ctor.body);
                    }
                    if let Some(dtor) = &cdecl.dtor {
                        self.collect_block(&dtor.body);
                    }
                    for m in &cdecl.methods {
                        match &m.decl.body {
                            FnBody::Block(b) => self.collect_block(b),
                            FnBody::Expr(e) => self.collect_expr(e),
                        }
                    }
                }
                Item::Import(_)
                | Item::Link(_)
                | Item::Struct(_)
                | Item::Enum(_)
                | Item::Interface(_)
                | Item::ExternFn(_) => {}
            }
        }
        for (_, decl) in &self.analysis.monomorphized_bodies {
            match &decl.body {
                FnBody::Block(b) => self.collect_block(b),
                FnBody::Expr(e) => self.collect_expr(e),
            }
        }
    }

    fn collect_block(&mut self, block: &'a Block) {
        for stmt in &block.stmts {
            self.collect_stmt(stmt);
        }
        if let Some(tail) = &block.tail {
            self.collect_expr(tail);
        }
    }

    fn collect_stmt(&mut self, stmt: &'a Stmt) {
        match &stmt.kind {
            StmtKind::Block(b) | StmtKind::Loop { body: b } => self.collect_block(b),
            StmtKind::While { cond, body } => {
                self.collect_expr(cond);
                self.collect_block(body);
            }
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(s) = init {
                    self.collect_stmt(s);
                }
                if let Some(c) = cond {
                    self.collect_expr(c);
                }
                self.collect_block(body);
                if let Some(s) = step {
                    self.collect_stmt(s);
                }
            }
            StmtKind::ForRange { iterable, body, .. } => {
                self.collect_expr(iterable);
                self.collect_block(body);
            }
            StmtKind::Let { init, .. } => self.collect_expr(init),
            StmtKind::Assign { target, value, .. } => {
                self.collect_expr(target);
                self.collect_expr(value);
            }
            StmtKind::MultiAssign { value, .. } => self.collect_expr(value),
            StmtKind::Defer(e) => {
                self.defer_nodes.push((stmt.id, e));
                self.collect_expr(e);
            }
            StmtKind::Delete(e) => self.collect_expr(e),
            StmtKind::Return(opt) => {
                if let Some(e) = opt {
                    self.collect_expr(e);
                }
            }
            StmtKind::Expr(e) => self.collect_expr(e),
            StmtKind::Label(_) | StmtKind::Goto(_) | StmtKind::Break | StmtKind::Continue => {}
        }
    }

    fn collect_expr(&mut self, expr: &'a Expr) {
        match &expr.kind {
            ExprKind::Literal(_)
            | ExprKind::Ident(_)
            | ExprKind::Sizeof(_)
            | ExprKind::This
            | ExprKind::Super => {}
            ExprKind::Unary { expr: i, .. }
            | ExprKind::Cast { expr: i, .. }
            | ExprKind::Is { expr: i, .. } => {
                self.collect_expr(i);
            }
            ExprKind::New { args, .. } => {
                for a in args {
                    self.collect_expr(a);
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.collect_expr(lhs);
                self.collect_expr(rhs);
            }
            ExprKind::Call { callee, args, .. } => {
                self.collect_expr(callee);
                for a in args {
                    self.collect_expr(a);
                }
            }
            ExprKind::Index { base, index } => {
                self.collect_expr(base);
                self.collect_expr(index);
            }
            ExprKind::Field { base, .. } => self.collect_expr(base),
            ExprKind::StructLit { fields, .. } => {
                for f in fields {
                    self.collect_expr(&f.value);
                }
            }
            ExprKind::EnumVariant { args, .. }
            | ExprKind::SliceLit(args)
            | ExprKind::Tuple(args) => {
                for a in args {
                    self.collect_expr(a);
                }
            }
            ExprKind::Lambda(lambda) => {
                self.lambda_nodes.push((expr.id, lambda));
                match &lambda.body {
                    LambdaBody::Block(b) => self.collect_block(b),
                    LambdaBody::Expr(e) => self.collect_expr(e),
                }
            }
            ExprKind::Block(b) => self.collect_block(b),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.collect_expr(cond);
                self.collect_block(then_block);
                if let Some(branch) = else_branch {
                    match branch {
                        ElseBranch::Block(b) => self.collect_block(b),
                        ElseBranch::If(e) => self.collect_expr(e),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.collect_expr(scrutinee);
                for arm in arms {
                    self.collect_expr(&arm.body);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Stack slot & memory helpers
    // -----------------------------------------------------------------------

    fn alloc_frame_slot(&mut self, size: usize, align: usize) -> i32 {
        let sz = size.max(8);
        let al = align.max(8);
        self.frame_bytes = align_up(self.frame_bytes + sz, al);
        -(self.frame_bytes as i32)
    }

    /// Call runtime `alloc(bytes)` and return pointer in `rax`.
    fn emit_alloc_bytes(&mut self, bytes: usize) {
        self.asm.sub_ri32_patchable(Reg::Rsp, 16);
        self.asm.mov_ri64(Reg::Rax, bytes.max(1) as i64);
        self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
        self.asm.call_label(self.rt.alloc);
        self.asm.add_ri32(Reg::Rsp, 16);
    }

    fn alloc_sym_slot(&mut self, sym: SymbolId) -> i32 {
        let info = &self.analysis.symbols[sym.0 as usize];
        let ty = info.ty.clone();
        let is_boxed = info.is_boxed;
        let l = type_layout(self.analysis, &ty);
        if is_boxed {
            let off = self.alloc_frame_slot(8, 8);
            self.sym_rbp_offs[sym.0 as usize] = Some(off);
            self.emit_alloc_bytes(8 + l.size.max(1));
            self.asm.mov_mr64(Reg::Rbp, off, Reg::Rax);
            self.asm.mov_ri64(Reg::Rcx, 1);
            self.asm.mov_mr64(Reg::Rax, 0, Reg::Rcx); // cell.rc = 1
            off
        } else {
            let off = self.alloc_frame_slot(l.size, l.align);
            self.sym_rbp_offs[sym.0 as usize] = Some(off);
            off
        }
    }

    fn emit_store_to_sym(&mut self, sym: SymbolId, expr: &'a Expr) -> Result<()> {
        let info = self.analysis.symbols[sym.0 as usize].clone();
        let off = self.sym_rbp_offs[sym.0 as usize]
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "unallocated symbol slot", None))?;
        if info.is_boxed {
            if is_aggregate(self.analysis, &info.ty) {
                let l = type_layout(self.analysis, &info.ty);
                let tmp = self.alloc_frame_slot(l.size, l.align);
                self.emit_expr_into_typed(expr, &info.ty, tmp)?;
                self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, off);
                self.asm.add_ri32(Reg::Rdi, 8);
                self.asm.lea(Reg::Rsi, Reg::Rbp, tmp);
                self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
            } else {
                self.emit_expr_scalar(expr)?;
                self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, off);
                self.emit_store_scalar(Reg::Rcx, 8, Reg::Rax, &info.ty);
            }
        } else if is_aggregate(self.analysis, &info.ty) {
            self.emit_expr_into_typed(expr, &info.ty, off)?;
        } else {
            self.emit_expr_scalar(expr)?;
            self.emit_store_scalar(Reg::Rbp, off, Reg::Rax, &info.ty);
        }
        Ok(())
    }

    fn emit_init_sym_from_rbp_slot(&mut self, sym: SymbolId, src_off: i32, ty: &Ty) {
        let dst_off = self.alloc_sym_slot(sym);
        let is_boxed = self.analysis.symbols[sym.0 as usize].is_boxed;
        let l = type_layout(self.analysis, ty);
        if is_boxed {
            if is_aggregate(self.analysis, ty) {
                self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, dst_off);
                self.asm.add_ri32(Reg::Rdi, 8);
                self.asm.lea(Reg::Rsi, Reg::Rbp, src_off);
                self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
            } else {
                self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, dst_off);
                self.emit_load_scalar(Reg::Rax, Reg::Rbp, src_off, ty);
                self.emit_store_scalar(Reg::Rcx, 8, Reg::Rax, ty);
            }
        } else if is_aggregate(self.analysis, ty) {
            self.asm.lea(Reg::Rdi, Reg::Rbp, dst_off);
            self.asm.lea(Reg::Rsi, Reg::Rbp, src_off);
            self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
        } else {
            self.emit_load_scalar(Reg::Rax, Reg::Rbp, src_off, ty);
            self.emit_store_scalar(Reg::Rbp, dst_off, Reg::Rax, ty);
        }
    }

    /// Copy `size` bytes from `[src_reg]` to `[dst_reg]` (clobbers `rdi, rsi, rcx`).
    fn emit_memcpy_regs(&mut self, dst_reg: Reg, src_reg: Reg, size: usize) {
        if size == 0 {
            return;
        }
        if dst_reg != Reg::Rdi {
            if src_reg == Reg::Rdi {
                self.asm.mov_rr(Reg::R11, src_reg);
                self.asm.mov_rr(Reg::Rdi, dst_reg);
                self.asm.mov_rr(Reg::Rsi, Reg::R11);
            } else {
                self.asm.mov_rr(Reg::Rdi, dst_reg);
                if src_reg != Reg::Rsi {
                    self.asm.mov_rr(Reg::Rsi, src_reg);
                }
            }
        } else if src_reg != Reg::Rsi {
            self.asm.mov_rr(Reg::Rsi, src_reg);
        }
        self.asm.mov_ri64(Reg::Rcx, size as i64);
        self.asm.rep_movsb();
    }

    /// Store scalar value in `val_reg` to `[addr_reg]` according to `ty` width.
    fn emit_store_scalar(&mut self, addr_reg: Reg, disp: i32, val_reg: Reg, ty: &Ty) {
        let sz = type_layout(self.analysis, ty).size;
        match sz {
            0 => {}
            1 => self.asm.mov_mr8(addr_reg, disp, val_reg),
            4 => self.asm.mov_mr32(addr_reg, disp, val_reg),
            _ => self.asm.mov_mr64(addr_reg, disp, val_reg),
        }
    }

    /// Load scalar value from `[addr_reg + disp]` into `dst_reg` according to `ty` width.
    fn emit_load_scalar(&mut self, dst_reg: Reg, addr_reg: Reg, disp: i32, ty: &Ty) {
        let sz = type_layout(self.analysis, ty).size;
        match sz {
            0 => {}
            1 => self.asm.movzx_rm8(dst_reg, addr_reg, disp),
            4 => self.asm.movsxd_rm32(dst_reg, addr_reg, disp),
            _ => self.asm.mov_rm64(dst_reg, addr_reg, disp),
        }
    }

    // -----------------------------------------------------------------------
    // Function emission
    // -----------------------------------------------------------------------

    fn emit_init_globals(&mut self, label: Label) -> Result<()> {
        self.asm.bind_label(label);
        self.asm.push(Reg::Rbp);
        self.asm.mov_rr(Reg::Rbp, Reg::Rsp);
        let sub_patch = self.asm.sub_ri32_patchable(Reg::Rsp, 0);

        self.frame_bytes = 0;
        self.cur_ret_ty = Ty::Void;
        self.cur_fn_id = None;
        self.cur_env_rbp_off = None;
        self.loops.clear();
        self.defer_slots.clear();

        let globals = self.analysis.globals.clone();
        for global in &globals {
            let init_expr = if let Some(fidx) = global.class_static_field {
                let Item::Class(cdecl) = &self.program.items[global.item_index] else {
                    continue;
                };
                match &cdecl.fields[fidx].init {
                    Some(e) => e,
                    None => continue, // zero-initialized in .data
                }
            } else {
                let Item::Global(decl) = &self.program.items[global.item_index] else {
                    continue;
                };
                &decl.init
            };
            let g_off = self.global_offsets[global.id.0 as usize];
            if is_aggregate(self.analysis, &global.ty) {
                let tmp = self.alloc_frame_slot(
                    type_layout(self.analysis, &global.ty).size,
                    type_layout(self.analysis, &global.ty).align,
                );
                self.emit_expr_into_typed(init_expr, &global.ty, tmp)?;
                self.asm.lea_rip_reloc(Reg::Rdi, RelocTarget::Data(g_off));
                self.asm.lea(Reg::Rsi, Reg::Rbp, tmp);
                self.emit_memcpy_regs(
                    Reg::Rdi,
                    Reg::Rsi,
                    type_layout(self.analysis, &global.ty).size,
                );
            } else {
                self.emit_expr_scalar(init_expr)?;
                self.asm.lea_rip_reloc(Reg::Rcx, RelocTarget::Data(g_off));
                self.emit_store_scalar(Reg::Rcx, 0, Reg::Rax, &global.ty);
            }
        }

        // Populate interface TypeInfo records PIC-safely.
        for (i, iface) in self.analysis.interfaces.iter().enumerate() {
            let ti_off = self.iface_typeinfo_offsets[i];
            let ro_name = self.asm.add_rodata_str(iface.name.as_bytes());
            let hash = fnv1a_64(iface.name.as_bytes()) as i64;
            self.asm.lea_rip_reloc(Reg::Rcx, RelocTarget::Data(ti_off));
            self.asm.mov_ri64(Reg::Rax, hash);
            self.asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            self.asm
                .lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(ro_name));
            self.asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, iface.name.len() as i64);
            self.asm.mov_mr64(Reg::Rcx, 16, Reg::Rax);
        }

        // Populate polymorphic class TypeInfo, VTables, and ITables PIC-safely.
        for cinfo in &self.analysis.classes {
            let Some(ti_off) = self.class_typeinfo_offsets[cinfo.id.0 as usize] else {
                continue;
            };
            let vt_off = self.class_vtable_offsets[cinfo.id.0 as usize].unwrap();
            let ro_name = self.asm.add_rodata_str(cinfo.name.as_bytes());
            let hash = fnv1a_64(cinfo.name.as_bytes()) as i64;

            // TypeInfo
            self.asm.lea_rip_reloc(Reg::Rcx, RelocTarget::Data(ti_off));
            self.asm.mov_ri64(Reg::Rax, hash);
            self.asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            self.asm
                .lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(ro_name));
            self.asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, cinfo.name.len() as i64);
            self.asm.mov_mr64(Reg::Rcx, 16, Reg::Rax);
            if let Some(bcid) = cinfo.base {
                if let Some(b_ti_off) = self.class_typeinfo_offsets[bcid.0 as usize] {
                    self.asm
                        .lea_rip_reloc(Reg::Rax, RelocTarget::Data(b_ti_off));
                    self.asm.mov_mr64(Reg::Rcx, 24, Reg::Rax);
                }
            }
            self.asm.mov_ri64(Reg::Rax, cinfo.interfaces.len() as i64);
            self.asm.mov_mr64(Reg::Rcx, 32, Reg::Rax);
            if let Some(arr_off) = self.class_ifaces_arr_offsets[cinfo.id.0 as usize] {
                self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(arr_off));
                self.asm.mov_mr64(Reg::Rcx, 40, Reg::Rax);

                for (idx, &iid) in cinfo.interfaces.iter().enumerate() {
                    let it_off = self.find_itable_off(cinfo.id, iid).unwrap();
                    let iface_ti = self.iface_typeinfo_offsets[iid.0 as usize];
                    // Entry in ifaces array: { *TypeInfo iface_ti, *void itable }
                    self.asm
                        .lea_rip_reloc(Reg::Rdx, RelocTarget::Data(arr_off + idx * 16));
                    self.asm
                        .lea_rip_reloc(Reg::Rax, RelocTarget::Data(iface_ti));
                    self.asm.mov_mr64(Reg::Rdx, 0, Reg::Rax);
                    self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(it_off));
                    self.asm.mov_mr64(Reg::Rdx, 8, Reg::Rax);

                    // Populate ITable method pointers
                    let iface = &self.analysis.interfaces[iid.0 as usize];
                    self.asm.lea_rip_reloc(Reg::Rdx, RelocTarget::Data(it_off));
                    for (mi, im) in iface.methods.iter().enumerate() {
                        if let Some(cm) = cinfo
                            .methods
                            .iter()
                            .find(|m| !m.is_static && m.name == im.name)
                        {
                            let lbl = self.fn_labels[cm.fn_id.0 as usize];
                            self.asm.lea_rip_label(Reg::Rax, lbl);
                            self.asm.mov_mr64(Reg::Rdx, (mi * 8) as i32, Reg::Rax);
                        }
                    }
                }
            }

            // VTable: slot 0 = *TypeInfo, slot 1 = dtor_fn, slot 2+ = vtable_methods
            self.asm.lea_rip_reloc(Reg::Rcx, RelocTarget::Data(vt_off));
            self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(ti_off));
            self.asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            if let Some(dfid) = cinfo.dtor_fn {
                let dlbl = self.fn_labels[dfid.0 as usize];
                self.asm.lea_rip_label(Reg::Rax, dlbl);
                self.asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);
            }
            for (vi, &vfid) in cinfo.vtable_methods.iter().enumerate() {
                let vlbl = self.fn_labels[vfid.0 as usize];
                self.asm.lea_rip_label(Reg::Rax, vlbl);
                self.asm.mov_mr64(Reg::Rcx, (16 + vi * 8) as i32, Reg::Rax);
            }
        }

        let aligned = align_up(self.frame_bytes, 16) as i32;
        self.asm.patch_i32(sub_patch, aligned);
        self.asm.mov_rr(Reg::Rsp, Reg::Rbp);
        self.asm.pop(Reg::Rbp);
        self.asm.ret();
        Ok(())
    }

    fn begin_function(&mut self, fn_id: FnId) -> usize {
        let lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.bind_label(lbl);
        self.asm.push(Reg::Rbp);
        self.asm.mov_rr(Reg::Rbp, Reg::Rsp);
        let sub_patch = self.asm.sub_ri32_patchable(Reg::Rsp, 0);

        self.frame_bytes = 0;
        self.loops.clear();
        self.fn_goto_labels.clear();
        self.defer_slots.clear();
        self.sym_rbp_offs.fill(None);

        let info = self.analysis.functions[fn_id.0 as usize].clone();
        self.cur_ret_ty = info.ret.clone();
        self.cur_fn_id = Some(fn_id);

        // Map parameters to positive `[rbp + 16 + ...]` offsets.
        let mut param_off: i32 = if is_aggregate(self.analysis, &info.ret) {
            24 // [rbp + 16] holds hidden sret pointer
        } else {
            16
        };
        for (&sym, pty) in info.params.iter().zip(info.param_types.iter()) {
            if self.analysis.symbols[sym.0 as usize].is_boxed {
                self.emit_init_sym_from_rbp_slot(sym, param_off, pty);
            } else {
                self.sym_rbp_offs[sym.0 as usize] = Some(param_off);
            }
            param_off += arg_slot_size(self.analysis, pty) as i32;
        }
        self.cur_env_rbp_off = if !info.captures.is_empty() {
            Some(param_off)
        } else {
            None
        };

        sub_patch
    }

    fn end_function(&mut self, sub_patch: usize) {
        let aligned = align_up(self.frame_bytes, 16) as i32;
        self.asm.patch_i32(sub_patch, aligned);
        self.asm.mov_rr(Reg::Rsp, Reg::Rbp);
        self.asm.pop(Reg::Rbp);
        self.asm.ret();
    }

    fn find_itable_off(&self, cid: ClassId, iid: InterfaceId) -> Option<usize> {
        self.class_itable_offsets
            .iter()
            .find(|&&(c, i, _)| c == cid && i == iid)
            .map(|&(_, _, off)| off)
    }

    fn emit_class_ctor(
        &mut self,
        fn_id: FnId,
        class_id: ClassId,
        cdecl: &'a ClassDecl,
    ) -> Result<()> {
        let Some(ctor) = &cdecl.ctor else {
            return Ok(());
        };
        let code_start = self.asm.code.len() as u32;
        let sub_patch = self.begin_function(fn_id);
        let cinfo = self.analysis.classes[class_id.0 as usize].clone();

        // 1. Invoke base constructor (`: super(args)` or implicit 0-arg base ctor).
        if let Some(bcid) = cinfo.base {
            let binfo = self.analysis.classes[bcid.0 as usize].clone();
            if let Some(bctor) = binfo.ctor_fn {
                if ctor.has_super || binfo.ctor_params.is_empty() {
                    let mut staged: Vec<(i32, Ty)> = Vec::new();
                    let this_slot = self.alloc_frame_slot(8, 8);
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // this
                    self.asm.mov_mr64(Reg::Rbp, this_slot, Reg::Rax);
                    staged.push((this_slot, Ty::Ptr(Box::new(Ty::Class(bcid)))));
                    for (arg, exp) in ctor.super_args.iter().zip(binfo.ctor_params.iter()) {
                        staged.push(self.stage_one_arg(arg, Some(exp))?);
                    }
                    self.emit_direct_staged_call(bctor, &staged, None);
                }
            }
        }

        // 2. Install derived class `__vptr` (C++ rule: after base ctor, before derived body).
        if let Some(vt_off) = self.class_vtable_offsets[class_id.0 as usize] {
            self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16); // this
            self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(vt_off));
            self.asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
        }

        // 3. Apply non-static field default initializers.
        let cl = class_layout(self.analysis, class_id);
        for f in &cdecl.fields {
            if f.is_static {
                continue;
            }
            if let Some(init) = &f.init {
                if let Some((fi, finfo)) = cinfo
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, fi)| fi.name == f.name.name && fi.declaring_class == class_id)
                {
                    let f_off = cl.field_offsets[fi] as i32;
                    if is_aggregate(self.analysis, &finfo.ty) {
                        let fl = type_layout(self.analysis, &finfo.ty);
                        let tmp = self.alloc_frame_slot(fl.size, fl.align);
                        self.emit_expr_into_typed(init, &finfo.ty, tmp)?;
                        self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, 16);
                        if f_off != 0 {
                            self.asm.add_ri32(Reg::Rdi, f_off);
                        }
                        self.asm.lea(Reg::Rsi, Reg::Rbp, tmp);
                        self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, fl.size);
                    } else {
                        self.emit_expr_scalar(init)?;
                        self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
                        self.emit_store_scalar(Reg::Rcx, f_off, Reg::Rax, &finfo.ty);
                    }
                }
            }
        }

        // 4. Emit constructor body.
        self.emit_fn_block(fn_id, &ctor.body)?;
        self.end_function(sub_patch);
        let code_end = self.asm.code.len() as u32;
        self.record_debug_func(fn_id, code_start, code_end, ctor.span);
        Ok(())
    }

    fn emit_class_dtor(
        &mut self,
        fn_id: FnId,
        class_id: ClassId,
        cdecl: &'a ClassDecl,
    ) -> Result<()> {
        let Some(dtor) = &cdecl.dtor else {
            return Ok(());
        };
        let code_start = self.asm.code.len() as u32;
        let sub_patch = self.begin_function(fn_id);
        self.emit_fn_block(fn_id, &dtor.body)?;

        // Chain to base class destructor (if any).
        let cinfo = self.analysis.classes[class_id.0 as usize].clone();
        if let Some(bcid) = cinfo.base {
            if let Some(b_vt_off) = self.class_vtable_offsets[bcid.0 as usize] {
                self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
                self.asm
                    .lea_rip_reloc(Reg::Rax, RelocTarget::Data(b_vt_off));
                self.asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            }
            if let Some(bdtor) = self.analysis.classes[bcid.0 as usize].dtor_fn {
                self.asm.sub_ri32_patchable(Reg::Rsp, 16);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                let lbl = self.fn_labels[bdtor.0 as usize];
                self.asm.call_label(lbl);
                self.asm.add_ri32(Reg::Rsp, 16);
            }
        }

        self.end_function(sub_patch);
        let code_end = self.asm.code.len() as u32;
        self.record_debug_func(fn_id, code_start, code_end, dtor.span);
        Ok(())
    }

    fn emit_direct_staged_call(
        &mut self,
        fn_id: FnId,
        staged: &[(i32, Ty)],
        sret_rbp_off: Option<i32>,
    ) {
        let mut arg_bytes = if sret_rbp_off.is_some() { 8 } else { 0 };
        let mut arg_stack_offs = Vec::with_capacity(staged.len());
        for (_, ty) in staged {
            arg_stack_offs.push(arg_bytes);
            arg_bytes += arg_slot_size(self.analysis, ty);
        }
        let alloc_bytes = align_up(arg_bytes, 16);
        if alloc_bytes > 0 {
            self.asm.sub_ri32_patchable(Reg::Rsp, alloc_bytes as i32);
        }
        if let Some(sret_off) = sret_rbp_off {
            self.asm.lea(Reg::Rax, Reg::Rbp, sret_off);
            self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
        }
        for ((src_off, ty), dst_rsp) in staged.iter().zip(arg_stack_offs.iter()) {
            let l = type_layout(self.analysis, ty);
            if is_aggregate(self.analysis, ty) {
                self.asm.lea(Reg::Rdi, Reg::Rsp, *dst_rsp as i32);
                self.asm.lea(Reg::Rsi, Reg::Rbp, *src_off);
                self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
            } else {
                self.emit_load_scalar(Reg::Rax, Reg::Rbp, *src_off, ty);
                self.asm.mov_mr64(Reg::Rsp, *dst_rsp as i32, Reg::Rax);
            }
        }
        let lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.call_label(lbl);
        if alloc_bytes > 0 {
            self.asm.add_ri32(Reg::Rsp, alloc_bytes as i32);
        }
    }

    fn emit_user_fn(&mut self, fn_id: FnId, decl: &'a FnDecl) -> Result<()> {
        let code_start = self.asm.code.len() as u32;
        let sub_patch = self.begin_function(fn_id);
        self.record_debug_line(decl.name.span);
        match &decl.body {
            FnBody::Expr(expr) => {
                self.record_debug_line(expr.span);
                let ret_ty = self.cur_ret_ty.clone();
                self.emit_return_value(expr, &ret_ty, None)?;
            }
            FnBody::Block(block) => {
                self.emit_fn_block(fn_id, block)?;
            }
        }
        self.end_function(sub_patch);
        let code_end = self.asm.code.len() as u32;
        self.record_debug_func(fn_id, code_start, code_end, decl.name.span);
        Ok(())
    }

    fn emit_lambda_fn(&mut self, fn_id: FnId, lambda: &'a LambdaExpr) -> Result<()> {
        let sub_patch = self.begin_function(fn_id);
        match &lambda.body {
            LambdaBody::Expr(expr) => {
                let ret_ty = self.cur_ret_ty.clone();
                self.emit_return_value(expr, &ret_ty, None)?;
            }
            LambdaBody::Block(block) => {
                self.emit_fn_block(fn_id, block)?;
            }
        }
        self.end_function(sub_patch);
        Ok(())
    }

    fn prealloc_labels_block(&mut self, block: &'a Block) {
        for stmt in &block.stmts {
            self.prealloc_labels_stmt(stmt);
        }
        if let Some(tail) = &block.tail {
            self.prealloc_labels_expr(tail);
        }
    }

    fn prealloc_labels_stmt(&mut self, stmt: &'a Stmt) {
        match &stmt.kind {
            StmtKind::Label(_) => {
                if let Some(lid) = self.analysis.label_id(stmt.id) {
                    let idx = lid as usize;
                    while self.fn_goto_labels.len() <= idx {
                        let lbl = self.asm.new_label();
                        self.fn_goto_labels.push(lbl);
                    }
                }
            }
            StmtKind::Block(b) | StmtKind::Loop { body: b } => self.prealloc_labels_block(b),
            StmtKind::While { cond, body } => {
                self.prealloc_labels_expr(cond);
                self.prealloc_labels_block(body);
            }
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(s) = init {
                    self.prealloc_labels_stmt(s);
                }
                if let Some(c) = cond {
                    self.prealloc_labels_expr(c);
                }
                self.prealloc_labels_block(body);
                if let Some(s) = step {
                    self.prealloc_labels_stmt(s);
                }
            }
            StmtKind::ForRange { iterable, body, .. } => {
                self.prealloc_labels_expr(iterable);
                self.prealloc_labels_block(body);
            }
            StmtKind::Let { init, .. } => self.prealloc_labels_expr(init),
            StmtKind::Assign { target, value, .. } => {
                self.prealloc_labels_expr(target);
                self.prealloc_labels_expr(value);
            }
            StmtKind::MultiAssign { value, .. }
            | StmtKind::Defer(value)
            | StmtKind::Delete(value)
            | StmtKind::Expr(value) => {
                self.prealloc_labels_expr(value);
            }
            StmtKind::Return(Some(e)) => self.prealloc_labels_expr(e),
            StmtKind::Return(None) | StmtKind::Goto(_) | StmtKind::Break | StmtKind::Continue => {}
        }
    }

    fn prealloc_labels_expr(&mut self, expr: &'a Expr) {
        match &expr.kind {
            ExprKind::Block(b) => self.prealloc_labels_block(b),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.prealloc_labels_expr(cond);
                self.prealloc_labels_block(then_block);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => self.prealloc_labels_block(b),
                        ElseBranch::If(e) => self.prealloc_labels_expr(e),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.prealloc_labels_expr(scrutinee);
                for arm in arms {
                    self.prealloc_labels_expr(&arm.body);
                }
            }
            ExprKind::Lambda(_) => {} // Lambdas have their own label namespace
            ExprKind::Unary { expr: e, .. }
            | ExprKind::Cast { expr: e, .. }
            | ExprKind::Is { expr: e, .. } => {
                self.prealloc_labels_expr(e);
            }
            ExprKind::New { args, .. } => {
                for a in args {
                    self.prealloc_labels_expr(a);
                }
            }
            ExprKind::Binary { lhs, rhs, .. }
            | ExprKind::Index {
                base: lhs,
                index: rhs,
            } => {
                self.prealloc_labels_expr(lhs);
                self.prealloc_labels_expr(rhs);
            }
            ExprKind::Call { callee, args, .. } => {
                self.prealloc_labels_expr(callee);
                for a in args {
                    self.prealloc_labels_expr(a);
                }
            }
            ExprKind::Field { base, .. } => self.prealloc_labels_expr(base),
            ExprKind::StructLit { fields, .. } => {
                for f in fields {
                    self.prealloc_labels_expr(&f.value);
                }
            }
            ExprKind::EnumVariant { args, .. }
            | ExprKind::SliceLit(args)
            | ExprKind::Tuple(args) => {
                for a in args {
                    self.prealloc_labels_expr(a);
                }
            }
            ExprKind::Literal(_)
            | ExprKind::Ident(_)
            | ExprKind::Sizeof(_)
            | ExprKind::This
            | ExprKind::Super => {}
        }
    }

    fn emit_fn_block(&mut self, fn_id: FnId, block: &'a Block) -> Result<()> {
        self.prealloc_labels_block(block);
        for stmt in &block.stmts {
            self.emit_stmt(stmt)?;
        }
        if let Some(tail) = &block.tail {
            let tail_ty = self
                .analysis
                .expr_type(tail.id)
                .cloned()
                .unwrap_or(Ty::Void);
            let ret_ty = self.cur_ret_ty.clone();
            if ret_ty != Ty::Void && tail_ty != Ty::Never && tail_ty != Ty::Void {
                self.emit_return_value(tail, &ret_ty, Some(DeferExitKind::FnExit(fn_id)))?;
                return Ok(());
            } else {
                self.emit_expr_discard(tail)?;
            }
        }
        self.emit_defer_plan(DeferExitKind::FnExit(fn_id))?;
        Ok(())
    }

    /// Evaluate `expr` as the return value, run optional defers, and leave the
    /// return value in `rax` (or `*sret`) ready for epilogue.
    fn emit_return_value(
        &mut self,
        expr: &'a Expr,
        ret_ty: &Ty,
        defer_exit: Option<DeferExitKind>,
    ) -> Result<()> {
        if *ret_ty == Ty::Void {
            self.emit_expr_discard(expr)?;
            if let Some(exit) = defer_exit {
                self.emit_defer_plan(exit)?;
            }
        } else if is_aggregate(self.analysis, ret_ty) {
            let l = type_layout(self.analysis, ret_ty);
            let tmp = self.alloc_frame_slot(l.size, l.align);
            self.emit_expr_into_typed(expr, ret_ty, tmp)?;
            if let Some(exit) = defer_exit {
                self.emit_defer_plan(exit)?;
            }
            self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, 16); // sret_ptr
            self.asm.lea(Reg::Rsi, Reg::Rbp, tmp);
            self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
        } else {
            self.emit_expr_scalar(expr)?;
            if let Some(exit) = defer_exit {
                let saved = self.alloc_frame_slot(8, 8);
                self.asm.mov_mr64(Reg::Rbp, saved, Reg::Rax);
                self.emit_defer_plan(exit)?;
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, saved);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------

    fn emit_stmt(&mut self, stmt: &'a Stmt) -> Result<()> {
        self.record_debug_line(stmt.span);
        match &stmt.kind {
            StmtKind::Block(block) => {
                for inner in &block.stmts {
                    self.emit_stmt(inner)?;
                }
                if let Some(tail) = &block.tail {
                    self.emit_expr_discard(tail)?;
                }
                self.emit_defer_plan(DeferExitKind::BlockExit(stmt.id))?;
            }
            StmtKind::Loop { body } => {
                let start_lbl = self.asm.new_label();
                let end_lbl = self.asm.new_label();
                self.loops.push(LoopLabels {
                    break_lbl: end_lbl,
                    continue_lbl: start_lbl,
                });

                self.asm.bind_label(start_lbl);
                for inner in &body.stmts {
                    self.emit_stmt(inner)?;
                }
                if let Some(tail) = &body.tail {
                    self.emit_expr_discard(tail)?;
                }
                self.asm.jmp(start_lbl);
                self.asm.bind_label(end_lbl);
                self.loops.pop();
            }
            StmtKind::While { cond, body } => {
                let cond_lbl = self.asm.new_label();
                let end_lbl = self.asm.new_label();
                self.loops.push(LoopLabels {
                    break_lbl: end_lbl,
                    continue_lbl: cond_lbl,
                });

                self.asm.bind_label(cond_lbl);
                self.emit_expr_scalar(cond)?;
                self.asm.test_rr(Reg::Rax, Reg::Rax);
                self.asm.jcc(Cond::E, end_lbl);

                for inner in &body.stmts {
                    self.emit_stmt(inner)?;
                }
                if let Some(tail) = &body.tail {
                    self.emit_expr_discard(tail)?;
                }
                self.asm.jmp(cond_lbl);
                self.asm.bind_label(end_lbl);
                self.loops.pop();
            }
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(init_stmt) = init {
                    self.emit_stmt(init_stmt)?;
                }
                let cond_lbl = self.asm.new_label();
                let step_lbl = self.asm.new_label();
                let end_lbl = self.asm.new_label();
                self.loops.push(LoopLabels {
                    break_lbl: end_lbl,
                    continue_lbl: step_lbl,
                });

                self.asm.bind_label(cond_lbl);
                if let Some(cond_expr) = cond {
                    self.emit_expr_scalar(cond_expr)?;
                    self.asm.test_rr(Reg::Rax, Reg::Rax);
                    self.asm.jcc(Cond::E, end_lbl);
                }

                for inner in &body.stmts {
                    self.emit_stmt(inner)?;
                }
                if let Some(tail) = &body.tail {
                    self.emit_expr_discard(tail)?;
                }

                self.asm.bind_label(step_lbl);
                if let Some(step_stmt) = step {
                    self.emit_stmt(step_stmt)?;
                }
                self.asm.jmp(cond_lbl);
                self.asm.bind_label(end_lbl);
                self.loops.pop();
            }
            StmtKind::ForRange { iterable, body, .. } => {
                let sym = self.analysis.resolution(stmt.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing for-range symbol", None)
                })?;
                let mode = self
                    .analysis
                    .for_range_mode(stmt.id)
                    .cloned()
                    .ok_or_else(|| {
                        self.err(codes::INTERNAL_INVARIANT, "missing for-range mode", None)
                    })?;

                // Evaluate iterable once into a stack slot (str=16B, []T=24B: ptr at +0, len at +8).
                let iter_off = self.alloc_frame_slot(24, 8);
                self.emit_expr_into(iterable, iter_off)?;

                // Hidden 8-byte loop index initialized to 0.
                let idx_off = self.alloc_frame_slot(8, 8);
                self.asm.mov_ri64(Reg::Rax, 0);
                self.asm.mov_mr64(Reg::Rbp, idx_off, Reg::Rax);

                // Allocate slot for the loop variable.
                let var_off = self.alloc_sym_slot(sym);
                let var_boxed = self.analysis.symbols[sym.0 as usize].is_boxed;

                let cond_lbl = self.asm.new_label();
                let step_lbl = self.asm.new_label();
                let end_lbl = self.asm.new_label();
                self.loops.push(LoopLabels {
                    break_lbl: end_lbl,
                    continue_lbl: step_lbl,
                });

                self.asm.bind_label(cond_lbl);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, idx_off);
                self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, iter_off + 8); // len
                self.asm.cmp_rr(Reg::Rax, Reg::Rcx);
                self.asm.jcc(Cond::Ge, end_lbl);

                // Compute element address in rcx = ptr + idx * elem_size.
                match &mode {
                    ForRangeMode::StrByte => {
                        self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, iter_off); // ptr
                        self.asm.add_rr(Reg::Rcx, Reg::Rax);
                        self.asm.movzx_rm8(Reg::Rax, Reg::Rcx, 0);
                        if var_boxed {
                            self.asm.mov_rm64(Reg::Rdx, Reg::Rbp, var_off);
                            self.emit_store_scalar(Reg::Rdx, 8, Reg::Rax, &Ty::U8);
                        } else {
                            self.emit_store_scalar(Reg::Rbp, var_off, Reg::Rax, &Ty::U8);
                        }
                    }
                    ForRangeMode::SlicePtr(elem_ty) => {
                        let el = type_layout(self.analysis, elem_ty);
                        self.asm.imul_ri32(Reg::Rax, Reg::Rax, el.size as i32);
                        self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, iter_off);
                        self.asm.add_rr(Reg::Rcx, Reg::Rax);
                        if var_boxed {
                            self.asm.mov_rm64(Reg::Rdx, Reg::Rbp, var_off);
                            self.asm.mov_mr64(Reg::Rdx, 8, Reg::Rcx);
                        } else {
                            self.asm.mov_mr64(Reg::Rbp, var_off, Reg::Rcx);
                        }
                    }
                    ForRangeMode::SliceValue(elem_ty) => {
                        let el = type_layout(self.analysis, elem_ty);
                        self.asm.imul_ri32(Reg::Rax, Reg::Rax, el.size as i32);
                        self.asm.mov_rm64(Reg::Rsi, Reg::Rbp, iter_off);
                        self.asm.add_rr(Reg::Rsi, Reg::Rax);
                        if is_aggregate(self.analysis, elem_ty) {
                            if var_boxed {
                                self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, var_off);
                                self.asm.add_ri32(Reg::Rdi, 8);
                            } else {
                                self.asm.lea(Reg::Rdi, Reg::Rbp, var_off);
                            }
                            self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, el.size);
                        } else {
                            self.emit_load_scalar(Reg::Rax, Reg::Rsi, 0, elem_ty);
                            if var_boxed {
                                self.asm.mov_rm64(Reg::Rdx, Reg::Rbp, var_off);
                                self.emit_store_scalar(Reg::Rdx, 8, Reg::Rax, elem_ty);
                            } else {
                                self.emit_store_scalar(Reg::Rbp, var_off, Reg::Rax, elem_ty);
                            }
                        }
                    }
                }

                for inner in &body.stmts {
                    self.emit_stmt(inner)?;
                }
                if let Some(tail) = &body.tail {
                    self.emit_expr_discard(tail)?;
                }

                self.asm.bind_label(step_lbl);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, idx_off);
                self.asm.add_ri32(Reg::Rax, 1);
                self.asm.mov_mr64(Reg::Rbp, idx_off, Reg::Rax);
                self.asm.jmp(cond_lbl);

                self.asm.bind_label(end_lbl);
                self.loops.pop();
            }
            StmtKind::Label(_) => {
                if let Some(lid) = self.analysis.label_id(stmt.id) {
                    let lbl = self.fn_goto_labels[lid as usize];
                    self.asm.bind_label(lbl);
                }
            }
            StmtKind::Goto(_) => {
                let target_id = self.analysis.goto_target(stmt.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "unresolved goto target", None)
                })?;
                self.emit_defer_plan(DeferExitKind::Goto(stmt.id))?;
                let lbl = self.fn_goto_labels[target_id as usize];
                self.asm.jmp(lbl);
            }
            StmtKind::Let { init, .. } => {
                let sym = self.analysis.resolution(stmt.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing let symbol", None)
                })?;
                self.alloc_sym_slot(sym);
                self.emit_store_to_sym(sym, init)?;
            }
            StmtKind::Assign { target, op, value } => {
                if let Some(AssignResolution::ImplicitDecl(sym)) =
                    self.analysis.assign_resolution(stmt.id)
                {
                    self.alloc_sym_slot(sym);
                    self.emit_store_to_sym(sym, value)?;
                    return Ok(());
                }

                let target_ty = self.analysis.expr_type(target.id).cloned().ok_or_else(|| {
                    self.err(
                        codes::INTERNAL_INVARIANT,
                        "missing assign target type",
                        None,
                    )
                })?;

                // Compute lvalue address and save to a temp slot.
                self.emit_lvalue_addr(target)?;
                let addr_slot = self.alloc_frame_slot(8, 8);
                self.asm.mov_mr64(Reg::Rbp, addr_slot, Reg::Rax);

                if *op == AssignOp::Assign {
                    if is_aggregate(self.analysis, &target_ty) {
                        let l = type_layout(self.analysis, &target_ty);
                        let tmp = self.alloc_frame_slot(l.size, l.align);
                        self.emit_expr_into_typed(value, &target_ty, tmp)?;
                        self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, addr_slot);
                        self.asm.lea(Reg::Rsi, Reg::Rbp, tmp);
                        self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
                    } else {
                        self.emit_expr_scalar(value)?;
                        self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, addr_slot);
                        self.emit_store_scalar(Reg::Rcx, 0, Reg::Rax, &target_ty);
                    }
                } else {
                    // Compound numeric assignment: +=, -=, *=, /=
                    self.emit_expr_scalar(value)?;
                    let rhs_slot = self.alloc_frame_slot(8, 8);
                    self.asm.mov_mr64(Reg::Rbp, rhs_slot, Reg::Rax);

                    self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, addr_slot);
                    self.emit_load_scalar(Reg::Rax, Reg::Rcx, 0, &target_ty);
                    self.asm.mov_rm64(Reg::Rdx, Reg::Rbp, rhs_slot);

                    let bin_op = match op {
                        AssignOp::Add => BinaryOp::Add,
                        AssignOp::Sub => BinaryOp::Sub,
                        AssignOp::Mul => BinaryOp::Mul,
                        AssignOp::Div => BinaryOp::Div,
                        AssignOp::Mod => BinaryOp::Mod,
                        AssignOp::BitAnd => BinaryOp::BitAnd,
                        AssignOp::BitOr => BinaryOp::BitOr,
                        AssignOp::BitXor => BinaryOp::BitXor,
                        AssignOp::Shl => BinaryOp::Shl,
                        AssignOp::Shr => BinaryOp::Shr,
                        AssignOp::Assign => unreachable!(),
                    };
                    self.emit_numeric_op(bin_op, &target_ty);
                    self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, addr_slot);
                    self.emit_store_scalar(Reg::Rcx, 0, Reg::Rax, &target_ty);
                }
            }
            StmtKind::MultiAssign { value, .. } => {
                let targets = self
                    .analysis
                    .multi_assign(stmt.id)
                    .ok_or_else(|| {
                        self.err(codes::INTERNAL_INVARIANT, "missing multi-assign", None)
                    })?
                    .to_vec();
                let tuple_ty = self.analysis.expr_type(value.id).cloned().ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing tuple type", None)
                })?;
                let Ty::Tuple(elem_tys) = &tuple_ty else {
                    return Err(self.err(codes::INTERNAL_INVARIANT, "expected tuple", None));
                };
                let tlayout = tuple_layout(self.analysis, elem_tys);
                let tmp = self.alloc_frame_slot(tlayout.size, tlayout.align);
                self.emit_expr_into(value, tmp)?;

                for (i, target) in targets.iter().enumerate() {
                    let elem_ty = &elem_tys[i];
                    let src_off = tmp + tlayout.elem_offsets[i] as i32;
                    let elem_layout = type_layout(self.analysis, elem_ty);

                    if target.is_decl {
                        self.emit_init_sym_from_rbp_slot(target.symbol, src_off, elem_ty);
                    } else {
                        self.emit_sym_addr(target.symbol)?;
                        if is_aggregate(self.analysis, elem_ty) {
                            self.asm.mov_rr(Reg::Rdi, Reg::Rax);
                            self.asm.lea(Reg::Rsi, Reg::Rbp, src_off);
                            self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, elem_layout.size);
                        } else {
                            self.asm.mov_rr(Reg::Rcx, Reg::Rax);
                            self.emit_load_scalar(Reg::Rax, Reg::Rbp, src_off, elem_ty);
                            self.emit_store_scalar(Reg::Rcx, 0, Reg::Rax, elem_ty);
                        }
                    }
                }
            }
            StmtKind::Defer(expr) => {
                let ExprKind::Call { callee, args, .. } = &expr.kind else {
                    return Err(self.err(
                        codes::INTERNAL_INVARIANT,
                        "defer operand not a call",
                        None,
                    ));
                };
                let target = self.analysis.call_target(expr.id).cloned().ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing defer target", None)
                })?;
                let callee_rbp_off = match &target {
                    CallTarget::Direct(_) | CallTarget::Lambda(_) => None,
                    CallTarget::Indirect(_) => {
                        self.emit_expr_scalar(callee)?;
                        let slot = self.alloc_frame_slot(8, 8);
                        self.asm.mov_mr64(Reg::Rbp, slot, Reg::Rax);
                        Some(slot)
                    }
                    CallTarget::Closure(_, _) => {
                        let slot = self.alloc_frame_slot(16, 8);
                        self.emit_expr_into(callee, slot)?;
                        Some(slot)
                    }
                    _ => None,
                };
                let mut arg_slots = self.stage_call_args(expr.id, &target, args)?;
                if let (CallTarget::Closure(_, _), Some(cslot)) = (&target, callee_rbp_off) {
                    arg_slots.push((cslot + 8, Ty::Ptr(Box::new(Ty::Void))));
                }
                self.defer_slots.push(DeferSlotInfo {
                    stmt_id: stmt.id,
                    callee_rbp_off,
                    arg_slots,
                });
            }
            StmtKind::Delete(expr) => {
                let ptr_ty = self
                    .analysis
                    .expr_type(expr.id)
                    .cloned()
                    .unwrap_or(Ty::Null);
                self.emit_expr_scalar(expr)?;
                let ptr_slot = self.alloc_frame_slot(8, 8);
                self.asm.mov_mr64(Reg::Rbp, ptr_slot, Reg::Rax);
                let done_lbl = self.asm.new_label();
                self.asm.test_rr(Reg::Rax, Reg::Rax);
                self.asm.jcc(Cond::E, done_lbl);

                if let Ty::Ptr(inner) = &ptr_ty {
                    if let Ty::Class(cid) = &**inner {
                        let cinfo = self.analysis.classes[cid.0 as usize].clone();
                        if cinfo.is_polymorphic {
                            let no_dtor = self.asm.new_label();
                            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, ptr_slot);
                            self.asm.mov_rm64(Reg::Rcx, Reg::Rax, 0); // vptr
                            self.asm.mov_rm64(Reg::Rcx, Reg::Rcx, 8); // vtable[1] = dtor_fn
                            self.asm.test_rr(Reg::Rcx, Reg::Rcx);
                            self.asm.jcc(Cond::E, no_dtor);
                            self.asm.sub_ri32_patchable(Reg::Rsp, 16);
                            self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                            self.asm.call_reg(Reg::Rcx);
                            self.asm.add_ri32(Reg::Rsp, 16);
                            self.asm.bind_label(no_dtor);
                        } else if let Some(dfid) = cinfo.dtor_fn {
                            self.asm.sub_ri32_patchable(Reg::Rsp, 16);
                            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, ptr_slot);
                            self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                            let dlbl = self.fn_labels[dfid.0 as usize];
                            self.asm.call_label(dlbl);
                            self.asm.add_ri32(Reg::Rsp, 16);
                        }
                    }
                }
                self.asm.sub_ri32_patchable(Reg::Rsp, 16);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, ptr_slot);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                self.asm.call_label(self.rt.free);
                self.asm.add_ri32(Reg::Rsp, 16);
                self.asm.bind_label(done_lbl);
            }
            StmtKind::Return(opt_expr) => {
                let ret_ty = self.cur_ret_ty.clone();
                if let Some(expr) = opt_expr {
                    self.emit_return_value(expr, &ret_ty, Some(DeferExitKind::Return(stmt.id)))?;
                } else {
                    self.emit_defer_plan(DeferExitKind::Return(stmt.id))?;
                }
                self.asm.mov_rr(Reg::Rsp, Reg::Rbp);
                self.asm.pop(Reg::Rbp);
                self.asm.ret();
            }
            StmtKind::Break => {
                let lbl = self
                    .loops
                    .last()
                    .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "break outside loop", None))?
                    .break_lbl;
                self.asm.jmp(lbl);
            }
            StmtKind::Continue => {
                let lbl = self
                    .loops
                    .last()
                    .ok_or_else(|| {
                        self.err(codes::INTERNAL_INVARIANT, "continue outside loop", None)
                    })?
                    .continue_lbl;
                self.asm.jmp(lbl);
            }
            StmtKind::Expr(expr) => {
                self.emit_expr_discard(expr)?;
            }
        }
        Ok(())
    }

    fn emit_defer_plan(&mut self, exit: DeferExitKind) -> Result<()> {
        let Some(plan) = self
            .analysis
            .defer_plans
            .iter()
            .find(|p| p.exit == exit)
            .cloned()
        else {
            return Ok(());
        };

        for cleanup in plan.cleanups {
            let defer_id = match cleanup {
                ScopeCleanup::Dtor { sym, dtor_fn } => {
                    self.emit_sym_addr(sym)?;
                    self.asm.sub_ri32_patchable(Reg::Rsp, 16);
                    self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                    let dlbl = self.fn_labels[dtor_fn.0 as usize];
                    self.asm.call_label(dlbl);
                    self.asm.add_ri32(Reg::Rsp, 16);
                    continue;
                }
                ScopeCleanup::Defer(id) => id,
            };
            let defer_expr = self
                .defer_nodes
                .iter()
                .find(|(id, _)| *id == defer_id)
                .map(|(_, e)| *e)
                .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing defer expr", None))?;
            let ExprKind::Call { .. } = &defer_expr.kind else {
                continue;
            };
            let target = self
                .analysis
                .call_target(defer_expr.id)
                .cloned()
                .ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing defer call target", None)
                })?;
            let slot_idx = self
                .defer_slots
                .iter()
                .rposition(|d| d.stmt_id == defer_id)
                .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing defer slot", None))?;
            let callee_off = self.defer_slots[slot_idx].callee_rbp_off;
            let arg_slots = self.defer_slots[slot_idx].arg_slots.clone();

            let ret_ty = self
                .analysis
                .expr_type(defer_expr.id)
                .cloned()
                .unwrap_or(Ty::Void);
            let has_sret = is_aggregate(self.analysis, &ret_ty);
            let mut arg_bytes = if has_sret { 8 } else { 0 };
            let mut arg_stack_offs = Vec::with_capacity(arg_slots.len());
            for (_, ty) in &arg_slots {
                arg_stack_offs.push(arg_bytes);
                arg_bytes += arg_slot_size(self.analysis, ty);
            }
            let alloc_bytes = align_up(arg_bytes, 16);

            let discard_sret = if has_sret {
                let l = type_layout(self.analysis, &ret_ty);
                Some(self.alloc_frame_slot(l.size, l.align))
            } else {
                None
            };

            if alloc_bytes > 0 {
                self.asm.sub_ri32_patchable(Reg::Rsp, alloc_bytes as i32);
            }
            if let Some(sret_off) = discard_sret {
                self.asm.lea(Reg::Rax, Reg::Rbp, sret_off);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            }
            for ((src_off, ty), dst_rsp) in arg_slots.iter().zip(arg_stack_offs.iter()) {
                let l = type_layout(self.analysis, ty);
                if is_aggregate(self.analysis, ty) {
                    self.asm.lea(Reg::Rdi, Reg::Rsp, *dst_rsp as i32);
                    self.asm.lea(Reg::Rsi, Reg::Rbp, *src_off);
                    self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
                } else {
                    self.emit_load_scalar(Reg::Rax, Reg::Rbp, *src_off, ty);
                    self.asm.mov_mr64(Reg::Rsp, *dst_rsp as i32, Reg::Rax);
                }
            }

            match target {
                CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => {
                    let lbl = self.fn_labels[fn_id.0 as usize];
                    self.asm.call_label(lbl);
                }
                CallTarget::Indirect(_) | CallTarget::Closure(_, _) => {
                    let off = callee_off.ok_or_else(|| {
                        self.err(
                            codes::INTERNAL_INVARIANT,
                            "missing indirect defer callee",
                            None,
                        )
                    })?;
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, off);
                    self.asm.call_reg(Reg::Rax);
                }
                _ => {}
            }

            if alloc_bytes > 0 {
                self.asm.add_ri32(Reg::Rsp, alloc_bytes as i32);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Lvalue addressing -> address in `rax`
    // -----------------------------------------------------------------------

    fn find_capture_offset(&self, sym: SymbolId) -> Option<i32> {
        let fn_id = self.cur_fn_id?;
        let captures = &self.analysis.functions[fn_id.0 as usize].captures;
        let idx = captures.iter().position(|&c| c == sym)?;
        let (_, cap_offs) = closure_env_layout(self.analysis, captures);
        Some(cap_offs[idx] as i32)
    }

    /// Load the heap cell pointer of a boxed symbol (`sym.is_boxed == true`) into `rax`.
    fn emit_sym_cell_ptr(&mut self, sym: SymbolId) -> Result<()> {
        if let Some(cap_off) = self.find_capture_offset(sym) {
            let env_off = self.cur_env_rbp_off.ok_or_else(|| {
                self.err(codes::INTERNAL_INVARIANT, "missing closure env slot", None)
            })?;
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, env_off);
            self.asm.mov_rm64(Reg::Rax, Reg::Rax, cap_off);
            return Ok(());
        }
        let off = self.sym_rbp_offs[sym.0 as usize].ok_or_else(|| {
            self.err(
                codes::INTERNAL_INVARIANT,
                "unallocated boxed symbol stack slot",
                None,
            )
        })?;
        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, off);
        Ok(())
    }

    fn emit_sym_addr(&mut self, sym: SymbolId) -> Result<()> {
        let info = self.analysis.symbols[sym.0 as usize].clone();
        if let Some(cap_off) = self.find_capture_offset(sym) {
            let env_off = self.cur_env_rbp_off.ok_or_else(|| {
                self.err(codes::INTERNAL_INVARIANT, "missing closure env slot", None)
            })?;
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, env_off);
            if info.is_boxed {
                self.asm.mov_rm64(Reg::Rax, Reg::Rax, cap_off);
                self.asm.add_ri32(Reg::Rax, 8);
            } else if cap_off != 0 {
                self.asm.add_ri32(Reg::Rax, cap_off);
            }
            return Ok(());
        }
        match info.kind {
            SymbolKind::Global(gid) => {
                let off = self.global_offsets[gid.0 as usize];
                self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(off));
            }
            SymbolKind::Function(fid) => {
                let lbl = self.fn_labels[fid.0 as usize];
                self.asm.lea_rip_label(Reg::Rax, lbl);
            }
            SymbolKind::Param { .. }
            | SymbolKind::Local { .. }
            | SymbolKind::PatternBinding { .. } => {
                let off = self.sym_rbp_offs[sym.0 as usize].ok_or_else(|| {
                    self.err(
                        codes::INTERNAL_INVARIANT,
                        "unallocated symbol stack slot",
                        None,
                    )
                })?;
                if info.is_boxed {
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, off);
                    self.asm.add_ri32(Reg::Rax, 8);
                } else {
                    self.asm.lea(Reg::Rax, Reg::Rbp, off);
                }
            }
        }
        Ok(())
    }

    fn emit_lvalue_addr(&mut self, expr: &'a Expr) -> Result<()> {
        match &expr.kind {
            ExprKind::Ident(_) => {
                let sym = self
                    .analysis
                    .resolution(expr.id)
                    .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "unresolved ident", None))?;
                self.emit_sym_addr(sym)
            }
            ExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => self.emit_expr_scalar(inner),
            ExprKind::Index { base, index } => {
                let base_ty = self.analysis.expr_type(base.id).cloned().ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing index base ty", None)
                })?;
                let elem_size = match &base_ty {
                    Ty::Slice(e) | Ty::Ptr(e) => type_layout(self.analysis, e).size,
                    Ty::Str => 1,
                    _ => return Err(self.err(codes::INTERNAL_INVARIANT, "bad index base", None)),
                };

                // Base pointer -> base_slot
                let base_slot = self.alloc_frame_slot(8, 8);
                match &base_ty {
                    Ty::Ptr(_) => {
                        self.emit_expr_scalar(base)?;
                        self.asm.mov_mr64(Reg::Rbp, base_slot, Reg::Rax);
                    }
                    Ty::Slice(_) | Ty::Str => {
                        let bl = type_layout(self.analysis, &base_ty);
                        let tmp = self.alloc_frame_slot(bl.size, bl.align);
                        self.emit_expr_into(base, tmp)?;
                        // `ptr` is always at offset 0 of both `str` and `[]T`.
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, tmp);
                        self.asm.mov_mr64(Reg::Rbp, base_slot, Reg::Rax);
                    }
                    _ => unreachable!(),
                }

                self.emit_expr_scalar(index)?;
                if elem_size != 1 {
                    self.asm.imul_ri32(Reg::Rax, Reg::Rax, elem_size as i32);
                }
                self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, base_slot);
                self.asm.add_rr(Reg::Rax, Reg::Rcx);
                Ok(())
            }
            ExprKind::Field { base, .. } => {
                let access = self
                    .analysis
                    .field_access(expr.id)
                    .cloned()
                    .ok_or_else(|| {
                        self.err(codes::INTERNAL_INVARIANT, "missing field access", None)
                    })?;
                let byte_off = match access.kind {
                    FieldKind::StructField(sid) => {
                        struct_layout(self.analysis, sid).field_offsets[access.field_index as usize]
                    }
                    FieldKind::ClassField(cid) => {
                        class_layout(self.analysis, cid).field_offsets[access.field_index as usize]
                    }
                    FieldKind::Builtin(BuiltinField::StrPtr | BuiltinField::SlicePtr) => 0,
                    FieldKind::Builtin(BuiltinField::StrLen | BuiltinField::SliceLen) => 8,
                    FieldKind::Builtin(BuiltinField::SliceCap) => 16,
                };
                if access.needs_arrow {
                    self.emit_expr_scalar(base)?;
                } else {
                    // Base could be an lvalue or an aggregate rvalue!
                    let base_ty = self
                        .analysis
                        .expr_type(base.id)
                        .cloned()
                        .unwrap_or(Ty::Void);
                    if self.is_lvalue_expr(base) {
                        self.emit_lvalue_addr(base)?;
                    } else {
                        let bl = type_layout(self.analysis, &base_ty);
                        let tmp = self.alloc_frame_slot(bl.size, bl.align);
                        self.emit_expr_into(base, tmp)?;
                        self.asm.lea(Reg::Rax, Reg::Rbp, tmp);
                    }
                }
                if byte_off != 0 {
                    self.asm.add_ri32(Reg::Rax, byte_off as i32);
                }
                Ok(())
            }
            ExprKind::EnumVariant { .. } => {
                if let Some(sym) = self.analysis.resolution(expr.id) {
                    self.emit_sym_addr(sym)
                } else {
                    Err(self.err(codes::INTERNAL_INVARIANT, "not an lvalue", Some(expr.span)))
                }
            }
            _ => Err(self.err(codes::INTERNAL_INVARIANT, "not an lvalue", Some(expr.span))),
        }
    }

    fn is_lvalue_expr(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Ident(_)
            | ExprKind::Unary {
                op: UnaryOp::Deref, ..
            }
            | ExprKind::Index { .. }
            | ExprKind::Field { .. } => true,
            ExprKind::EnumVariant { .. } => self.analysis.resolution(expr.id).is_some(),
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Expression evaluation
    // -----------------------------------------------------------------------

    fn emit_expr_discard(&mut self, expr: &'a Expr) -> Result<()> {
        let ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);
        if is_aggregate(self.analysis, &ty) {
            let l = type_layout(self.analysis, &ty);
            let tmp = self.alloc_frame_slot(l.size, l.align);
            self.emit_expr_into(expr, tmp)
        } else {
            self.emit_expr_scalar(expr)
        }
    }

    fn emit_expr_into_typed(
        &mut self,
        expr: &'a Expr,
        expected_ty: &Ty,
        dst_off: i32,
    ) -> Result<()> {
        let src_ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);
        if src_ty == Ty::Never {
            return self.emit_expr_discard(expr);
        }
        if *expected_ty == Ty::Any && src_ty != Ty::Any {
            return self.emit_box_to_any(expr, &src_ty, dst_off);
        }
        if matches!(expected_ty, Ty::Closure(_, _)) && matches!(src_ty, Ty::Fn(_, _)) {
            self.emit_expr_scalar(expr)?;
            self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, 0);
            self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
            return Ok(());
        }
        if let (Ty::Interface(iid), Ty::Ptr(inner)) = (expected_ty, &src_ty) {
            if let Ty::Class(cid) = &**inner {
                if let Some(it_off) = self.find_itable_off(*cid, *iid) {
                    self.emit_expr_scalar(expr)?;
                    self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                    self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(it_off));
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                    return Ok(());
                }
            }
        }
        self.emit_expr_into(expr, dst_off)
    }

    fn emit_box_to_any(&mut self, expr: &'a Expr, src_ty: &Ty, dst_off: i32) -> Result<()> {
        let tag = any_type_tag(src_ty).ok_or_else(|| {
            self.err(
                codes::INTERNAL_INVARIANT,
                "cannot box non-boxable expression into `any`",
                Some(expr.span),
            )
        })?;
        if *src_ty == Ty::Str {
            self.emit_expr_into(expr, dst_off + 8)?;
            self.asm.mov_ri64(Reg::Rax, tag);
            self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
        } else {
            self.emit_expr_scalar(expr)?;
            if *src_ty == Ty::U8 {
                self.asm.movzx_rr8(Reg::Rax, Reg::Rax);
            } else if *src_ty == Ty::Bool {
                self.asm.test_rr(Reg::Rax, Reg::Rax);
                self.asm.setcc_rax(Cond::Ne);
            }
            self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, tag);
            self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, 0);
            self.asm.mov_mr64(Reg::Rbp, dst_off + 16, Reg::Rax);
        }
        Ok(())
    }

    fn emit_box_symbol_to_any(&mut self, sym: SymbolId, sym_ty: &Ty, dst_off: i32) -> Result<()> {
        if *sym_ty == Ty::Any {
            self.emit_sym_addr(sym)?;
            self.asm.mov_rr(Reg::Rsi, Reg::Rax);
            self.asm.lea(Reg::Rdi, Reg::Rbp, dst_off);
            self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, 24);
            return Ok(());
        }
        let tag = any_type_tag(sym_ty).ok_or_else(|| {
            self.err(
                codes::INTERNAL_INVARIANT,
                "cannot box symbol into `any`",
                None,
            )
        })?;
        self.emit_sym_addr(sym)?;
        if *sym_ty == Ty::Str {
            self.asm.mov_rr(Reg::Rsi, Reg::Rax);
            self.asm.lea(Reg::Rdi, Reg::Rbp, dst_off + 8);
            self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, 16);
            self.asm.mov_ri64(Reg::Rax, tag);
            self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
        } else {
            self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, sym_ty);
            if *sym_ty == Ty::U8 {
                self.asm.movzx_rr8(Reg::Rax, Reg::Rax);
            } else if *sym_ty == Ty::Bool {
                self.asm.test_rr(Reg::Rax, Reg::Rax);
                self.asm.setcc_rax(Cond::Ne);
            }
            self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, tag);
            self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, 0);
            self.asm.mov_mr64(Reg::Rbp, dst_off + 16, Reg::Rax);
        }
        Ok(())
    }

    /// Evaluate an aggregate expression (size > 8) into `[rbp + dst_off]`.
    fn emit_expr_into(&mut self, expr: &'a Expr, dst_off: i32) -> Result<()> {
        let ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);
        let l = type_layout(self.analysis, &ty);

        match &expr.kind {
            ExprKind::Literal(Literal::Str(s)) => {
                let ro_off = self.asm.add_rodata_str(s.as_bytes());
                self.asm
                    .lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(ro_off));
                self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, s.len() as i64);
                self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
            }
            ExprKind::Literal(Literal::Null) => {
                // Null slice (24B) or null interface (16B)
                self.asm.mov_ri64(Reg::Rax, 0);
                self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                if l.size >= 24 {
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 16, Reg::Rax);
                }
            }
            ExprKind::Ident(_)
            | ExprKind::Unary {
                op: UnaryOp::Deref, ..
            }
            | ExprKind::Index { .. }
            | ExprKind::Field { .. } => {
                self.emit_lvalue_addr(expr)?;
                self.asm.mov_rr(Reg::Rsi, Reg::Rax);
                self.asm.lea(Reg::Rdi, Reg::Rbp, dst_off);
                self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
            }
            ExprKind::Call { callee, args, .. } => {
                self.emit_call(expr.id, callee, args, Some(dst_off))?;
            }
            ExprKind::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            } if ty == Ty::Str => {
                let a_slot = self.alloc_frame_slot(16, 8);
                let b_slot = self.alloc_frame_slot(16, 8);
                self.emit_expr_into(lhs, a_slot)?;
                self.emit_expr_into(rhs, b_slot)?;
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, b_slot + 8);
                self.asm.push(Reg::Rax);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, b_slot);
                self.asm.push(Reg::Rax);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, a_slot + 8);
                self.asm.push(Reg::Rax);
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, a_slot);
                self.asm.push(Reg::Rax);
                self.asm.lea(Reg::Rax, Reg::Rbp, dst_off);
                self.asm.push(Reg::Rax);
                self.asm.call_label(self.rt.str_concat_rt);
                self.asm.add_ri32(Reg::Rsp, 40);
            }
            ExprKind::Cast { expr: inner, .. } if ty == Ty::Any => {
                self.emit_expr_into_typed(inner, &Ty::Any, dst_off)?;
            }
            ExprKind::Cast { expr: inner, .. } if matches!(ty, Ty::Interface(_)) => {
                match self.analysis.cast_kind(expr.id) {
                    Some(CastKind::StaticInterfaceBox(cid, iid)) => {
                        let it_off = self.find_itable_off(cid, iid).unwrap();
                        self.emit_expr_scalar(inner)?;
                        self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                        self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(it_off));
                        self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                    }
                    Some(CastKind::DynamicInterfaceCast(iid)) => {
                        self.emit_dynamic_iface_cast(inner, iid, dst_off)?;
                    }
                    _ => {
                        self.emit_expr_into(inner, dst_off)?;
                    }
                }
            }
            ExprKind::StructLit { fields, .. } => {
                let Ty::Struct(sid) = ty else {
                    return Err(self.err(codes::INTERNAL_INVARIANT, "expected struct", None));
                };
                let sinfo = self.analysis.structs[sid.0 as usize].clone();
                let sl = struct_layout(self.analysis, sid);
                for (i, decl_f) in sinfo.fields.iter().enumerate() {
                    let init = fields
                        .iter()
                        .find(|f| f.name.name == decl_f.name)
                        .ok_or_else(|| {
                            self.err(codes::INTERNAL_INVARIANT, "missing struct field", None)
                        })?;
                    let f_off = dst_off + sl.field_offsets[i] as i32;
                    if is_aggregate(self.analysis, &decl_f.ty) {
                        self.emit_expr_into_typed(&init.value, &decl_f.ty, f_off)?;
                    } else {
                        self.emit_expr_scalar(&init.value)?;
                        self.emit_store_scalar(Reg::Rbp, f_off, Reg::Rax, &decl_f.ty);
                    }
                }
            }
            ExprKind::EnumVariant { args, .. } => {
                if let Some(CallTarget::Direct(fn_id)) = self.analysis.call_target(expr.id).cloned()
                {
                    let expected_params = self.analysis.functions[fn_id.0 as usize]
                        .param_types
                        .clone();
                    let mut staged = Vec::with_capacity(args.len());
                    for (i, arg) in args.iter().enumerate() {
                        staged.push(self.stage_one_arg(arg, expected_params.get(i))?);
                    }
                    self.emit_direct_staged_call(fn_id, &staged, Some(dst_off));
                    return Ok(());
                }
                if let Some(sym) = self.analysis.resolution(expr.id) {
                    self.emit_sym_addr(sym)?;
                    self.asm.mov_rr(Reg::Rsi, Reg::Rax);
                    self.asm.lea(Reg::Rdi, Reg::Rbp, dst_off);
                    self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
                    return Ok(());
                }
                let (eid, vidx) = self
                    .analysis
                    .enum_variants
                    .get(expr.id.0 as usize)
                    .and_then(|v| *v)
                    .ok_or_else(|| {
                        self.err(codes::INTERNAL_INVARIANT, "missing enum variant", None)
                    })?;
                let el = enum_layout(self.analysis, eid);
                let variant = self.analysis.enums[eid.0 as usize].variants[vidx as usize].clone();
                self.asm.mov_ri64(Reg::Rax, variant.tag as i64);
                self.asm.mov_mr32(Reg::Rbp, dst_off, Reg::Rax);
                if let Some(pty) = variant.payload {
                    let p_off = dst_off + el.payload_offset as i32;
                    if is_aggregate(self.analysis, &pty) {
                        self.emit_expr_into_typed(&args[0], &pty, p_off)?;
                    } else {
                        self.emit_expr_scalar(&args[0])?;
                        self.emit_store_scalar(Reg::Rbp, p_off, Reg::Rax, &pty);
                    }
                }
            }
            ExprKind::SliceLit(items) => {
                if items.is_empty() {
                    self.asm.mov_ri64(Reg::Rax, 0);
                    self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 16, Reg::Rax);
                } else {
                    let Ty::Slice(elem_ty) = ty else {
                        return Err(self.err(codes::INTERNAL_INVARIANT, "expected slice", None));
                    };
                    let elem_l = type_layout(self.analysis, &elem_ty);
                    let arr_bytes = elem_l.size * items.len();
                    let arr_off = self.alloc_frame_slot(arr_bytes, elem_l.align);
                    for (i, item) in items.iter().enumerate() {
                        let item_off = arr_off + (i * elem_l.size) as i32;
                        if is_aggregate(self.analysis, &elem_ty) {
                            self.emit_expr_into_typed(item, &elem_ty, item_off)?;
                        } else {
                            self.emit_expr_scalar(item)?;
                            self.emit_store_scalar(Reg::Rbp, item_off, Reg::Rax, &elem_ty);
                        }
                    }
                    // Call `znx_slice_dup(&arr, elem_size, len)` -> returns heap ptr in rax.
                    self.asm.sub_ri32_patchable(Reg::Rsp, 32);
                    self.asm.lea(Reg::Rax, Reg::Rbp, arr_off);
                    self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                    self.asm.mov_ri64(Reg::Rax, elem_l.size as i64);
                    self.asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
                    self.asm.mov_ri64(Reg::Rax, items.len() as i64);
                    self.asm.mov_mr64(Reg::Rsp, 16, Reg::Rax);
                    self.asm.call_label(self.rt.slice_dup);
                    self.asm.add_ri32(Reg::Rsp, 32);

                    self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                    self.asm.mov_ri64(Reg::Rax, items.len() as i64);
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 16, Reg::Rax);
                }
            }
            ExprKind::Tuple(items) => {
                let Ty::Tuple(elem_tys) = ty else {
                    return Err(self.err(codes::INTERNAL_INVARIANT, "expected tuple", None));
                };
                let tl = tuple_layout(self.analysis, &elem_tys);
                for (i, (item, ety)) in items.iter().zip(elem_tys.iter()).enumerate() {
                    let e_off = dst_off + tl.elem_offsets[i] as i32;
                    if is_aggregate(self.analysis, ety) {
                        self.emit_expr_into_typed(item, ety, e_off)?;
                    } else {
                        self.emit_expr_scalar(item)?;
                        self.emit_store_scalar(Reg::Rbp, e_off, Reg::Rax, ety);
                    }
                }
            }
            ExprKind::Lambda(_) => {
                let fn_id = self.analysis.lifted_lambda(expr.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing lifted lambda", None)
                })?;
                let lbl = self.fn_labels[fn_id.0 as usize];
                let captures = self.analysis.functions[fn_id.0 as usize].captures.clone();
                if captures.is_empty() {
                    self.asm.lea_rip_label(Reg::Rax, lbl);
                    self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                    self.asm.mov_ri64(Reg::Rax, 0);
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                } else {
                    let (env_size, cap_offs) = closure_env_layout(self.analysis, &captures);
                    self.emit_alloc_bytes(env_size);
                    let env_slot = self.alloc_frame_slot(8, 8);
                    self.asm.mov_mr64(Reg::Rbp, env_slot, Reg::Rax);
                    self.asm.mov_ri64(Reg::Rcx, 1);
                    self.asm.mov_mr64(Reg::Rax, 0, Reg::Rcx); // env.rc = 1
                    self.asm.mov_ri64(Reg::Rcx, 0);
                    self.asm.mov_mr64(Reg::Rax, 8, Reg::Rcx); // env.drop_fn = null

                    for (&cap_sym, &cap_off) in captures.iter().zip(cap_offs.iter()) {
                        let cap_info = self.analysis.symbols[cap_sym.0 as usize].clone();
                        if cap_info.is_boxed {
                            self.emit_sym_cell_ptr(cap_sym)?;
                            self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, env_slot);
                            self.asm.mov_mr64(Reg::Rcx, cap_off as i32, Reg::Rax);
                        } else {
                            let cl = type_layout(self.analysis, &cap_info.ty);
                            self.emit_sym_addr(cap_sym)?;
                            if is_aggregate(self.analysis, &cap_info.ty) {
                                self.asm.mov_rr(Reg::Rsi, Reg::Rax);
                                self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, env_slot);
                                self.asm.add_ri32(Reg::Rdi, cap_off as i32);
                                self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, cl.size);
                            } else {
                                self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, &cap_info.ty);
                                self.asm.mov_rm64(Reg::Rcx, Reg::Rbp, env_slot);
                                self.emit_store_scalar(
                                    Reg::Rcx,
                                    cap_off as i32,
                                    Reg::Rax,
                                    &cap_info.ty,
                                );
                            }
                        }
                    }

                    self.asm.lea_rip_label(Reg::Rax, lbl);
                    self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, env_slot);
                    self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
                }
            }
            ExprKind::Block(block) => {
                for stmt in &block.stmts {
                    self.emit_stmt(stmt)?;
                }
                if let Some(tail) = &block.tail {
                    self.emit_expr_into_typed(tail, &ty, dst_off)?;
                }
                self.emit_defer_plan(DeferExitKind::BlockExit(expr.id))?;
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.emit_if(cond, then_block, else_branch.as_ref(), Some((dst_off, ty)))?;
            }
            ExprKind::Match { scrutinee, arms } => {
                self.emit_match(expr.id, scrutinee, arms, Some((dst_off, ty)))?;
            }
            _ => {
                return Err(self.err(
                    codes::UNSUPPORTED_CONSTRUCT,
                    "unsupported aggregate expression in native backend",
                    Some(expr.span),
                ));
            }
        }
        Ok(())
    }

    /// Evaluate a scalar/pointer/void expression, leaving scalar result in `rax`.
    fn emit_expr_scalar(&mut self, expr: &'a Expr) -> Result<()> {
        let ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);

        match &expr.kind {
            ExprKind::Literal(lit) => match lit {
                Literal::Int(v) => self.asm.mov_ri64(Reg::Rax, *v),
                Literal::Float(v) => self.asm.mov_ri64(Reg::Rax, v.to_bits() as i64),
                Literal::Bool(b) => self.asm.mov_ri64(Reg::Rax, i64::from(*b)),
                Literal::Null => self.asm.mov_ri64(Reg::Rax, 0),
                Literal::Str(_) => {
                    return Err(self.err(
                        codes::INTERNAL_INVARIANT,
                        "str literal evaluated as scalar",
                        Some(expr.span),
                    ));
                }
            },
            ExprKind::Ident(_) => {
                let sym = self
                    .analysis
                    .resolution(expr.id)
                    .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "unresolved ident", None))?;
                if matches!(
                    self.analysis.symbols[sym.0 as usize].kind,
                    SymbolKind::Function(_)
                ) {
                    self.emit_sym_addr(sym)?;
                } else {
                    self.emit_sym_addr(sym)?;
                    self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, &ty);
                }
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Neg => {
                    self.emit_expr_scalar(inner)?;
                    if ty == Ty::Float {
                        // Flip IEEE-754 sign bit (bit 63) via `xor` or `sub`/`add`:
                        // Use 0.0 - x in XMM0/XMM1 for exact IEEE-754 negation.
                        self.asm.mov_ri64(Reg::Rcx, 0);
                        self.asm.movq_xmm_r(Xmm::Xmm0, Reg::Rcx);
                        self.asm.movq_xmm_r(Xmm::Xmm1, Reg::Rax);
                        self.asm.subsd(Xmm::Xmm0, Xmm::Xmm1);
                        self.asm.movq_r_xmm(Reg::Rax, Xmm::Xmm0);
                    } else {
                        self.asm.neg_r(Reg::Rax);
                    }
                }
                UnaryOp::Not => {
                    self.emit_expr_scalar(inner)?;
                    self.asm.xor_ri8(Reg::Rax, 1);
                }
                UnaryOp::BitNot => {
                    self.emit_expr_scalar(inner)?;
                    self.asm.not_r(Reg::Rax);
                    if ty == Ty::U8 {
                        self.asm.movzx_rr8(Reg::Rax, Reg::Rax);
                    }
                }
                UnaryOp::Deref => {
                    self.emit_expr_scalar(inner)?;
                    self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, &ty);
                }
                UnaryOp::AddrOf => {
                    self.emit_lvalue_addr(inner)?;
                }
                UnaryOp::PreInc | UnaryOp::PreDec | UnaryOp::PostInc | UnaryOp::PostDec => {
                    self.emit_lvalue_addr(inner)?;
                    let addr_off = self.alloc_frame_slot(8, 8);
                    self.asm.mov_mr64(Reg::Rbp, addr_off, Reg::Rax);
                    self.emit_load_scalar(Reg::Rcx, Reg::Rax, 0, &ty);
                    self.asm.mov_rr(Reg::Rdx, Reg::Rcx);
                    let delta = if matches!(op, UnaryOp::PreInc | UnaryOp::PostInc) {
                        1
                    } else {
                        -1
                    };
                    self.asm.add_ri32(Reg::Rdx, delta);
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, addr_off);
                    self.emit_store_scalar(Reg::Rax, 0, Reg::Rdx, &ty);
                    if matches!(op, UnaryOp::PreInc | UnaryOp::PreDec) {
                        if ty == Ty::U8 {
                            self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, &ty);
                        } else {
                            self.asm.mov_rr(Reg::Rax, Reg::Rdx);
                        }
                    } else {
                        self.asm.mov_rr(Reg::Rax, Reg::Rcx);
                    }
                }
            },
            ExprKind::Binary { op, lhs, rhs } => {
                self.emit_binary(*op, lhs, rhs)?;
            }
            ExprKind::Call { callee, args, .. } => {
                self.emit_call(expr.id, callee, args, None)?;
            }
            ExprKind::Index { .. } | ExprKind::Field { .. } => {
                self.emit_lvalue_addr(expr)?;
                self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, &ty);
            }
            ExprKind::EnumVariant { args, .. } => {
                if let Some(CallTarget::Direct(fn_id)) = self.analysis.call_target(expr.id).cloned()
                {
                    let expected_params = self.analysis.functions[fn_id.0 as usize]
                        .param_types
                        .clone();
                    let mut staged = Vec::with_capacity(args.len());
                    for (i, arg) in args.iter().enumerate() {
                        staged.push(self.stage_one_arg(arg, expected_params.get(i))?);
                    }
                    self.emit_direct_staged_call(fn_id, &staged, None);
                    return Ok(());
                }
                if let Some(sym) = self.analysis.resolution(expr.id) {
                    self.emit_sym_addr(sym)?;
                    self.emit_load_scalar(Reg::Rax, Reg::Rax, 0, &ty);
                    return Ok(());
                }
                return Err(self.err(
                    codes::INTERNAL_INVARIANT,
                    "aggregate evaluated as scalar",
                    Some(expr.span),
                ));
            }
            ExprKind::StructLit { .. } | ExprKind::SliceLit(_) | ExprKind::Tuple(_) => {
                return Err(self.err(
                    codes::INTERNAL_INVARIANT,
                    "aggregate evaluated as scalar",
                    Some(expr.span),
                ));
            }
            ExprKind::This | ExprKind::Super => {
                let sym = self
                    .analysis
                    .resolution(expr.id)
                    .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "unresolved this", None))?;
                self.emit_sym_addr(sym)?;
                self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0);
            }
            ExprKind::New { args, .. } => {
                let (cid, ctor_fn) = self.analysis.new_target(expr.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing new target", None)
                })?;
                let cl = class_layout(self.analysis, cid);
                let sz = cl.size.max(8);
                self.emit_alloc_bytes(sz);
                let obj_slot = self.alloc_frame_slot(8, 8);
                self.asm.mov_mr64(Reg::Rbp, obj_slot, Reg::Rax);
                // Zero-initialize allocated object memory.
                self.asm.mov_rr(Reg::Rdi, Reg::Rax);
                let mut zoff = 0usize;
                self.asm.mov_ri64(Reg::Rcx, 0);
                while zoff + 8 <= sz {
                    self.asm.mov_mr64(Reg::Rdi, zoff as i32, Reg::Rcx);
                    zoff += 8;
                }
                while zoff < sz {
                    self.asm.mov_mr8(Reg::Rdi, zoff as i32, Reg::Rcx);
                    zoff += 1;
                }
                // Install vtable pointer if polymorphic.
                if let Some(vt_off) = self.class_vtable_offsets[cid.0 as usize] {
                    self.asm.mov_rm64(Reg::Rdi, Reg::Rbp, obj_slot);
                    self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(vt_off));
                    self.asm.mov_mr64(Reg::Rdi, 0, Reg::Rax);
                }
                if let Some(cfid) = ctor_fn {
                    let expected_params =
                        self.analysis.functions[cfid.0 as usize].param_types.clone();
                    let mut staged = Vec::with_capacity(args.len() + 1);
                    staged.push((obj_slot, Ty::Ptr(Box::new(Ty::Class(cid)))));
                    for (i, arg) in args.iter().enumerate() {
                        staged.push(self.stage_one_arg(arg, expected_params.get(i + 1))?);
                    }
                    self.emit_direct_staged_call(cfid, &staged, None);
                }
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, obj_slot);
            }
            ExprKind::Is { expr: inner, .. } => {
                let target_ty = self.analysis.is_target(expr.id).cloned().ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing is target", None)
                })?;
                self.emit_expr_scalar(inner)?;
                match target_ty {
                    Ty::Class(dcid) => self.emit_rtti_is_class(dcid),
                    Ty::Interface(iid) => self.emit_rtti_is_iface(iid),
                    _ => self.asm.mov_ri64(Reg::Rax, 0),
                }
            }
            ExprKind::Cast { expr: inner, .. } => {
                if let Some(CastKind::ClassDowncast(dcid)) = self.analysis.cast_kind(expr.id) {
                    self.emit_expr_scalar(inner)?;
                    let ptr_slot = self.alloc_frame_slot(8, 8);
                    self.asm.mov_mr64(Reg::Rbp, ptr_slot, Reg::Rax);
                    self.emit_rtti_is_class(dcid);
                    let ok_lbl = self.asm.new_label();
                    let done_lbl = self.asm.new_label();
                    self.asm.test_rr(Reg::Rax, Reg::Rax);
                    self.asm.jcc(Cond::Ne, ok_lbl);
                    self.asm.mov_ri64(Reg::Rax, 0);
                    self.asm.jmp(done_lbl);
                    self.asm.bind_label(ok_lbl);
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, ptr_slot);
                    self.asm.bind_label(done_lbl);
                    return Ok(());
                }
                let src_ty = self
                    .analysis
                    .expr_type(inner.id)
                    .cloned()
                    .unwrap_or(Ty::Int);
                self.emit_expr_scalar(inner)?;
                match (&src_ty, &ty) {
                    (Ty::Int | Ty::U8 | Ty::Bool, Ty::Float) => {
                        self.asm.cvtsi2sd(Xmm::Xmm0, Reg::Rax);
                        self.asm.movq_r_xmm(Reg::Rax, Xmm::Xmm0);
                    }
                    (Ty::Float, Ty::Int) => {
                        self.asm.movq_xmm_r(Xmm::Xmm0, Reg::Rax);
                        self.asm.cvttsd2si(Reg::Rax, Xmm::Xmm0);
                    }
                    (Ty::Float, Ty::U8) => {
                        self.asm.movq_xmm_r(Xmm::Xmm0, Reg::Rax);
                        self.asm.cvttsd2si(Reg::Rax, Xmm::Xmm0);
                        self.asm.movzx_rr8(Reg::Rax, Reg::Rax);
                    }
                    (_, Ty::U8) => {
                        self.asm.movzx_rr8(Reg::Rax, Reg::Rax);
                    }
                    (_, Ty::Bool) => {
                        self.asm.test_rr(Reg::Rax, Reg::Rax);
                        self.asm.setcc_rax(Cond::Ne);
                    }
                    _ => {} // pointer/int/identity casts are no-ops in 64-bit rax
                }
            }
            ExprKind::Sizeof(ast_ty) => {
                let resolved = self.resolve_ast_ty(ast_ty)?;
                let sz = type_layout(self.analysis, &resolved).size;
                self.asm.mov_ri64(Reg::Rax, sz as i64);
            }
            ExprKind::Lambda(_) => {
                let fn_id = self.analysis.lifted_lambda(expr.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing lifted lambda", None)
                })?;
                let lbl = self.fn_labels[fn_id.0 as usize];
                self.asm.lea_rip_label(Reg::Rax, lbl);
            }
            ExprKind::Block(block) => {
                for stmt in &block.stmts {
                    self.emit_stmt(stmt)?;
                }
                if let Some(tail) = &block.tail {
                    self.emit_expr_scalar(tail)?;
                    if ty != Ty::Void && ty != Ty::Never {
                        let saved = self.alloc_frame_slot(8, 8);
                        self.asm.mov_mr64(Reg::Rbp, saved, Reg::Rax);
                        self.emit_defer_plan(DeferExitKind::BlockExit(expr.id))?;
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, saved);
                        return Ok(());
                    }
                }
                self.emit_defer_plan(DeferExitKind::BlockExit(expr.id))?;
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.emit_if(cond, then_block, else_branch.as_ref(), None)?;
            }
            ExprKind::Match { scrutinee, arms } => {
                self.emit_match(expr.id, scrutinee, arms, None)?;
            }
        }
        Ok(())
    }

    fn emit_binary(&mut self, op: BinaryOp, lhs: &'a Expr, rhs: &'a Expr) -> Result<()> {
        // Short-circuit logical ops
        if op == BinaryOp::And {
            let false_lbl = self.asm.new_label();
            let end_lbl = self.asm.new_label();
            self.emit_expr_scalar(lhs)?;
            self.asm.test_rr(Reg::Rax, Reg::Rax);
            self.asm.jcc(Cond::E, false_lbl);
            self.emit_expr_scalar(rhs)?;
            self.asm.test_rr(Reg::Rax, Reg::Rax);
            self.asm.setcc_rax(Cond::Ne);
            self.asm.jmp(end_lbl);
            self.asm.bind_label(false_lbl);
            self.asm.mov_ri64(Reg::Rax, 0);
            self.asm.bind_label(end_lbl);
            return Ok(());
        }
        if op == BinaryOp::Or {
            let true_lbl = self.asm.new_label();
            let end_lbl = self.asm.new_label();
            self.emit_expr_scalar(lhs)?;
            self.asm.test_rr(Reg::Rax, Reg::Rax);
            self.asm.jcc(Cond::Ne, true_lbl);
            self.emit_expr_scalar(rhs)?;
            self.asm.test_rr(Reg::Rax, Reg::Rax);
            self.asm.setcc_rax(Cond::Ne);
            self.asm.jmp(end_lbl);
            self.asm.bind_label(true_lbl);
            self.asm.mov_ri64(Reg::Rax, 1);
            self.asm.bind_label(end_lbl);
            return Ok(());
        }

        let lty = self.analysis.expr_type(lhs.id).cloned().unwrap_or(Ty::Int);

        // String equality (`==` / `!=`)
        if lty == Ty::Str && matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
            let a_slot = self.alloc_frame_slot(16, 8);
            let b_slot = self.alloc_frame_slot(16, 8);
            self.emit_expr_into(lhs, a_slot)?;
            self.emit_expr_into(rhs, b_slot)?;
            self.asm.sub_ri32_patchable(Reg::Rsp, 32);
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, a_slot);
            self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, a_slot + 8);
            self.asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, b_slot);
            self.asm.mov_mr64(Reg::Rsp, 16, Reg::Rax);
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, b_slot + 8);
            self.asm.mov_mr64(Reg::Rsp, 24, Reg::Rax);
            self.asm.call_label(self.rt.str_eq);
            self.asm.add_ri32(Reg::Rsp, 32);
            if op == BinaryOp::Ne {
                self.asm.xor_ri8(Reg::Rax, 1);
            }
            return Ok(());
        }

        // Slice equality (`==` / `!=`, including `buf == null`)
        if matches!(lty, Ty::Slice(_)) && matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
            let a_slot = self.alloc_frame_slot(24, 8);
            let b_slot = self.alloc_frame_slot(24, 8);
            self.emit_expr_into(lhs, a_slot)?;
            self.emit_expr_into(rhs, b_slot)?;
            let ne_lbl = self.asm.new_label();
            let done_lbl = self.asm.new_label();
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, a_slot);
            self.asm.mov_rm64(Reg::Rdx, Reg::Rbp, b_slot);
            self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
            self.asm.jcc(Cond::Ne, ne_lbl);
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, a_slot + 8);
            self.asm.mov_rm64(Reg::Rdx, Reg::Rbp, b_slot + 8);
            self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
            self.asm.jcc(Cond::Ne, ne_lbl);
            self.asm.mov_ri64(Reg::Rax, i64::from(op == BinaryOp::Eq));
            self.asm.jmp(done_lbl);
            self.asm.bind_label(ne_lbl);
            self.asm.mov_ri64(Reg::Rax, i64::from(op == BinaryOp::Ne));
            self.asm.bind_label(done_lbl);
            return Ok(());
        }

        // Scalar binary operations
        self.emit_expr_scalar(lhs)?;
        let lhs_slot = self.alloc_frame_slot(8, 8);
        self.asm.mov_mr64(Reg::Rbp, lhs_slot, Reg::Rax);
        self.emit_expr_scalar(rhs)?;
        self.asm.mov_rr(Reg::Rdx, Reg::Rax); // rhs in rdx
        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, lhs_slot); // lhs in rax

        match op {
            BinaryOp::Add
            | BinaryOp::Sub
            | BinaryOp::Mul
            | BinaryOp::Div
            | BinaryOp::Mod
            | BinaryOp::BitAnd
            | BinaryOp::BitOr
            | BinaryOp::BitXor
            | BinaryOp::Shl
            | BinaryOp::Shr => {
                self.emit_numeric_op(op, &lty);
            }
            BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge => {
                if lty == Ty::Float {
                    self.asm.movq_xmm_r(Xmm::Xmm0, Reg::Rax);
                    self.asm.movq_xmm_r(Xmm::Xmm1, Reg::Rdx);
                    self.asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
                    let cond = match op {
                        BinaryOp::Eq => Cond::E,
                        BinaryOp::Ne => Cond::Ne,
                        BinaryOp::Lt => Cond::B,
                        BinaryOp::Le => Cond::Be,
                        BinaryOp::Gt => Cond::A,
                        BinaryOp::Ge => Cond::Ae,
                        _ => unreachable!(),
                    };
                    self.asm.setcc_rax(cond);
                } else {
                    self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
                    let unsigned = lty == Ty::U8 || matches!(lty, Ty::Ptr(_));
                    let cond = match (op, unsigned) {
                        (BinaryOp::Eq, _) => Cond::E,
                        (BinaryOp::Ne, _) => Cond::Ne,
                        (BinaryOp::Lt, true) => Cond::B,
                        (BinaryOp::Le, true) => Cond::Be,
                        (BinaryOp::Gt, true) => Cond::A,
                        (BinaryOp::Ge, true) => Cond::Ae,
                        (BinaryOp::Lt, false) => Cond::L,
                        (BinaryOp::Le, false) => Cond::Le,
                        (BinaryOp::Gt, false) => Cond::G,
                        (BinaryOp::Ge, false) => Cond::Ge,
                        _ => unreachable!(),
                    };
                    self.asm.setcc_rax(cond);
                }
            }
            BinaryOp::And | BinaryOp::Or => unreachable!(),
        }
        Ok(())
    }

    /// Perform `rax = rax <op> rdx` for numeric `ty`.
    fn emit_numeric_op(&mut self, op: BinaryOp, ty: &Ty) {
        if *ty == Ty::Float {
            self.asm.movq_xmm_r(Xmm::Xmm0, Reg::Rax);
            self.asm.movq_xmm_r(Xmm::Xmm1, Reg::Rdx);
            match op {
                BinaryOp::Add => self.asm.addsd(Xmm::Xmm0, Xmm::Xmm1),
                BinaryOp::Sub => self.asm.subsd(Xmm::Xmm0, Xmm::Xmm1),
                BinaryOp::Mul => self.asm.mulsd(Xmm::Xmm0, Xmm::Xmm1),
                BinaryOp::Div => self.asm.divsd(Xmm::Xmm0, Xmm::Xmm1),
                _ => {}
            }
            self.asm.movq_r_xmm(Reg::Rax, Xmm::Xmm0);
            return;
        }

        match op {
            BinaryOp::Add => self.asm.add_rr(Reg::Rax, Reg::Rdx),
            BinaryOp::Sub => self.asm.sub_rr(Reg::Rax, Reg::Rdx),
            BinaryOp::Mul => self.asm.imul_rr(Reg::Rax, Reg::Rdx),
            BinaryOp::Div => {
                self.asm.mov_rr(Reg::Rcx, Reg::Rdx);
                if *ty == Ty::U8 {
                    self.asm.mov_ri64(Reg::Rdx, 0);
                    self.asm.div_r(Reg::Rcx);
                } else {
                    self.asm.cqo();
                    self.asm.idiv_r(Reg::Rcx);
                }
            }
            BinaryOp::Mod => {
                self.asm.mov_rr(Reg::Rcx, Reg::Rdx);
                if *ty == Ty::U8 {
                    self.asm.mov_ri64(Reg::Rdx, 0);
                    self.asm.div_r(Reg::Rcx);
                } else {
                    self.asm.cqo();
                    self.asm.idiv_r(Reg::Rcx);
                }
                self.asm.mov_rr(Reg::Rax, Reg::Rdx);
            }
            BinaryOp::BitAnd => self.asm.and_rr(Reg::Rax, Reg::Rdx),
            BinaryOp::BitOr => self.asm.or_rr(Reg::Rax, Reg::Rdx),
            BinaryOp::BitXor => self.asm.xor_rr(Reg::Rax, Reg::Rdx),
            BinaryOp::Shl => {
                self.asm.mov_rr(Reg::Rcx, Reg::Rdx);
                self.asm.shl_cl(Reg::Rax);
            }
            BinaryOp::Shr => {
                self.asm.mov_rr(Reg::Rcx, Reg::Rdx);
                if *ty == Ty::U8 {
                    self.asm.shr_cl(Reg::Rax);
                } else {
                    self.asm.sar_cl(Reg::Rax);
                }
            }
            _ => {}
        }

        if *ty == Ty::U8 {
            self.asm.movzx_rr8(Reg::Rax, Reg::Rax);
        }
    }

    fn stage_one_arg(&mut self, arg: &'a Expr, expected_ty: Option<&Ty>) -> Result<(i32, Ty)> {
        let expr_ty = self
            .analysis
            .expr_type(arg.id)
            .cloned()
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing arg ty", None))?;
        let dst_ty = match expected_ty {
            Some(et) if *et == Ty::Any => Ty::Any,
            Some(et) if matches!(et, Ty::Closure(_, _) | Ty::Interface(_)) => et.clone(),
            _ => expr_ty,
        };
        let l = type_layout(self.analysis, &dst_ty);
        let slot = self.alloc_frame_slot(l.size, l.align);
        if is_aggregate(self.analysis, &dst_ty) {
            self.emit_expr_into_typed(arg, &dst_ty, slot)?;
        } else {
            self.emit_expr_scalar(arg)?;
            self.emit_store_scalar(Reg::Rbp, slot, Reg::Rax, &dst_ty);
        }
        Ok((slot, dst_ty))
    }

    fn stage_call_args(
        &mut self,
        expr_id: NodeId,
        target: &CallTarget,
        args: &'a [Expr],
    ) -> Result<Vec<(i32, Ty)>> {
        if let Some(plan) = self.analysis.printf_interp(expr_id).cloned() {
            let ro_off = self.asm.add_rodata_str(plan.template.as_bytes());
            let str_slot = self.alloc_frame_slot(16, 8);
            self.asm
                .lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(ro_off));
            self.asm.mov_mr64(Reg::Rbp, str_slot, Reg::Rax);
            self.asm.mov_ri64(Reg::Rax, plan.template.len() as i64);
            self.asm.mov_mr64(Reg::Rbp, str_slot + 8, Reg::Rax);

            let slice_slot = self.alloc_frame_slot(24, 8);
            if plan.args.is_empty() {
                self.asm.mov_ri64(Reg::Rax, 0);
                self.asm.mov_mr64(Reg::Rbp, slice_slot, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 8, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 16, Reg::Rax);
            } else {
                let n = plan.args.len();
                let arr_off = self.alloc_frame_slot(24 * n, 8);
                for (i, (sym, sym_ty)) in plan.args.iter().enumerate() {
                    let item_off = arr_off + (i * 24) as i32;
                    self.emit_box_symbol_to_any(*sym, sym_ty, item_off)?;
                }
                self.asm.sub_ri32_patchable(Reg::Rsp, 32);
                self.asm.lea(Reg::Rax, Reg::Rbp, arr_off);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, 24);
                self.asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, n as i64);
                self.asm.mov_mr64(Reg::Rsp, 16, Reg::Rax);
                self.asm.call_label(self.rt.slice_dup);
                self.asm.add_ri32(Reg::Rsp, 32);

                self.asm.mov_mr64(Reg::Rbp, slice_slot, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, n as i64);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 8, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 16, Reg::Rax);
            }
            return Ok(vec![
                (str_slot, Ty::Str),
                (slice_slot, Ty::Slice(Box::new(Ty::Any))),
            ]);
        }

        let expected_params: Vec<Ty> = match target {
            CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => self.analysis.functions
                [fn_id.0 as usize]
                .param_types
                .clone(),
            CallTarget::Indirect(Ty::Fn(ps, _)) | CallTarget::Closure(ps, _) => ps.clone(),
            CallTarget::ClassCtor { class_id, .. } => self.analysis.classes[class_id.0 as usize]
                .ctor_params
                .clone(),
            CallTarget::Method { fn_id, .. } => {
                let ps = &self.analysis.functions[fn_id.0 as usize].param_types;
                if ps.len() > 1 {
                    ps[1..].to_vec()
                } else {
                    Vec::new()
                }
            }
            CallTarget::InterfaceMethod {
                iface_id,
                method_index,
            } => self.analysis.interfaces[iface_id.0 as usize].methods[*method_index as usize]
                .param_types
                .clone(),
            CallTarget::Indirect(_) => Vec::new(),
        };

        if let Some(vcall) = self.analysis.variadic_call(expr_id).cloned() {
            let mut staged = Vec::with_capacity(vcall.fixed_count + 1);
            for (i, arg) in args[..vcall.fixed_count].iter().enumerate() {
                staged.push(self.stage_one_arg(arg, expected_params.get(i))?);
            }
            let tail = &args[vcall.fixed_count..];
            let slice_slot = self.alloc_frame_slot(24, 8);
            if tail.is_empty() {
                self.asm.mov_ri64(Reg::Rax, 0);
                self.asm.mov_mr64(Reg::Rbp, slice_slot, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 8, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 16, Reg::Rax);
            } else {
                let elem_l = type_layout(self.analysis, &vcall.elem_ty);
                let arr_off = self.alloc_frame_slot(elem_l.size * tail.len(), elem_l.align);
                for (i, arg) in tail.iter().enumerate() {
                    let item_off = arr_off + (i * elem_l.size) as i32;
                    if is_aggregate(self.analysis, &vcall.elem_ty) {
                        self.emit_expr_into_typed(arg, &vcall.elem_ty, item_off)?;
                    } else {
                        self.emit_expr_scalar(arg)?;
                        self.emit_store_scalar(Reg::Rbp, item_off, Reg::Rax, &vcall.elem_ty);
                    }
                }
                self.asm.sub_ri32_patchable(Reg::Rsp, 32);
                self.asm.lea(Reg::Rax, Reg::Rbp, arr_off);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, elem_l.size as i64);
                self.asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, tail.len() as i64);
                self.asm.mov_mr64(Reg::Rsp, 16, Reg::Rax);
                self.asm.call_label(self.rt.slice_dup);
                self.asm.add_ri32(Reg::Rsp, 32);

                self.asm.mov_mr64(Reg::Rbp, slice_slot, Reg::Rax);
                self.asm.mov_ri64(Reg::Rax, tail.len() as i64);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 8, Reg::Rax);
                self.asm.mov_mr64(Reg::Rbp, slice_slot + 16, Reg::Rax);
            }
            staged.push((slice_slot, Ty::Slice(Box::new(vcall.elem_ty))));
            return Ok(staged);
        }

        let mut staged = Vec::with_capacity(args.len());
        for (i, arg) in args.iter().enumerate() {
            staged.push(self.stage_one_arg(arg, expected_params.get(i))?);
        }
        Ok(staged)
    }

    fn emit_call(
        &mut self,
        expr_id: NodeId,
        callee: &'a Expr,
        args: &'a [Expr],
        sret_rbp_off: Option<i32>,
    ) -> Result<()> {
        let target = self
            .analysis
            .call_target(expr_id)
            .cloned()
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing call target", None))?;

        // Stack class constructor: `ClassName(args...)` -> writes directly into `sret_rbp_off`.
        if let CallTarget::ClassCtor { class_id, ctor_fn } = target {
            let cl = class_layout(self.analysis, class_id);
            let dst = match sret_rbp_off {
                Some(off) => off,
                None => self.alloc_frame_slot(cl.size, cl.align),
            };
            // Zero-initialize stack object.
            let mut zoff = 0usize;
            self.asm.mov_ri64(Reg::Rax, 0);
            while zoff + 8 <= cl.size {
                self.asm.mov_mr64(Reg::Rbp, dst + zoff as i32, Reg::Rax);
                zoff += 8;
            }
            while zoff < cl.size {
                self.asm.mov_mr8(Reg::Rbp, dst + zoff as i32, Reg::Rax);
                zoff += 1;
            }
            if let Some(vt_off) = self.class_vtable_offsets[class_id.0 as usize] {
                self.asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(vt_off));
                self.asm.mov_mr64(Reg::Rbp, dst, Reg::Rax);
            }
            if let Some(cfid) = ctor_fn {
                let this_slot = self.alloc_frame_slot(8, 8);
                self.asm.lea(Reg::Rax, Reg::Rbp, dst);
                self.asm.mov_mr64(Reg::Rbp, this_slot, Reg::Rax);
                let mut staged = vec![(this_slot, Ty::Ptr(Box::new(Ty::Class(class_id))))];
                staged.extend(self.stage_call_args(expr_id, &target, args)?);
                self.emit_direct_staged_call(cfid, &staged, None);
            }
            return Ok(());
        }

        // Class method or interface method call: `receiver.method(args...)`.
        if let CallTarget::Method {
            fn_id,
            receiver_needs_addr,
            is_virtual,
            vtable_slot,
        } = target
        {
            let ExprKind::Field { base, .. } = &callee.kind else {
                return Err(self.err(codes::INTERNAL_INVARIANT, "method callee not field", None));
            };
            let this_slot = self.alloc_frame_slot(8, 8);
            if matches!(base.kind, ExprKind::Super) {
                let sym = self
                    .analysis
                    .resolution(base.id)
                    .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "unresolved super", None))?;
                self.emit_sym_addr(sym)?;
                self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0);
                self.asm.mov_mr64(Reg::Rbp, this_slot, Reg::Rax);
            } else if receiver_needs_addr {
                if self.is_lvalue_expr(base) {
                    self.emit_lvalue_addr(base)?;
                    self.asm.mov_mr64(Reg::Rbp, this_slot, Reg::Rax);
                } else {
                    let bty = self
                        .analysis
                        .expr_type(base.id)
                        .cloned()
                        .unwrap_or(Ty::Void);
                    let bl = type_layout(self.analysis, &bty);
                    let tmp = self.alloc_frame_slot(bl.size, bl.align);
                    self.emit_expr_into(base, tmp)?;
                    self.asm.lea(Reg::Rax, Reg::Rbp, tmp);
                    self.asm.mov_mr64(Reg::Rbp, this_slot, Reg::Rax);
                }
            } else {
                self.emit_expr_scalar(base)?;
                self.asm.mov_mr64(Reg::Rbp, this_slot, Reg::Rax);
            }

            let mut staged = vec![(this_slot, Ty::Ptr(Box::new(Ty::Void)))];
            staged.extend(self.stage_call_args(expr_id, &target, args)?);

            let ret_ty = self
                .analysis
                .expr_type(expr_id)
                .cloned()
                .unwrap_or(Ty::Void);
            let has_sret = is_aggregate(self.analysis, &ret_ty);
            let actual_sret = if has_sret {
                Some(match sret_rbp_off {
                    Some(off) => off,
                    None => {
                        let l = type_layout(self.analysis, &ret_ty);
                        self.alloc_frame_slot(l.size, l.align)
                    }
                })
            } else {
                None
            };

            if !is_virtual {
                self.emit_direct_staged_call(fn_id, &staged, actual_sret);
                return Ok(());
            }

            let mut arg_bytes = if has_sret { 8 } else { 0 };
            let mut arg_stack_offs = Vec::with_capacity(staged.len());
            for (_, ty) in &staged {
                arg_stack_offs.push(arg_bytes);
                arg_bytes += arg_slot_size(self.analysis, ty);
            }
            let alloc_bytes = align_up(arg_bytes, 16);
            if alloc_bytes > 0 {
                self.asm.sub_ri32_patchable(Reg::Rsp, alloc_bytes as i32);
            }
            if let Some(sret_off) = actual_sret {
                self.asm.lea(Reg::Rax, Reg::Rbp, sret_off);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            }
            for ((src_off, ty), dst_rsp) in staged.iter().zip(arg_stack_offs.iter()) {
                let l = type_layout(self.analysis, ty);
                if is_aggregate(self.analysis, ty) {
                    self.asm.lea(Reg::Rdi, Reg::Rsp, *dst_rsp as i32);
                    self.asm.lea(Reg::Rsi, Reg::Rbp, *src_off);
                    self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
                } else {
                    self.emit_load_scalar(Reg::Rax, Reg::Rbp, *src_off, ty);
                    self.asm.mov_mr64(Reg::Rsp, *dst_rsp as i32, Reg::Rax);
                }
            }
            // Virtual dispatch: fn_ptr = *((*this_ptr) + 16 + vtable_slot * 8)
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, this_slot);
            self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0);
            self.asm
                .mov_rm64(Reg::Rax, Reg::Rax, (16 + vtable_slot * 8) as i32);
            self.asm.call_reg(Reg::Rax);
            if alloc_bytes > 0 {
                self.asm.add_ri32(Reg::Rsp, alloc_bytes as i32);
            }
            return Ok(());
        }

        if let CallTarget::InterfaceMethod { method_index, .. } = target {
            let ExprKind::Field { base, .. } = &callee.kind else {
                return Err(self.err(codes::INTERNAL_INVARIANT, "iface callee not field", None));
            };
            let iface_slot = self.alloc_frame_slot(16, 8);
            self.emit_expr_into(base, iface_slot)?;

            let mut staged = vec![(iface_slot, Ty::Ptr(Box::new(Ty::Void)))];
            staged.extend(self.stage_call_args(expr_id, &target, args)?);

            let ret_ty = self
                .analysis
                .expr_type(expr_id)
                .cloned()
                .unwrap_or(Ty::Void);
            let has_sret = is_aggregate(self.analysis, &ret_ty);
            let actual_sret = if has_sret {
                Some(match sret_rbp_off {
                    Some(off) => off,
                    None => {
                        let l = type_layout(self.analysis, &ret_ty);
                        self.alloc_frame_slot(l.size, l.align)
                    }
                })
            } else {
                None
            };

            let mut arg_bytes = if has_sret { 8 } else { 0 };
            let mut arg_stack_offs = Vec::with_capacity(staged.len());
            for (_, ty) in &staged {
                arg_stack_offs.push(arg_bytes);
                arg_bytes += arg_slot_size(self.analysis, ty);
            }
            let alloc_bytes = align_up(arg_bytes, 16);
            if alloc_bytes > 0 {
                self.asm.sub_ri32_patchable(Reg::Rsp, alloc_bytes as i32);
            }
            if let Some(sret_off) = actual_sret {
                self.asm.lea(Reg::Rax, Reg::Rbp, sret_off);
                self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            }
            for ((src_off, ty), dst_rsp) in staged.iter().zip(arg_stack_offs.iter()) {
                let l = type_layout(self.analysis, ty);
                if is_aggregate(self.analysis, ty) {
                    self.asm.lea(Reg::Rdi, Reg::Rsp, *dst_rsp as i32);
                    self.asm.lea(Reg::Rsi, Reg::Rbp, *src_off);
                    self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
                } else {
                    self.emit_load_scalar(Reg::Rax, Reg::Rbp, *src_off, ty);
                    self.asm.mov_mr64(Reg::Rsp, *dst_rsp as i32, Reg::Rax);
                }
            }
            // Interface dispatch: fn_ptr = *(iface.itable_ptr + method_index * 8)
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, iface_slot + 8);
            self.asm
                .mov_rm64(Reg::Rax, Reg::Rax, (method_index * 8) as i32);
            self.asm.call_reg(Reg::Rax);
            if alloc_bytes > 0 {
                self.asm.add_ri32(Reg::Rsp, alloc_bytes as i32);
            }
            return Ok(());
        }

        // Evaluate indirect callee pointer BEFORE reserving stack args (into a frame slot).
        let indirect_slot = match &target {
            CallTarget::Direct(_) | CallTarget::Lambda(_) => None,
            CallTarget::Indirect(_) => {
                self.emit_expr_scalar(callee)?;
                let slot = self.alloc_frame_slot(8, 8);
                self.asm.mov_mr64(Reg::Rbp, slot, Reg::Rax);
                Some(slot)
            }
            CallTarget::Closure(_, _) => {
                let slot = self.alloc_frame_slot(16, 8);
                self.emit_expr_into(callee, slot)?;
                Some(slot)
            }
            _ => None,
        };

        // Evaluate all arguments into dedicated `[rbp - off]` staging slots first
        // so nested calls never disturb the outgoing argument stack area!
        let mut staged = self.stage_call_args(expr_id, &target, args)?;
        if let (CallTarget::Closure(_, _), Some(cslot)) = (&target, indirect_slot) {
            staged.push((cslot + 8, Ty::Ptr(Box::new(Ty::Void))));
        }

        let ret_ty = self
            .analysis
            .expr_type(expr_id)
            .cloned()
            .unwrap_or(Ty::Void);
        let has_sret = is_aggregate(self.analysis, &ret_ty);
        let actual_sret = if has_sret {
            Some(match sret_rbp_off {
                Some(off) => off,
                None => {
                    let l = type_layout(self.analysis, &ret_ty);
                    self.alloc_frame_slot(l.size, l.align)
                }
            })
        } else {
            None
        };

        let mut arg_bytes = if has_sret { 8 } else { 0 };
        let mut arg_stack_offs = Vec::with_capacity(staged.len());
        for (_, ty) in &staged {
            arg_stack_offs.push(arg_bytes);
            arg_bytes += arg_slot_size(self.analysis, ty);
        }
        let alloc_bytes = align_up(arg_bytes, 16);

        if alloc_bytes > 0 {
            self.asm.sub_ri32_patchable(Reg::Rsp, alloc_bytes as i32);
        }
        if let Some(sret_off) = actual_sret {
            self.asm.lea(Reg::Rax, Reg::Rbp, sret_off);
            self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
        }
        for ((src_off, ty), dst_rsp) in staged.iter().zip(arg_stack_offs.iter()) {
            let l = type_layout(self.analysis, ty);
            if is_aggregate(self.analysis, ty) {
                self.asm.lea(Reg::Rdi, Reg::Rsp, *dst_rsp as i32);
                self.asm.lea(Reg::Rsi, Reg::Rbp, *src_off);
                self.emit_memcpy_regs(Reg::Rdi, Reg::Rsi, l.size);
            } else {
                self.emit_load_scalar(Reg::Rax, Reg::Rbp, *src_off, ty);
                self.asm.mov_mr64(Reg::Rsp, *dst_rsp as i32, Reg::Rax);
            }
        }

        match target {
            CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => {
                let lbl = self.fn_labels[fn_id.0 as usize];
                self.asm.call_label(lbl);
            }
            CallTarget::Indirect(_) | CallTarget::Closure(_, _) => {
                let slot = indirect_slot.unwrap();
                self.asm.mov_rm64(Reg::Rax, Reg::Rbp, slot);
                self.asm.call_reg(Reg::Rax);
            }
            _ => {}
        }

        if alloc_bytes > 0 {
            self.asm.add_ri32(Reg::Rsp, alloc_bytes as i32);
        }
        Ok(())
    }

    fn emit_if(
        &mut self,
        cond: &'a Expr,
        then_block: &'a Block,
        else_branch: Option<&'a ElseBranch>,
        dst: Option<(i32, Ty)>,
    ) -> Result<()> {
        let else_lbl = self.asm.new_label();
        let end_lbl = self.asm.new_label();

        self.emit_expr_scalar(cond)?;
        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, else_lbl);

        self.emit_branch_block(then_block, dst.as_ref())?;
        self.asm.jmp(end_lbl);

        self.asm.bind_label(else_lbl);
        if let Some(branch) = else_branch {
            match branch {
                ElseBranch::Block(blk) => self.emit_branch_block(blk, dst.as_ref())?,
                ElseBranch::If(else_if) => {
                    if let Some((off, ref dst_ty)) = dst {
                        self.emit_expr_into_typed(else_if, dst_ty, off)?;
                    } else {
                        self.emit_expr_scalar(else_if)?;
                    }
                }
            }
        }
        self.asm.bind_label(end_lbl);
        Ok(())
    }

    fn emit_branch_block(&mut self, block: &'a Block, dst: Option<&(i32, Ty)>) -> Result<()> {
        for stmt in &block.stmts {
            self.emit_stmt(stmt)?;
        }
        if let Some(tail) = &block.tail {
            if let Some((off, dst_ty)) = dst {
                self.emit_expr_into_typed(tail, dst_ty, *off)?;
            } else {
                self.emit_expr_scalar(tail)?;
            }
        }
        Ok(())
    }

    fn emit_match(
        &mut self,
        expr_id: NodeId,
        scrutinee: &'a Expr,
        arms: &'a [MatchArm],
        dst: Option<(i32, Ty)>,
    ) -> Result<()> {
        let plan = self
            .analysis
            .match_plan(expr_id)
            .cloned()
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing match plan", None))?;
        let scrut_ty = self
            .analysis
            .expr_type(scrutinee.id)
            .cloned()
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing scrutinee ty", None))?;
        let sl = type_layout(self.analysis, &scrut_ty);
        let scrut_slot = self.alloc_frame_slot(sl.size, sl.align);
        if is_aggregate(self.analysis, &scrut_ty) {
            self.emit_expr_into(scrutinee, scrut_slot)?;
        } else {
            self.emit_expr_scalar(scrutinee)?;
            self.emit_store_scalar(Reg::Rbp, scrut_slot, Reg::Rax, &scrut_ty);
        }

        let end_lbl = self.asm.new_label();

        for (arm, pat) in arms.iter().zip(plan.arms.iter()) {
            let next_lbl = self.asm.new_label();
            match pat {
                ResolvedPattern::Wildcard => {}
                ResolvedPattern::Binding(sym) => {
                    self.emit_init_sym_from_rbp_slot(*sym, scrut_slot, &scrut_ty);
                }
                ResolvedPattern::TypedBinding { ty, symbol } => {
                    let expected_tag = any_type_tag(ty).ok_or_else(|| {
                        self.err(
                            codes::INTERNAL_INVARIANT,
                            "unsupported typed pattern on `any`",
                            None,
                        )
                    })?;
                    self.asm.mov_rm64(Reg::Rax, Reg::Rbp, scrut_slot);
                    self.asm.mov_ri64(Reg::Rdx, expected_tag);
                    self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
                    self.asm.jcc(Cond::Ne, next_lbl);

                    let b_ty = self.analysis.symbols[symbol.0 as usize].ty.clone();
                    self.emit_init_sym_from_rbp_slot(*symbol, scrut_slot + 8, &b_ty);
                }
                ResolvedPattern::EnumVariant {
                    enum_id,
                    variant_index,
                    binding,
                } => {
                    let el = enum_layout(self.analysis, *enum_id);
                    let tag = self.analysis.enums[enum_id.0 as usize].variants
                        [*variant_index as usize]
                        .tag;
                    self.asm.movsxd_rm32(Reg::Rax, Reg::Rbp, scrut_slot);
                    self.asm.cmp_ri32(Reg::Rax, tag as i32);
                    self.asm.jcc(Cond::Ne, next_lbl);

                    if let Some(sym) = binding {
                        let b_ty = self.analysis.symbols[sym.0 as usize].ty.clone();
                        let p_off = scrut_slot + el.payload_offset as i32;
                        self.emit_init_sym_from_rbp_slot(*sym, p_off, &b_ty);
                    }
                }
                ResolvedPattern::Literal(lit) => match (&scrut_ty, lit) {
                    (Ty::Str, Literal::Str(s)) => {
                        let ro_off = self.asm.add_rodata_str(s.as_bytes());
                        self.asm.sub_ri32_patchable(Reg::Rsp, 32);
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, scrut_slot);
                        self.asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, scrut_slot + 8);
                        self.asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
                        self.asm
                            .lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(ro_off));
                        self.asm.mov_mr64(Reg::Rsp, 16, Reg::Rax);
                        self.asm.mov_ri64(Reg::Rax, s.len() as i64);
                        self.asm.mov_mr64(Reg::Rsp, 24, Reg::Rax);
                        self.asm.call_label(self.rt.str_eq);
                        self.asm.add_ri32(Reg::Rsp, 32);
                        self.asm.test_rr(Reg::Rax, Reg::Rax);
                        self.asm.jcc(Cond::E, next_lbl);
                    }
                    (Ty::Slice(_), Literal::Null) => {
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, scrut_slot);
                        self.asm.test_rr(Reg::Rax, Reg::Rax);
                        self.asm.jcc(Cond::Ne, next_lbl);
                        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, scrut_slot + 8);
                        self.asm.test_rr(Reg::Rax, Reg::Rax);
                        self.asm.jcc(Cond::Ne, next_lbl);
                    }
                    _ => {
                        self.emit_load_scalar(Reg::Rax, Reg::Rbp, scrut_slot, &scrut_ty);
                        let rhs_val: i64 = match lit {
                            Literal::Int(v) => *v,
                            Literal::Float(v) => v.to_bits() as i64,
                            Literal::Bool(b) => i64::from(*b),
                            Literal::Null => 0,
                            Literal::Str(_) => 0,
                        };
                        self.asm.mov_ri64(Reg::Rdx, rhs_val);
                        self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
                        self.asm.jcc(Cond::Ne, next_lbl);
                    }
                },
            }

            if let Some((off, ref dst_ty)) = dst {
                self.emit_expr_into_typed(&arm.body, dst_ty, off)?;
            } else {
                self.emit_expr_scalar(&arm.body)?;
            }
            self.asm.jmp(end_lbl);
            self.asm.bind_label(next_lbl);
        }

        self.asm.bind_label(end_lbl);
        Ok(())
    }

    fn resolve_ast_ty(&self, ty: &crate::ast::Type) -> Result<Ty> {
        use crate::ast::TypeKind;
        Ok(match &ty.kind {
            TypeKind::Int => Ty::Int,
            TypeKind::U8 => Ty::U8,
            TypeKind::Float => Ty::Float,
            TypeKind::Bool => Ty::Bool,
            TypeKind::Str => Ty::Str,
            TypeKind::Void => Ty::Void,
            TypeKind::Any => Ty::Any,
            TypeKind::Ptr(i) => Ty::Ptr(Box::new(self.resolve_ast_ty(i)?)),
            TypeKind::Slice(i) => Ty::Slice(Box::new(self.resolve_ast_ty(i)?)),
            TypeKind::Tuple(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    out.push(self.resolve_ast_ty(it)?);
                }
                Ty::Tuple(out)
            }
            TypeKind::Fn { params, ret } => {
                let mut ps = Vec::with_capacity(params.len());
                for p in params {
                    ps.push(self.resolve_ast_ty(p)?);
                }
                Ty::Fn(ps, Box::new(self.resolve_ast_ty(ret)?))
            }
            TypeKind::Closure { params, ret } => {
                let mut ps = Vec::with_capacity(params.len());
                for p in params {
                    ps.push(self.resolve_ast_ty(p)?);
                }
                Ty::Closure(ps, Box::new(self.resolve_ast_ty(ret)?))
            }
            TypeKind::Named(name) | TypeKind::Generic { name, .. } => {
                if let Some(s) = self.analysis.structs.iter().find(|s| s.name == *name) {
                    Ty::Struct(s.id)
                } else if let Some(e) = self.analysis.enums.iter().find(|e| e.name == *name) {
                    Ty::Enum(e.id)
                } else if let Some(c) = self.analysis.classes.iter().find(|c| c.name == *name) {
                    Ty::Class(c.id)
                } else if let Some(i) = self.analysis.interfaces.iter().find(|i| i.name == *name) {
                    Ty::Interface(i.id)
                } else {
                    return Err(self.err(
                        codes::INTERNAL_INVARIANT,
                        format!("unknown type '{name}'"),
                        Some(ty.span),
                    ));
                }
            }
        })
    }

    /// RTTI check: input `rax = *Class`, output `rax = 1` if instance is `target_cid` or subclass, else `0`.
    fn emit_rtti_is_class(&mut self, target_cid: ClassId) {
        let Some(target_ti_off) = self.class_typeinfo_offsets[target_cid.0 as usize] else {
            self.asm.mov_ri64(Reg::Rax, 0);
            return;
        };
        let false_lbl = self.asm.new_label();
        let true_lbl = self.asm.new_label();
        let loop_lbl = self.asm.new_label();
        let done_lbl = self.asm.new_label();

        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, false_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // vptr
        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, false_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // ti = vptr[0]
        self.asm
            .lea_rip_reloc(Reg::Rdx, RelocTarget::Data(target_ti_off));

        self.asm.bind_label(loop_lbl);
        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, false_lbl);
        self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
        self.asm.jcc(Cond::E, true_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 24); // ti = ti.base_type
        self.asm.jmp(loop_lbl);

        self.asm.bind_label(true_lbl);
        self.asm.mov_ri64(Reg::Rax, 1);
        self.asm.jmp(done_lbl);
        self.asm.bind_label(false_lbl);
        self.asm.mov_ri64(Reg::Rax, 0);
        self.asm.bind_label(done_lbl);
    }

    /// RTTI check: input `rax = *Class`, output `rax = 1` if instance implements `target_iid`, else `0`.
    fn emit_rtti_is_iface(&mut self, target_iid: InterfaceId) {
        let target_ti_off = self.iface_typeinfo_offsets[target_iid.0 as usize];
        let false_lbl = self.asm.new_label();
        let true_lbl = self.asm.new_label();
        let loop_lbl = self.asm.new_label();
        let done_lbl = self.asm.new_label();

        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, false_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // vptr
        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, false_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // ti
        self.asm.mov_rm64(Reg::Rcx, Reg::Rax, 32); // iface_count
        self.asm.mov_rm64(Reg::Rsi, Reg::Rax, 40); // ifaces_ptr
        self.asm
            .lea_rip_reloc(Reg::Rdx, RelocTarget::Data(target_ti_off));

        self.asm.bind_label(loop_lbl);
        self.asm.test_rr(Reg::Rcx, Reg::Rcx);
        self.asm.jcc(Cond::E, false_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rsi, 0); // entry.iface_type
        self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
        self.asm.jcc(Cond::E, true_lbl);
        self.asm.add_ri32(Reg::Rsi, 16);
        self.asm.add_ri32(Reg::Rcx, -1);
        self.asm.jmp(loop_lbl);

        self.asm.bind_label(true_lbl);
        self.asm.mov_ri64(Reg::Rax, 1);
        self.asm.jmp(done_lbl);
        self.asm.bind_label(false_lbl);
        self.asm.mov_ri64(Reg::Rax, 0);
        self.asm.bind_label(done_lbl);
    }

    /// Dynamic `*Base as Interface`: writes `{ data_ptr, itable_ptr }` or `{ 0, 0 }` into `[rbp + dst_off]`.
    fn emit_dynamic_iface_cast(
        &mut self,
        inner: &'a Expr,
        target_iid: InterfaceId,
        dst_off: i32,
    ) -> Result<()> {
        let target_ti_off = self.iface_typeinfo_offsets[target_iid.0 as usize];
        self.emit_expr_scalar(inner)?;
        let ptr_slot = self.alloc_frame_slot(8, 8);
        self.asm.mov_mr64(Reg::Rbp, ptr_slot, Reg::Rax);

        let fail_lbl = self.asm.new_label();
        let found_lbl = self.asm.new_label();
        let loop_lbl = self.asm.new_label();
        let done_lbl = self.asm.new_label();

        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, fail_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // vptr
        self.asm.test_rr(Reg::Rax, Reg::Rax);
        self.asm.jcc(Cond::E, fail_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // ti
        self.asm.mov_rm64(Reg::Rcx, Reg::Rax, 32); // iface_count
        self.asm.mov_rm64(Reg::Rsi, Reg::Rax, 40); // ifaces_ptr
        self.asm
            .lea_rip_reloc(Reg::Rdx, RelocTarget::Data(target_ti_off));

        self.asm.bind_label(loop_lbl);
        self.asm.test_rr(Reg::Rcx, Reg::Rcx);
        self.asm.jcc(Cond::E, fail_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rsi, 0);
        self.asm.cmp_rr(Reg::Rax, Reg::Rdx);
        self.asm.jcc(Cond::E, found_lbl);
        self.asm.add_ri32(Reg::Rsi, 16);
        self.asm.add_ri32(Reg::Rcx, -1);
        self.asm.jmp(loop_lbl);

        self.asm.bind_label(found_lbl);
        self.asm.mov_rm64(Reg::Rax, Reg::Rbp, ptr_slot);
        self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
        self.asm.mov_rm64(Reg::Rax, Reg::Rsi, 8); // entry.itable_ptr
        self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
        self.asm.jmp(done_lbl);

        self.asm.bind_label(fail_lbl);
        self.asm.mov_ri64(Reg::Rax, 0);
        self.asm.mov_mr64(Reg::Rbp, dst_off, Reg::Rax);
        self.asm.mov_mr64(Reg::Rbp, dst_off + 8, Reg::Rax);
        self.asm.bind_label(done_lbl);
        Ok(())
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn any_type_tag(ty: &Ty) -> Option<i64> {
    match ty {
        Ty::Int => Some(0),
        Ty::U8 => Some(1),
        Ty::Float => Some(2),
        Ty::Bool => Some(3),
        Ty::Str => Some(4),
        _ => None,
    }
}
