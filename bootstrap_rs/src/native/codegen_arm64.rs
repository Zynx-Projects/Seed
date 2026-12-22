//! Direct AST+Analysis -> AArch64 machine code generator for macOS ARM64.
//!
//! Shares [`crate::native::layout`] and the exact uniform `[x29, #off]` frame &
//! stack-slot ABI model as `codegen_x64`, keeping `sp` 16-byte aligned across
//! every instruction and call.

use crate::ast::{
    AssignOp, BinaryOp, Block, ClassDecl, ElseBranch, Expr, ExprKind, FnBody, FnDecl, Item,
    LambdaBody, LambdaExpr, Literal, MatchArm, NodeId, Program, Stmt, StmtKind, UnaryOp,
};
use crate::native::arm64_asm::{
    AReg, Arm64Emitter, Arm64Image, ArmCond, ArmLabel, ArmRelocTarget, VReg,
};
use crate::native::codes;
use crate::native::dwarf::{DebugFunc, DebugLocal, DebugMetadata};
use crate::native::layout::{
    align_up, arg_slot_size, class_layout, closure_env_layout, enum_layout, is_aggregate,
    struct_layout, tuple_layout, type_layout,
};
use crate::native::runtime_arm64::{emit_runtime_arm64, ArmRuntimeLabels};
use crate::sema::{
    Analysis, AssignResolution, BuiltinField, CallTarget, CastKind, ClassId, DeferExitKind,
    FieldKind, FnId, ForRangeMode, FunctionKind, InterfaceId, ResolvedPattern, ScopeCleanup,
    SymbolId, SymbolKind, Ty,
};
use crate::span::{Diagnostic, Diagnostics, Result, Severity, SourceMap, Span};

#[derive(Clone, Copy)]
struct LoopLabels {
    break_lbl: ArmLabel,
    continue_lbl: ArmLabel,
}

#[derive(Clone)]
struct DeferSlotInfo {
    stmt_id: NodeId,
    callee_fp_off: Option<i32>,
    arg_slots: Vec<(i32, Ty)>,
}

/// Compile a type-checked Zynx program directly to an [`Arm64Image`].
pub fn compile_arm64(program: &Program, analysis: &Analysis) -> Result<Arm64Image> {
    compile_arm64_with_debug(program, analysis, None, false)
}

/// Compile a Zynx program to an [`Arm64Image`] with optional DWARF v4 debug info.
pub fn compile_arm64_with_debug(
    program: &Program,
    analysis: &Analysis,
    source_map: Option<&SourceMap>,
    emit_debug: bool,
) -> Result<Arm64Image> {
    compile_arm64_ex(program, analysis, source_map, emit_debug, false, false)
}

/// Compile a Zynx program or library to an [`Arm64Image`].
pub fn compile_arm64_ex(
    program: &Program,
    analysis: &Analysis,
    source_map: Option<&SourceMap>,
    emit_debug: bool,
    library_mode: bool,
    allow_external_c: bool,
) -> Result<Arm64Image> {
    let mut cg = CodegenArm64::new(
        program,
        analysis,
        source_map,
        emit_debug,
        library_mode,
        allow_external_c,
    );
    cg.compile()
}

struct CodegenArm64<'a> {
    program: &'a Program,
    analysis: &'a Analysis,
    asm: Arm64Emitter,
    rt: ArmRuntimeLabels,
    fn_labels: Vec<ArmLabel>,
    global_offsets: Vec<usize>,
    iface_typeinfo_offsets: Vec<usize>,
    class_typeinfo_offsets: Vec<Option<usize>>,
    class_vtable_offsets: Vec<Option<usize>>,
    class_ifaces_arr_offsets: Vec<Option<usize>>,
    class_itable_offsets: Vec<(ClassId, InterfaceId, usize)>,
    sym_fp_offs: Vec<Option<i32>>,
    frame_bytes: usize,
    cur_ret_ty: Ty,
    cur_fn_id: Option<FnId>,
    cur_env_fp_off: Option<i32>,
    loops: Vec<LoopLabels>,
    fn_goto_labels: Vec<ArmLabel>,
    defer_nodes: Vec<(NodeId, &'a Expr)>,
    lambda_nodes: Vec<(NodeId, &'a LambdaExpr)>,
    defer_slots: Vec<DeferSlotInfo>,
    source_map: Option<&'a SourceMap>,
    debug: Option<DebugMetadata>,
    library_mode: bool,
    allow_external_c: bool,
    external_c_fns: Vec<FnId>,
    exports: Vec<(String, usize)>,
    extern_calls: Vec<(String, usize)>,
}

impl<'a> CodegenArm64<'a> {
    fn new(
        program: &'a Program,
        analysis: &'a Analysis,
        source_map: Option<&'a SourceMap>,
        emit_debug: bool,
        library_mode: bool,
        allow_external_c: bool,
    ) -> Self {
        let mut asm = Arm64Emitter::new();
        let rt = ArmRuntimeLabels::alloc(&mut asm);
        Self {
            program,
            analysis,
            asm,
            rt,
            fn_labels: Vec::new(),
            global_offsets: Vec::new(),
            iface_typeinfo_offsets: Vec::new(),
            class_typeinfo_offsets: Vec::new(),
            class_vtable_offsets: Vec::new(),
            class_ifaces_arr_offsets: Vec::new(),
            class_itable_offsets: Vec::new(),
            sym_fp_offs: vec![None; analysis.symbols.len()],
            frame_bytes: 0,
            cur_ret_ty: Ty::Void,
            cur_fn_id: None,
            cur_env_fp_off: None,
            loops: Vec::new(),
            fn_goto_labels: Vec::new(),
            defer_nodes: Vec::new(),
            lambda_nodes: Vec::new(),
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
        let code_off = self.asm.code_len() as u32;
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
        let sym_offs = &self.sym_fp_offs;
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
            code: Some(code),
            severity: Severity::Error,
            message: msg.into(),
            span,
            notes: Vec::new(),
        })
    }

    fn compile(&mut self) -> Result<Arm64Image> {
        let entry_fn_id = if self.library_mode {
            self.analysis.entry_fn
        } else {
            let Some(id) = self.analysis.entry_fn else {
                return Err(self.err(
                    codes::MISSING_MAIN,
                    "native arm64 backend requires a `fn main()` entry point",
                    None,
                ));
            };
            Some(id)
        };

        self.collect_ast_nodes();

        for func in &self.analysis.functions {
            match &func.kind {
                FunctionKind::Extern { abi, .. } => {
                    let rt_lbl = match func.name.as_str() {
                        "print" => self.rt.print,
                        "eprint" => self.rt.eprint,
                        "read_byte" => self.rt.read_byte,
                        "alloc" => self.rt.alloc,
                        "free" => self.rt.free,
                        "str_free" => self.rt.str_free,
                        "copy_bytes" => self.rt.copy_bytes,
                        "exit_proc" => self.rt.exit_proc,
                        "os_id" => self.rt.os_id,
                        "arch_id" => self.rt.arch_id,
                        "realloc_bytes" => self.rt.realloc_bytes,
                        "str_from_parts" => self.rt.str_from_parts,
                        "arg_count" => self.rt.arg_count,
                        "arg_get" => self.rt.arg_get,
                        "env_get" => self.rt.env_get,
                        "read_file" => self.rt.read_file,
                        "write_file" => self.rt.write_file,
                        "append_file" => self.rt.append_file,
                        "file_exists" => self.rt.file_exists,
                        "file_size" => self.rt.file_size,
                        "remove_file" => self.rt.remove_file,
                        "rename_file" => self.rt.rename_file,
                        "is_dir" => self.rt.is_dir,
                        "is_file" => self.rt.is_file,
                        "is_symlink" => self.rt.is_symlink,
                        "mkdir" => self.rt.mkdir,
                        "rmdir" => self.rt.rmdir,
                        "dir_open" => self.rt.dir_open,
                        "dir_next_raw" => self.rt.dir_next_raw,
                        "dir_close" => self.rt.dir_close,
                        "getcwd_raw" => self.rt.getcwd_raw,
                        "chdir" => self.rt.chdir,
                        "run_cmd" => self.rt.run_cmd,
                        "run_cmd_capture_raw" => self.rt.run_cmd_capture_raw,
                        "clock_monotonic_ns" => self.rt.clock_monotonic_ns,
                        "sleep_ms" => self.rt.sleep_ms,
                        "atomic_add" => self.rt.atomic_add,
                        "atomic_cas" => self.rt.atomic_cas,
                        "thread_spawn" => self.rt.thread_spawn,
                        "thread_join" => self.rt.thread_join,
                        other => {
                            if abi == "c"
                                && (self.allow_external_c
                                    || self.library_mode
                                    || !self.analysis.link_libs.is_empty())
                            {
                                let stub_lbl = self.asm.new_label();
                                self.external_c_fns.push(func.id);
                                stub_lbl
                            } else {
                                return Err(self.err(
                                    codes::UNSUPPORTED_EXTERN,
                                    format!("unsupported @extern(\"{abi}\") function `{other}`"),
                                    Some(func.span),
                                ));
                            }
                        }
                    };
                    self.fn_labels.push(rt_lbl);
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

        for g in &self.analysis.globals {
            let layout = type_layout(self.analysis, &g.ty);
            let off = self.asm.alloc_data(layout.size.max(1), layout.align.max(1));
            self.global_offsets.push(off);
        }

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

        let entry_start = if self.library_mode {
            let dummy = self.asm.new_label();
            self.asm.bind_label(dummy);
            dummy
        } else {
            let entry_fn_id = entry_fn_id.expect("entry_fn validated above");
            let init_globals_label = self.asm.new_label();
            let entry_info = &self.analysis.functions[entry_fn_id.0 as usize];
            let main_returns_int = entry_info.ret == Ty::Int;
            let user_main_label = self.fn_labels[entry_fn_id.0 as usize];
            let entry_start = self.rt.entry_start;

            let rt = self.rt;
            emit_runtime_arm64(
                &mut self.asm,
                &rt,
                init_globals_label,
                user_main_label,
                main_returns_int,
            );

            self.emit_init_globals(init_globals_label)?;
            entry_start
        };

        let lambdas: Vec<(NodeId, &'a LambdaExpr)> = self.lambda_nodes.clone();
        for (expr_id, lambda) in lambdas {
            let fn_id = self.analysis.lifted_lambda(expr_id).ok_or_else(|| {
                self.err(codes::INTERNAL_INVARIANT, "missing lifted lambda id", None)
            })?;
            self.emit_lambda_fn(fn_id, lambda)?;
        }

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

        for (fn_id, decl) in &self.analysis.monomorphized_bodies {
            self.emit_user_fn(*fn_id, decl)?;
        }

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

        let asm = std::mem::take(&mut self.asm);
        let mut img = asm
            .finish(entry_start)
            .map_err(|msg| self.err(codes::INTERNAL_INVARIANT, msg, None))?;
        img.exports = std::mem::take(&mut self.exports);
        img.extern_calls = std::mem::take(&mut self.extern_calls);
        img.debug = self.debug.take();
        Ok(img)
    }

    fn emit_extern_c_stub(&mut self, fn_id: FnId) {
        let int_regs = [
            AReg::X0,
            AReg::X1,
            AReg::X2,
            AReg::X3,
            AReg::X4,
            AReg::X5,
            AReg::X6,
            AReg::X7,
        ];
        let fp_regs = [
            VReg::D0,
            VReg::D1,
            VReg::D2,
            VReg::D3,
            VReg::D4,
            VReg::D5,
            VReg::D6,
            VReg::D7,
        ];
        let func = &self.analysis.functions[fn_id.0 as usize];
        let lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.bind_label(lbl);
        self.asm.stp_fp_lr_pre();
        self.asm.mov_rr(AReg::X29, AReg::Sp);

        let mut int_i = 0usize;
        let mut fp_i = 0usize;
        let mut off = 16i32;
        for pty in &func.param_types {
            if *pty == Ty::Float {
                if fp_i < fp_regs.len() {
                    self.asm.ldr_64(AReg::X9, AReg::X29, off);
                    self.asm.fmov_gp_to_d(fp_regs[fp_i], AReg::X9);
                    fp_i += 1;
                }
            } else if int_i < int_regs.len() {
                self.asm.ldr_64(int_regs[int_i], AReg::X29, off);
                int_i += 1;
            }
            off += arg_slot_size(self.analysis, pty) as i32;
        }

        let call_off = self.asm.code.len();
        self.extern_calls.push((func.name.clone(), call_off));
        // Placeholder `BL +0` (patched by static linker or emitted as ARM64_RELOC_BRANCH26).
        self.asm
            .code
            .extend_from_slice(&0x9400_0000u32.to_le_bytes());

        if func.ret == Ty::Float {
            self.asm.fmov_d_to_gp(AReg::X0, VReg::D0);
        }
        self.asm.mov_rr(AReg::Sp, AReg::X29);
        self.asm.ldp_fp_lr_post();
        self.asm.ret();
    }

    fn emit_export_c_wrapper(&mut self, fn_id: FnId) {
        let int_regs = [
            AReg::X0,
            AReg::X1,
            AReg::X2,
            AReg::X3,
            AReg::X4,
            AReg::X5,
            AReg::X6,
            AReg::X7,
        ];
        let fp_regs = [
            VReg::D0,
            VReg::D1,
            VReg::D2,
            VReg::D3,
            VReg::D4,
            VReg::D5,
            VReg::D6,
            VReg::D7,
        ];
        let func = &self.analysis.functions[fn_id.0 as usize];
        let stub_off = self.asm.code.len();
        self.exports.push((func.name.clone(), stub_off));

        self.asm.stp_fp_lr_pre();
        self.asm.mov_rr(AReg::X29, AReg::Sp);
        let stack_bytes = align_up(func.param_types.len() * 8, 16).max(16);
        self.asm.add_ri64(AReg::Sp, AReg::Sp, -(stack_bytes as i64));

        let mut int_i = 0usize;
        let mut fp_i = 0usize;
        let mut off = 0i32;
        for pty in &func.param_types {
            if *pty == Ty::Float {
                if fp_i < fp_regs.len() {
                    self.asm.fmov_d_to_gp(AReg::X9, fp_regs[fp_i]);
                    self.asm.str_64(AReg::Sp, off, AReg::X9);
                    fp_i += 1;
                }
            } else if int_i < int_regs.len() {
                self.asm.str_64(AReg::Sp, off, int_regs[int_i]);
                int_i += 1;
            }
            off += arg_slot_size(self.analysis, pty) as i32;
        }

        let target_lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.bl(target_lbl);
        if func.ret == Ty::Float {
            self.asm.fmov_gp_to_d(VReg::D0, AReg::X0);
        }
        self.asm.mov_rr(AReg::Sp, AReg::X29);
        self.asm.ldp_fp_lr_post();
        self.asm.ret();
    }

    // -----------------------------------------------------------------------
    // AST collection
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
            StmtKind::Block(blk) => self.collect_block(blk),
            StmtKind::Loop { body } | StmtKind::While { body, .. } => {
                if let StmtKind::While { cond, .. } = &stmt.kind {
                    self.collect_expr(cond);
                }
                self.collect_block(body);
            }
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(i) = init {
                    self.collect_stmt(i);
                }
                if let Some(c) = cond {
                    self.collect_expr(c);
                }
                if let Some(s) = step {
                    self.collect_stmt(s);
                }
                self.collect_block(body);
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
            StmtKind::Return(Some(e)) | StmtKind::Expr(e) => self.collect_expr(e),
            StmtKind::Label(_)
            | StmtKind::Goto(_)
            | StmtKind::Return(None)
            | StmtKind::Break
            | StmtKind::Continue => {}
        }
    }

    fn collect_expr(&mut self, expr: &'a Expr) {
        match &expr.kind {
            ExprKind::Literal(_)
            | ExprKind::Ident(_)
            | ExprKind::Sizeof(_)
            | ExprKind::This
            | ExprKind::Super => {}
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Cast { expr: inner, .. }
            | ExprKind::Is { expr: inner, .. } => {
                self.collect_expr(inner);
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
                for arg in args {
                    self.collect_expr(arg);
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
                    LambdaBody::Block(blk) => self.collect_block(blk),
                    LambdaBody::Expr(e) => self.collect_expr(e),
                }
            }
            ExprKind::Block(blk) => self.collect_block(blk),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.collect_expr(cond);
                self.collect_block(then_block);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(blk) => self.collect_block(blk),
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
    // Frame slots & memory copy helpers
    // -----------------------------------------------------------------------

    fn alloc_frame_slot(&mut self, size: usize, align: usize) -> i32 {
        let s = size.max(1);
        let a = align.max(1);
        self.frame_bytes = align_up(self.frame_bytes + s, a);
        -(self.frame_bytes as i32)
    }

    /// Call runtime `alloc(bytes)` and return pointer in `X0`.
    fn emit_alloc_bytes(&mut self, bytes: usize) {
        self.asm.add_ri64(AReg::Sp, AReg::Sp, -16);
        self.asm.mov_ri64(AReg::X9, bytes.max(1) as i64);
        self.asm.str_64(AReg::Sp, 0, AReg::X9);
        self.asm.bl(self.rt.alloc);
        self.asm.add_ri64(AReg::Sp, AReg::Sp, 16);
    }

    fn alloc_sym_slot(&mut self, sym: SymbolId) -> i32 {
        let info = &self.analysis.symbols[sym.0 as usize];
        let ty = info.ty.clone();
        let is_boxed = info.is_boxed;
        let l = type_layout(self.analysis, &ty);
        if is_boxed {
            let off = self.alloc_frame_slot(8, 8);
            self.sym_fp_offs[sym.0 as usize] = Some(off);
            self.emit_alloc_bytes(8 + l.size.max(1));
            self.asm.str_64(AReg::X29, off, AReg::X0);
            self.asm.mov_ri64(AReg::X9, 1);
            self.asm.str_64(AReg::X0, 0, AReg::X9); // cell.rc = 1
            off
        } else {
            let off = self.alloc_frame_slot(l.size, l.align);
            self.sym_fp_offs[sym.0 as usize] = Some(off);
            off
        }
    }

    fn emit_store_to_sym(&mut self, sym: SymbolId, expr: &'a Expr) -> Result<()> {
        let info = self.analysis.symbols[sym.0 as usize].clone();
        let off = self.sym_fp_offs[sym.0 as usize]
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "unallocated symbol slot", None))?;
        if info.is_boxed {
            if is_aggregate(self.analysis, &info.ty) {
                let l = type_layout(self.analysis, &info.ty);
                let tmp = self.alloc_frame_slot(l.size, l.align);
                self.emit_expr_into_typed(expr, &info.ty, tmp)?;
                self.asm.ldr_64(AReg::X9, AReg::X29, off);
                self.asm.add_ri64(AReg::X9, AReg::X9, 8);
                self.asm.add_ri64(AReg::X10, AReg::X29, tmp as i64);
                self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
            } else {
                self.emit_expr_scalar(expr)?;
                self.asm.ldr_64(AReg::X9, AReg::X29, off);
                self.emit_store_scalar(AReg::X9, 8, AReg::X0, &info.ty);
            }
        } else if is_aggregate(self.analysis, &info.ty) {
            self.emit_expr_into_typed(expr, &info.ty, off)?;
        } else {
            self.emit_expr_scalar(expr)?;
            self.emit_store_scalar(AReg::X29, off, AReg::X0, &info.ty);
        }
        Ok(())
    }

    fn emit_init_sym_from_fp_slot(&mut self, sym: SymbolId, src_off: i32, ty: &Ty) {
        let dst_off = self.alloc_sym_slot(sym);
        let is_boxed = self.analysis.symbols[sym.0 as usize].is_boxed;
        let l = type_layout(self.analysis, ty);
        if is_boxed {
            if is_aggregate(self.analysis, ty) {
                self.asm.ldr_64(AReg::X9, AReg::X29, dst_off);
                self.asm.add_ri64(AReg::X9, AReg::X9, 8);
                self.asm.add_ri64(AReg::X10, AReg::X29, src_off as i64);
                self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
            } else {
                self.asm.ldr_64(AReg::X9, AReg::X29, dst_off);
                self.emit_load_scalar(AReg::X0, AReg::X29, src_off, ty);
                self.emit_store_scalar(AReg::X9, 8, AReg::X0, ty);
            }
        } else if is_aggregate(self.analysis, ty) {
            self.asm.add_ri64(AReg::X9, AReg::X29, dst_off as i64);
            self.asm.add_ri64(AReg::X10, AReg::X29, src_off as i64);
            self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
        } else {
            self.emit_load_scalar(AReg::X0, AReg::X29, src_off, ty);
            self.emit_store_scalar(AReg::X29, dst_off, AReg::X0, ty);
        }
    }

    /// Copy `size` bytes from `[src_reg]` to `[dst_reg]`. Clobbers `X13..=X15`.
    fn emit_memcpy_regs(&mut self, dst_reg: AReg, src_reg: AReg, size: usize) {
        if size == 0 {
            return;
        }
        // Snapshot pointers into X13 (dst) and X14 (src) safely even if aliasing occurs.
        if dst_reg == AReg::X14 && src_reg == AReg::X13 {
            self.asm.mov_rr(AReg::X15, src_reg);
            self.asm.mov_rr(AReg::X14, dst_reg);
            self.asm.mov_rr(AReg::X13, AReg::X14);
            self.asm.mov_rr(AReg::X14, AReg::X15);
        } else if src_reg == AReg::X13 {
            self.asm.mov_rr(AReg::X14, src_reg);
            if dst_reg != AReg::X13 {
                self.asm.mov_rr(AReg::X13, dst_reg);
            }
        } else {
            if dst_reg != AReg::X13 {
                self.asm.mov_rr(AReg::X13, dst_reg);
            }
            if src_reg != AReg::X14 {
                self.asm.mov_rr(AReg::X14, src_reg);
            }
        }

        if size <= 32 {
            let mut off = 0usize;
            while off + 8 <= size {
                self.asm.ldr_64(AReg::X15, AReg::X14, off as i32);
                self.asm.str_64(AReg::X13, off as i32, AReg::X15);
                off += 8;
            }
            while off < size {
                self.asm.ldrb(AReg::X15, AReg::X14, off as i32);
                self.asm.strb(AReg::X13, off as i32, AReg::X15);
                off += 1;
            }
            return;
        }

        self.asm.mov_ri64(AReg::X15, size as i64);
        let loop_lbl = self.asm.new_label();
        self.asm.bind_label(loop_lbl);
        self.asm.ldrb(AReg::X12, AReg::X14, 0);
        self.asm.strb(AReg::X13, 0, AReg::X12);
        self.asm.add_ri64(AReg::X13, AReg::X13, 1);
        self.asm.add_ri64(AReg::X14, AReg::X14, 1);
        self.asm.add_ri64(AReg::X15, AReg::X15, -1);
        self.asm.cbnz(AReg::X15, loop_lbl);
    }

    fn emit_store_scalar(&mut self, addr_reg: AReg, disp: i32, val_reg: AReg, ty: &Ty) {
        let sz = type_layout(self.analysis, ty).size;
        match sz {
            0 => {}
            1 => self.asm.strb(addr_reg, disp, val_reg),
            4 => self.asm.str_32(addr_reg, disp, val_reg),
            _ => self.asm.str_64(addr_reg, disp, val_reg),
        }
    }

    fn emit_load_scalar(&mut self, dst_reg: AReg, addr_reg: AReg, disp: i32, ty: &Ty) {
        let sz = type_layout(self.analysis, ty).size;
        match sz {
            0 => {}
            1 => self.asm.ldrb(dst_reg, addr_reg, disp),
            4 => self.asm.ldrs_32(dst_reg, addr_reg, disp),
            _ => self.asm.ldr_64(dst_reg, addr_reg, disp),
        }
    }

    // -----------------------------------------------------------------------
    // Function emission
    // -----------------------------------------------------------------------

    fn emit_init_globals(&mut self, label: ArmLabel) -> Result<()> {
        self.asm.bind_label(label);
        self.asm.stp_fp_lr_pre();
        self.asm.mov_rr(AReg::X29, AReg::Sp);
        let sub_patch = self.asm.emit_sub_sp_patchable();

        self.frame_bytes = 0;
        self.cur_ret_ty = Ty::Void;
        self.cur_fn_id = None;
        self.cur_env_fp_off = None;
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
                    None => continue,
                }
            } else {
                let Item::Global(decl) = &self.program.items[global.item_index] else {
                    continue;
                };
                &decl.init
            };
            let g_off = self.global_offsets[global.id.0 as usize];
            if is_aggregate(self.analysis, &global.ty) {
                let gl = type_layout(self.analysis, &global.ty);
                let tmp = self.alloc_frame_slot(gl.size, gl.align);
                self.emit_expr_into_typed(init_expr, &global.ty, tmp)?;
                self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(g_off));
                self.asm.add_ri64(AReg::X10, AReg::X29, tmp as i64);
                self.emit_memcpy_regs(AReg::X9, AReg::X10, gl.size);
            } else {
                self.emit_expr_scalar(init_expr)?;
                self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(g_off));
                self.emit_store_scalar(AReg::X9, 0, AReg::X0, &global.ty);
            }
        }

        // Populate interface TypeInfo records PIC-safely.
        for (i, iface) in self.analysis.interfaces.iter().enumerate() {
            let ti_off = self.iface_typeinfo_offsets[i];
            let ro_name = self.asm.add_rodata_cstr(iface.name.as_bytes());
            let hash = fnv1a_64_arm(iface.name.as_bytes()) as i64;
            self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(ti_off));
            self.asm.mov_ri64(AReg::X10, hash);
            self.asm.str_64(AReg::X9, 0, AReg::X10);
            self.asm
                .load_addr(AReg::X10, ArmRelocTarget::Rodata(ro_name));
            self.asm.str_64(AReg::X9, 8, AReg::X10);
            self.asm.mov_ri64(AReg::X10, iface.name.len() as i64);
            self.asm.str_64(AReg::X9, 16, AReg::X10);
        }

        // Populate polymorphic class TypeInfo, VTables, and ITables PIC-safely.
        for cinfo in &self.analysis.classes {
            let Some(ti_off) = self.class_typeinfo_offsets[cinfo.id.0 as usize] else {
                continue;
            };
            let vt_off = self.class_vtable_offsets[cinfo.id.0 as usize].unwrap();
            let ro_name = self.asm.add_rodata_cstr(cinfo.name.as_bytes());
            let hash = fnv1a_64_arm(cinfo.name.as_bytes()) as i64;

            self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(ti_off));
            self.asm.mov_ri64(AReg::X10, hash);
            self.asm.str_64(AReg::X9, 0, AReg::X10);
            self.asm
                .load_addr(AReg::X10, ArmRelocTarget::Rodata(ro_name));
            self.asm.str_64(AReg::X9, 8, AReg::X10);
            self.asm.mov_ri64(AReg::X10, cinfo.name.len() as i64);
            self.asm.str_64(AReg::X9, 16, AReg::X10);
            if let Some(bcid) = cinfo.base {
                if let Some(b_ti_off) = self.class_typeinfo_offsets[bcid.0 as usize] {
                    self.asm
                        .load_addr(AReg::X10, ArmRelocTarget::Data(b_ti_off));
                    self.asm.str_64(AReg::X9, 24, AReg::X10);
                }
            }
            self.asm.mov_ri64(AReg::X10, cinfo.interfaces.len() as i64);
            self.asm.str_64(AReg::X9, 32, AReg::X10);
            if let Some(arr_off) = self.class_ifaces_arr_offsets[cinfo.id.0 as usize] {
                self.asm.load_addr(AReg::X10, ArmRelocTarget::Data(arr_off));
                self.asm.str_64(AReg::X9, 40, AReg::X10);

                for (idx, &iid) in cinfo.interfaces.iter().enumerate() {
                    let it_off = self.find_itable_off(cinfo.id, iid).unwrap();
                    let iface_ti = self.iface_typeinfo_offsets[iid.0 as usize];
                    self.asm
                        .load_addr(AReg::X11, ArmRelocTarget::Data(arr_off + idx * 16));
                    self.asm
                        .load_addr(AReg::X10, ArmRelocTarget::Data(iface_ti));
                    self.asm.str_64(AReg::X11, 0, AReg::X10);
                    self.asm.load_addr(AReg::X10, ArmRelocTarget::Data(it_off));
                    self.asm.str_64(AReg::X11, 8, AReg::X10);

                    let iface = &self.analysis.interfaces[iid.0 as usize];
                    self.asm.load_addr(AReg::X11, ArmRelocTarget::Data(it_off));
                    for (mi, im) in iface.methods.iter().enumerate() {
                        if let Some(cm) = cinfo
                            .methods
                            .iter()
                            .find(|m| !m.is_static && m.name == im.name)
                        {
                            let lbl = self.fn_labels[cm.fn_id.0 as usize];
                            self.asm.adr_label(AReg::X10, lbl);
                            self.asm.str_64(AReg::X11, (mi * 8) as i32, AReg::X10);
                        }
                    }
                }
            }

            // VTable
            self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(vt_off));
            self.asm.load_addr(AReg::X10, ArmRelocTarget::Data(ti_off));
            self.asm.str_64(AReg::X9, 0, AReg::X10);
            if let Some(dfid) = cinfo.dtor_fn {
                let dlbl = self.fn_labels[dfid.0 as usize];
                self.asm.adr_label(AReg::X10, dlbl);
                self.asm.str_64(AReg::X9, 8, AReg::X10);
            }
            for (vi, &vfid) in cinfo.vtable_methods.iter().enumerate() {
                let vlbl = self.fn_labels[vfid.0 as usize];
                self.asm.adr_label(AReg::X10, vlbl);
                self.asm.str_64(AReg::X9, (16 + vi * 8) as i32, AReg::X10);
            }
        }

        let aligned = align_up(self.frame_bytes, 16) as u32;
        self.asm.patch_sub_sp(sub_patch, aligned);
        self.asm.mov_rr(AReg::Sp, AReg::X29);
        self.asm.ldp_fp_lr_post();
        self.asm.ret();
        Ok(())
    }

    fn begin_function(&mut self, fn_id: FnId) -> usize {
        let lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.bind_label(lbl);
        self.asm.stp_fp_lr_pre();
        self.asm.mov_rr(AReg::X29, AReg::Sp);
        let sub_patch = self.asm.emit_sub_sp_patchable();

        self.frame_bytes = 0;
        self.loops.clear();
        self.fn_goto_labels.clear();
        self.defer_slots.clear();
        self.sym_fp_offs.fill(None);

        let info = self.analysis.functions[fn_id.0 as usize].clone();
        self.cur_ret_ty = info.ret.clone();
        self.cur_fn_id = Some(fn_id);

        let mut param_off: i32 = if is_aggregate(self.analysis, &info.ret) {
            24
        } else {
            16
        };
        for (&sym, pty) in info.params.iter().zip(info.param_types.iter()) {
            if self.analysis.symbols[sym.0 as usize].is_boxed {
                self.emit_init_sym_from_fp_slot(sym, param_off, pty);
            } else {
                self.sym_fp_offs[sym.0 as usize] = Some(param_off);
            }
            param_off += arg_slot_size(self.analysis, pty) as i32;
        }
        self.cur_env_fp_off = if !info.captures.is_empty() {
            Some(param_off)
        } else {
            None
        };

        sub_patch
    }

    fn end_function(&mut self, sub_patch: usize) {
        let aligned = align_up(self.frame_bytes, 16) as u32;
        self.asm.patch_sub_sp(sub_patch, aligned);
        self.asm.mov_rr(AReg::Sp, AReg::X29);
        self.asm.ldp_fp_lr_post();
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
        let code_start = self.asm.code_len() as u32;
        let sub_patch = self.begin_function(fn_id);
        let cinfo = self.analysis.classes[class_id.0 as usize].clone();

        if let Some(bcid) = cinfo.base {
            let binfo = self.analysis.classes[bcid.0 as usize].clone();
            if let Some(bctor) = binfo.ctor_fn {
                if ctor.has_super || binfo.ctor_params.is_empty() {
                    let mut staged: Vec<(i32, Ty)> = Vec::new();
                    let this_slot = self.alloc_frame_slot(8, 8);
                    self.asm.ldr_64(AReg::X9, AReg::X29, 16);
                    self.asm.str_64(AReg::X29, this_slot, AReg::X9);
                    staged.push((this_slot, Ty::Ptr(Box::new(Ty::Class(bcid)))));
                    for (arg, exp) in ctor.super_args.iter().zip(binfo.ctor_params.iter()) {
                        staged.push(self.stage_one_arg(arg, Some(exp))?);
                    }
                    self.emit_direct_staged_call(bctor, &staged, None);
                }
            }
        }

        if let Some(vt_off) = self.class_vtable_offsets[class_id.0 as usize] {
            self.asm.ldr_64(AReg::X9, AReg::X29, 16);
            self.asm.load_addr(AReg::X10, ArmRelocTarget::Data(vt_off));
            self.asm.str_64(AReg::X9, 0, AReg::X10);
        }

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
                        self.asm.ldr_64(AReg::X9, AReg::X29, 16);
                        if f_off != 0 {
                            self.asm.add_ri64(AReg::X9, AReg::X9, f_off as i64);
                        }
                        self.asm.add_ri64(AReg::X10, AReg::X29, tmp as i64);
                        self.emit_memcpy_regs(AReg::X9, AReg::X10, fl.size);
                    } else {
                        self.emit_expr_scalar(init)?;
                        self.asm.ldr_64(AReg::X9, AReg::X29, 16);
                        self.emit_store_scalar(AReg::X9, f_off, AReg::X0, &finfo.ty);
                    }
                }
            }
        }

        self.emit_fn_block(fn_id, &ctor.body)?;
        self.end_function(sub_patch);
        let code_end = self.asm.code_len() as u32;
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
        let code_start = self.asm.code_len() as u32;
        let sub_patch = self.begin_function(fn_id);
        self.emit_fn_block(fn_id, &dtor.body)?;

        let cinfo = self.analysis.classes[class_id.0 as usize].clone();
        if let Some(bcid) = cinfo.base {
            if let Some(b_vt_off) = self.class_vtable_offsets[bcid.0 as usize] {
                self.asm.ldr_64(AReg::X9, AReg::X29, 16);
                self.asm
                    .load_addr(AReg::X10, ArmRelocTarget::Data(b_vt_off));
                self.asm.str_64(AReg::X9, 0, AReg::X10);
            }
            if let Some(bdtor) = self.analysis.classes[bcid.0 as usize].dtor_fn {
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -16);
                self.asm.ldr_64(AReg::X9, AReg::X29, 16);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
                let lbl = self.fn_labels[bdtor.0 as usize];
                self.asm.bl(lbl);
                self.asm.add_ri64(AReg::Sp, AReg::Sp, 16);
            }
        }

        self.end_function(sub_patch);
        let code_end = self.asm.code_len() as u32;
        self.record_debug_func(fn_id, code_start, code_end, dtor.span);
        Ok(())
    }

    fn emit_direct_staged_call(
        &mut self,
        fn_id: FnId,
        staged: &[(i32, Ty)],
        sret_fp_off: Option<i32>,
    ) {
        let mut arg_bytes = if sret_fp_off.is_some() { 8 } else { 0 };
        let mut arg_stack_offs = Vec::with_capacity(staged.len());
        for (_, ty) in staged {
            arg_stack_offs.push(arg_bytes);
            arg_bytes += arg_slot_size(self.analysis, ty);
        }
        let alloc_bytes = align_up(arg_bytes, 16);
        if alloc_bytes > 0 {
            self.asm.add_ri64(AReg::Sp, AReg::Sp, -(alloc_bytes as i64));
        }
        if let Some(sret_off) = sret_fp_off {
            self.asm.add_ri64(AReg::X9, AReg::X29, sret_off as i64);
            self.asm.str_64(AReg::Sp, 0, AReg::X9);
        }
        for ((src_off, ty), dst_sp) in staged.iter().zip(arg_stack_offs.iter()) {
            let l = type_layout(self.analysis, ty);
            if is_aggregate(self.analysis, ty) {
                self.asm.add_ri64(AReg::X9, AReg::Sp, *dst_sp as i64);
                self.asm.add_ri64(AReg::X10, AReg::X29, *src_off as i64);
                self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
            } else {
                self.emit_load_scalar(AReg::X0, AReg::X29, *src_off, ty);
                self.asm.str_64(AReg::Sp, *dst_sp as i32, AReg::X0);
            }
        }
        let lbl = self.fn_labels[fn_id.0 as usize];
        self.asm.bl(lbl);
        if alloc_bytes > 0 {
            self.asm.add_ri64(AReg::Sp, AReg::Sp, alloc_bytes as i64);
        }
    }

    fn emit_user_fn(&mut self, fn_id: FnId, decl: &'a FnDecl) -> Result<()> {
        let code_start = self.asm.code_len() as u32;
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
        let code_end = self.asm.code_len() as u32;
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
                    let need = lid as usize + 1;
                    while self.fn_goto_labels.len() < need {
                        let lbl = self.asm.new_label();
                        self.fn_goto_labels.push(lbl);
                    }
                }
            }
            StmtKind::Block(blk) => self.prealloc_labels_block(blk),
            StmtKind::Loop { body }
            | StmtKind::While { body, .. }
            | StmtKind::ForRange { body, .. } => self.prealloc_labels_block(body),
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(i) = init {
                    self.prealloc_labels_stmt(i);
                }
                if let Some(c) = cond {
                    self.prealloc_labels_expr(c);
                }
                if let Some(s) = step {
                    self.prealloc_labels_stmt(s);
                }
                self.prealloc_labels_block(body);
            }
            StmtKind::Let { init, .. } => self.prealloc_labels_expr(init),
            StmtKind::Assign { target, value, .. } => {
                self.prealloc_labels_expr(target);
                self.prealloc_labels_expr(value);
            }
            StmtKind::MultiAssign { value, .. } => self.prealloc_labels_expr(value),
            StmtKind::Defer(e)
            | StmtKind::Delete(e)
            | StmtKind::Return(Some(e))
            | StmtKind::Expr(e) => {
                self.prealloc_labels_expr(e);
            }
            StmtKind::Goto(_) | StmtKind::Return(None) | StmtKind::Break | StmtKind::Continue => {}
        }
    }

    fn prealloc_labels_expr(&mut self, expr: &'a Expr) {
        match &expr.kind {
            ExprKind::Block(blk) => self.prealloc_labels_block(blk),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.prealloc_labels_expr(cond);
                self.prealloc_labels_block(then_block);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(blk) => self.prealloc_labels_block(blk),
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
            ExprKind::Unary { expr: i, .. }
            | ExprKind::Cast { expr: i, .. }
            | ExprKind::Is { expr: i, .. } => {
                self.prealloc_labels_expr(i);
            }
            ExprKind::New { args, .. } => {
                for a in args {
                    self.prealloc_labels_expr(a);
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.prealloc_labels_expr(lhs);
                self.prealloc_labels_expr(rhs);
            }
            ExprKind::Call { callee, args, .. } => {
                self.prealloc_labels_expr(callee);
                for a in args {
                    self.prealloc_labels_expr(a);
                }
            }
            ExprKind::Index { base, index } => {
                self.prealloc_labels_expr(base);
                self.prealloc_labels_expr(index);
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
            | ExprKind::Lambda(_)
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
            self.asm.ldr_64(AReg::X9, AReg::X29, 16); // sret_ptr
            self.asm.add_ri64(AReg::X10, AReg::X29, tmp as i64);
            self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
        } else {
            self.emit_expr_scalar(expr)?;
            if let Some(exit) = defer_exit {
                let saved = self.alloc_frame_slot(8, 8);
                self.asm.str_64(AReg::X29, saved, AReg::X0);
                self.emit_defer_plan(exit)?;
                self.asm.ldr_64(AReg::X0, AReg::X29, saved);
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
                self.asm.b(start_lbl);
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
                self.asm.cbz(AReg::X0, end_lbl);
                for inner in &body.stmts {
                    self.emit_stmt(inner)?;
                }
                if let Some(tail) = &body.tail {
                    self.emit_expr_discard(tail)?;
                }
                self.asm.b(cond_lbl);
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
                    self.asm.cbz(AReg::X0, end_lbl);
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
                self.asm.b(cond_lbl);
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

                let iter_off = self.alloc_frame_slot(24, 8);
                self.emit_expr_into(iterable, iter_off)?;

                let idx_off = self.alloc_frame_slot(8, 8);
                self.asm.mov_ri64(AReg::X9, 0);
                self.asm.str_64(AReg::X29, idx_off, AReg::X9);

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
                self.asm.ldr_64(AReg::X9, AReg::X29, idx_off);
                self.asm.ldr_64(AReg::X10, AReg::X29, iter_off + 8);
                self.asm.cmp_rr(AReg::X9, AReg::X10);
                self.asm.b_cond(ArmCond::Ge, end_lbl);

                match &mode {
                    ForRangeMode::StrByte => {
                        self.asm.ldr_64(AReg::X10, AReg::X29, iter_off);
                        self.asm.add_rr(AReg::X10, AReg::X10, AReg::X9);
                        self.asm.ldrb(AReg::X0, AReg::X10, 0);
                        if var_boxed {
                            self.asm.ldr_64(AReg::X11, AReg::X29, var_off);
                            self.emit_store_scalar(AReg::X11, 8, AReg::X0, &Ty::U8);
                        } else {
                            self.emit_store_scalar(AReg::X29, var_off, AReg::X0, &Ty::U8);
                        }
                    }
                    ForRangeMode::SlicePtr(elem_ty) => {
                        let el = type_layout(self.analysis, elem_ty);
                        self.asm.mov_ri64(AReg::X11, el.size as i64);
                        self.asm.mul_rr(AReg::X9, AReg::X9, AReg::X11);
                        self.asm.ldr_64(AReg::X10, AReg::X29, iter_off);
                        self.asm.add_rr(AReg::X10, AReg::X10, AReg::X9);
                        if var_boxed {
                            self.asm.ldr_64(AReg::X11, AReg::X29, var_off);
                            self.asm.str_64(AReg::X11, 8, AReg::X10);
                        } else {
                            self.asm.str_64(AReg::X29, var_off, AReg::X10);
                        }
                    }
                    ForRangeMode::SliceValue(elem_ty) => {
                        let el = type_layout(self.analysis, elem_ty);
                        self.asm.mov_ri64(AReg::X11, el.size as i64);
                        self.asm.mul_rr(AReg::X9, AReg::X9, AReg::X11);
                        self.asm.ldr_64(AReg::X10, AReg::X29, iter_off);
                        self.asm.add_rr(AReg::X10, AReg::X10, AReg::X9);
                        if is_aggregate(self.analysis, elem_ty) {
                            if var_boxed {
                                self.asm.ldr_64(AReg::X9, AReg::X29, var_off);
                                self.asm.add_ri64(AReg::X9, AReg::X9, 8);
                            } else {
                                self.asm.add_ri64(AReg::X9, AReg::X29, var_off as i64);
                            }
                            self.emit_memcpy_regs(AReg::X9, AReg::X10, el.size);
                        } else {
                            self.emit_load_scalar(AReg::X0, AReg::X10, 0, elem_ty);
                            if var_boxed {
                                self.asm.ldr_64(AReg::X11, AReg::X29, var_off);
                                self.emit_store_scalar(AReg::X11, 8, AReg::X0, elem_ty);
                            } else {
                                self.emit_store_scalar(AReg::X29, var_off, AReg::X0, elem_ty);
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
                self.asm.ldr_64(AReg::X9, AReg::X29, idx_off);
                self.asm.add_ri64(AReg::X9, AReg::X9, 1);
                self.asm.str_64(AReg::X29, idx_off, AReg::X9);
                self.asm.b(cond_lbl);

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
                self.asm.b(lbl);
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

                self.emit_lvalue_addr(target)?;
                let addr_slot = self.alloc_frame_slot(8, 8);
                self.asm.str_64(AReg::X29, addr_slot, AReg::X0);

                if *op == AssignOp::Assign {
                    if is_aggregate(self.analysis, &target_ty) {
                        let l = type_layout(self.analysis, &target_ty);
                        let tmp = self.alloc_frame_slot(l.size, l.align);
                        self.emit_expr_into_typed(value, &target_ty, tmp)?;
                        self.asm.ldr_64(AReg::X9, AReg::X29, addr_slot);
                        self.asm.add_ri64(AReg::X10, AReg::X29, tmp as i64);
                        self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
                    } else {
                        self.emit_expr_scalar(value)?;
                        self.asm.ldr_64(AReg::X9, AReg::X29, addr_slot);
                        self.emit_store_scalar(AReg::X9, 0, AReg::X0, &target_ty);
                    }
                } else {
                    self.emit_expr_scalar(value)?;
                    let rhs_slot = self.alloc_frame_slot(8, 8);
                    self.asm.str_64(AReg::X29, rhs_slot, AReg::X0);

                    self.asm.ldr_64(AReg::X9, AReg::X29, addr_slot);
                    self.emit_load_scalar(AReg::X0, AReg::X9, 0, &target_ty);
                    self.asm.ldr_64(AReg::X1, AReg::X29, rhs_slot);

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
                    self.asm.ldr_64(AReg::X9, AReg::X29, addr_slot);
                    self.emit_store_scalar(AReg::X9, 0, AReg::X0, &target_ty);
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
                        self.emit_init_sym_from_fp_slot(target.symbol, src_off, elem_ty);
                    } else {
                        self.emit_sym_addr(target.symbol)?;
                        if is_aggregate(self.analysis, elem_ty) {
                            self.asm.add_ri64(AReg::X10, AReg::X29, src_off as i64);
                            self.emit_memcpy_regs(AReg::X0, AReg::X10, elem_layout.size);
                        } else {
                            self.asm.mov_rr(AReg::X9, AReg::X0);
                            self.emit_load_scalar(AReg::X0, AReg::X29, src_off, elem_ty);
                            self.emit_store_scalar(AReg::X9, 0, AReg::X0, elem_ty);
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
                let callee_fp_off = match &target {
                    CallTarget::Direct(_) | CallTarget::Lambda(_) => None,
                    CallTarget::Indirect(_) => {
                        self.emit_expr_scalar(callee)?;
                        let slot = self.alloc_frame_slot(8, 8);
                        self.asm.str_64(AReg::X29, slot, AReg::X0);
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
                if let (CallTarget::Closure(_, _), Some(cslot)) = (&target, callee_fp_off) {
                    arg_slots.push((cslot + 8, Ty::Ptr(Box::new(Ty::Void))));
                }
                self.defer_slots.push(DeferSlotInfo {
                    stmt_id: stmt.id,
                    callee_fp_off,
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
                self.asm.str_64(AReg::X29, ptr_slot, AReg::X0);
                let done_lbl = self.asm.new_label();
                self.asm.cbz(AReg::X0, done_lbl);

                if let Ty::Ptr(inner) = &ptr_ty {
                    if let Ty::Class(cid) = &**inner {
                        let cinfo = self.analysis.classes[cid.0 as usize].clone();
                        if cinfo.is_polymorphic {
                            let no_dtor = self.asm.new_label();
                            self.asm.ldr_64(AReg::X9, AReg::X29, ptr_slot);
                            self.asm.ldr_64(AReg::X10, AReg::X9, 0); // vptr
                            self.asm.ldr_64(AReg::X10, AReg::X10, 8); // vtable[1] = dtor_fn
                            self.asm.cbz(AReg::X10, no_dtor);
                            self.asm.add_ri64(AReg::Sp, AReg::Sp, -16);
                            self.asm.str_64(AReg::Sp, 0, AReg::X9);
                            self.asm.blr(AReg::X10);
                            self.asm.add_ri64(AReg::Sp, AReg::Sp, 16);
                            self.asm.bind_label(no_dtor);
                        } else if let Some(dfid) = cinfo.dtor_fn {
                            self.asm.add_ri64(AReg::Sp, AReg::Sp, -16);
                            self.asm.ldr_64(AReg::X9, AReg::X29, ptr_slot);
                            self.asm.str_64(AReg::Sp, 0, AReg::X9);
                            let dlbl = self.fn_labels[dfid.0 as usize];
                            self.asm.bl(dlbl);
                            self.asm.add_ri64(AReg::Sp, AReg::Sp, 16);
                        }
                    }
                }
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -16);
                self.asm.ldr_64(AReg::X9, AReg::X29, ptr_slot);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
                self.asm.bl(self.rt.free);
                self.asm.add_ri64(AReg::Sp, AReg::Sp, 16);
                self.asm.bind_label(done_lbl);
            }
            StmtKind::Return(opt_expr) => {
                let ret_ty = self.cur_ret_ty.clone();
                if let Some(expr) = opt_expr {
                    self.emit_return_value(expr, &ret_ty, Some(DeferExitKind::Return(stmt.id)))?;
                } else {
                    self.emit_defer_plan(DeferExitKind::Return(stmt.id))?;
                }
                self.asm.mov_rr(AReg::Sp, AReg::X29);
                self.asm.ldp_fp_lr_post();
                self.asm.ret();
            }
            StmtKind::Break => {
                let lbl = self
                    .loops
                    .last()
                    .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "break outside loop", None))?
                    .break_lbl;
                self.asm.b(lbl);
            }
            StmtKind::Continue => {
                let lbl = self
                    .loops
                    .last()
                    .ok_or_else(|| {
                        self.err(codes::INTERNAL_INVARIANT, "continue outside loop", None)
                    })?
                    .continue_lbl;
                self.asm.b(lbl);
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
                    self.asm.add_ri64(AReg::Sp, AReg::Sp, -16);
                    self.asm.str_64(AReg::Sp, 0, AReg::X0);
                    let dlbl = self.fn_labels[dtor_fn.0 as usize];
                    self.asm.bl(dlbl);
                    self.asm.add_ri64(AReg::Sp, AReg::Sp, 16);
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
            let callee_off = self.defer_slots[slot_idx].callee_fp_off;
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
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -(alloc_bytes as i64));
            }
            if let Some(sret_off) = discard_sret {
                self.asm.add_ri64(AReg::X9, AReg::X29, sret_off as i64);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
            }
            for ((src_off, ty), dst_sp) in arg_slots.iter().zip(arg_stack_offs.iter()) {
                let l = type_layout(self.analysis, ty);
                if is_aggregate(self.analysis, ty) {
                    self.asm.add_ri64(AReg::X9, AReg::Sp, *dst_sp as i64);
                    self.asm.add_ri64(AReg::X10, AReg::X29, *src_off as i64);
                    self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
                } else {
                    self.emit_load_scalar(AReg::X0, AReg::X29, *src_off, ty);
                    self.asm.str_64(AReg::Sp, *dst_sp as i32, AReg::X0);
                }
            }

            match target {
                CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => {
                    let lbl = self.fn_labels[fn_id.0 as usize];
                    self.asm.bl(lbl);
                }
                CallTarget::Indirect(_) | CallTarget::Closure(_, _) => {
                    let off = callee_off.ok_or_else(|| {
                        self.err(
                            codes::INTERNAL_INVARIANT,
                            "missing indirect defer callee",
                            None,
                        )
                    })?;
                    self.asm.ldr_64(AReg::X9, AReg::X29, off);
                    self.asm.blr(AReg::X9);
                }
                _ => {}
            }

            if alloc_bytes > 0 {
                self.asm.add_ri64(AReg::Sp, AReg::Sp, alloc_bytes as i64);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Addresses & lvalues (returns address in `X0`)
    // -----------------------------------------------------------------------

    fn find_capture_offset(&self, sym: SymbolId) -> Option<i32> {
        let fn_id = self.cur_fn_id?;
        let captures = &self.analysis.functions[fn_id.0 as usize].captures;
        let idx = captures.iter().position(|&c| c == sym)?;
        let (_, cap_offs) = closure_env_layout(self.analysis, captures);
        Some(cap_offs[idx] as i32)
    }

    fn emit_sym_cell_ptr(&mut self, sym: SymbolId) -> Result<()> {
        if let Some(cap_off) = self.find_capture_offset(sym) {
            let env_off = self.cur_env_fp_off.ok_or_else(|| {
                self.err(codes::INTERNAL_INVARIANT, "missing closure env slot", None)
            })?;
            self.asm.ldr_64(AReg::X0, AReg::X29, env_off);
            self.asm.ldr_64(AReg::X0, AReg::X0, cap_off);
            return Ok(());
        }
        let off = self.sym_fp_offs[sym.0 as usize].ok_or_else(|| {
            self.err(
                codes::INTERNAL_INVARIANT,
                "unallocated boxed symbol stack slot",
                None,
            )
        })?;
        self.asm.ldr_64(AReg::X0, AReg::X29, off);
        Ok(())
    }

    fn emit_sym_addr(&mut self, sym: SymbolId) -> Result<()> {
        let info = self.analysis.symbols[sym.0 as usize].clone();
        if let Some(cap_off) = self.find_capture_offset(sym) {
            let env_off = self.cur_env_fp_off.ok_or_else(|| {
                self.err(codes::INTERNAL_INVARIANT, "missing closure env slot", None)
            })?;
            self.asm.ldr_64(AReg::X0, AReg::X29, env_off);
            if info.is_boxed {
                self.asm.ldr_64(AReg::X0, AReg::X0, cap_off);
                self.asm.add_ri64(AReg::X0, AReg::X0, 8);
            } else if cap_off != 0 {
                self.asm.add_ri64(AReg::X0, AReg::X0, cap_off as i64);
            }
            return Ok(());
        }
        match info.kind {
            SymbolKind::Global(gid) => {
                let off = self.global_offsets[gid.0 as usize];
                self.asm.load_addr(AReg::X0, ArmRelocTarget::Data(off));
            }
            SymbolKind::Function(fid) => {
                let lbl = self.fn_labels[fid.0 as usize];
                self.asm.adr_label(AReg::X0, lbl);
            }
            SymbolKind::Param { .. }
            | SymbolKind::Local { .. }
            | SymbolKind::PatternBinding { .. } => {
                let off = self.sym_fp_offs[sym.0 as usize].ok_or_else(|| {
                    self.err(
                        codes::INTERNAL_INVARIANT,
                        "unallocated symbol stack slot",
                        None,
                    )
                })?;
                if info.is_boxed {
                    self.asm.ldr_64(AReg::X0, AReg::X29, off);
                    self.asm.add_ri64(AReg::X0, AReg::X0, 8);
                } else {
                    self.asm.add_ri64(AReg::X0, AReg::X29, off as i64);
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

                let base_slot = self.alloc_frame_slot(8, 8);
                match &base_ty {
                    Ty::Ptr(_) => {
                        self.emit_expr_scalar(base)?;
                        self.asm.str_64(AReg::X29, base_slot, AReg::X0);
                    }
                    Ty::Slice(_) | Ty::Str => {
                        let bl = type_layout(self.analysis, &base_ty);
                        let tmp = self.alloc_frame_slot(bl.size, bl.align);
                        self.emit_expr_into(base, tmp)?;
                        self.asm.ldr_64(AReg::X0, AReg::X29, tmp);
                        self.asm.str_64(AReg::X29, base_slot, AReg::X0);
                    }
                    _ => unreachable!(),
                }

                self.emit_expr_scalar(index)?;
                if elem_size != 1 {
                    self.asm.mov_ri64(AReg::X9, elem_size as i64);
                    self.asm.mul_rr(AReg::X0, AReg::X0, AReg::X9);
                }
                self.asm.ldr_64(AReg::X9, AReg::X29, base_slot);
                self.asm.add_rr(AReg::X0, AReg::X9, AReg::X0);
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
                        self.asm.add_ri64(AReg::X0, AReg::X29, tmp as i64);
                    }
                }
                if byte_off != 0 {
                    self.asm.add_ri64(AReg::X0, AReg::X0, byte_off as i64);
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
            self.asm.str_64(AReg::X29, dst_off, AReg::X0);
            self.asm.mov_ri64(AReg::X9, 0);
            self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
            return Ok(());
        }
        if let (Ty::Interface(iid), Ty::Ptr(inner)) = (expected_ty, &src_ty) {
            if let Ty::Class(cid) = &**inner {
                if let Some(it_off) = self.find_itable_off(*cid, *iid) {
                    self.emit_expr_scalar(expr)?;
                    self.asm.str_64(AReg::X29, dst_off, AReg::X0);
                    self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(it_off));
                    self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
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
            self.asm.mov_ri64(AReg::X9, tag);
            self.asm.str_64(AReg::X29, dst_off, AReg::X9);
        } else {
            self.emit_expr_scalar(expr)?;
            if *src_ty == Ty::U8 {
                self.asm.uxtb(AReg::X0, AReg::X0);
            } else if *src_ty == Ty::Bool {
                self.asm.cmp_ri(AReg::X0, 0);
                self.asm.cset(AReg::X0, ArmCond::Ne);
            }
            self.asm.str_64(AReg::X29, dst_off + 8, AReg::X0);
            self.asm.mov_ri64(AReg::X9, tag);
            self.asm.str_64(AReg::X29, dst_off, AReg::X9);
            self.asm.mov_ri64(AReg::X9, 0);
            self.asm.str_64(AReg::X29, dst_off + 16, AReg::X9);
        }
        Ok(())
    }

    fn emit_box_symbol_to_any(&mut self, sym: SymbolId, sym_ty: &Ty, dst_off: i32) -> Result<()> {
        if *sym_ty == Ty::Any {
            self.emit_sym_addr(sym)?;
            self.asm.add_ri64(AReg::X9, AReg::X29, dst_off as i64);
            self.emit_memcpy_regs(AReg::X9, AReg::X0, 24);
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
            self.asm.add_ri64(AReg::X9, AReg::X29, (dst_off + 8) as i64);
            self.emit_memcpy_regs(AReg::X9, AReg::X0, 16);
            self.asm.mov_ri64(AReg::X9, tag);
            self.asm.str_64(AReg::X29, dst_off, AReg::X9);
        } else {
            self.emit_load_scalar(AReg::X0, AReg::X0, 0, sym_ty);
            if *sym_ty == Ty::U8 {
                self.asm.uxtb(AReg::X0, AReg::X0);
            } else if *sym_ty == Ty::Bool {
                self.asm.cmp_ri(AReg::X0, 0);
                self.asm.cset(AReg::X0, ArmCond::Ne);
            }
            self.asm.str_64(AReg::X29, dst_off + 8, AReg::X0);
            self.asm.mov_ri64(AReg::X9, tag);
            self.asm.str_64(AReg::X29, dst_off, AReg::X9);
            self.asm.mov_ri64(AReg::X9, 0);
            self.asm.str_64(AReg::X29, dst_off + 16, AReg::X9);
        }
        Ok(())
    }

    fn emit_expr_into(&mut self, expr: &'a Expr, dst_off: i32) -> Result<()> {
        let ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);
        let l = type_layout(self.analysis, &ty);

        match &expr.kind {
            ExprKind::Literal(Literal::Str(s)) => {
                let ro_off = self.asm.add_rodata_cstr(s.as_bytes());
                self.asm.load_addr(AReg::X9, ArmRelocTarget::Rodata(ro_off));
                self.asm.str_64(AReg::X29, dst_off, AReg::X9);
                self.asm.mov_ri64(AReg::X9, s.len() as i64);
                self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
            }
            ExprKind::Literal(Literal::Null) => {
                self.asm.mov_ri64(AReg::X9, 0);
                self.asm.str_64(AReg::X29, dst_off, AReg::X9);
                self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
                if l.size >= 24 {
                    self.asm.str_64(AReg::X29, dst_off + 16, AReg::X9);
                }
            }
            ExprKind::Ident(_)
            | ExprKind::Unary {
                op: UnaryOp::Deref, ..
            }
            | ExprKind::Index { .. }
            | ExprKind::Field { .. } => {
                self.emit_lvalue_addr(expr)?;
                self.asm.add_ri64(AReg::X9, AReg::X29, dst_off as i64);
                self.emit_memcpy_regs(AReg::X9, AReg::X0, l.size);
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
                self.asm.add_ri64(AReg::X0, AReg::X29, dst_off as i64);
                self.asm.ldr_64(AReg::X1, AReg::X29, a_slot);
                self.asm.ldr_64(AReg::X2, AReg::X29, a_slot + 8);
                self.asm.ldr_64(AReg::X3, AReg::X29, b_slot);
                self.asm.ldr_64(AReg::X4, AReg::X29, b_slot + 8);
                self.asm.bl(self.rt.str_concat_rt);
            }
            ExprKind::Cast { expr: inner, .. } if ty == Ty::Any => {
                self.emit_expr_into_typed(inner, &Ty::Any, dst_off)?;
            }
            ExprKind::Cast { expr: inner, .. } if matches!(ty, Ty::Interface(_)) => {
                match self.analysis.cast_kind(expr.id) {
                    Some(CastKind::StaticInterfaceBox(cid, iid)) => {
                        let it_off = self.find_itable_off(cid, iid).unwrap();
                        self.emit_expr_scalar(inner)?;
                        self.asm.str_64(AReg::X29, dst_off, AReg::X0);
                        self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(it_off));
                        self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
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
                        self.emit_store_scalar(AReg::X29, f_off, AReg::X0, &decl_f.ty);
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
                    self.asm.add_ri64(AReg::X9, AReg::X29, dst_off as i64);
                    self.emit_memcpy_regs(AReg::X9, AReg::X0, l.size);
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
                self.asm.mov_ri64(AReg::X9, variant.tag as i64);
                self.asm.str_32(AReg::X29, dst_off, AReg::X9);
                if let Some(pty) = variant.payload {
                    let p_off = dst_off + el.payload_offset as i32;
                    if is_aggregate(self.analysis, &pty) {
                        self.emit_expr_into_typed(&args[0], &pty, p_off)?;
                    } else {
                        self.emit_expr_scalar(&args[0])?;
                        self.emit_store_scalar(AReg::X29, p_off, AReg::X0, &pty);
                    }
                }
            }
            ExprKind::SliceLit(items) => {
                if items.is_empty() {
                    self.asm.mov_ri64(AReg::X9, 0);
                    self.asm.str_64(AReg::X29, dst_off, AReg::X9);
                    self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
                    self.asm.str_64(AReg::X29, dst_off + 16, AReg::X9);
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
                            self.emit_store_scalar(AReg::X29, item_off, AReg::X0, &elem_ty);
                        }
                    }
                    self.asm.add_ri64(AReg::Sp, AReg::Sp, -32);
                    self.asm.add_ri64(AReg::X9, AReg::X29, arr_off as i64);
                    self.asm.str_64(AReg::Sp, 0, AReg::X9);
                    self.asm.mov_ri64(AReg::X9, elem_l.size as i64);
                    self.asm.str_64(AReg::Sp, 8, AReg::X9);
                    self.asm.mov_ri64(AReg::X9, items.len() as i64);
                    self.asm.str_64(AReg::Sp, 16, AReg::X9);
                    self.asm.bl(self.rt.slice_dup);
                    self.asm.add_ri64(AReg::Sp, AReg::Sp, 32);

                    self.asm.str_64(AReg::X29, dst_off, AReg::X0);
                    self.asm.mov_ri64(AReg::X9, items.len() as i64);
                    self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
                    self.asm.str_64(AReg::X29, dst_off + 16, AReg::X9);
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
                        self.emit_store_scalar(AReg::X29, e_off, AReg::X0, ety);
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
                    self.asm.adr_label(AReg::X9, lbl);
                    self.asm.str_64(AReg::X29, dst_off, AReg::X9);
                    self.asm.mov_ri64(AReg::X9, 0);
                    self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
                } else {
                    let (env_size, cap_offs) = closure_env_layout(self.analysis, &captures);
                    self.emit_alloc_bytes(env_size);
                    let env_slot = self.alloc_frame_slot(8, 8);
                    self.asm.str_64(AReg::X29, env_slot, AReg::X0);
                    self.asm.mov_ri64(AReg::X9, 1);
                    self.asm.str_64(AReg::X0, 0, AReg::X9); // env.rc = 1
                    self.asm.mov_ri64(AReg::X9, 0);
                    self.asm.str_64(AReg::X0, 8, AReg::X9); // env.drop_fn = null

                    for (&cap_sym, &cap_off) in captures.iter().zip(cap_offs.iter()) {
                        let cap_info = self.analysis.symbols[cap_sym.0 as usize].clone();
                        if cap_info.is_boxed {
                            self.emit_sym_cell_ptr(cap_sym)?;
                            self.asm.ldr_64(AReg::X9, AReg::X29, env_slot);
                            self.asm.str_64(AReg::X9, cap_off as i32, AReg::X0);
                        } else {
                            let cl = type_layout(self.analysis, &cap_info.ty);
                            self.emit_sym_addr(cap_sym)?;
                            if is_aggregate(self.analysis, &cap_info.ty) {
                                self.asm.ldr_64(AReg::X9, AReg::X29, env_slot);
                                self.asm.add_ri64(AReg::X9, AReg::X9, cap_off as i64);
                                self.emit_memcpy_regs(AReg::X9, AReg::X0, cl.size);
                            } else {
                                self.emit_load_scalar(AReg::X0, AReg::X0, 0, &cap_info.ty);
                                self.asm.ldr_64(AReg::X9, AReg::X29, env_slot);
                                self.emit_store_scalar(
                                    AReg::X9,
                                    cap_off as i32,
                                    AReg::X0,
                                    &cap_info.ty,
                                );
                            }
                        }
                    }

                    self.asm.adr_label(AReg::X9, lbl);
                    self.asm.str_64(AReg::X29, dst_off, AReg::X9);
                    self.asm.ldr_64(AReg::X9, AReg::X29, env_slot);
                    self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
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

    /// Evaluate scalar/pointer/void expression, leaving result in `X0`.
    fn emit_expr_scalar(&mut self, expr: &'a Expr) -> Result<()> {
        let ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);

        match &expr.kind {
            ExprKind::Literal(lit) => match lit {
                Literal::Int(v) => self.asm.mov_ri64(AReg::X0, *v),
                Literal::Float(v) => self.asm.mov_ri64(AReg::X0, v.to_bits() as i64),
                Literal::Bool(b) => self.asm.mov_ri64(AReg::X0, i64::from(*b)),
                Literal::Null => self.asm.mov_ri64(AReg::X0, 0),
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
                    self.emit_load_scalar(AReg::X0, AReg::X0, 0, &ty);
                }
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Neg => {
                    self.emit_expr_scalar(inner)?;
                    if ty == Ty::Float {
                        self.asm.fmov_gp_to_d(VReg::D0, AReg::X0);
                        self.asm.fneg(VReg::D0, VReg::D0);
                        self.asm.fmov_d_to_gp(AReg::X0, VReg::D0);
                    } else {
                        self.asm.neg_r(AReg::X0, AReg::X0);
                    }
                }
                UnaryOp::Not => {
                    self.emit_expr_scalar(inner)?;
                    self.asm.cmp_ri(AReg::X0, 0);
                    self.asm.cset(AReg::X0, ArmCond::Eq);
                }
                UnaryOp::BitNot => {
                    self.emit_expr_scalar(inner)?;
                    self.asm.mvn_r(AReg::X0, AReg::X0);
                    if ty == Ty::U8 {
                        self.asm.uxtb(AReg::X0, AReg::X0);
                    }
                }
                UnaryOp::Deref => {
                    self.emit_expr_scalar(inner)?;
                    self.emit_load_scalar(AReg::X0, AReg::X0, 0, &ty);
                }
                UnaryOp::AddrOf => {
                    self.emit_lvalue_addr(inner)?;
                }
                UnaryOp::PreInc | UnaryOp::PreDec | UnaryOp::PostInc | UnaryOp::PostDec => {
                    self.emit_lvalue_addr(inner)?;
                    let addr_off = self.alloc_frame_slot(8, 8);
                    self.asm.str_64(AReg::X29, addr_off, AReg::X0);
                    self.emit_load_scalar(AReg::X9, AReg::X0, 0, &ty);
                    let delta = if matches!(op, UnaryOp::PreInc | UnaryOp::PostInc) {
                        1
                    } else {
                        -1
                    };
                    self.asm.add_ri64(AReg::X10, AReg::X9, delta);
                    self.asm.ldr_64(AReg::X11, AReg::X29, addr_off);
                    self.emit_store_scalar(AReg::X11, 0, AReg::X10, &ty);
                    if matches!(op, UnaryOp::PreInc | UnaryOp::PreDec) {
                        if ty == Ty::U8 {
                            self.asm.uxtb(AReg::X0, AReg::X10);
                        } else {
                            self.asm.mov_rr(AReg::X0, AReg::X10);
                        }
                    } else {
                        self.asm.mov_rr(AReg::X0, AReg::X9);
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
                self.emit_load_scalar(AReg::X0, AReg::X0, 0, &ty);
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
                    self.emit_load_scalar(AReg::X0, AReg::X0, 0, &ty);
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
                self.asm.ldr_64(AReg::X0, AReg::X0, 0);
            }
            ExprKind::New { args, .. } => {
                let (cid, ctor_fn) = self.analysis.new_target(expr.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing new target", None)
                })?;
                let cl = class_layout(self.analysis, cid);
                let sz = cl.size.max(8);
                self.emit_alloc_bytes(sz);
                let obj_slot = self.alloc_frame_slot(8, 8);
                self.asm.str_64(AReg::X29, obj_slot, AReg::X0);
                // Zero-initialize allocated object.
                self.asm.mov_rr(AReg::X9, AReg::X0);
                self.asm.mov_ri64(AReg::X10, 0);
                let mut zoff = 0usize;
                while zoff + 8 <= sz {
                    self.asm.str_64(AReg::X9, zoff as i32, AReg::X10);
                    zoff += 8;
                }
                while zoff < sz {
                    self.asm.strb(AReg::X9, zoff as i32, AReg::X10);
                    zoff += 1;
                }
                if let Some(vt_off) = self.class_vtable_offsets[cid.0 as usize] {
                    self.asm.ldr_64(AReg::X9, AReg::X29, obj_slot);
                    self.asm.load_addr(AReg::X10, ArmRelocTarget::Data(vt_off));
                    self.asm.str_64(AReg::X9, 0, AReg::X10);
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
                self.asm.ldr_64(AReg::X0, AReg::X29, obj_slot);
            }
            ExprKind::Is { expr: inner, .. } => {
                let target_ty = self.analysis.is_target(expr.id).cloned().ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing is target", None)
                })?;
                self.emit_expr_scalar(inner)?;
                match target_ty {
                    Ty::Class(dcid) => self.emit_rtti_is_class(dcid),
                    Ty::Interface(iid) => self.emit_rtti_is_iface(iid),
                    _ => self.asm.mov_ri64(AReg::X0, 0),
                }
            }
            ExprKind::Cast { expr: inner, .. } => {
                if let Some(CastKind::ClassDowncast(dcid)) = self.analysis.cast_kind(expr.id) {
                    self.emit_expr_scalar(inner)?;
                    let ptr_slot = self.alloc_frame_slot(8, 8);
                    self.asm.str_64(AReg::X29, ptr_slot, AReg::X0);
                    self.emit_rtti_is_class(dcid);
                    let ok_lbl = self.asm.new_label();
                    let done_lbl = self.asm.new_label();
                    self.asm.cbnz(AReg::X0, ok_lbl);
                    self.asm.mov_ri64(AReg::X0, 0);
                    self.asm.b(done_lbl);
                    self.asm.bind_label(ok_lbl);
                    self.asm.ldr_64(AReg::X0, AReg::X29, ptr_slot);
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
                        self.asm.scvtf(VReg::D0, AReg::X0);
                        self.asm.fmov_d_to_gp(AReg::X0, VReg::D0);
                    }
                    (Ty::Float, Ty::Int) => {
                        self.asm.fmov_gp_to_d(VReg::D0, AReg::X0);
                        self.asm.fcvtzs(AReg::X0, VReg::D0);
                    }
                    (Ty::Float, Ty::U8) => {
                        self.asm.fmov_gp_to_d(VReg::D0, AReg::X0);
                        self.asm.fcvtzs(AReg::X0, VReg::D0);
                        self.asm.uxtb(AReg::X0, AReg::X0);
                    }
                    (_, Ty::U8) => self.asm.uxtb(AReg::X0, AReg::X0),
                    (_, Ty::Bool) => {
                        self.asm.cmp_ri(AReg::X0, 0);
                        self.asm.cset(AReg::X0, ArmCond::Ne);
                    }
                    _ => {}
                }
            }
            ExprKind::Sizeof(ast_ty) => {
                let resolved = self.resolve_ast_ty(ast_ty)?;
                let sz = type_layout(self.analysis, &resolved).size;
                self.asm.mov_ri64(AReg::X0, sz as i64);
            }
            ExprKind::Lambda(_) => {
                let fn_id = self.analysis.lifted_lambda(expr.id).ok_or_else(|| {
                    self.err(codes::INTERNAL_INVARIANT, "missing lifted lambda", None)
                })?;
                let lbl = self.fn_labels[fn_id.0 as usize];
                self.asm.adr_label(AReg::X0, lbl);
            }
            ExprKind::Block(block) => {
                for stmt in &block.stmts {
                    self.emit_stmt(stmt)?;
                }
                if let Some(tail) = &block.tail {
                    self.emit_expr_scalar(tail)?;
                    if ty != Ty::Void && ty != Ty::Never {
                        let saved = self.alloc_frame_slot(8, 8);
                        self.asm.str_64(AReg::X29, saved, AReg::X0);
                        self.emit_defer_plan(DeferExitKind::BlockExit(expr.id))?;
                        self.asm.ldr_64(AReg::X0, AReg::X29, saved);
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
        if op == BinaryOp::And {
            let false_lbl = self.asm.new_label();
            let end_lbl = self.asm.new_label();
            self.emit_expr_scalar(lhs)?;
            self.asm.cbz(AReg::X0, false_lbl);
            self.emit_expr_scalar(rhs)?;
            self.asm.cmp_ri(AReg::X0, 0);
            self.asm.cset(AReg::X0, ArmCond::Ne);
            self.asm.b(end_lbl);
            self.asm.bind_label(false_lbl);
            self.asm.mov_ri64(AReg::X0, 0);
            self.asm.bind_label(end_lbl);
            return Ok(());
        }
        if op == BinaryOp::Or {
            let true_lbl = self.asm.new_label();
            let end_lbl = self.asm.new_label();
            self.emit_expr_scalar(lhs)?;
            self.asm.cbnz(AReg::X0, true_lbl);
            self.emit_expr_scalar(rhs)?;
            self.asm.cmp_ri(AReg::X0, 0);
            self.asm.cset(AReg::X0, ArmCond::Ne);
            self.asm.b(end_lbl);
            self.asm.bind_label(true_lbl);
            self.asm.mov_ri64(AReg::X0, 1);
            self.asm.bind_label(end_lbl);
            return Ok(());
        }

        let lty = self.analysis.expr_type(lhs.id).cloned().unwrap_or(Ty::Int);

        if lty == Ty::Str && matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
            let a_slot = self.alloc_frame_slot(16, 8);
            let b_slot = self.alloc_frame_slot(16, 8);
            self.emit_expr_into(lhs, a_slot)?;
            self.emit_expr_into(rhs, b_slot)?;
            self.asm.add_ri64(AReg::Sp, AReg::Sp, -32);
            self.asm.ldr_64(AReg::X9, AReg::X29, a_slot);
            self.asm.str_64(AReg::Sp, 0, AReg::X9);
            self.asm.ldr_64(AReg::X9, AReg::X29, a_slot + 8);
            self.asm.str_64(AReg::Sp, 8, AReg::X9);
            self.asm.ldr_64(AReg::X9, AReg::X29, b_slot);
            self.asm.str_64(AReg::Sp, 16, AReg::X9);
            self.asm.ldr_64(AReg::X9, AReg::X29, b_slot + 8);
            self.asm.str_64(AReg::Sp, 24, AReg::X9);
            self.asm.bl(self.rt.str_eq);
            self.asm.add_ri64(AReg::Sp, AReg::Sp, 32);
            if op == BinaryOp::Ne {
                self.asm.cmp_ri(AReg::X0, 0);
                self.asm.cset(AReg::X0, ArmCond::Eq);
            }
            return Ok(());
        }

        if matches!(lty, Ty::Slice(_)) && matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
            let a_slot = self.alloc_frame_slot(24, 8);
            let b_slot = self.alloc_frame_slot(24, 8);
            self.emit_expr_into(lhs, a_slot)?;
            self.emit_expr_into(rhs, b_slot)?;
            let ne_lbl = self.asm.new_label();
            let done_lbl = self.asm.new_label();
            self.asm.ldr_64(AReg::X9, AReg::X29, a_slot);
            self.asm.ldr_64(AReg::X10, AReg::X29, b_slot);
            self.asm.cmp_rr(AReg::X9, AReg::X10);
            self.asm.b_cond(ArmCond::Ne, ne_lbl);
            self.asm.ldr_64(AReg::X9, AReg::X29, a_slot + 8);
            self.asm.ldr_64(AReg::X10, AReg::X29, b_slot + 8);
            self.asm.cmp_rr(AReg::X9, AReg::X10);
            self.asm.b_cond(ArmCond::Ne, ne_lbl);
            self.asm.mov_ri64(AReg::X0, i64::from(op == BinaryOp::Eq));
            self.asm.b(done_lbl);
            self.asm.bind_label(ne_lbl);
            self.asm.mov_ri64(AReg::X0, i64::from(op == BinaryOp::Ne));
            self.asm.bind_label(done_lbl);
            return Ok(());
        }

        if op == BinaryOp::Mul && lty != Ty::Float {
            if let ExprKind::Literal(Literal::Int(v)) = rhs.kind {
                if v > 1 && (v as u64).is_power_of_two() {
                    let k = (v as u64).trailing_zeros();
                    if (1..=62).contains(&k) {
                        self.emit_expr_scalar(lhs)?;
                        self.asm.lsl_ri(AReg::X0, AReg::X0, k);
                        if lty == Ty::U8 {
                            self.asm.uxtb(AReg::X0, AReg::X0);
                        }
                        return Ok(());
                    }
                }
            }
        }

        self.emit_expr_scalar(lhs)?;
        let lhs_slot = self.alloc_frame_slot(8, 8);
        self.asm.str_64(AReg::X29, lhs_slot, AReg::X0);
        self.emit_expr_scalar(rhs)?;
        self.asm.mov_rr(AReg::X1, AReg::X0); // rhs in X1
        self.asm.ldr_64(AReg::X0, AReg::X29, lhs_slot); // lhs in X0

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
                    self.asm.fmov_gp_to_d(VReg::D0, AReg::X0);
                    self.asm.fmov_gp_to_d(VReg::D1, AReg::X1);
                    self.asm.fcmp(VReg::D0, VReg::D1);
                    let cond = match op {
                        BinaryOp::Eq => ArmCond::Eq,
                        BinaryOp::Ne => ArmCond::Ne,
                        BinaryOp::Lt => ArmCond::Mi,
                        BinaryOp::Le => ArmCond::Ls,
                        BinaryOp::Gt => ArmCond::Gt,
                        BinaryOp::Ge => ArmCond::Ge,
                        _ => unreachable!(),
                    };
                    self.asm.cset(AReg::X0, cond);
                } else {
                    self.asm.cmp_rr(AReg::X0, AReg::X1);
                    let unsigned = lty == Ty::U8 || matches!(lty, Ty::Ptr(_));
                    let cond = match (op, unsigned) {
                        (BinaryOp::Eq, _) => ArmCond::Eq,
                        (BinaryOp::Ne, _) => ArmCond::Ne,
                        (BinaryOp::Lt, true) => ArmCond::Cc,
                        (BinaryOp::Le, true) => ArmCond::Ls,
                        (BinaryOp::Gt, true) => ArmCond::Hi,
                        (BinaryOp::Ge, true) => ArmCond::Cs,
                        (BinaryOp::Lt, false) => ArmCond::Lt,
                        (BinaryOp::Le, false) => ArmCond::Le,
                        (BinaryOp::Gt, false) => ArmCond::Gt,
                        (BinaryOp::Ge, false) => ArmCond::Ge,
                        _ => unreachable!(),
                    };
                    self.asm.cset(AReg::X0, cond);
                }
            }
            BinaryOp::And | BinaryOp::Or => unreachable!(),
        }
        Ok(())
    }

    /// Perform `X0 = X0 <op> X1` for numeric `ty`.
    fn emit_numeric_op(&mut self, op: BinaryOp, ty: &Ty) {
        if *ty == Ty::Float {
            self.asm.fmov_gp_to_d(VReg::D0, AReg::X0);
            self.asm.fmov_gp_to_d(VReg::D1, AReg::X1);
            match op {
                BinaryOp::Add => self.asm.fadd(VReg::D0, VReg::D0, VReg::D1),
                BinaryOp::Sub => self.asm.fsub(VReg::D0, VReg::D0, VReg::D1),
                BinaryOp::Mul => self.asm.fmul(VReg::D0, VReg::D0, VReg::D1),
                BinaryOp::Div => self.asm.fdiv(VReg::D0, VReg::D0, VReg::D1),
                _ => {}
            }
            self.asm.fmov_d_to_gp(AReg::X0, VReg::D0);
            return;
        }

        match op {
            BinaryOp::Add => self.asm.add_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::Sub => self.asm.sub_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::Mul => self.asm.mul_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::Div => self.asm.sdiv_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::Mod => {
                // q = sdiv(lhs, rhs); rem = lhs - q * rhs
                self.asm.sdiv_rr(AReg::X9, AReg::X0, AReg::X1);
                self.asm.msub_rrrr(AReg::X0, AReg::X9, AReg::X1, AReg::X0);
            }
            BinaryOp::BitAnd => self.asm.and_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::BitOr => self.asm.orr_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::BitXor => self.asm.eor_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::Shl => self.asm.lslv_rr(AReg::X0, AReg::X0, AReg::X1),
            BinaryOp::Shr => {
                if *ty == Ty::U8 {
                    self.asm.lsrv_rr(AReg::X0, AReg::X0, AReg::X1);
                } else {
                    self.asm.asrv_rr(AReg::X0, AReg::X0, AReg::X1);
                }
            }
            _ => {}
        }

        if *ty == Ty::U8 {
            self.asm.uxtb(AReg::X0, AReg::X0);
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
            self.emit_store_scalar(AReg::X29, slot, AReg::X0, &dst_ty);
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
            let ro_off = self.asm.add_rodata_cstr(plan.template.as_bytes());
            let str_slot = self.alloc_frame_slot(16, 8);
            self.asm.load_addr(AReg::X9, ArmRelocTarget::Rodata(ro_off));
            self.asm.str_64(AReg::X29, str_slot, AReg::X9);
            self.asm.mov_ri64(AReg::X9, plan.template.len() as i64);
            self.asm.str_64(AReg::X29, str_slot + 8, AReg::X9);

            let slice_slot = self.alloc_frame_slot(24, 8);
            if plan.args.is_empty() {
                self.asm.mov_ri64(AReg::X9, 0);
                self.asm.str_64(AReg::X29, slice_slot, AReg::X9);
                self.asm.str_64(AReg::X29, slice_slot + 8, AReg::X9);
                self.asm.str_64(AReg::X29, slice_slot + 16, AReg::X9);
            } else {
                let n = plan.args.len();
                let arr_off = self.alloc_frame_slot(24 * n, 8);
                for (i, (sym, sym_ty)) in plan.args.iter().enumerate() {
                    let item_off = arr_off + (i * 24) as i32;
                    self.emit_box_symbol_to_any(*sym, sym_ty, item_off)?;
                }
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -32);
                self.asm.add_ri64(AReg::X9, AReg::X29, arr_off as i64);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
                self.asm.mov_ri64(AReg::X9, 24);
                self.asm.str_64(AReg::Sp, 8, AReg::X9);
                self.asm.mov_ri64(AReg::X9, n as i64);
                self.asm.str_64(AReg::Sp, 16, AReg::X9);
                self.asm.bl(self.rt.slice_dup);
                self.asm.add_ri64(AReg::Sp, AReg::Sp, 32);

                self.asm.str_64(AReg::X29, slice_slot, AReg::X0);
                self.asm.mov_ri64(AReg::X9, n as i64);
                self.asm.str_64(AReg::X29, slice_slot + 8, AReg::X9);
                self.asm.str_64(AReg::X29, slice_slot + 16, AReg::X9);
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
                self.asm.mov_ri64(AReg::X9, 0);
                self.asm.str_64(AReg::X29, slice_slot, AReg::X9);
                self.asm.str_64(AReg::X29, slice_slot + 8, AReg::X9);
                self.asm.str_64(AReg::X29, slice_slot + 16, AReg::X9);
            } else {
                let elem_l = type_layout(self.analysis, &vcall.elem_ty);
                let arr_off = self.alloc_frame_slot(elem_l.size * tail.len(), elem_l.align);
                for (i, arg) in tail.iter().enumerate() {
                    let item_off = arr_off + (i * elem_l.size) as i32;
                    if is_aggregate(self.analysis, &vcall.elem_ty) {
                        self.emit_expr_into_typed(arg, &vcall.elem_ty, item_off)?;
                    } else {
                        self.emit_expr_scalar(arg)?;
                        self.emit_store_scalar(AReg::X29, item_off, AReg::X0, &vcall.elem_ty);
                    }
                }
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -32);
                self.asm.add_ri64(AReg::X9, AReg::X29, arr_off as i64);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
                self.asm.mov_ri64(AReg::X9, elem_l.size as i64);
                self.asm.str_64(AReg::Sp, 8, AReg::X9);
                self.asm.mov_ri64(AReg::X9, tail.len() as i64);
                self.asm.str_64(AReg::Sp, 16, AReg::X9);
                self.asm.bl(self.rt.slice_dup);
                self.asm.add_ri64(AReg::Sp, AReg::Sp, 32);

                self.asm.str_64(AReg::X29, slice_slot, AReg::X0);
                self.asm.mov_ri64(AReg::X9, tail.len() as i64);
                self.asm.str_64(AReg::X29, slice_slot + 8, AReg::X9);
                self.asm.str_64(AReg::X29, slice_slot + 16, AReg::X9);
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
        sret_fp_off: Option<i32>,
    ) -> Result<()> {
        let target = self
            .analysis
            .call_target(expr_id)
            .cloned()
            .ok_or_else(|| self.err(codes::INTERNAL_INVARIANT, "missing call target", None))?;

        if let CallTarget::ClassCtor { class_id, ctor_fn } = target {
            let cl = class_layout(self.analysis, class_id);
            let dst = match sret_fp_off {
                Some(off) => off,
                None => self.alloc_frame_slot(cl.size, cl.align),
            };
            self.asm.mov_ri64(AReg::X9, 0);
            let mut zoff = 0usize;
            while zoff + 8 <= cl.size {
                self.asm.str_64(AReg::X29, dst + zoff as i32, AReg::X9);
                zoff += 8;
            }
            while zoff < cl.size {
                self.asm.strb(AReg::X29, dst + zoff as i32, AReg::X9);
                zoff += 1;
            }
            if let Some(vt_off) = self.class_vtable_offsets[class_id.0 as usize] {
                self.asm.load_addr(AReg::X9, ArmRelocTarget::Data(vt_off));
                self.asm.str_64(AReg::X29, dst, AReg::X9);
            }
            if let Some(cfid) = ctor_fn {
                let this_slot = self.alloc_frame_slot(8, 8);
                self.asm.add_ri64(AReg::X9, AReg::X29, dst as i64);
                self.asm.str_64(AReg::X29, this_slot, AReg::X9);
                let mut staged = vec![(this_slot, Ty::Ptr(Box::new(Ty::Class(class_id))))];
                staged.extend(self.stage_call_args(expr_id, &target, args)?);
                self.emit_direct_staged_call(cfid, &staged, None);
            }
            return Ok(());
        }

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
                self.asm.ldr_64(AReg::X9, AReg::X0, 0);
                self.asm.str_64(AReg::X29, this_slot, AReg::X9);
            } else if receiver_needs_addr {
                if self.is_lvalue_expr(base) {
                    self.emit_lvalue_addr(base)?;
                    self.asm.str_64(AReg::X29, this_slot, AReg::X0);
                } else {
                    let bty = self
                        .analysis
                        .expr_type(base.id)
                        .cloned()
                        .unwrap_or(Ty::Void);
                    let bl = type_layout(self.analysis, &bty);
                    let tmp = self.alloc_frame_slot(bl.size, bl.align);
                    self.emit_expr_into(base, tmp)?;
                    self.asm.add_ri64(AReg::X9, AReg::X29, tmp as i64);
                    self.asm.str_64(AReg::X29, this_slot, AReg::X9);
                }
            } else {
                self.emit_expr_scalar(base)?;
                self.asm.str_64(AReg::X29, this_slot, AReg::X0);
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
                Some(match sret_fp_off {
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
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -(alloc_bytes as i64));
            }
            if let Some(sret_off) = actual_sret {
                self.asm.add_ri64(AReg::X9, AReg::X29, sret_off as i64);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
            }
            for ((src_off, ty), dst_sp) in staged.iter().zip(arg_stack_offs.iter()) {
                let l = type_layout(self.analysis, ty);
                if is_aggregate(self.analysis, ty) {
                    self.asm.add_ri64(AReg::X9, AReg::Sp, *dst_sp as i64);
                    self.asm.add_ri64(AReg::X10, AReg::X29, *src_off as i64);
                    self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
                } else {
                    self.emit_load_scalar(AReg::X0, AReg::X29, *src_off, ty);
                    self.asm.str_64(AReg::Sp, *dst_sp as i32, AReg::X0);
                }
            }
            self.asm.ldr_64(AReg::X9, AReg::X29, this_slot);
            self.asm.ldr_64(AReg::X9, AReg::X9, 0);
            self.asm
                .ldr_64(AReg::X9, AReg::X9, (16 + vtable_slot * 8) as i32);
            self.asm.blr(AReg::X9);
            if alloc_bytes > 0 {
                self.asm.add_ri64(AReg::Sp, AReg::Sp, alloc_bytes as i64);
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
                Some(match sret_fp_off {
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
                self.asm.add_ri64(AReg::Sp, AReg::Sp, -(alloc_bytes as i64));
            }
            if let Some(sret_off) = actual_sret {
                self.asm.add_ri64(AReg::X9, AReg::X29, sret_off as i64);
                self.asm.str_64(AReg::Sp, 0, AReg::X9);
            }
            for ((src_off, ty), dst_sp) in staged.iter().zip(arg_stack_offs.iter()) {
                let l = type_layout(self.analysis, ty);
                if is_aggregate(self.analysis, ty) {
                    self.asm.add_ri64(AReg::X9, AReg::Sp, *dst_sp as i64);
                    self.asm.add_ri64(AReg::X10, AReg::X29, *src_off as i64);
                    self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
                } else {
                    self.emit_load_scalar(AReg::X0, AReg::X29, *src_off, ty);
                    self.asm.str_64(AReg::Sp, *dst_sp as i32, AReg::X0);
                }
            }
            self.asm.ldr_64(AReg::X9, AReg::X29, iface_slot + 8);
            self.asm
                .ldr_64(AReg::X9, AReg::X9, (method_index * 8) as i32);
            self.asm.blr(AReg::X9);
            if alloc_bytes > 0 {
                self.asm.add_ri64(AReg::Sp, AReg::Sp, alloc_bytes as i64);
            }
            return Ok(());
        }

        let indirect_slot = match &target {
            CallTarget::Direct(_) | CallTarget::Lambda(_) => None,
            CallTarget::Indirect(_) => {
                self.emit_expr_scalar(callee)?;
                let slot = self.alloc_frame_slot(8, 8);
                self.asm.str_64(AReg::X29, slot, AReg::X0);
                Some(slot)
            }
            CallTarget::Closure(_, _) => {
                let slot = self.alloc_frame_slot(16, 8);
                self.emit_expr_into(callee, slot)?;
                Some(slot)
            }
            _ => None,
        };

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
            Some(match sret_fp_off {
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
            self.asm.add_ri64(AReg::Sp, AReg::Sp, -(alloc_bytes as i64));
        }
        if let Some(sret_off) = actual_sret {
            self.asm.add_ri64(AReg::X9, AReg::X29, sret_off as i64);
            self.asm.str_64(AReg::Sp, 0, AReg::X9);
        }
        for ((src_off, ty), dst_sp) in staged.iter().zip(arg_stack_offs.iter()) {
            let l = type_layout(self.analysis, ty);
            if is_aggregate(self.analysis, ty) {
                self.asm.add_ri64(AReg::X9, AReg::Sp, *dst_sp as i64);
                self.asm.add_ri64(AReg::X10, AReg::X29, *src_off as i64);
                self.emit_memcpy_regs(AReg::X9, AReg::X10, l.size);
            } else {
                self.emit_load_scalar(AReg::X0, AReg::X29, *src_off, ty);
                self.asm.str_64(AReg::Sp, *dst_sp as i32, AReg::X0);
            }
        }

        match target {
            CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => {
                let lbl = self.fn_labels[fn_id.0 as usize];
                self.asm.bl(lbl);
            }
            CallTarget::Indirect(_) | CallTarget::Closure(_, _) => {
                let slot = indirect_slot.unwrap();
                self.asm.ldr_64(AReg::X9, AReg::X29, slot);
                self.asm.blr(AReg::X9);
            }
            _ => {}
        }

        if alloc_bytes > 0 {
            self.asm.add_ri64(AReg::Sp, AReg::Sp, alloc_bytes as i64);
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
        self.asm.cbz(AReg::X0, else_lbl);

        self.emit_branch_block(then_block, dst.as_ref())?;
        self.asm.b(end_lbl);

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
            self.emit_store_scalar(AReg::X29, scrut_slot, AReg::X0, &scrut_ty);
        }

        let end_lbl = self.asm.new_label();

        for (arm, pat) in arms.iter().zip(plan.arms.iter()) {
            let next_lbl = self.asm.new_label();
            match pat {
                ResolvedPattern::Wildcard => {}
                ResolvedPattern::Binding(sym) => {
                    self.emit_init_sym_from_fp_slot(*sym, scrut_slot, &scrut_ty);
                }
                ResolvedPattern::TypedBinding { ty, symbol } => {
                    let expected_tag = any_type_tag(ty).ok_or_else(|| {
                        self.err(
                            codes::INTERNAL_INVARIANT,
                            "unsupported typed pattern on `any`",
                            None,
                        )
                    })?;
                    self.asm.ldr_64(AReg::X0, AReg::X29, scrut_slot);
                    self.asm.mov_ri64(AReg::X1, expected_tag);
                    self.asm.cmp_rr(AReg::X0, AReg::X1);
                    self.asm.b_cond(ArmCond::Ne, next_lbl);

                    let b_ty = self.analysis.symbols[symbol.0 as usize].ty.clone();
                    self.emit_init_sym_from_fp_slot(*symbol, scrut_slot + 8, &b_ty);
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
                    self.asm.ldrs_32(AReg::X0, AReg::X29, scrut_slot);
                    self.asm.cmp_ri(AReg::X0, tag as i64);
                    self.asm.b_cond(ArmCond::Ne, next_lbl);

                    if let Some(sym) = binding {
                        let b_ty = self.analysis.symbols[sym.0 as usize].ty.clone();
                        let p_off = scrut_slot + el.payload_offset as i32;
                        self.emit_init_sym_from_fp_slot(*sym, p_off, &b_ty);
                    }
                }
                ResolvedPattern::Literal(lit) => match (&scrut_ty, lit) {
                    (Ty::Str, Literal::Str(s)) => {
                        let ro_off = self.asm.add_rodata_cstr(s.as_bytes());
                        self.asm.add_ri64(AReg::Sp, AReg::Sp, -32);
                        self.asm.ldr_64(AReg::X9, AReg::X29, scrut_slot);
                        self.asm.str_64(AReg::Sp, 0, AReg::X9);
                        self.asm.ldr_64(AReg::X9, AReg::X29, scrut_slot + 8);
                        self.asm.str_64(AReg::Sp, 8, AReg::X9);
                        self.asm.load_addr(AReg::X9, ArmRelocTarget::Rodata(ro_off));
                        self.asm.str_64(AReg::Sp, 16, AReg::X9);
                        self.asm.mov_ri64(AReg::X9, s.len() as i64);
                        self.asm.str_64(AReg::Sp, 24, AReg::X9);
                        self.asm.bl(self.rt.str_eq);
                        self.asm.add_ri64(AReg::Sp, AReg::Sp, 32);
                        self.asm.cbz(AReg::X0, next_lbl);
                    }
                    (Ty::Slice(_), Literal::Null) => {
                        self.asm.ldr_64(AReg::X0, AReg::X29, scrut_slot);
                        self.asm.cbnz(AReg::X0, next_lbl);
                        self.asm.ldr_64(AReg::X0, AReg::X29, scrut_slot + 8);
                        self.asm.cbnz(AReg::X0, next_lbl);
                    }
                    _ => {
                        self.emit_load_scalar(AReg::X0, AReg::X29, scrut_slot, &scrut_ty);
                        let rhs_val: i64 = match lit {
                            Literal::Int(v) => *v,
                            Literal::Float(v) => v.to_bits() as i64,
                            Literal::Bool(b) => i64::from(*b),
                            Literal::Null | Literal::Str(_) => 0,
                        };
                        self.asm.mov_ri64(AReg::X1, rhs_val);
                        self.asm.cmp_rr(AReg::X0, AReg::X1);
                        self.asm.b_cond(ArmCond::Ne, next_lbl);
                    }
                },
            }

            if let Some((off, ref dst_ty)) = dst {
                self.emit_expr_into_typed(&arm.body, dst_ty, off)?;
            } else {
                self.emit_expr_scalar(&arm.body)?;
            }
            self.asm.b(end_lbl);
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

    fn emit_rtti_is_class(&mut self, target_cid: ClassId) {
        let Some(target_ti_off) = self.class_typeinfo_offsets[target_cid.0 as usize] else {
            self.asm.mov_ri64(AReg::X0, 0);
            return;
        };
        let false_lbl = self.asm.new_label();
        let true_lbl = self.asm.new_label();
        let loop_lbl = self.asm.new_label();
        let done_lbl = self.asm.new_label();

        self.asm.cbz(AReg::X0, false_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X0, 0); // vptr
        self.asm.cbz(AReg::X9, false_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X9, 0); // ti = vptr[0]
        self.asm
            .load_addr(AReg::X10, ArmRelocTarget::Data(target_ti_off));

        self.asm.bind_label(loop_lbl);
        self.asm.cbz(AReg::X9, false_lbl);
        self.asm.cmp_rr(AReg::X9, AReg::X10);
        self.asm.b_cond(ArmCond::Eq, true_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X9, 24); // ti = ti.base_type
        self.asm.b(loop_lbl);

        self.asm.bind_label(true_lbl);
        self.asm.mov_ri64(AReg::X0, 1);
        self.asm.b(done_lbl);
        self.asm.bind_label(false_lbl);
        self.asm.mov_ri64(AReg::X0, 0);
        self.asm.bind_label(done_lbl);
    }

    fn emit_rtti_is_iface(&mut self, target_iid: InterfaceId) {
        let target_ti_off = self.iface_typeinfo_offsets[target_iid.0 as usize];
        let false_lbl = self.asm.new_label();
        let true_lbl = self.asm.new_label();
        let loop_lbl = self.asm.new_label();
        let done_lbl = self.asm.new_label();

        self.asm.cbz(AReg::X0, false_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X0, 0); // vptr
        self.asm.cbz(AReg::X9, false_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X9, 0); // ti
        self.asm.ldr_64(AReg::X10, AReg::X9, 32); // iface_count
        self.asm.ldr_64(AReg::X11, AReg::X9, 40); // ifaces_ptr
        self.asm
            .load_addr(AReg::X12, ArmRelocTarget::Data(target_ti_off));

        self.asm.bind_label(loop_lbl);
        self.asm.cbz(AReg::X10, false_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X11, 0);
        self.asm.cmp_rr(AReg::X9, AReg::X12);
        self.asm.b_cond(ArmCond::Eq, true_lbl);
        self.asm.add_ri64(AReg::X11, AReg::X11, 16);
        self.asm.add_ri64(AReg::X10, AReg::X10, -1);
        self.asm.b(loop_lbl);

        self.asm.bind_label(true_lbl);
        self.asm.mov_ri64(AReg::X0, 1);
        self.asm.b(done_lbl);
        self.asm.bind_label(false_lbl);
        self.asm.mov_ri64(AReg::X0, 0);
        self.asm.bind_label(done_lbl);
    }

    fn emit_dynamic_iface_cast(
        &mut self,
        inner: &'a Expr,
        target_iid: InterfaceId,
        dst_off: i32,
    ) -> Result<()> {
        let target_ti_off = self.iface_typeinfo_offsets[target_iid.0 as usize];
        self.emit_expr_scalar(inner)?;
        let ptr_slot = self.alloc_frame_slot(8, 8);
        self.asm.str_64(AReg::X29, ptr_slot, AReg::X0);

        let fail_lbl = self.asm.new_label();
        let found_lbl = self.asm.new_label();
        let loop_lbl = self.asm.new_label();
        let done_lbl = self.asm.new_label();

        self.asm.cbz(AReg::X0, fail_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X0, 0); // vptr
        self.asm.cbz(AReg::X9, fail_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X9, 0); // ti
        self.asm.ldr_64(AReg::X10, AReg::X9, 32); // iface_count
        self.asm.ldr_64(AReg::X11, AReg::X9, 40); // ifaces_ptr
        self.asm
            .load_addr(AReg::X12, ArmRelocTarget::Data(target_ti_off));

        self.asm.bind_label(loop_lbl);
        self.asm.cbz(AReg::X10, fail_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X11, 0);
        self.asm.cmp_rr(AReg::X9, AReg::X12);
        self.asm.b_cond(ArmCond::Eq, found_lbl);
        self.asm.add_ri64(AReg::X11, AReg::X11, 16);
        self.asm.add_ri64(AReg::X10, AReg::X10, -1);
        self.asm.b(loop_lbl);

        self.asm.bind_label(found_lbl);
        self.asm.ldr_64(AReg::X9, AReg::X29, ptr_slot);
        self.asm.str_64(AReg::X29, dst_off, AReg::X9);
        self.asm.ldr_64(AReg::X9, AReg::X11, 8);
        self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
        self.asm.b(done_lbl);

        self.asm.bind_label(fail_lbl);
        self.asm.mov_ri64(AReg::X9, 0);
        self.asm.str_64(AReg::X29, dst_off, AReg::X9);
        self.asm.str_64(AReg::X29, dst_off + 8, AReg::X9);
        self.asm.bind_label(done_lbl);
        Ok(())
    }
}

fn fnv1a_64_arm(bytes: &[u8]) -> u64 {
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
