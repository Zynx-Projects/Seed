//! Three-stage deterministic C99 code generator for Zynx v0.1.
//!
//! Emits clean, portable C99 with `#include "zynx_rt.h"`:
//! 1. Forward declarations and composite type definitions (`struct`, `enum`,
//!    `slice`, `tuple`, function pointer `typedef`s).
//! 2. External/internal function prototypes and global variables.
//! 3. Lifted Lambda bodies, user function bodies, and the C `main` wrapper.
//!
//! All tables use `Vec` (never `HashMap`/`HashSet`), and output never embeds
//! timestamps, process IDs, or absolute paths, guaranteeing deterministic C
//! output for identical inputs.

use std::fmt::Write as _;

use crate::ast::{
    AssignOp, BinaryOp, Block, ElseBranch, Expr, ExprKind, FnBody, FnDecl, Item, LambdaBody,
    LambdaExpr, Literal, NodeId, Program, Stmt, StmtKind, UnaryOp,
};
use crate::sema::{
    Analysis, AssignResolution, BuiltinField, CallTarget, DeferExitKind, EnumId, FieldKind, FnId,
    FunctionKind, GlobalId, ResolvedPattern, StructId, SymbolId, SymbolKind, Ty,
};
use crate::span::{Diagnostic, Diagnostics, Result, Severity, Span};

/// Codegen diagnostic codes (`E03xx`, reserved for Task 4).
pub mod codes {
    pub const UNSUPPORTED_CONSTRUCT: &str = "E0300";
    pub const INTERNAL_INVARIANT: &str = "E0301";
}

/// Options controlling C99 code emission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmitOptions {
    /// Optional logical module label for the generated header comment. Must not
    /// be an absolute filesystem path so output remains reproducible.
    pub module_name: Option<String>,
}

/// Pure function that emits complete C99 source code from a parsed program and
/// its semantic [`Analysis`].
pub fn emit_c(program: &Program, analysis: &Analysis, options: &EmitOptions) -> Result<String> {
    let mut generator = Codegen::new(program, analysis, options);
    generator.generate()?;
    Ok(generator.output)
}

/// Built-in `@extern("c")` names mapped onto `runtime/zynx_rt.h` helpers.
fn builtin_runtime_name(name: &str) -> Option<&'static str> {
    match name {
        "alloc" => Some("znx_alloc"),
        "realloc_bytes" => Some("znx_realloc_bytes"),
        "copy_bytes" => Some("znx_copy_bytes"),
        "str_from_parts" => Some("znx_str_from_parts"),
        "free" => Some("znx_free"),
        "print" => Some("znx_print"),
        "eprint" => Some("znx_eprint"),
        "println" => Some("znx_println"),
        "print_int" => Some("znx_print_int"),
        "print_float" => Some("znx_print_float"),
        "print_bool" => Some("znx_print_bool"),
        "read_file" => Some("znx_read_file"),
        "write_file" => Some("znx_write_file"),
        "file_exists" => Some("znx_file_exists"),
        "remove_file" => Some("znx_remove_file"),
        "arg_count" => Some("znx_arg_count"),
        "arg_get" => Some("znx_arg_get"),
        "os_id" => Some("znx_os_id"),
        "run_cmd" => Some("znx_run_cmd"),
        "panic" => Some("znx_panic"),
        _ => None,
    }
}

struct Codegen<'a> {
    program: &'a Program,
    analysis: &'a Analysis,
    options: &'a EmitOptions,
    output: String,
    /// Collected slice element types in deterministic first-seen order.
    slice_elems: Vec<Ty>,
    /// Collected tuple element type lists in deterministic first-seen order.
    tuple_types: Vec<Vec<Ty>>,
    /// Collected function pointer signatures `(params, ret)` in deterministic order.
    fn_types: Vec<(Vec<Ty>, Ty)>,
    /// Map from `ExprKind::Lambda` `NodeId` to AST node, in source pre-order.
    lambda_nodes: Vec<(NodeId, &'a LambdaExpr)>,
    /// Map from `StmtKind::Defer` `NodeId` to its inner `Expr`, in source pre-order.
    defer_nodes: Vec<(NodeId, &'a Expr)>,
    /// Saved defer call info for the current function: `(defer_stmt_id, saved_callee_opt, saved_arg_names)`.
    active_defers: Vec<(NodeId, Option<String>, Vec<String>)>,
    /// Deterministic temporary variable counter reset per function.
    temp_counter: u32,
}

impl<'a> Codegen<'a> {
    fn new(program: &'a Program, analysis: &'a Analysis, options: &'a EmitOptions) -> Self {
        Self {
            program,
            analysis,
            options,
            output: String::new(),
            slice_elems: Vec::new(),
            tuple_types: Vec::new(),
            fn_types: Vec::new(),
            lambda_nodes: Vec::new(),
            defer_nodes: Vec::new(),
            active_defers: Vec::new(),
            temp_counter: 0,
        }
    }

    fn internal_err(&self, message: impl Into<String>) -> Diagnostics {
        Diagnostics::single(Diagnostic {
            severity: Severity::Error,
            code: Some(codes::INTERNAL_INVARIANT),
            message: message.into(),
            span: None,
            notes: Vec::new(),
        })
    }

    fn unsupported_err(&self, message: impl Into<String>, span: Option<Span>) -> Diagnostics {
        Diagnostics::single(Diagnostic {
            severity: Severity::Error,
            code: Some(codes::UNSUPPORTED_CONSTRUCT),
            message: message.into(),
            span,
            notes: Vec::new(),
        })
    }

    fn next_temp(&mut self, prefix: &str) -> String {
        let id = self.temp_counter;
        self.temp_counter += 1;
        format!("_{prefix}{id}")
    }

    fn generate(&mut self) -> Result<()> {
        self.validate_v01_frozen()?;
        self.collect_ast_nodes();
        self.collect_all_types();

        self.emit_header();
        self.emit_stage1_types();
        self.emit_stage2_prototypes_and_globals()?;
        self.emit_stage3_bodies()?;
        self.emit_entry_wrapper();
        Ok(())
    }

    fn validate_v01_frozen(&self) -> Result<()> {
        for func in &self.analysis.functions {
            if matches!(func.kind, FunctionKind::Monomorphized { .. })
                || !func.type_params.is_empty()
            {
                return Err(self.unsupported_err(
                    "generic functions are not supported by the frozen v0.1 C99 backend",
                    None,
                ));
            }
            if func.has_variadic {
                return Err(self.unsupported_err(
                    "variadic functions are not supported by the frozen v0.1 C99 backend",
                    None,
                ));
            }
            if ty_uses_post_v01(&func.ret)
                || func
                    .params
                    .iter()
                    .any(|sym| ty_uses_post_v01(&self.analysis.symbols[sym.0 as usize].ty))
            {
                return Err(self.unsupported_err(
                    "`any` type is not supported by the frozen v0.1 C99 backend",
                    None,
                ));
            }
        }
        if !self.analysis.classes.is_empty() || !self.analysis.interfaces.is_empty() {
            return Err(self.unsupported_err(
                "`class`/`interface` OOP is not supported by the frozen v0.1 C99 backend",
                None,
            ));
        }
        if !self.analysis.variadic_calls.is_empty() {
            return Err(self.unsupported_err(
                "variadic calls are not supported by the frozen v0.1 C99 backend",
                None,
            ));
        }
        if !self.analysis.printf_interps.is_empty() {
            return Err(self.unsupported_err(
                "printf interpolation is not supported by the frozen v0.1 C99 backend",
                None,
            ));
        }
        for sym in &self.analysis.symbols {
            if ty_uses_post_v01(&sym.ty) {
                return Err(self.unsupported_err(
                    "`any` type is not supported by the frozen v0.1 C99 backend",
                    None,
                ));
            }
        }
        for ty in self.analysis.expr_types.iter().flatten() {
            if ty_uses_post_v01(ty) {
                return Err(self.unsupported_err(
                    "`any` type is not supported by the frozen v0.1 C99 backend",
                    None,
                ));
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Collection passes (deterministic pre-order)
    // -----------------------------------------------------------------------

    fn collect_ast_nodes(&mut self) {
        for item in &self.program.items {
            match item {
                Item::Fn(decl) => match &decl.body {
                    FnBody::Block(block) => self.collect_block_nodes(block),
                    FnBody::Expr(expr) => self.collect_expr_nodes(expr),
                },
                Item::Global(decl) => self.collect_expr_nodes(&decl.init),
                Item::Import(_)
                | Item::Link(_)
                | Item::Struct(_)
                | Item::Enum(_)
                | Item::Class(_)
                | Item::Interface(_)
                | Item::ExternFn(_) => {}
            }
        }
    }

    fn collect_block_nodes(&mut self, block: &'a Block) {
        for stmt in &block.stmts {
            self.collect_stmt_nodes(stmt);
        }
        if let Some(tail) = &block.tail {
            self.collect_expr_nodes(tail);
        }
    }

    fn collect_stmt_nodes(&mut self, stmt: &'a Stmt) {
        match &stmt.kind {
            StmtKind::Block(block) => self.collect_block_nodes(block),
            StmtKind::While { cond, body } => {
                self.collect_expr_nodes(cond);
                self.collect_block_nodes(body);
            }
            StmtKind::Let { init, .. } => self.collect_expr_nodes(init),
            StmtKind::Assign { target, value, .. } => {
                self.collect_expr_nodes(target);
                self.collect_expr_nodes(value);
            }
            StmtKind::MultiAssign { value, .. } => self.collect_expr_nodes(value),
            StmtKind::Defer(expr) => {
                self.defer_nodes.push((stmt.id, expr));
                self.collect_expr_nodes(expr);
            }
            StmtKind::Return(opt_expr) => {
                if let Some(expr) = opt_expr {
                    self.collect_expr_nodes(expr);
                }
            }
            StmtKind::Expr(expr) => self.collect_expr_nodes(expr),
            StmtKind::Break
            | StmtKind::Continue
            | StmtKind::Loop { .. }
            | StmtKind::ForC { .. }
            | StmtKind::ForRange { .. }
            | StmtKind::Label(_)
            | StmtKind::Goto(_)
            | StmtKind::Delete(_) => {}
        }
    }

    fn collect_expr_nodes(&mut self, expr: &'a Expr) {
        match &expr.kind {
            ExprKind::Literal(_)
            | ExprKind::Ident(_)
            | ExprKind::Sizeof(_)
            | ExprKind::This
            | ExprKind::Super
            | ExprKind::Is { .. }
            | ExprKind::New { .. } => {}
            ExprKind::Unary { expr: inner, .. } | ExprKind::Cast { expr: inner, .. } => {
                self.collect_expr_nodes(inner);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.collect_expr_nodes(lhs);
                self.collect_expr_nodes(rhs);
            }
            ExprKind::Call { callee, args, .. } => {
                self.collect_expr_nodes(callee);
                for arg in args {
                    self.collect_expr_nodes(arg);
                }
            }
            ExprKind::Index { base, index } => {
                self.collect_expr_nodes(base);
                self.collect_expr_nodes(index);
            }
            ExprKind::Field { base, .. } => self.collect_expr_nodes(base),
            ExprKind::StructLit { fields, .. } => {
                for field in fields {
                    self.collect_expr_nodes(&field.value);
                }
            }
            ExprKind::EnumVariant { args, .. }
            | ExprKind::SliceLit(args)
            | ExprKind::Tuple(args) => {
                for arg in args {
                    self.collect_expr_nodes(arg);
                }
            }
            ExprKind::Lambda(lambda) => {
                self.lambda_nodes.push((expr.id, lambda));
                match &lambda.body {
                    LambdaBody::Block(block) => self.collect_block_nodes(block),
                    LambdaBody::Expr(body) => self.collect_expr_nodes(body),
                }
            }
            ExprKind::Block(block) => self.collect_block_nodes(block),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.collect_expr_nodes(cond);
                self.collect_block_nodes(then_block);
                if let Some(branch) = else_branch {
                    match branch {
                        ElseBranch::Block(block) => self.collect_block_nodes(block),
                        ElseBranch::If(else_if) => self.collect_expr_nodes(else_if),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.collect_expr_nodes(scrutinee);
                for arm in arms {
                    self.collect_expr_nodes(&arm.body);
                }
            }
        }
    }

    fn collect_all_types(&mut self) {
        let mut to_visit: Vec<Ty> = Vec::new();
        for s in &self.analysis.structs {
            for f in &s.fields {
                to_visit.push(f.ty.clone());
            }
        }
        for e in &self.analysis.enums {
            for v in &e.variants {
                if let Some(payload) = &v.payload {
                    to_visit.push(payload.clone());
                }
            }
        }
        for g in &self.analysis.globals {
            to_visit.push(g.ty.clone());
        }
        for f in &self.analysis.functions {
            for p in &f.param_types {
                to_visit.push(p.clone());
            }
            to_visit.push(f.ret.clone());
        }
        for sym in &self.analysis.symbols {
            to_visit.push(sym.ty.clone());
        }
        for ty in self.analysis.expr_types.iter().flatten() {
            to_visit.push(ty.clone());
        }

        for ty in &to_visit {
            self.register_type(ty);
        }
    }

    fn register_type(&mut self, ty: &Ty) {
        match ty {
            Ty::Ptr(inner) => self.register_type(inner),
            Ty::Slice(elem) => {
                self.register_type(elem);
                if !self
                    .slice_elems
                    .iter()
                    .any(|existing| existing == elem.as_ref())
                {
                    self.slice_elems.push((**elem).clone());
                }
            }
            Ty::Tuple(items) => {
                for item in items {
                    self.register_type(item);
                }
                if !self.tuple_types.iter().any(|existing| existing == items) {
                    self.tuple_types.push(items.clone());
                }
            }
            Ty::Fn(params, ret) => {
                for p in params {
                    self.register_type(p);
                }
                self.register_type(ret);
                let key = (params.clone(), (**ret).clone());
                if !self.fn_types.iter().any(|existing| existing == &key) {
                    self.fn_types.push(key);
                }
            }
            Ty::Void
            | Ty::Int
            | Ty::U8
            | Ty::Float
            | Ty::Bool
            | Ty::Str
            | Ty::Null
            | Ty::Never
            | Ty::Error
            | Ty::Any
            | Ty::Infer
            | Ty::TypeParam(_)
            | Ty::Struct(_)
            | Ty::Enum(_)
            | Ty::Class(_)
            | Ty::Interface(_)
            | Ty::Closure(_, _) => {}
        }
    }

    // -----------------------------------------------------------------------
    // Naming & type formatting
    // -----------------------------------------------------------------------

    fn struct_c_name(&self, id: StructId) -> String {
        format!("zx_s_{}", self.analysis.structs[id.0 as usize].name)
    }

    fn enum_c_name(&self, id: EnumId) -> String {
        format!("zx_e_{}", self.analysis.enums[id.0 as usize].name)
    }

    fn global_c_name(&self, id: GlobalId) -> String {
        format!("zx_g_{}", self.analysis.globals[id.0 as usize].name)
    }

    fn fn_c_name(&self, id: FnId) -> String {
        let info = &self.analysis.functions[id.0 as usize];
        match &info.kind {
            FunctionKind::Extern { .. } => builtin_runtime_name(&info.name)
                .map(str::to_string)
                .unwrap_or_else(|| info.name.clone()),
            FunctionKind::Normal { .. }
            | FunctionKind::LiftedLambda { .. }
            | FunctionKind::Monomorphized { .. }
            | FunctionKind::ClassMethod { .. }
            | FunctionKind::ClassCtor { .. }
            | FunctionKind::ClassDtor { .. } => {
                format!("zx_fn_{}", info.name)
            }
        }
    }

    fn symbol_c_name(&self, id: SymbolId) -> String {
        let sym = &self.analysis.symbols[id.0 as usize];
        match sym.kind {
            SymbolKind::Global(gid) => self.global_c_name(gid),
            SymbolKind::Function(fid) => self.fn_c_name(fid),
            SymbolKind::Param { .. }
            | SymbolKind::Local { .. }
            | SymbolKind::PatternBinding { .. } => {
                format!("zx_v_{}_{}", sym.id.0, sym.name)
            }
        }
    }

    fn mangle_ty(&self, ty: &Ty) -> String {
        match ty {
            Ty::Void => "void".to_string(),
            Ty::Int => "int".to_string(),
            Ty::U8 => "u8".to_string(),
            Ty::Float => "float".to_string(),
            Ty::Bool => "bool".to_string(),
            Ty::Str => "str".to_string(),
            Ty::Null => "null".to_string(),
            Ty::Never => "never".to_string(),
            Ty::Error => "err".to_string(),
            Ty::Any
            | Ty::Infer
            | Ty::TypeParam(_)
            | Ty::Closure(_, _)
            | Ty::Class(_)
            | Ty::Interface(_) => "any".to_string(),
            Ty::Ptr(inner) => format!("p_{}", self.mangle_ty(inner)),
            Ty::Slice(elem) => format!("sl_{}", self.mangle_ty(elem)),
            Ty::Struct(id) => format!("s_{}", self.analysis.structs[id.0 as usize].name),
            Ty::Enum(id) => format!("e_{}", self.analysis.enums[id.0 as usize].name),
            Ty::Tuple(items) => {
                let mut out = format!("t{}_", items.len());
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push('_');
                    }
                    out.push_str(&self.mangle_ty(item));
                }
                out
            }
            Ty::Fn(params, ret) => {
                let mut out = format!("fn{}_", params.len());
                for p in params {
                    out.push_str(&self.mangle_ty(p));
                    out.push('_');
                }
                out.push_str("r_");
                out.push_str(&self.mangle_ty(ret));
                out
            }
        }
    }

    fn c_type(&self, ty: &Ty) -> String {
        match ty {
            Ty::Void | Ty::Never => "void".to_string(),
            Ty::Int => "int64_t".to_string(),
            Ty::U8 => "uint8_t".to_string(),
            Ty::Float => "double".to_string(),
            Ty::Bool => "bool".to_string(),
            Ty::Str => "znx_str".to_string(),
            Ty::Null
            | Ty::Error
            | Ty::Any
            | Ty::Infer
            | Ty::TypeParam(_)
            | Ty::Closure(_, _)
            | Ty::Class(_)
            | Ty::Interface(_) => "void*".to_string(),
            Ty::Ptr(inner) => format!("{}*", self.c_type(inner)),
            Ty::Slice(elem) => format!("zx_slice_{}", self.mangle_ty(elem)),
            Ty::Tuple(items) => format!("zx_tuple_{}", self.mangle_ty(&Ty::Tuple(items.clone()))),
            Ty::Fn(params, ret) => {
                format!(
                    "zx_fnty_{}",
                    self.mangle_ty(&Ty::Fn(params.clone(), ret.clone()))
                )
            }
            Ty::Struct(id) => self.struct_c_name(*id),
            Ty::Enum(id) => self.enum_c_name(*id),
        }
    }

    // -----------------------------------------------------------------------
    // Stage 1: Forward declarations and type definitions
    // -----------------------------------------------------------------------

    fn emit_header(&mut self) {
        self.output
            .push_str("/* Generated by zynxc (Zynx v0.1 -> C99) */\n");
        if let Some(module) = &self.options.module_name {
            let _ = writeln!(self.output, "/* module: {module} */");
        }
        self.output.push_str("#include \"zynx_rt.h\"\n\n");
    }

    fn emit_stage1_types(&mut self) {
        self.output.push_str("/* === Stage 1: Types === */\n");

        // 1a. Forward typedefs for structs, enums, slices, and tuples.
        for s in &self.analysis.structs {
            let cname = self.struct_c_name(s.id);
            let _ = writeln!(self.output, "typedef struct {cname} {cname};");
        }
        for e in &self.analysis.enums {
            let cname = self.enum_c_name(e.id);
            let _ = writeln!(self.output, "typedef struct {cname} {cname};");
        }
        for elem in &self.slice_elems {
            let cname = format!("zx_slice_{}", self.mangle_ty(elem));
            let _ = writeln!(self.output, "typedef struct {cname} {cname};");
        }
        for items in &self.tuple_types {
            let cname = format!("zx_tuple_{}", self.mangle_ty(&Ty::Tuple(items.clone())));
            let _ = writeln!(self.output, "typedef struct {cname} {cname};");
        }

        // 1b. Function pointer typedefs (registered bottom-up so inner fn types appear first).
        for (params, ret) in &self.fn_types {
            let ty_name = format!(
                "zx_fnty_{}",
                self.mangle_ty(&Ty::Fn(params.clone(), Box::new(ret.clone())))
            );
            let ret_c = self.c_type(ret);
            let params_c = if params.is_empty() {
                "void".to_string()
            } else {
                params
                    .iter()
                    .map(|p| self.c_type(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(self.output, "typedef {ret_c} (*{ty_name})({params_c});");
        }

        // 1c. Slice struct definitions (hold only pointers so forward struct/enum decls suffice).
        for elem in &self.slice_elems {
            let cname = format!("zx_slice_{}", self.mangle_ty(elem));
            let elem_c = self.c_type(elem);
            let _ = writeln!(
                self.output,
                "struct {cname} {{ {elem_c}* ptr; int64_t len; int64_t cap; }};"
            );
        }

        // 1d. Struct and enum full definitions in by-value topological order.
        let num_structs = self.analysis.structs.len();
        let total = num_structs + self.analysis.enums.len();
        let mut emitted = vec![false; total];
        for node in 0..total {
            self.emit_composite_topo(node, num_structs, &mut emitted);
        }

        // 1e. Tuple struct definitions (after all structs, enums, slices, and fn typedefs).
        for items in &self.tuple_types {
            let cname = format!("zx_tuple_{}", self.mangle_ty(&Ty::Tuple(items.clone())));
            let _ = write!(self.output, "struct {cname} {{ ");
            for (i, item) in items.iter().enumerate() {
                let _ = write!(self.output, "{} _{i}; ", self.c_type(item));
            }
            self.output.push_str("};\n");
        }

        self.output.push('\n');
    }

    fn emit_composite_topo(&mut self, node: usize, num_structs: usize, emitted: &mut [bool]) {
        if emitted[node] {
            return;
        }
        emitted[node] = true;

        if node < num_structs {
            let deps: Vec<usize> = self.analysis.structs[node]
                .fields
                .iter()
                .filter_map(|f| match &f.ty {
                    Ty::Struct(id) => Some(id.0 as usize),
                    Ty::Enum(id) => Some(num_structs + id.0 as usize),
                    _ => None,
                })
                .collect();
            for dep in deps {
                self.emit_composite_topo(dep, num_structs, emitted);
            }

            let info = &self.analysis.structs[node];
            let cname = self.struct_c_name(info.id);
            let _ = writeln!(self.output, "struct {cname} {{");
            for field in &info.fields {
                let fty = self.c_type(&field.ty);
                let _ = writeln!(self.output, "    {fty} zx_f_{};", field.name);
            }
            self.output.push_str("};\n");
        } else {
            let enum_idx = node - num_structs;
            let deps: Vec<usize> = self.analysis.enums[enum_idx]
                .variants
                .iter()
                .filter_map(|v| match &v.payload {
                    Some(Ty::Struct(id)) => Some(id.0 as usize),
                    Some(Ty::Enum(id)) => Some(num_structs + id.0 as usize),
                    _ => None,
                })
                .collect();
            for dep in deps {
                self.emit_composite_topo(dep, num_structs, emitted);
            }

            let info = &self.analysis.enums[enum_idx];
            let cname = self.enum_c_name(info.id);
            let has_payload = info.variants.iter().any(|v| v.payload.is_some());
            let _ = writeln!(self.output, "struct {cname} {{");
            self.output.push_str("    int32_t tag;\n");
            if has_payload {
                self.output.push_str("    union {\n");
                for variant in &info.variants {
                    if let Some(pty) = &variant.payload {
                        let pty_c = self.c_type(pty);
                        let _ = writeln!(self.output, "        {pty_c} v_{};", variant.tag);
                    }
                }
                self.output.push_str("    } data;\n");
            }
            self.output.push_str("};\n");
        }
    }

    // -----------------------------------------------------------------------
    // Stage 2: Function prototypes and global variables
    // -----------------------------------------------------------------------

    fn emit_stage2_prototypes_and_globals(&mut self) -> Result<()> {
        self.output
            .push_str("/* === Stage 2: Prototypes & Globals === */\n");

        // External C declarations (non-builtin only; builtins come from zynx_rt.h).
        for func in &self.analysis.functions {
            if let FunctionKind::Extern { .. } = &func.kind {
                if builtin_runtime_name(&func.name).is_some() {
                    continue;
                }
                let sig = self.format_fn_signature(func, false);
                let _ = writeln!(self.output, "extern {sig};");
            }
        }

        // Internal & lifted Lambda prototypes.
        for func in &self.analysis.functions {
            if !func.is_extern() {
                let sig = self.format_fn_signature(func, true);
                let _ = writeln!(self.output, "static {sig};");
            }
        }

        // Global variables in source order.
        for global in &self.analysis.globals {
            let Item::Global(decl) = &self.program.items[global.item_index] else {
                return Err(self.internal_err("global item index mismatch"));
            };
            let cname = self.global_c_name(global.id);
            let ty_c = self.c_type(&global.ty);
            let qual = if global.is_val {
                "static const "
            } else {
                "static "
            };
            let init_c = self.emit_const_expr(&decl.init, &global.ty)?;
            let _ = writeln!(self.output, "{qual}{ty_c} {cname} = {init_c};");
        }

        self.output.push('\n');
        Ok(())
    }

    fn format_fn_signature(
        &self,
        func: &crate::sema::FunctionInfo,
        with_param_names: bool,
    ) -> String {
        let ret_c = self.c_type(&func.ret);
        let cname = self.fn_c_name(func.id);
        let params_c = if func.param_types.is_empty() {
            "void".to_string()
        } else {
            func.params
                .iter()
                .zip(func.param_types.iter())
                .map(|(sym, ty)| {
                    let ty_c = self.c_type(ty);
                    if with_param_names {
                        format!("{ty_c} {}", self.symbol_c_name(*sym))
                    } else {
                        ty_c
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{ret_c} {cname}({params_c})")
    }

    fn emit_const_expr(&self, expr: &Expr, expected_ty: &Ty) -> Result<String> {
        let expr_ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or_else(|| expected_ty.clone());
        match &expr.kind {
            ExprKind::Literal(lit) => Ok(self.emit_const_literal(lit, &expr_ty)),
            ExprKind::Ident(_) => {
                let sym = self
                    .analysis
                    .resolution(expr.id)
                    .ok_or_else(|| self.internal_err("unresolved identifier in const expr"))?;
                Ok(self.symbol_c_name(sym))
            }
            ExprKind::Unary { op, expr: inner } => {
                let inner_c = self.emit_const_expr(inner, &expr_ty)?;
                let op_s = match op {
                    UnaryOp::Neg => "-",
                    UnaryOp::Not => "!",
                    UnaryOp::BitNot => "~",
                    _ => return Err(self.internal_err("non-const unary op in global")),
                };
                Ok(format!("({op_s}{inner_c})"))
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let lhs_c = self.emit_const_expr(lhs, &expr_ty)?;
                let rhs_c = self.emit_const_expr(rhs, &expr_ty)?;
                Ok(format!("({lhs_c} {} {rhs_c})", op.as_str()))
            }
            ExprKind::Cast { expr: inner, .. } => {
                let inner_c = self.emit_const_expr(inner, &expr_ty)?;
                Ok(format!("(({})({inner_c}))", self.c_type(&expr_ty)))
            }
            ExprKind::Sizeof(ast_ty) => {
                let ty = self.resolve_ast_ty_for_sizeof(ast_ty)?;
                Ok(format!("((int64_t)sizeof({}))", self.c_type(&ty)))
            }
            ExprKind::StructLit { fields, .. } => {
                let Ty::Struct(sid) = expr_ty else {
                    return Err(self.internal_err("struct literal does not have struct type"));
                };
                let info = &self.analysis.structs[sid.0 as usize];
                let mut parts = Vec::with_capacity(info.fields.len());
                for decl_field in &info.fields {
                    let init = fields
                        .iter()
                        .find(|f| f.name.name == decl_field.name)
                        .ok_or_else(|| self.internal_err("missing struct field in codegen"))?;
                    let val_c = self.emit_const_expr(&init.value, &decl_field.ty)?;
                    parts.push(val_c);
                }
                Ok(format!("{{ {} }}", parts.join(", ")))
            }
            ExprKind::EnumVariant { args, .. } => {
                let (eid, vidx) = self
                    .analysis
                    .enum_variants
                    .get(expr.id.0 as usize)
                    .and_then(|v| *v)
                    .ok_or_else(|| self.internal_err("unresolved enum variant in const expr"))?;
                let info = &self.analysis.enums[eid.0 as usize];
                let variant = &info.variants[vidx as usize];
                if let Some(pty) = &variant.payload {
                    let val_c = self.emit_const_expr(&args[0], pty)?;
                    Ok(format!(
                        "{{ {}, {{ .v_{} = {val_c} }} }}",
                        variant.tag, variant.tag
                    ))
                } else {
                    Ok(format!("{{ {} }}", variant.tag))
                }
            }
            ExprKind::Lambda(_) => {
                let fn_id = self
                    .analysis
                    .lifted_lambda(expr.id)
                    .ok_or_else(|| self.internal_err("missing lifted lambda id"))?;
                Ok(self.fn_c_name(fn_id))
            }
            _ => Err(self.internal_err("unsupported constant expression in global initializer")),
        }
    }

    fn emit_const_literal(&self, lit: &Literal, ty: &Ty) -> String {
        match lit {
            Literal::Int(v) => match ty {
                Ty::U8 => format!("((uint8_t){v}u)"),
                _ => format!("INT64_C({v})"),
            },
            Literal::Float(v) => format_c_float(*v),
            Literal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Literal::Str(s) => format!("{{ \"{}\", INT64_C({}) }}", escape_c_string(s), s.len()),
            Literal::Null => match ty {
                Ty::Slice(_) => "{ NULL, 0, 0 }".to_string(),
                _ => "NULL".to_string(),
            },
        }
    }

    // -----------------------------------------------------------------------
    // Stage 3: Function bodies and C entry wrapper
    // -----------------------------------------------------------------------

    fn emit_stage3_bodies(&mut self) -> Result<()> {
        self.output
            .push_str("/* === Stage 3: Function Bodies === */\n");

        // Emit lifted Lambdas first (in deterministic source pre-order).
        let lambdas: Vec<(NodeId, &'a LambdaExpr)> = self.lambda_nodes.clone();
        for (expr_id, lambda) in lambdas {
            let fn_id = self
                .analysis
                .lifted_lambda(expr_id)
                .ok_or_else(|| self.internal_err("missing lifted lambda FnId"))?;
            self.emit_lambda_body(fn_id, lambda)?;
        }

        // Emit normal top-level functions in source order.
        for func in &self.analysis.functions {
            if let FunctionKind::Normal { item_index } = func.kind {
                let Item::Fn(decl) = &self.program.items[item_index] else {
                    return Err(self.internal_err("fn item index mismatch"));
                };
                self.emit_fn_decl(func.id, decl)?;
            }
        }

        Ok(())
    }

    fn emit_fn_decl(&mut self, fn_id: FnId, decl: &'a FnDecl) -> Result<()> {
        self.temp_counter = 0;
        self.active_defers.clear();

        let func = &self.analysis.functions[fn_id.0 as usize];
        let sig = self.format_fn_signature(func, true);
        let ret_ty = func.ret.clone();
        let param_syms = func.params.clone();

        let mut body_out = String::new();
        for sym in param_syms {
            let _ = writeln!(body_out, "    (void){};", self.symbol_c_name(sym));
        }

        match &decl.body {
            FnBody::Expr(expr) => {
                let val = self.emit_expr(expr, &mut body_out, 1)?;
                if ret_ty == Ty::Void {
                    if !val.is_empty() {
                        let _ = writeln!(body_out, "    (void)({val});");
                    }
                } else {
                    let _ = writeln!(body_out, "    return {val};");
                }
            }
            FnBody::Block(block) => {
                self.emit_fn_block(fn_id, &ret_ty, block, &mut body_out)?;
            }
        }

        let _ = writeln!(self.output, "static {sig} {{");
        self.output.push_str(&body_out);
        self.output.push_str("}\n\n");
        Ok(())
    }

    fn emit_lambda_body(&mut self, fn_id: FnId, lambda: &'a LambdaExpr) -> Result<()> {
        self.temp_counter = 0;
        self.active_defers.clear();

        let func = &self.analysis.functions[fn_id.0 as usize];
        let sig = self.format_fn_signature(func, true);
        let ret_ty = func.ret.clone();
        let param_syms = func.params.clone();

        let mut body_out = String::new();
        for sym in param_syms {
            let _ = writeln!(body_out, "    (void){};", self.symbol_c_name(sym));
        }

        match &lambda.body {
            LambdaBody::Expr(expr) => {
                let val = self.emit_expr(expr, &mut body_out, 1)?;
                if ret_ty == Ty::Void {
                    if !val.is_empty() {
                        let _ = writeln!(body_out, "    (void)({val});");
                    }
                } else {
                    let _ = writeln!(body_out, "    return {val};");
                }
            }
            LambdaBody::Block(block) => {
                self.emit_fn_block(fn_id, &ret_ty, block, &mut body_out)?;
            }
        }

        let _ = writeln!(self.output, "static {sig} {{");
        self.output.push_str(&body_out);
        self.output.push_str("}\n\n");
        Ok(())
    }

    fn emit_fn_block(
        &mut self,
        fn_id: FnId,
        ret_ty: &Ty,
        block: &'a Block,
        out: &mut String,
    ) -> Result<()> {
        for stmt in &block.stmts {
            self.emit_stmt(stmt, out, 1)?;
        }

        if let Some(tail) = &block.tail {
            let tail_ty = self
                .analysis
                .expr_type(tail.id)
                .cloned()
                .unwrap_or(Ty::Void);
            let val = self.emit_expr(tail, out, 1)?;
            if *ret_ty != Ty::Void && tail_ty != Ty::Never && tail_ty != Ty::Void {
                let tmp = self.next_temp("ret");
                let _ = writeln!(out, "    {} {tmp} = {val};", self.c_type(ret_ty));
                self.emit_defer_plan(DeferExitKind::FnExit(fn_id), out, 1)?;
                let _ = writeln!(out, "    return {tmp};");
                return Ok(());
            } else if !val.is_empty() && tail_ty != Ty::Void && tail_ty != Ty::Never {
                let _ = writeln!(out, "    (void)({val});");
            }
        }

        self.emit_defer_plan(DeferExitKind::FnExit(fn_id), out, 1)?;
        Ok(())
    }

    fn emit_entry_wrapper(&mut self) {
        let Some(entry_id) = self.analysis.entry_fn else {
            return;
        };
        let entry = &self.analysis.functions[entry_id.0 as usize];
        let cname = self.fn_c_name(entry_id);
        self.output.push_str("int main(int argc, char** argv) {\n");
        self.output.push_str("    znx_set_args(argc, argv);\n");
        if entry.ret == Ty::Int {
            let _ = writeln!(self.output, "    return (int){cname}();");
        } else {
            let _ = writeln!(self.output, "    {cname}();");
            self.output.push_str("    return 0;\n");
        }
        self.output.push_str("}\n");
    }

    // -----------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------

    fn emit_stmt(&mut self, stmt: &'a Stmt, out: &mut String, indent: usize) -> Result<()> {
        let pad = "    ".repeat(indent);
        match &stmt.kind {
            StmtKind::Block(block) => {
                let _ = writeln!(out, "{pad}{{");
                for inner in &block.stmts {
                    self.emit_stmt(inner, out, indent + 1)?;
                }
                if let Some(tail) = &block.tail {
                    let val = self.emit_expr(tail, out, indent + 1)?;
                    let tail_ty = self
                        .analysis
                        .expr_type(tail.id)
                        .cloned()
                        .unwrap_or(Ty::Void);
                    if !val.is_empty() && tail_ty != Ty::Void && tail_ty != Ty::Never {
                        let _ = writeln!(out, "{pad}    (void)({val});");
                    }
                }
                self.emit_defer_plan(DeferExitKind::BlockExit(stmt.id), out, indent + 1)?;
                let _ = writeln!(out, "{pad}}}");
            }
            StmtKind::Loop { .. }
            | StmtKind::ForC { .. }
            | StmtKind::ForRange { .. }
            | StmtKind::Label(_)
            | StmtKind::Goto(_)
            | StmtKind::Delete(_) => {
                return Err(self.unsupported_err(
                    "`loop`/`for`/`goto` require the default native backend (v0.1 C99 backend is frozen)",
                    Some(stmt.span),
                ));
            }
            StmtKind::While { cond, body } => {
                let _ = writeln!(out, "{pad}while (1) {{");
                let cond_val = self.emit_expr(cond, out, indent + 1)?;
                let _ = writeln!(out, "{pad}    if (!({cond_val})) {{ break; }}");
                for inner in &body.stmts {
                    self.emit_stmt(inner, out, indent + 1)?;
                }
                if let Some(tail) = &body.tail {
                    let val = self.emit_expr(tail, out, indent + 1)?;
                    let tail_ty = self
                        .analysis
                        .expr_type(tail.id)
                        .cloned()
                        .unwrap_or(Ty::Void);
                    if !val.is_empty() && tail_ty != Ty::Void && tail_ty != Ty::Never {
                        let _ = writeln!(out, "{pad}    (void)({val});");
                    }
                }
                let _ = writeln!(out, "{pad}}}");
            }
            StmtKind::Let { init, .. } => {
                let sym = self
                    .analysis
                    .resolution(stmt.id)
                    .ok_or_else(|| self.internal_err("missing let symbol resolution"))?;
                let ty = self.analysis.symbols[sym.0 as usize].ty.clone();
                let val = self.emit_expr(init, out, indent)?;
                let cname = self.symbol_c_name(sym);
                let _ = writeln!(out, "{pad}{} {cname} = {val};", self.c_type(&ty));
                let _ = writeln!(out, "{pad}(void){cname};");
            }
            StmtKind::Assign { target, op, value } => {
                match self.analysis.assign_resolution(stmt.id) {
                    Some(AssignResolution::ImplicitDecl(sym)) => {
                        let ty = self.analysis.symbols[sym.0 as usize].ty.clone();
                        let val = self.emit_expr(value, out, indent)?;
                        let cname = self.symbol_c_name(sym);
                        let _ = writeln!(out, "{pad}{} {cname} = {val};", self.c_type(&ty));
                        let _ = writeln!(out, "{pad}(void){cname};");
                    }
                    _ => {
                        let lhs = self.emit_lvalue(target, out, indent)?;
                        let rhs = self.emit_expr(value, out, indent)?;
                        let op_s = match op {
                            AssignOp::Assign => "=",
                            AssignOp::Add => "+=",
                            AssignOp::Sub => "-=",
                            AssignOp::Mul => "*=",
                            AssignOp::Div => "/=",
                            AssignOp::Mod => "%=",
                            AssignOp::BitAnd => "&=",
                            AssignOp::BitOr => "|=",
                            AssignOp::BitXor => "^=",
                            AssignOp::Shl => "<<=",
                            AssignOp::Shr => ">>=",
                        };
                        let _ = writeln!(out, "{pad}{lhs} {op_s} {rhs};");
                    }
                }
            }
            StmtKind::MultiAssign { value, .. } => {
                let targets = self
                    .analysis
                    .multi_assign(stmt.id)
                    .ok_or_else(|| self.internal_err("missing multi-assign targets"))?
                    .to_vec();
                let tuple_ty = self
                    .analysis
                    .expr_type(value.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing tuple type for multi-assign"))?;
                let rhs = self.emit_expr(value, out, indent)?;
                let tmp = self.next_temp("tup");
                let _ = writeln!(out, "{pad}{} {tmp} = {rhs};", self.c_type(&tuple_ty));
                for (i, target) in targets.iter().enumerate() {
                    let cname = self.symbol_c_name(target.symbol);
                    if target.is_decl {
                        let ty = self.analysis.symbols[target.symbol.0 as usize].ty.clone();
                        let _ = writeln!(out, "{pad}{} {cname} = {tmp}._{i};", self.c_type(&ty));
                        let _ = writeln!(out, "{pad}(void){cname};");
                    } else {
                        let _ = writeln!(out, "{pad}{cname} = {tmp}._{i};");
                    }
                }
            }
            StmtKind::Defer(expr) => {
                let ExprKind::Call { callee, args, .. } = &expr.kind else {
                    return Err(self.internal_err("defer operand is not a call"));
                };
                let target = self
                    .analysis
                    .call_target(expr.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing call target for defer"))?;
                let saved_callee = match target {
                    CallTarget::Direct(_) | CallTarget::Lambda(_) => None,
                    CallTarget::Indirect(fn_ty) => {
                        let cval = self.emit_expr(callee, out, indent)?;
                        let cname = format!("_defer_fn_{}", stmt.id.0);
                        let _ = writeln!(out, "{pad}{} {cname} = {cval};", self.c_type(&fn_ty));
                        Some(cname)
                    }
                    CallTarget::Closure(_, _)
                    | CallTarget::ClassCtor { .. }
                    | CallTarget::Method { .. }
                    | CallTarget::InterfaceMethod { .. } => {
                        return Err(self.unsupported_err(
                            "capturing closures require the default native backend (v0.1 C99 backend is frozen)",
                            Some(expr.span),
                        ));
                    }
                };
                let mut saved_args = Vec::with_capacity(args.len());
                for (i, arg) in args.iter().enumerate() {
                    let arg_ty = self
                        .analysis
                        .expr_type(arg.id)
                        .cloned()
                        .ok_or_else(|| self.internal_err("missing arg type in defer"))?;
                    let aval = self.emit_expr(arg, out, indent)?;
                    let aname = format!("_defer_arg_{}_{i}", stmt.id.0);
                    let _ = writeln!(out, "{pad}{} {aname} = {aval};", self.c_type(&arg_ty));
                    saved_args.push(aname);
                }
                self.active_defers.push((stmt.id, saved_callee, saved_args));
            }
            StmtKind::Return(opt_expr) => {
                if let Some(expr) = opt_expr {
                    let expr_ty = self
                        .analysis
                        .expr_type(expr.id)
                        .cloned()
                        .unwrap_or(Ty::Void);
                    let val = self.emit_expr(expr, out, indent)?;
                    if expr_ty == Ty::Void || expr_ty == Ty::Never {
                        self.emit_defer_plan(DeferExitKind::Return(stmt.id), out, indent)?;
                        let _ = writeln!(out, "{pad}return;");
                    } else {
                        let tmp = self.next_temp("ret");
                        let _ = writeln!(out, "{pad}{} {tmp} = {val};", self.c_type(&expr_ty));
                        self.emit_defer_plan(DeferExitKind::Return(stmt.id), out, indent)?;
                        let _ = writeln!(out, "{pad}return {tmp};");
                    }
                } else {
                    self.emit_defer_plan(DeferExitKind::Return(stmt.id), out, indent)?;
                    let _ = writeln!(out, "{pad}return;");
                }
            }
            StmtKind::Break => {
                let _ = writeln!(out, "{pad}break;");
            }
            StmtKind::Continue => {
                let _ = writeln!(out, "{pad}continue;");
            }
            StmtKind::Expr(expr) => {
                let ty = self
                    .analysis
                    .expr_type(expr.id)
                    .cloned()
                    .unwrap_or(Ty::Void);
                let val = self.emit_expr(expr, out, indent)?;
                if !val.is_empty() && ty != Ty::Void && ty != Ty::Never {
                    let _ = writeln!(out, "{pad}(void)({val});");
                }
            }
        }
        Ok(())
    }

    fn emit_defer_plan(&self, exit: DeferExitKind, out: &mut String, indent: usize) -> Result<()> {
        let Some(plan) = self.analysis.defer_plans.iter().find(|p| p.exit == exit) else {
            return Ok(());
        };
        let pad = "    ".repeat(indent);
        for &defer_id in &plan.defer_stmts {
            let defer_expr = self
                .defer_nodes
                .iter()
                .find(|(id, _)| *id == defer_id)
                .map(|(_, e)| *e)
                .ok_or_else(|| self.internal_err("missing defer AST node"))?;
            let (_, saved_callee, saved_args) = self
                .active_defers
                .iter()
                .rev()
                .find(|(id, _, _)| *id == defer_id)
                .ok_or_else(|| self.internal_err("missing saved defer arguments"))?;
            let target = self
                .analysis
                .call_target(defer_expr.id)
                .ok_or_else(|| self.internal_err("missing defer call target"))?;
            let callee_c = match target {
                CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => self.fn_c_name(*fn_id),
                CallTarget::Indirect(_) => saved_callee
                    .clone()
                    .ok_or_else(|| self.internal_err("missing saved indirect defer callee"))?,
                CallTarget::Closure(_, _)
                | CallTarget::ClassCtor { .. }
                | CallTarget::Method { .. }
                | CallTarget::InterfaceMethod { .. } => {
                    return Err(self.unsupported_err(
                        "capturing closures require the default native backend (v0.1 C99 backend is frozen)",
                        None,
                    ));
                }
            };
            let _ = writeln!(out, "{pad}{callee_c}({});", saved_args.join(", "));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Expressions (statement hoisting -> strict standard C99)
    // -----------------------------------------------------------------------

    fn emit_lvalue(&mut self, expr: &'a Expr, out: &mut String, indent: usize) -> Result<String> {
        match &expr.kind {
            ExprKind::Ident(_) => {
                let sym = self
                    .analysis
                    .resolution(expr.id)
                    .ok_or_else(|| self.internal_err("unresolved lvalue ident"))?;
                Ok(self.symbol_c_name(sym))
            }
            ExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => {
                let ptr = self.emit_expr(inner, out, indent)?;
                Ok(format!("(*({ptr}))"))
            }
            ExprKind::Index { base, index } => {
                let base_ty = self
                    .analysis
                    .expr_type(base.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing index base type"))?;
                let base_val = self.emit_expr(base, out, indent)?;
                let idx_val = self.emit_expr(index, out, indent)?;
                match base_ty {
                    Ty::Slice(_) => Ok(format!("(({base_val}).ptr[{idx_val}])")),
                    Ty::Ptr(_) => Ok(format!("(({base_val})[{idx_val}])")),
                    _ => Err(self.internal_err("non-mutable index lvalue")),
                }
            }
            ExprKind::Field { base, name } => {
                let access = self
                    .analysis
                    .field_access(expr.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing field access"))?;
                let base_val = if access.needs_arrow {
                    self.emit_expr(base, out, indent)?
                } else {
                    self.emit_lvalue(base, out, indent)?
                };
                let op = if access.needs_arrow { "->" } else { "." };
                Ok(format!("(({base_val}){op}zx_f_{})", name.name))
            }
            _ => Err(self.internal_err("invalid lvalue expression")),
        }
    }

    fn emit_expr(&mut self, expr: &'a Expr, out: &mut String, indent: usize) -> Result<String> {
        let pad = "    ".repeat(indent);
        let ty = self
            .analysis
            .expr_type(expr.id)
            .cloned()
            .unwrap_or(Ty::Void);

        match &expr.kind {
            ExprKind::Literal(lit) => Ok(self.emit_expr_literal(lit, &ty)),
            ExprKind::Ident(_) => {
                let sym = self
                    .analysis
                    .resolution(expr.id)
                    .ok_or_else(|| self.internal_err("unresolved identifier"))?;
                Ok(self.symbol_c_name(sym))
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Neg => {
                    let val = self.emit_expr(inner, out, indent)?;
                    Ok(format!("(-({val}))"))
                }
                UnaryOp::Not => {
                    let val = self.emit_expr(inner, out, indent)?;
                    Ok(format!("(!({val}))"))
                }
                UnaryOp::BitNot => {
                    let val = self.emit_expr(inner, out, indent)?;
                    Ok(format!("(({})(~({val})))", self.c_type(&ty)))
                }
                UnaryOp::Deref => {
                    let val = self.emit_expr(inner, out, indent)?;
                    Ok(format!("(*({val}))"))
                }
                UnaryOp::AddrOf => {
                    let lval = self.emit_lvalue(inner, out, indent)?;
                    Ok(format!("(&({lval}))"))
                }
                UnaryOp::PreInc | UnaryOp::PreDec | UnaryOp::PostInc | UnaryOp::PostDec => {
                    Err(self.unsupported_err(
                        "`++`/`--` require the default native backend (v0.1 C99 backend is frozen)",
                        Some(expr.span),
                    ))
                }
            },
            ExprKind::Binary { op, lhs, rhs } => self.emit_binary(*op, lhs, rhs, out, indent),
            ExprKind::Call { callee, args, .. } => {
                let target = self
                    .analysis
                    .call_target(expr.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing call target"))?;
                let callee_c = match target {
                    CallTarget::Direct(fn_id) | CallTarget::Lambda(fn_id) => self.fn_c_name(fn_id),
                    CallTarget::Indirect(_) => {
                        let cval = self.emit_expr(callee, out, indent)?;
                        format!("({cval})")
                    }
                    CallTarget::Closure(_, _)
                    | CallTarget::ClassCtor { .. }
                    | CallTarget::Method { .. }
                    | CallTarget::InterfaceMethod { .. } => {
                        return Err(self.unsupported_err(
                            "capturing closures require the default native backend (v0.1 C99 backend is frozen)",
                            Some(expr.span),
                        ));
                    }
                };
                let mut arg_vals = Vec::with_capacity(args.len());
                for arg in args {
                    arg_vals.push(self.emit_expr(arg, out, indent)?);
                }
                let call = format!("{callee_c}({})", arg_vals.join(", "));
                if ty == Ty::Void || ty == Ty::Never {
                    let _ = writeln!(out, "{pad}{call};");
                    Ok(String::new())
                } else {
                    let tmp = self.next_temp("call");
                    let _ = writeln!(out, "{pad}{} {tmp} = {call};", self.c_type(&ty));
                    Ok(tmp)
                }
            }
            ExprKind::Index { base, index } => {
                let base_ty = self
                    .analysis
                    .expr_type(base.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing base type for index"))?;
                let base_val = self.emit_expr(base, out, indent)?;
                let idx_val = self.emit_expr(index, out, indent)?;
                match base_ty {
                    Ty::Slice(_) => Ok(format!("(({base_val}).ptr[{idx_val}])")),
                    Ty::Ptr(_) => Ok(format!("(({base_val})[{idx_val}])")),
                    Ty::Str => Ok(format!("((uint8_t)(({base_val}).ptr[{idx_val}]))")),
                    _ => Err(self.internal_err("invalid indexed base type")),
                }
            }
            ExprKind::Field { base, name } => {
                let access = self
                    .analysis
                    .field_access(expr.id)
                    .cloned()
                    .ok_or_else(|| self.internal_err("missing field access"))?;
                let base_val = self.emit_expr(base, out, indent)?;
                let op = if access.needs_arrow { "->" } else { "." };
                match access.kind {
                    FieldKind::StructField(_) | FieldKind::ClassField(_) => {
                        Ok(format!("(({base_val}){op}zx_f_{})", name.name))
                    }
                    FieldKind::Builtin(BuiltinField::StrLen | BuiltinField::SliceLen) => {
                        Ok(format!("(({base_val}){op}len)"))
                    }
                    FieldKind::Builtin(BuiltinField::StrPtr) => {
                        Ok(format!("((uint8_t*)(({base_val}){op}ptr))"))
                    }
                    FieldKind::Builtin(BuiltinField::SliceCap) => {
                        Ok(format!("(({base_val}){op}cap)"))
                    }
                    FieldKind::Builtin(BuiltinField::SlicePtr) => {
                        Ok(format!("(({base_val}){op}ptr)"))
                    }
                }
            }
            ExprKind::StructLit { fields, .. } => {
                let Ty::Struct(sid) = ty else {
                    return Err(self.internal_err("struct literal does not have struct type"));
                };
                let info = self.analysis.structs[sid.0 as usize].clone();
                let mut field_vals = Vec::with_capacity(info.fields.len());
                for decl_field in &info.fields {
                    let init = fields
                        .iter()
                        .find(|f| f.name.name == decl_field.name)
                        .ok_or_else(|| self.internal_err("missing struct field"))?;
                    field_vals.push(self.emit_expr(&init.value, out, indent)?);
                }
                let tmp = self.next_temp("st");
                let cname = self.struct_c_name(sid);
                let _ = writeln!(out, "{pad}{cname} {tmp} = {{ {} }};", field_vals.join(", "));
                Ok(tmp)
            }
            ExprKind::EnumVariant { args, .. } => {
                let (eid, vidx) = self
                    .analysis
                    .enum_variants
                    .get(expr.id.0 as usize)
                    .and_then(|v| *v)
                    .ok_or_else(|| self.internal_err("unresolved enum variant"))?;
                let variant = self.analysis.enums[eid.0 as usize].variants[vidx as usize].clone();
                let cname = self.enum_c_name(eid);
                let tmp = self.next_temp("en");
                if variant.payload.is_some() {
                    let payload_val = self.emit_expr(&args[0], out, indent)?;
                    let _ = writeln!(out, "{pad}{cname} {tmp};");
                    let _ = writeln!(out, "{pad}{tmp}.tag = {};", variant.tag);
                    let _ = writeln!(out, "{pad}{tmp}.data.v_{} = {payload_val};", variant.tag);
                } else {
                    let _ = writeln!(out, "{pad}{cname} {tmp};");
                    let _ = writeln!(out, "{pad}{tmp}.tag = {};", variant.tag);
                }
                Ok(tmp)
            }
            ExprKind::SliceLit(items) => {
                let Ty::Slice(elem_ty) = ty.clone() else {
                    return Err(self.internal_err("slice literal does not have slice type"));
                };
                let slice_c = self.c_type(&ty);
                let tmp = self.next_temp("sl");
                if items.is_empty() {
                    let _ = writeln!(out, "{pad}{slice_c} {tmp} = {{ NULL, 0, 0 }};");
                } else {
                    let elem_c = self.c_type(&elem_ty);
                    let mut vals = Vec::with_capacity(items.len());
                    for item in items {
                        vals.push(self.emit_expr(item, out, indent)?);
                    }
                    let arr = self.next_temp("arr");
                    let n = items.len();
                    let _ = writeln!(out, "{pad}{elem_c} {arr}[{n}] = {{ {} }};", vals.join(", "));
                    let _ = writeln!(
                        out,
                        "{pad}{slice_c} {tmp} = {{ ({elem_c}*)znx_slice_dup({arr}, (int64_t)sizeof({elem_c}), INT64_C({n})), INT64_C({n}), INT64_C({n}) }};"
                    );
                }
                Ok(tmp)
            }
            ExprKind::Tuple(items) => {
                let mut vals = Vec::with_capacity(items.len());
                for item in items {
                    vals.push(self.emit_expr(item, out, indent)?);
                }
                let tmp = self.next_temp("tup");
                let _ = writeln!(
                    out,
                    "{pad}{} {tmp} = {{ {} }};",
                    self.c_type(&ty),
                    vals.join(", ")
                );
                Ok(tmp)
            }
            ExprKind::Cast { expr: inner, .. } => {
                let val = self.emit_expr(inner, out, indent)?;
                if ty == Ty::Bool {
                    Ok(format!("(({val}) != 0)"))
                } else {
                    Ok(format!("(({})({val}))", self.c_type(&ty)))
                }
            }
            ExprKind::Is { .. } | ExprKind::This | ExprKind::Super | ExprKind::New { .. } => {
                Err(self.unsupported_err(
                    "`class`/`interface` OOP requires the default native backend",
                    Some(expr.span),
                ))
            }
            ExprKind::Sizeof(ast_ty) => {
                let resolved = self.resolve_ast_ty_for_sizeof(ast_ty)?;
                Ok(format!("((int64_t)sizeof({}))", self.c_type(&resolved)))
            }
            ExprKind::Lambda(_) => {
                let fn_id = self
                    .analysis
                    .lifted_lambda(expr.id)
                    .ok_or_else(|| self.internal_err("missing lifted lambda id"))?;
                Ok(self.fn_c_name(fn_id))
            }
            ExprKind::Block(block) => {
                let has_val = !matches!(ty, Ty::Void | Ty::Never);
                let res = if has_val {
                    let tmp = self.next_temp("blk");
                    let _ = writeln!(out, "{pad}{} {tmp};", self.c_type(&ty));
                    Some(tmp)
                } else {
                    None
                };
                let _ = writeln!(out, "{pad}{{");
                for stmt in &block.stmts {
                    self.emit_stmt(stmt, out, indent + 1)?;
                }
                if let Some(tail) = &block.tail {
                    let tval = self.emit_expr(tail, out, indent + 1)?;
                    if let Some(res_var) = &res {
                        let _ = writeln!(out, "{pad}    {res_var} = {tval};");
                    } else if !tval.is_empty() {
                        let tail_ty = self
                            .analysis
                            .expr_type(tail.id)
                            .cloned()
                            .unwrap_or(Ty::Void);
                        if tail_ty != Ty::Void && tail_ty != Ty::Never {
                            let _ = writeln!(out, "{pad}    (void)({tval});");
                        }
                    }
                }
                self.emit_defer_plan(DeferExitKind::BlockExit(expr.id), out, indent + 1)?;
                let _ = writeln!(out, "{pad}}}");
                Ok(res.unwrap_or_default())
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => self.emit_if(cond, then_block, else_branch.as_ref(), &ty, out, indent),
            ExprKind::Match { scrutinee, arms } => {
                self.emit_match(expr.id, scrutinee, arms, &ty, out, indent)
            }
        }
    }

    fn emit_expr_literal(&self, lit: &Literal, ty: &Ty) -> String {
        match lit {
            Literal::Int(v) => match ty {
                Ty::U8 => format!("((uint8_t){v}u)"),
                _ => format!("INT64_C({v})"),
            },
            Literal::Float(v) => format_c_float(*v),
            Literal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Literal::Str(s) => format!(
                "znx_str_make(\"{}\", INT64_C({}))",
                escape_c_string(s),
                s.len()
            ),
            Literal::Null => match ty {
                Ty::Slice(_) => format!("(({}){{ NULL, 0, 0 }})", self.c_type(ty)),
                Ty::Ptr(_) => format!("(({})NULL)", self.c_type(ty)),
                _ => "NULL".to_string(),
            },
        }
    }

    fn emit_binary(
        &mut self,
        op: BinaryOp,
        lhs: &'a Expr,
        rhs: &'a Expr,
        out: &mut String,
        indent: usize,
    ) -> Result<String> {
        let pad = "    ".repeat(indent);
        match op {
            BinaryOp::And => {
                let tmp = self.next_temp("and");
                let lhs_val = self.emit_expr(lhs, out, indent)?;
                let _ = writeln!(out, "{pad}bool {tmp} = false;");
                let _ = writeln!(out, "{pad}if ({lhs_val}) {{");
                let rhs_val = self.emit_expr(rhs, out, indent + 1)?;
                let _ = writeln!(out, "{pad}    {tmp} = {rhs_val};");
                let _ = writeln!(out, "{pad}}}");
                Ok(tmp)
            }
            BinaryOp::Or => {
                let tmp = self.next_temp("or");
                let lhs_val = self.emit_expr(lhs, out, indent)?;
                let _ = writeln!(out, "{pad}bool {tmp} = true;");
                let _ = writeln!(out, "{pad}if (!({lhs_val})) {{");
                let rhs_val = self.emit_expr(rhs, out, indent + 1)?;
                let _ = writeln!(out, "{pad}    {tmp} = {rhs_val};");
                let _ = writeln!(out, "{pad}}}");
                Ok(tmp)
            }
            BinaryOp::Eq | BinaryOp::Ne => {
                let lty = self.analysis.expr_type(lhs.id).cloned().unwrap_or(Ty::Int);
                let lval = self.emit_expr(lhs, out, indent)?;
                let rval = self.emit_expr(rhs, out, indent)?;
                match lty {
                    Ty::Str => {
                        if op == BinaryOp::Eq {
                            Ok(format!("(znx_str_eq({lval}, {rval}) != 0)"))
                        } else {
                            Ok(format!("(znx_str_eq({lval}, {rval}) == 0)"))
                        }
                    }
                    Ty::Slice(_) => {
                        let lt = self.next_temp("sl");
                        let rt = self.next_temp("sl");
                        let sl_c = self.c_type(&lty);
                        let _ = writeln!(out, "{pad}{sl_c} {lt} = {lval};");
                        let _ = writeln!(out, "{pad}{sl_c} {rt} = {rval};");
                        if op == BinaryOp::Eq {
                            Ok(format!("({lt}.ptr == {rt}.ptr && {lt}.len == {rt}.len)"))
                        } else {
                            Ok(format!("({lt}.ptr != {rt}.ptr || {lt}.len != {rt}.len)"))
                        }
                    }
                    _ => Ok(format!("(({lval}) {} ({rval}))", op.as_str())),
                }
            }
            _ => {
                let lval = self.emit_expr(lhs, out, indent)?;
                let rval = self.emit_expr(rhs, out, indent)?;
                Ok(format!("(({lval}) {} ({rval}))", op.as_str()))
            }
        }
    }

    fn emit_if(
        &mut self,
        cond: &'a Expr,
        then_block: &'a Block,
        else_branch: Option<&'a ElseBranch>,
        ty: &Ty,
        out: &mut String,
        indent: usize,
    ) -> Result<String> {
        let pad = "    ".repeat(indent);
        let cond_val = self.emit_expr(cond, out, indent)?;
        let has_val = !matches!(ty, Ty::Void | Ty::Never);
        let res = if has_val {
            let tmp = self.next_temp("if");
            let _ = writeln!(out, "{pad}{} {tmp};", self.c_type(ty));
            Some(tmp)
        } else {
            None
        };

        let _ = writeln!(out, "{pad}if ({cond_val}) {{");
        self.emit_branch_block(then_block, res.as_deref(), out, indent + 1)?;

        if let Some(branch) = else_branch {
            let _ = writeln!(out, "{pad}}} else {{");
            match branch {
                ElseBranch::Block(block) => {
                    self.emit_branch_block(block, res.as_deref(), out, indent + 1)?;
                }
                ElseBranch::If(else_if) => {
                    let val = self.emit_expr(else_if, out, indent + 1)?;
                    if let Some(res_var) = &res {
                        let e_ty = self
                            .analysis
                            .expr_type(else_if.id)
                            .cloned()
                            .unwrap_or(Ty::Void);
                        if e_ty != Ty::Never && !val.is_empty() {
                            let _ = writeln!(out, "{pad}    {res_var} = {val};");
                        }
                    }
                }
            }
        }

        let _ = writeln!(out, "{pad}}}");
        Ok(res.unwrap_or_default())
    }

    fn emit_branch_block(
        &mut self,
        block: &'a Block,
        target_var: Option<&str>,
        out: &mut String,
        indent: usize,
    ) -> Result<()> {
        let pad = "    ".repeat(indent);
        for stmt in &block.stmts {
            self.emit_stmt(stmt, out, indent)?;
        }
        if let Some(tail) = &block.tail {
            let tail_ty = self
                .analysis
                .expr_type(tail.id)
                .cloned()
                .unwrap_or(Ty::Void);
            let val = self.emit_expr(tail, out, indent)?;
            if let Some(var) = target_var {
                if tail_ty != Ty::Never && !val.is_empty() {
                    let _ = writeln!(out, "{pad}{var} = {val};");
                }
            } else if !val.is_empty() && tail_ty != Ty::Void && tail_ty != Ty::Never {
                let _ = writeln!(out, "{pad}(void)({val});");
            }
        }
        Ok(())
    }

    fn emit_match(
        &mut self,
        expr_id: NodeId,
        scrutinee: &'a Expr,
        arms: &'a [crate::ast::MatchArm],
        ty: &Ty,
        out: &mut String,
        indent: usize,
    ) -> Result<String> {
        let pad = "    ".repeat(indent);
        let plan = self
            .analysis
            .match_plan(expr_id)
            .cloned()
            .ok_or_else(|| self.internal_err("missing match plan"))?;
        let scrut_ty = self
            .analysis
            .expr_type(scrutinee.id)
            .cloned()
            .ok_or_else(|| self.internal_err("missing scrutinee type"))?;
        let scrut_val = self.emit_expr(scrutinee, out, indent)?;
        let scrut_tmp = self.next_temp("match");
        let _ = writeln!(
            out,
            "{pad}{} {scrut_tmp} = {scrut_val};",
            self.c_type(&scrut_ty)
        );

        let has_val = !matches!(ty, Ty::Void | Ty::Never);
        let res = if has_val {
            let tmp = self.next_temp("mres");
            let _ = writeln!(out, "{pad}{} {tmp};", self.c_type(ty));
            Some(tmp)
        } else {
            None
        };

        if let Ty::Enum(enum_id) = scrut_ty {
            let _ = writeln!(out, "{pad}switch ({scrut_tmp}.tag) {{");
            for (arm, pat) in arms.iter().zip(plan.arms.iter()) {
                match pat {
                    ResolvedPattern::EnumVariant {
                        variant_index,
                        binding,
                        ..
                    } => {
                        let tag = self.analysis.enums[enum_id.0 as usize].variants
                            [*variant_index as usize]
                            .tag;
                        let _ = writeln!(out, "{pad}    case {tag}: {{");
                        if let Some(sym) = binding {
                            let bty = self.analysis.symbols[sym.0 as usize].ty.clone();
                            let bname = self.symbol_c_name(*sym);
                            let _ = writeln!(
                                out,
                                "{pad}        {} {bname} = {scrut_tmp}.data.v_{tag};",
                                self.c_type(&bty)
                            );
                            let _ = writeln!(out, "{pad}        (void){bname};");
                        }
                        self.emit_match_arm_body(&arm.body, res.as_deref(), out, indent + 2)?;
                        let _ = writeln!(out, "{pad}        break;");
                        let _ = writeln!(out, "{pad}    }}");
                    }
                    ResolvedPattern::Wildcard => {
                        let _ = writeln!(out, "{pad}    default: {{");
                        self.emit_match_arm_body(&arm.body, res.as_deref(), out, indent + 2)?;
                        let _ = writeln!(out, "{pad}        break;");
                        let _ = writeln!(out, "{pad}    }}");
                    }
                    ResolvedPattern::Binding(sym) => {
                        let _ = writeln!(out, "{pad}    default: {{");
                        let bty = self.analysis.symbols[sym.0 as usize].ty.clone();
                        let bname = self.symbol_c_name(*sym);
                        let _ = writeln!(
                            out,
                            "{pad}        {} {bname} = {scrut_tmp};",
                            self.c_type(&bty)
                        );
                        let _ = writeln!(out, "{pad}        (void){bname};");
                        self.emit_match_arm_body(&arm.body, res.as_deref(), out, indent + 2)?;
                        let _ = writeln!(out, "{pad}        break;");
                        let _ = writeln!(out, "{pad}    }}");
                    }
                    ResolvedPattern::Literal(_) | ResolvedPattern::TypedBinding { .. } => {
                        return Err(self.internal_err("unsupported pattern on enum scrutinee"));
                    }
                }
            }
            let _ = writeln!(out, "{pad}}}");
        } else {
            // Non-enum scrutinee: emit `if / else if / else` chain.
            for (i, (arm, pat)) in arms.iter().zip(plan.arms.iter()).enumerate() {
                let prefix = if i == 0 { "if" } else { "} else if" };
                match pat {
                    ResolvedPattern::Literal(lit) => {
                        let cond = self.emit_literal_match_cond(&scrut_tmp, &scrut_ty, lit);
                        let _ = writeln!(out, "{pad}{prefix} ({cond}) {{");
                        self.emit_match_arm_body(&arm.body, res.as_deref(), out, indent + 1)?;
                    }
                    ResolvedPattern::Wildcard => {
                        if i == 0 {
                            let _ = writeln!(out, "{pad}{{");
                        } else {
                            let _ = writeln!(out, "{pad}}} else {{");
                        }
                        self.emit_match_arm_body(&arm.body, res.as_deref(), out, indent + 1)?;
                        break;
                    }
                    ResolvedPattern::Binding(sym) => {
                        if i == 0 {
                            let _ = writeln!(out, "{pad}{{");
                        } else {
                            let _ = writeln!(out, "{pad}}} else {{");
                        }
                        let bty = self.analysis.symbols[sym.0 as usize].ty.clone();
                        let bname = self.symbol_c_name(*sym);
                        let _ =
                            writeln!(out, "{pad}    {} {bname} = {scrut_tmp};", self.c_type(&bty));
                        let _ = writeln!(out, "{pad}    (void){bname};");
                        self.emit_match_arm_body(&arm.body, res.as_deref(), out, indent + 1)?;
                        break;
                    }
                    ResolvedPattern::EnumVariant { .. } | ResolvedPattern::TypedBinding { .. } => {
                        return Err(self.internal_err("variant pattern on non-enum scrutinee"));
                    }
                }
            }
            let _ = writeln!(out, "{pad}}}");
        }

        Ok(res.unwrap_or_default())
    }

    fn emit_match_arm_body(
        &mut self,
        body: &'a Expr,
        target_var: Option<&str>,
        out: &mut String,
        indent: usize,
    ) -> Result<()> {
        let pad = "    ".repeat(indent);
        let body_ty = self
            .analysis
            .expr_type(body.id)
            .cloned()
            .unwrap_or(Ty::Void);
        let val = self.emit_expr(body, out, indent)?;
        if let Some(var) = target_var {
            if body_ty != Ty::Never && !val.is_empty() {
                let _ = writeln!(out, "{pad}{var} = {val};");
            }
        } else if !val.is_empty() && body_ty != Ty::Void && body_ty != Ty::Never {
            let _ = writeln!(out, "{pad}(void)({val});");
        }
        Ok(())
    }

    fn emit_literal_match_cond(&self, scrut_var: &str, scrut_ty: &Ty, lit: &Literal) -> String {
        match (scrut_ty, lit) {
            (Ty::Str, Literal::Str(s)) => {
                format!(
                    "znx_str_eq({scrut_var}, znx_str_make(\"{}\", INT64_C({}))) != 0",
                    escape_c_string(s),
                    s.len()
                )
            }
            (Ty::Slice(_), Literal::Null) => {
                format!("({scrut_var}.ptr == NULL && {scrut_var}.len == 0)")
            }
            _ => {
                let lit_c = self.emit_expr_literal(lit, scrut_ty);
                format!("{scrut_var} == {lit_c}")
            }
        }
    }

    fn resolve_ast_ty_for_sizeof(&self, ty: &crate::ast::Type) -> Result<Ty> {
        use crate::ast::TypeKind;
        Ok(match &ty.kind {
            TypeKind::Int => Ty::Int,
            TypeKind::U8 => Ty::U8,
            TypeKind::Float => Ty::Float,
            TypeKind::Bool => Ty::Bool,
            TypeKind::Str => Ty::Str,
            TypeKind::Void => Ty::Void,
            TypeKind::Any => {
                return Err(self.unsupported_err(
                    "`any` type is not supported by the frozen v0.1 C99 backend",
                    Some(ty.span),
                ));
            }
            TypeKind::Ptr(inner) => Ty::Ptr(Box::new(self.resolve_ast_ty_for_sizeof(inner)?)),
            TypeKind::Slice(inner) => Ty::Slice(Box::new(self.resolve_ast_ty_for_sizeof(inner)?)),
            TypeKind::Tuple(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.resolve_ast_ty_for_sizeof(item)?);
                }
                Ty::Tuple(out)
            }
            TypeKind::Closure { params, ret } => {
                let mut ps = Vec::with_capacity(params.len());
                for p in params {
                    ps.push(self.resolve_ast_ty_for_sizeof(p)?);
                }
                Ty::Closure(ps, Box::new(self.resolve_ast_ty_for_sizeof(ret)?))
            }
            TypeKind::Fn { params, ret } => {
                let mut ps = Vec::with_capacity(params.len());
                for p in params {
                    ps.push(self.resolve_ast_ty_for_sizeof(p)?);
                }
                Ty::Fn(ps, Box::new(self.resolve_ast_ty_for_sizeof(ret)?))
            }
            TypeKind::Named(name) | TypeKind::Generic { name, .. } => {
                if let Some(s) = self.analysis.structs.iter().find(|s| s.name == *name) {
                    Ty::Struct(s.id)
                } else if let Some(e) = self.analysis.enums.iter().find(|e| e.name == *name) {
                    Ty::Enum(e.id)
                } else {
                    return Err(self.internal_err(format!("unknown type '{name}' in sizeof")));
                }
            }
        })
    }
}

fn ty_uses_post_v01(ty: &Ty) -> bool {
    match ty {
        Ty::Any | Ty::Infer | Ty::TypeParam(_) => true,
        Ty::Ptr(inner) | Ty::Slice(inner) => ty_uses_post_v01(inner),
        Ty::Tuple(items) => items.iter().any(ty_uses_post_v01),
        Ty::Fn(params, ret) => params.iter().any(ty_uses_post_v01) || ty_uses_post_v01(ret),
        Ty::Closure(_, _) | Ty::Class(_) | Ty::Interface(_) => true,
        Ty::Void
        | Ty::Int
        | Ty::U8
        | Ty::Float
        | Ty::Bool
        | Ty::Str
        | Ty::Null
        | Ty::Never
        | Ty::Error
        | Ty::Struct(_)
        | Ty::Enum(_) => false,
    }
}

fn format_c_float(value: f64) -> String {
    let text = format!("{value:?}");
    if text.contains('.') || text.contains('e') || text.contains('E') {
        text
    } else {
        format!("{text}.0")
    }
}

fn escape_c_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(byte as char),
            other => {
                let _ = write!(out, "\\{:03o}", other);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;
    use crate::sema;
    use crate::span::SourceMap;

    fn compile_to_c(source: &str) -> String {
        let mut map = SourceMap::new();
        let file = map.add_file("test.zx", source);
        let program = parser::parse(file, source).unwrap_or_else(|d| panic!("{}", d.render(&map)));
        let analysis = sema::analyze(&program).unwrap_or_else(|d| panic!("{}", d.render(&map)));
        emit_c(&program, &analysis, &EmitOptions::default())
            .unwrap_or_else(|d| panic!("{}", d.render(&map)))
    }

    #[test]
    fn emits_three_stage_c99_for_hello() {
        let c = compile_to_c(
            r#"
            @extern("c") fn print(str msg) => void;
            fn main() => int {
                print("Hello, Zynx!\n");
                return 0;
            }
            "#,
        );
        assert!(c.contains("#include \"zynx_rt.h\""));
        assert!(c.contains("/* === Stage 1: Types === */"));
        assert!(c.contains("/* === Stage 2: Prototypes & Globals === */"));
        assert!(c.contains("/* === Stage 3: Function Bodies === */"));
        assert!(c.contains("znx_print("));
        assert!(c.contains("int main(int argc, char** argv)"));
    }

    #[test]
    fn emission_is_byte_for_byte_deterministic() {
        let src = r#"
            @extern("c") fn print_int(int v) => void;
            struct Node { int v; *Node next; }
            enum Val { Nil, Num(int) }
            fn pair(int a) => (int, bool) => (a, a > 0);
            fn main() => int {
                f = (int x) => int => x * 2;
                a, ok = pair(f(3));
                if ok { print_int(a); }
                return 0;
            }
        "#;
        let c1 = compile_to_c(src);
        let c2 = compile_to_c(src);
        assert_eq!(c1, c2);
    }

    #[test]
    fn emits_pointer_arrow_lifted_lambda_and_lifo_defer() {
        let c = compile_to_c(
            r#"
            @extern("c") fn print_int(int v) => void;
            struct Box { int v; }
            fn work(*Box b) => int {
                int x = 1;
                defer print_int(x);
                x = 2;
                defer print_int(b.v);
                return x;
            }
            fn main() => int {
                Box b = Box { v: 9 };
                cb = (int n) => int => n + 1;
                return cb(work(&b));
            }
            "#,
        );
        assert!(c.contains("->zx_f_v"));
        assert!(c.contains("static int64_t zx_fn___lambda_0("));
        assert!(c.contains("_defer_arg_"));
    }

    #[test]
    fn escapes_string_bytes_safely_in_c99() {
        assert_eq!(escape_c_string("a\nb\t\"\\"), "a\\nb\\t\\\"\\\\");
        assert_eq!(escape_c_string("\0"), "\\000");
    }

    #[test]
    fn frozen_c99_rejects_post_v01_any_generics_and_variadics_with_e0300() {
        let cases = [
            "fn f(any x) => void {} fn main() => int { f(1); return 0; }",
            "fn id<T>(T x) => T => x; fn main() => int => id(42);",
            "fn sum(...int xs) => int => xs.len; fn main() => int => sum(1, 2);",
        ];
        for src in cases {
            let mut map = SourceMap::new();
            let file = map.add_file("frozen.zx", src);
            let prog = parser::parse(file, src).unwrap();
            let analysis = sema::analyze(&prog).unwrap();
            let diag =
                emit_c(&prog, &analysis, &EmitOptions::default()).expect_err("expected E0300");
            assert_eq!(diag.items[0].code, Some(codes::UNSUPPORTED_CONSTRUCT));
        }
    }
}
