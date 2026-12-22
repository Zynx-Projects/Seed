//! Semantic analysis, type checking, Lambda lifting, and `defer` planning for
//! Zynx v0.1.
//!
//! This module consumes an untyped [`crate::ast::Program`] from the parser and
//! produces a deterministic [`Analysis`] table indexed by [`crate::ast::NodeId`]
//! and typed entity IDs. It uses only ordered containers (`Vec`) so symbol
//! lookup, diagnostic ordering, and lifted Lambda numbering are deterministic
//! across runs and platforms.

use std::fmt;

use crate::ast::{
    AssignOp, BinaryOp, Block, ElseBranch, EnumDecl, Expr, ExprKind, ExternFnDecl, FnBody, FnDecl,
    Ident, Item, LambdaBody, LambdaExpr, Literal, MatchArm, NodeId, Param, Pattern, Program, Stmt,
    StmtKind, StructDecl, Type, TypeKind, UnaryOp, Visibility,
};
use crate::span::{Diagnostic, Diagnostics, Result, Severity, Span};

/// Semantic diagnostic codes (`E02xx`, reserved for Task 3).
pub mod codes {
    pub const UNDECLARED_IDENT: &str = "E0200";
    pub const DUPLICATE_DECL: &str = "E0201";
    pub const TYPE_MISMATCH: &str = "E0202";
    pub const CANNOT_INFER_TYPE: &str = "E0203";
    pub const IMMUTABLE_ASSIGN: &str = "E0204";
    pub const INVALID_LVALUE: &str = "E0205";
    pub const INVALID_CALL: &str = "E0206";
    pub const INVALID_FIELD: &str = "E0207";
    pub const INVALID_INDEX: &str = "E0208";
    pub const INVALID_CAST: &str = "E0209";
    pub const INVALID_STRUCT_LITERAL: &str = "E0210";
    pub const INVALID_ENUM_VARIANT: &str = "E0211";
    pub const INVALID_TYPE: &str = "E0212";
    pub const NON_EXHAUSTIVE_MATCH: &str = "E0213";
    pub const INVALID_CONTROL_FLOW: &str = "E0214";
    pub const INVALID_MULTI_ASSIGN: &str = "E0215";
    pub const INVALID_EXTERN: &str = "E0216";
    pub const LAMBDA_CAPTURE: &str = "E0217";
    pub const INVALID_DEFER: &str = "E0218";
    pub const NON_CONST_GLOBAL: &str = "E0219";
    pub const INVALID_MAIN: &str = "E0220";
    /// Recursive call to a function whose return type is still being inferred.
    pub const RECURSIVE_INFERRED_RETURN: &str = "E0222";
    /// Non-FFI-safe type used in an `@export("c")` signature.
    pub const NON_FFI_EXPORT: &str = "E0225";
    /// Object slicing when assigning a derived class value to a base class value.
    pub const OBJECT_SLICING: &str = "E0230";
    /// Generic virtual method is disallowed.
    pub const GENERIC_VIRTUAL: &str = "E0231";
    /// Access to a `private` or `protected` class member from an unauthorized scope.
    pub const VISIBILITY_ERROR: &str = "E0232";
    /// `override` method does not match any inherited `virtual` method.
    pub const INVALID_OVERRIDE: &str = "E0233";
    /// Class does not implement a required interface method.
    pub const MISSING_INTERFACE_METHOD: &str = "E0234";
}

/// Identifier of a resolved `struct` declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StructId(pub u32);

/// Identifier of a resolved `enum` declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnumId(pub u32);

/// Identifier of a resolved `class` declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClassId(pub u32);

/// Identifier of a resolved `interface` declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceId(pub u32);

/// Identifier of a function (normal, `@extern`, or lifted Lambda).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnId(pub u32);

/// Identifier of a top-level global variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GlobalId(pub u32);

/// Identifier of a symbol (function, global, parameter, local, or pattern binding).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(pub u32);

/// Resolved semantic type.
///
/// Unlike [`crate::ast::Type`], all named references are resolved to [`StructId`]
/// or [`EnumId`]. [`Ty::Null`], [`Ty::Never`], [`Ty::Infer`], [`Ty::TypeParam`],
/// and [`Ty::Error`] are internal type-checking states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ty {
    Void,
    Int,
    U8,
    Float,
    Bool,
    Str,
    /// Dynamically tagged runtime value (`int`, `u8`, `float`, `bool`, `str`).
    Any,
    /// Intermediate type of a bare `null` literal before contextual typing.
    Null,
    /// Diverging control-flow expression (e.g. an `if`/`match` where every path returns).
    Never,
    /// Internal placeholder while inferring an omitted function return type.
    Infer,
    /// Internal generic type parameter index inside an uninstantiated template.
    TypeParam(u32),
    /// Poison type used for error recovery; never present in a successful [`Analysis`].
    Error,
    Ptr(Box<Ty>),
    Slice(Box<Ty>),
    Fn(Vec<Ty>, Box<Ty>),
    Closure(Vec<Ty>, Box<Ty>),
    Tuple(Vec<Ty>),
    Struct(StructId),
    Enum(EnumId),
    Class(ClassId),
    Interface(InterfaceId),
}

impl Ty {
    /// Returns `true` if this type is one of the numeric types (`int`, `u8`, `float`).
    pub fn is_ffi_safe(&self) -> bool {
        matches!(
            self,
            Self::Void
                | Self::Int
                | Self::U8
                | Self::Float
                | Self::Bool
                | Self::Ptr(_)
                | Self::Error
        )
    }

    pub fn is_numeric(&self) -> bool {
        matches!(self, Self::Int | Self::U8 | Self::Float)
    }

    /// Returns `true` if this type is an integer type (`int` or `u8`).
    pub fn is_integer(&self) -> bool {
        matches!(self, Self::Int | Self::U8)
    }

    /// Returns `true` if `null` is compatible with this type (`*T`, `[]T`, or `interface`).
    pub fn is_nullable(&self) -> bool {
        matches!(self, Self::Ptr(_) | Self::Slice(_) | Self::Interface(_))
    }

    /// Returns `true` if a value of this type can be boxed into `any`.
    pub fn is_boxable_to_any(&self) -> bool {
        matches!(
            self,
            Self::Int | Self::U8 | Self::Float | Self::Bool | Self::Str
        )
    }

    fn is_error_or_never(&self) -> bool {
        matches!(self, Self::Error | Self::Never)
    }
}

/// Kind of symbol recorded in [`Analysis::symbols`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Global(GlobalId),
    Function(FnId),
    Param {
        fn_id: FnId,
        index: u32,
    },
    Local {
        is_val: bool,
        implicit: bool,
    },
    PatternBinding {
        enum_id: Option<EnumId>,
        variant_index: Option<u32>,
    },
}

/// Resolved metadata for a declared symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolInfo {
    pub id: SymbolId,
    pub name: String,
    pub ty: Ty,
    pub is_val: bool,
    pub is_boxed: bool,
    pub kind: SymbolKind,
    pub span: Span,
}

/// Origin of a function in [`Analysis::functions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FunctionKind {
    /// Top-level `fn` declaration at `Program::items[item_index]`.
    Normal { item_index: usize },
    /// Top-level `@extern` declaration at `Program::items[item_index]`.
    Extern { abi: String, item_index: usize },
    /// Anonymous Lambda lifted from `ExprKind::Lambda` with `expr_id`.
    LiftedLambda { expr_id: NodeId },
    /// Monomorphized instantiation of a generic `fn` template.
    Monomorphized { base_fn: FnId, item_index: usize },
    /// Method declared on a `class`.
    ClassMethod {
        class_id: ClassId,
        item_index: usize,
        method_index: usize,
    },
    /// Constructor declared on a `class`.
    ClassCtor {
        class_id: ClassId,
        item_index: usize,
    },
    /// Destructor declared on a `class`.
    ClassDtor {
        class_id: ClassId,
        item_index: usize,
    },
}

/// Resolved metadata for a function (normal, extern, lifted Lambda, or monomorphized).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionInfo {
    pub id: FnId,
    pub name: String,
    pub symbol: Option<SymbolId>,
    pub kind: FunctionKind,
    pub export_abi: Option<String>,
    pub type_params: Vec<String>,
    pub has_variadic: bool,
    pub params: Vec<SymbolId>,
    pub param_types: Vec<Ty>,
    pub captures: Vec<SymbolId>,
    pub ret: Ty,
    pub is_main: bool,
    pub span: Span,
}

impl FunctionInfo {
    /// Returns `true` if this entry was produced by Lambda lifting.
    pub fn is_lifted(&self) -> bool {
        matches!(self.kind, FunctionKind::LiftedLambda { .. })
    }

    /// Returns `true` if this entry is an `@extern` declaration.
    pub fn is_extern(&self) -> bool {
        matches!(self.kind, FunctionKind::Extern { .. })
    }

    /// Returns `true` if this entry is an uninstantiated generic template.
    pub fn is_generic_template(&self) -> bool {
        !self.type_params.is_empty()
    }
}

/// Resolved metadata for a top-level global variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalInfo {
    pub id: GlobalId,
    pub symbol: SymbolId,
    pub name: String,
    pub ty: Ty,
    pub is_val: bool,
    pub item_index: usize,
    /// When `Some(field_idx)`, this global is a `static` field of `Class` at `item_index`.
    pub class_static_field: Option<usize>,
    pub span: Span,
}

/// Resolved field metadata inside a [`StructInfo`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldInfo {
    pub name: String,
    pub ty: Ty,
    pub span: Span,
}

/// Resolved metadata for a `struct` declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructInfo {
    pub id: StructId,
    pub name: String,
    pub fields: Vec<FieldInfo>,
    pub item_index: usize,
    pub span: Span,
}

/// Resolved variant metadata inside an [`EnumInfo`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantInfo {
    pub name: String,
    pub tag: u32,
    pub payload: Option<Ty>,
    pub span: Span,
}

/// Resolved metadata for an `enum` declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumInfo {
    pub id: EnumId,
    pub name: String,
    pub variants: Vec<VariantInfo>,
    pub item_index: usize,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceMethodInfo {
    pub name: String,
    pub param_types: Vec<Ty>,
    pub ret: Ty,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub id: InterfaceId,
    pub name: String,
    pub parents: Vec<InterfaceId>,
    pub methods: Vec<InterfaceMethodInfo>,
    pub item_index: usize,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassFieldInfo {
    pub name: String,
    pub ty: Ty,
    pub vis: Visibility,
    pub is_val: bool,
    pub declaring_class: ClassId,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassStaticFieldInfo {
    pub name: String,
    pub global_id: GlobalId,
    pub symbol: SymbolId,
    pub ty: Ty,
    pub vis: Visibility,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassMethodInfo {
    pub name: String,
    pub fn_id: FnId,
    pub vis: Visibility,
    pub is_static: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub vtable_slot: Option<u32>,
    pub declaring_class: ClassId,
    pub param_types: Vec<Ty>,
    pub ret: Ty,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassInfo {
    pub id: ClassId,
    pub name: String,
    pub item_index: usize,
    pub base: Option<ClassId>,
    pub interfaces: Vec<InterfaceId>,
    pub is_polymorphic: bool,
    pub fields: Vec<ClassFieldInfo>,
    pub static_fields: Vec<ClassStaticFieldInfo>,
    pub methods: Vec<ClassMethodInfo>,
    pub vtable_methods: Vec<FnId>,
    pub ctor_fn: Option<FnId>,
    pub ctor_vis: Visibility,
    pub ctor_params: Vec<Ty>,
    pub dtor_fn: Option<FnId>,
    pub own_dtor_fn: Option<FnId>,
    pub span: Span,
}

/// Built-in read-only properties on `str` and `[]T`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinField {
    StrLen,
    StrPtr,
    SliceLen,
    SliceCap,
    SlicePtr,
}

/// Distinguishes user struct/class fields from built-in `str`/`[]T` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    StructField(StructId),
    ClassField(ClassId),
    Builtin(BuiltinField),
}

/// Resolution result for an [`ExprKind::Field`] expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldAccess {
    /// `true` when the receiver is `*T` and requires C `->` auto-dereference.
    pub needs_arrow: bool,
    pub field_index: u32,
    pub field_ty: Ty,
    pub kind: FieldKind,
}

/// Resolution result for an [`ExprKind::Call`] expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallTarget {
    Direct(FnId),
    Lambda(FnId),
    Indirect(Ty),
    Closure(Vec<Ty>, Ty),
    ClassCtor {
        class_id: ClassId,
        ctor_fn: Option<FnId>,
    },
    Method {
        fn_id: FnId,
        receiver_needs_addr: bool,
        is_virtual: bool,
        vtable_slot: u32,
    },
    InterfaceMethod {
        iface_id: InterfaceId,
        method_index: u32,
    },
}

/// Resolution result for an [`ExprKind::Cast`] expression involving classes/interfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CastKind {
    Primitive,
    ClassUpcast,
    ClassDowncast(ClassId),
    StaticInterfaceBox(ClassId, InterfaceId),
    DynamicInterfaceCast(InterfaceId),
}

/// One cleanup action executed at lexical scope exit in LIFO order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeCleanup {
    Defer(NodeId),
    Dtor { sym: SymbolId, dtor_fn: FnId },
}

/// Resolution result for a [`StmtKind::Assign`] statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignResolution {
    /// `x = expr;` introduced a new mutable local variable.
    ImplicitDecl(SymbolId),
    /// `target op= expr;` writes to an existing lvalue.
    Assign,
}

/// One target in a [`StmtKind::MultiAssign`] statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultiAssignTarget {
    pub symbol: SymbolId,
    pub is_decl: bool,
}

/// Packing metadata for a call to a variadic function (`...T`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariadicCall {
    pub fixed_count: usize,
    pub elem_ty: Ty,
}

/// Lowered plan for `printf("...{var}...")` named interpolation calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintfInterpPlan {
    pub target_fn: FnId,
    pub template: String,
    pub args: Vec<(SymbolId, Ty)>,
}

/// Resolved `match` arm pattern.
#[derive(Clone, Debug, PartialEq)]
pub enum ResolvedPattern {
    Wildcard,
    Binding(SymbolId),
    TypedBinding {
        ty: Ty,
        symbol: SymbolId,
    },
    EnumVariant {
        enum_id: EnumId,
        variant_index: u32,
        binding: Option<SymbolId>,
    },
    Literal(Literal),
}

/// Resolved patterns for an [`ExprKind::Match`] expression, in arm order.
#[derive(Clone, Debug, PartialEq)]
pub struct MatchPlan {
    pub arms: Vec<ResolvedPattern>,
}

/// How a C++-style range-based `for` statement iterates its expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForRangeMode {
    /// Iterates `[]T` yielding copies of element type `T`.
    SliceValue(Ty),
    /// Iterates `[]T` yielding `*T` pointer to each element in place.
    SlicePtr(Ty),
    /// Iterates `str` yielding each `u8` byte.
    StrByte,
}

/// Where a [`DeferPlan`] executes its deferred calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferExitKind {
    /// Normal fallthrough exit of a function body.
    FnExit(FnId),
    /// Normal fallthrough exit of a plain nested block (stmt or expr `NodeId`).
    BlockExit(NodeId),
    /// Early exit at a `return` statement (`Stmt` `NodeId`).
    Return(NodeId),
    /// Jump via `goto` leaving one or more scopes with active `defer`s (`Stmt` `NodeId`).
    Goto(NodeId),
}

/// Ordered list of `defer` statements and class destructors (in LIFO order) for one exit point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferPlan {
    pub fn_id: FnId,
    pub exit: DeferExitKind,
    /// `NodeId`s of `StmtKind::Defer` statements, already ordered inner-to-outer / reverse.
    pub defer_stmts: Vec<NodeId>,
    /// Unified LIFO cleanup sequence (interleaving `defer` calls and `~Class` destructors).
    pub cleanups: Vec<ScopeCleanup>,
}

/// Configuration for semantic analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnalyzeOptions {
    /// Whether the program must define a valid `fn main() => int | void`.
    pub require_main: bool,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self { require_main: true }
    }
}

/// Complete semantic analysis output consumed by Task 4 C99 codegen.
#[derive(Clone, Debug, PartialEq)]
pub struct Analysis {
    pub expr_types: Vec<Option<Ty>>,
    pub resolutions: Vec<Option<SymbolId>>,
    pub assign_resolutions: Vec<Option<AssignResolution>>,
    pub multi_assign_targets: Vec<Option<Vec<MultiAssignTarget>>>,
    pub field_accesses: Vec<Option<FieldAccess>>,
    pub call_targets: Vec<Option<CallTarget>>,
    pub variadic_calls: Vec<Option<VariadicCall>>,
    pub printf_interps: Vec<Option<PrintfInterpPlan>>,
    pub enum_variants: Vec<Option<(EnumId, u32)>>,
    pub lifted_lambdas: Vec<Option<FnId>>,
    pub monomorphized_bodies: Vec<(FnId, FnDecl)>,
    pub match_plans: Vec<Option<MatchPlan>>,
    pub for_range_modes: Vec<Option<ForRangeMode>>,
    pub label_ids: Vec<Option<u32>>,
    pub goto_targets: Vec<Option<u32>>,
    pub symbols: Vec<SymbolInfo>,
    pub functions: Vec<FunctionInfo>,
    pub globals: Vec<GlobalInfo>,
    pub structs: Vec<StructInfo>,
    pub enums: Vec<EnumInfo>,
    pub classes: Vec<ClassInfo>,
    pub interfaces: Vec<InterfaceInfo>,
    pub cast_kinds: Vec<Option<CastKind>>,
    pub is_targets: Vec<Option<Ty>>,
    pub new_targets: Vec<Option<(ClassId, Option<FnId>)>>,
    pub defer_plans: Vec<DeferPlan>,
    pub link_libs: Vec<String>,
    pub entry_fn: Option<FnId>,
}

impl Analysis {
    fn new() -> Self {
        Self {
            expr_types: Vec::new(),
            resolutions: Vec::new(),
            assign_resolutions: Vec::new(),
            multi_assign_targets: Vec::new(),
            field_accesses: Vec::new(),
            call_targets: Vec::new(),
            variadic_calls: Vec::new(),
            printf_interps: Vec::new(),
            enum_variants: Vec::new(),
            lifted_lambdas: Vec::new(),
            monomorphized_bodies: Vec::new(),
            match_plans: Vec::new(),
            for_range_modes: Vec::new(),
            label_ids: Vec::new(),
            goto_targets: Vec::new(),
            symbols: Vec::new(),
            functions: Vec::new(),
            globals: Vec::new(),
            structs: Vec::new(),
            enums: Vec::new(),
            classes: Vec::new(),
            interfaces: Vec::new(),
            cast_kinds: Vec::new(),
            is_targets: Vec::new(),
            new_targets: Vec::new(),
            defer_plans: Vec::new(),
            link_libs: Vec::new(),
            entry_fn: None,
        }
    }

    pub fn cast_kind(&self, id: NodeId) -> Option<CastKind> {
        self.cast_kinds.get(id.0 as usize).copied().flatten()
    }

    pub fn is_target(&self, id: NodeId) -> Option<&Ty> {
        self.is_targets.get(id.0 as usize).and_then(Option::as_ref)
    }

    pub fn new_target(&self, id: NodeId) -> Option<(ClassId, Option<FnId>)> {
        self.new_targets.get(id.0 as usize).copied().flatten()
    }

    pub fn is_subclass_of(&self, derived: ClassId, base: ClassId) -> bool {
        let mut cur = Some(derived);
        let mut guard = 0;
        while let Some(cid) = cur {
            if cid == base {
                return true;
            }
            cur = self.classes.get(cid.0 as usize).and_then(|c| c.base);
            guard += 1;
            if guard > 64 {
                break;
            }
        }
        false
    }

    pub fn class_implements(&self, cid: ClassId, iid: InterfaceId) -> bool {
        self.classes
            .get(cid.0 as usize)
            .is_some_and(|c| c.interfaces.contains(&iid))
    }

    /// Look up the resolved type of an expression node.
    pub fn expr_type(&self, id: NodeId) -> Option<&Ty> {
        self.expr_types.get(id.0 as usize).and_then(Option::as_ref)
    }

    /// Look up the resolved iteration mode for a `ForRange` statement.
    pub fn for_range_mode(&self, id: NodeId) -> Option<&ForRangeMode> {
        self.for_range_modes
            .get(id.0 as usize)
            .and_then(Option::as_ref)
    }

    /// Look up the function-local label ID assigned to a `Label` statement.
    pub fn label_id(&self, id: NodeId) -> Option<u32> {
        self.label_ids.get(id.0 as usize).copied().flatten()
    }

    /// Look up the function-local target label ID resolved for a `Goto` statement.
    pub fn goto_target(&self, id: NodeId) -> Option<u32> {
        self.goto_targets.get(id.0 as usize).copied().flatten()
    }

    /// Look up the resolved symbol for an identifier or `let` node.
    pub fn resolution(&self, id: NodeId) -> Option<SymbolId> {
        self.resolutions.get(id.0 as usize).copied().flatten()
    }

    /// Look up whether an assignment statement is an implicit declaration or assignment.
    pub fn assign_resolution(&self, id: NodeId) -> Option<AssignResolution> {
        self.assign_resolutions
            .get(id.0 as usize)
            .copied()
            .flatten()
    }

    /// Look up targets of a multi-assignment statement.
    pub fn multi_assign(&self, id: NodeId) -> Option<&[MultiAssignTarget]> {
        self.multi_assign_targets
            .get(id.0 as usize)
            .and_then(Option::as_deref)
    }

    /// Look up field access metadata (including auto-deref flag).
    pub fn field_access(&self, id: NodeId) -> Option<&FieldAccess> {
        self.field_accesses
            .get(id.0 as usize)
            .and_then(Option::as_ref)
    }

    /// Look up resolved call target metadata.
    pub fn call_target(&self, id: NodeId) -> Option<&CallTarget> {
        self.call_targets
            .get(id.0 as usize)
            .and_then(Option::as_ref)
    }

    /// Look up variadic slice-packing metadata for a call expression.
    pub fn variadic_call(&self, id: NodeId) -> Option<&VariadicCall> {
        self.variadic_calls
            .get(id.0 as usize)
            .and_then(Option::as_ref)
    }

    /// Look up lowered `printf("{var}")` interpolation plan for a call expression.
    pub fn printf_interp(&self, id: NodeId) -> Option<&PrintfInterpPlan> {
        self.printf_interps
            .get(id.0 as usize)
            .and_then(Option::as_ref)
    }

    /// Look up the lifted [`FnId`] for a Lambda expression.
    pub fn lifted_lambda(&self, id: NodeId) -> Option<FnId> {
        self.lifted_lambdas.get(id.0 as usize).copied().flatten()
    }

    /// Look up resolved `match` patterns for a match expression.
    pub fn match_plan(&self, id: NodeId) -> Option<&MatchPlan> {
        self.match_plans.get(id.0 as usize).and_then(Option::as_ref)
    }

    /// Format a resolved semantic type using source-level names.
    pub fn format_ty(&self, ty: &Ty) -> String {
        match ty {
            Ty::Void => "void".to_string(),
            Ty::Int => "int".to_string(),
            Ty::U8 => "u8".to_string(),
            Ty::Float => "float".to_string(),
            Ty::Bool => "bool".to_string(),
            Ty::Str => "str".to_string(),
            Ty::Any => "any".to_string(),
            Ty::Null => "null".to_string(),
            Ty::Never => "never".to_string(),
            Ty::Infer => "<infer>".to_string(),
            Ty::TypeParam(i) => format!("T{i}"),
            Ty::Error => "<error>".to_string(),
            Ty::Ptr(inner) => format!("*{}", self.format_ty(inner)),
            Ty::Slice(inner) => format!("[]{}", self.format_ty(inner)),
            Ty::Fn(params, ret) => {
                let mut out = String::from("(");
                for (i, param) in params.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&self.format_ty(param));
                }
                out.push_str(") => ");
                out.push_str(&self.format_ty(ret));
                out
            }
            Ty::Closure(params, ret) => {
                let mut out = String::from("Fn(");
                for (i, param) in params.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&self.format_ty(param));
                }
                out.push_str(") => ");
                out.push_str(&self.format_ty(ret));
                out
            }
            Ty::Tuple(items) => {
                let mut out = String::from("(");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&self.format_ty(item));
                }
                out.push(')');
                out
            }
            Ty::Struct(id) => self
                .structs
                .get(id.0 as usize)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| format!("struct#{}", id.0)),
            Ty::Enum(id) => self
                .enums
                .get(id.0 as usize)
                .map(|e| e.name.clone())
                .unwrap_or_else(|| format!("enum#{}", id.0)),
            Ty::Class(id) => self
                .classes
                .get(id.0 as usize)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| format!("class#{}", id.0)),
            Ty::Interface(id) => self
                .interfaces
                .get(id.0 as usize)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| format!("interface#{}", id.0)),
        }
    }
}

/// Analyze a parsed Zynx program using the default options (requiring `fn main`).
pub fn analyze(program: &Program) -> Result<Analysis> {
    analyze_with_options(program, AnalyzeOptions::default())
}

/// Analyze a parsed Zynx program with explicit [`AnalyzeOptions`].
pub fn analyze_with_options(program: &Program, options: AnalyzeOptions) -> Result<Analysis> {
    let mut analyzer = Analyzer::new(program, options);
    analyzer.run();
    if analyzer.diagnostics.has_errors() {
        Err(analyzer.diagnostics)
    } else {
        Ok(analyzer.analysis)
    }
}

// ---------------------------------------------------------------------------
// Internal analyzer state
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopLevelEntity {
    Struct(StructId),
    Enum(EnumId),
    Class(ClassId),
    Interface(InterfaceId),
    Fn(FnId),
    Global(GlobalId),
}

#[derive(Clone, Debug)]
struct TopLevelEntry {
    name: String,
    entity: TopLevelEntity,
    span: Span,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TypeContext {
    Value,
    Return,
    ExternReturn,
}

#[derive(Clone, Debug)]
struct ScopeEntry {
    name: String,
    symbol: SymbolId,
}

#[derive(Clone, Debug, Default)]
struct Scope {
    entries: Vec<ScopeEntry>,
}

#[derive(Clone, Debug)]
struct LabelInfo {
    id: u32,
    name: String,
    scope_path: Vec<u32>,
    defer_snapshot: Vec<ScopeCleanup>,
}

#[derive(Clone, Debug)]
struct GotoInfo {
    stmt_id: NodeId,
    name: String,
    span: Span,
    scope_path: Vec<u32>,
    defer_snapshot: Vec<ScopeCleanup>,
}

#[derive(Clone, Debug)]
struct FnContext {
    fn_id: FnId,
    current_class: Option<ClassId>,
    ret_ty: Ty,
    inferring_ret: bool,
    inferred_ret: Option<Ty>,
    /// First scope index belonging to this function (lower indices belong to enclosing functions).
    scope_base: usize,
    loop_depth: u32,
    control_flow_depth: u32,
    defer_scopes: Vec<Vec<ScopeCleanup>>,
    scope_id_stack: Vec<u32>,
    next_scope_id: u32,
    loop_has_exit: Vec<bool>,
    labels: Vec<LabelInfo>,
    gotos: Vec<GotoInfo>,
    captures: Vec<SymbolId>,
}

#[derive(Clone, Debug)]
struct MonoInstance {
    base_fn: FnId,
    type_args: Vec<Ty>,
    inst_fn: FnId,
}

struct Analyzer<'a> {
    program: &'a Program,
    options: AnalyzeOptions,
    analysis: Analysis,
    diagnostics: Diagnostics,
    top_level: Vec<TopLevelEntry>,
    fn_overloads: Vec<(String, Vec<FnId>)>,
    /// Maps `program.items` index to registered top-level entity (`None` if duplicate).
    item_entities: Vec<Option<TopLevelEntity>>,
    /// Global initializer checking state: 0 = unvisited, 1 = visiting, 2 = done.
    global_states: Vec<u8>,
    /// Function body checking state: 0 = unvisited, 1 = checking, 2 = done.
    fn_states: Vec<u8>,
    active_type_params: Vec<(String, Option<Ty>)>,
    mono_instances: Vec<MonoInstance>,
    next_node_id: u32,
    scopes: Vec<Scope>,
    fn_stack: Vec<FnContext>,
    next_lambda_index: u32,
}

impl<'a> Analyzer<'a> {
    fn new(program: &'a Program, options: AnalyzeOptions) -> Self {
        let next_node_id = max_program_node_id(program).saturating_add(1);
        Self {
            program,
            options,
            analysis: Analysis::new(),
            diagnostics: Diagnostics::new(),
            top_level: Vec::new(),
            fn_overloads: Vec::new(),
            item_entities: vec![None; program.items.len()],
            global_states: Vec::new(),
            fn_states: Vec::new(),
            active_type_params: Vec::new(),
            mono_instances: Vec::new(),
            next_node_id,
            scopes: Vec::new(),
            fn_stack: Vec::new(),
            next_lambda_index: 0,
        }
    }

    fn run(&mut self) {
        self.pass_collect_top_level();
        self.pass_resolve_signatures();
        self.pass_check_type_cycles();
        self.pass_check_globals();
        self.pass_check_function_bodies();
    }

    // -----------------------------------------------------------------------
    // Diagnostic helpers
    // -----------------------------------------------------------------------

    fn error(&mut self, code: &'static str, message: impl Into<String>, span: Span) {
        self.diagnostics
            .push(Diagnostic::error(code, message, span));
    }

    fn error_with_note(
        &mut self,
        code: &'static str,
        message: impl Into<String>,
        span: Span,
        note: impl Into<String>,
    ) {
        self.diagnostics
            .push(Diagnostic::error(code, message, span).with_note(note));
    }

    fn global_coded_error(&mut self, code: &'static str, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: Some(code),
            message: message.into(),
            span: None,
            notes: Vec::new(),
        });
    }

    fn alloc_symbol(
        &mut self,
        name: String,
        ty: Ty,
        is_val: bool,
        kind: SymbolKind,
        span: Span,
    ) -> SymbolId {
        let id = SymbolId(self.analysis.symbols.len() as u32);
        self.analysis.symbols.push(SymbolInfo {
            id,
            name,
            ty,
            is_val,
            is_boxed: false,
            kind,
            span,
        });
        id
    }

    fn record_capture(&mut self, scope_idx: usize, sym: SymbolId) {
        let mut idx = self.fn_stack.len();
        while idx > 0 {
            idx -= 1;
            if self.fn_stack[idx].scope_base <= scope_idx {
                break;
            }
            if !self.fn_stack[idx].captures.contains(&sym) {
                self.fn_stack[idx].captures.push(sym);
            }
        }
        if !self.analysis.symbols[sym.0 as usize].is_val {
            self.analysis.symbols[sym.0 as usize].is_boxed = true;
        }
    }

    fn lookup_top_level(&self, name: &str) -> Option<&TopLevelEntry> {
        self.top_level.iter().find(|entry| entry.name == name)
    }

    fn lookup_fn_overloads(&self, name: &str) -> &[FnId] {
        self.fn_overloads
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, list)| list.as_slice())
            .unwrap_or(&[])
    }

    fn register_fn_overload(&mut self, name: &str, id: FnId) {
        if let Some((_, list)) = self.fn_overloads.iter_mut().find(|(n, _)| n == name) {
            list.push(id);
        } else {
            self.fn_overloads.push((name.to_string(), vec![id]));
        }
    }

    fn lookup_scope(&self, name: &str) -> Option<(usize, SymbolId)> {
        for (scope_idx, scope) in self.scopes.iter().enumerate().rev() {
            if let Some(entry) = scope.entries.iter().rev().find(|e| e.name == name) {
                return Some((scope_idx, entry.symbol));
            }
        }
        None
    }

    fn current_scope_contains(&self, name: &str) -> bool {
        self.scopes
            .last()
            .is_some_and(|scope| scope.entries.iter().any(|entry| entry.name == name))
    }

    fn push_scope(&mut self) {
        self.scopes.push(Scope::default());
        if let Some(ctx) = self.fn_stack.last_mut() {
            let id = ctx.next_scope_id;
            ctx.next_scope_id += 1;
            ctx.scope_id_stack.push(id);
        }
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.scope_id_stack.pop();
        }
    }

    fn insert_current_scope(&mut self, name: String, symbol: SymbolId) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.entries.push(ScopeEntry { name, symbol });
        }
    }

    // -----------------------------------------------------------------------
    // Pass 1: Collect top-level declarations
    // -----------------------------------------------------------------------

    fn pass_collect_top_level(&mut self) {
        for (index, item) in self.program.items.iter().enumerate() {
            let (name, span) = match item {
                Item::Import(_) => continue,
                Item::Link(decl) => {
                    if decl.abi != "c" {
                        self.error(
                            codes::INVALID_EXTERN,
                            format!(
                                "unsupported @extern(\"{}\") link ABI; only \"c\" is supported",
                                decl.abi
                            ),
                            decl.span,
                        );
                    } else if !self.analysis.link_libs.contains(&decl.lib) {
                        self.analysis.link_libs.push(decl.lib.clone());
                    }
                    continue;
                }
                Item::Struct(decl) => (&decl.name.name, decl.name.span),
                Item::Enum(decl) => (&decl.name.name, decl.name.span),
                Item::Class(decl) => (&decl.name.name, decl.name.span),
                Item::Interface(decl) => (&decl.name.name, decl.name.span),
                Item::ExternFn(decl) => (&decl.name.name, decl.name.span),
                Item::Fn(decl) => (&decl.name.name, decl.name.span),
                Item::Global(decl) => (&decl.name.name, decl.name.span),
            };

            let is_fn_item = matches!(item, Item::Fn(_) | Item::ExternFn(_));
            if let Some(prev) = self.lookup_top_level(name) {
                if !(is_fn_item && matches!(prev.entity, TopLevelEntity::Fn(_))) {
                    let prev_name = prev.name.clone();
                    self.error_with_note(
                        codes::DUPLICATE_DECL,
                        format!("duplicate top-level declaration '{prev_name}'"),
                        span,
                        "top-level structs, enums, functions, and globals share one namespace",
                    );
                    continue;
                }
            }

            let mut already_registered_name = false;
            let entity = match item {
                Item::Import(_) | Item::Link(_) => unreachable!(),
                Item::Struct(decl) => {
                    let id = StructId(self.analysis.structs.len() as u32);
                    self.analysis.structs.push(StructInfo {
                        id,
                        name: decl.name.name.clone(),
                        fields: Vec::new(),
                        item_index: index,
                        span: decl.span,
                    });
                    TopLevelEntity::Struct(id)
                }
                Item::Enum(decl) => {
                    let id = EnumId(self.analysis.enums.len() as u32);
                    self.analysis.enums.push(EnumInfo {
                        id,
                        name: decl.name.name.clone(),
                        variants: Vec::new(),
                        item_index: index,
                        span: decl.span,
                    });
                    TopLevelEntity::Enum(id)
                }
                Item::Interface(decl) => {
                    let id = InterfaceId(self.analysis.interfaces.len() as u32);
                    self.analysis.interfaces.push(InterfaceInfo {
                        id,
                        name: decl.name.name.clone(),
                        parents: Vec::new(),
                        methods: Vec::new(),
                        item_index: index,
                        span: decl.span,
                    });
                    TopLevelEntity::Interface(id)
                }
                Item::Class(decl) => {
                    let id = ClassId(self.analysis.classes.len() as u32);
                    self.analysis.classes.push(ClassInfo {
                        id,
                        name: decl.name.name.clone(),
                        item_index: index,
                        base: None,
                        interfaces: Vec::new(),
                        is_polymorphic: false,
                        fields: Vec::new(),
                        static_fields: Vec::new(),
                        methods: Vec::new(),
                        vtable_methods: Vec::new(),
                        ctor_fn: None,
                        ctor_vis: Visibility::Pub,
                        ctor_params: Vec::new(),
                        dtor_fn: None,
                        own_dtor_fn: None,
                        span: decl.span,
                    });
                    TopLevelEntity::Class(id)
                }
                Item::ExternFn(decl) => {
                    already_registered_name = self.lookup_top_level(name).is_some();
                    let id = FnId(self.analysis.functions.len() as u32);
                    let sym = self.alloc_symbol(
                        decl.name.name.clone(),
                        Ty::Error,
                        true,
                        SymbolKind::Function(id),
                        decl.name.span,
                    );
                    self.analysis.functions.push(FunctionInfo {
                        id,
                        name: decl.name.name.clone(),
                        symbol: Some(sym),
                        kind: FunctionKind::Extern {
                            abi: decl.abi.clone(),
                            item_index: index,
                        },
                        export_abi: None,
                        type_params: Vec::new(),
                        has_variadic: false,
                        params: Vec::new(),
                        param_types: Vec::new(),
                        captures: Vec::new(),
                        ret: Ty::Error,
                        is_main: false,
                        span: decl.span,
                    });
                    self.register_fn_overload(&decl.name.name, id);
                    TopLevelEntity::Fn(id)
                }
                Item::Fn(decl) => {
                    already_registered_name = self.lookup_top_level(name).is_some();
                    let id = FnId(self.analysis.functions.len() as u32);
                    let sym = self.alloc_symbol(
                        decl.name.name.clone(),
                        Ty::Error,
                        true,
                        SymbolKind::Function(id),
                        decl.name.span,
                    );
                    self.analysis.functions.push(FunctionInfo {
                        id,
                        name: decl.name.name.clone(),
                        symbol: Some(sym),
                        kind: FunctionKind::Normal { item_index: index },
                        export_abi: decl.export_abi.clone(),
                        type_params: decl.type_params.iter().map(|tp| tp.name.clone()).collect(),
                        has_variadic: false,
                        params: Vec::new(),
                        param_types: Vec::new(),
                        captures: Vec::new(),
                        ret: Ty::Error,
                        is_main: false,
                        span: decl.span,
                    });
                    self.register_fn_overload(&decl.name.name, id);
                    TopLevelEntity::Fn(id)
                }
                Item::Global(decl) => {
                    let id = GlobalId(self.analysis.globals.len() as u32);
                    let sym = self.alloc_symbol(
                        decl.name.name.clone(),
                        Ty::Error,
                        decl.is_val,
                        SymbolKind::Global(id),
                        decl.name.span,
                    );
                    self.analysis.globals.push(GlobalInfo {
                        id,
                        symbol: sym,
                        name: decl.name.name.clone(),
                        ty: Ty::Error,
                        is_val: decl.is_val,
                        item_index: index,
                        class_static_field: None,
                        span: decl.span,
                    });
                    TopLevelEntity::Global(id)
                }
            };

            if !already_registered_name {
                self.top_level.push(TopLevelEntry {
                    name: name.clone(),
                    entity,
                    span,
                });
            }
            self.item_entities[index] = Some(entity);
        }

        self.global_states = vec![0; self.analysis.globals.len()];
        self.fn_states = vec![0; self.analysis.functions.len()];
    }

    // -----------------------------------------------------------------------
    // Pass 2: Resolve struct fields, enum variants, and function signatures
    // -----------------------------------------------------------------------

    fn pass_resolve_signatures(&mut self) {
        // First resolve interfaces (base-first).
        let iface_count = self.analysis.interfaces.len();
        let mut iface_state = vec![0u8; iface_count];
        for i in 0..iface_count {
            self.resolve_interface_by_id(InterfaceId(i as u32), &mut iface_state);
        }

        // Next resolve classes (base-first so inherited fields/vtables are ready).
        let class_count = self.analysis.classes.len();
        let mut class_state = vec![0u8; class_count];
        for i in 0..class_count {
            self.resolve_class_by_id(ClassId(i as u32), &mut class_state);
        }

        // Refresh global_states / fn_states to include class static fields & class methods.
        self.global_states.resize(self.analysis.globals.len(), 0);
        self.fn_states.resize(self.analysis.functions.len(), 0);

        for (index, item) in self.program.items.iter().enumerate() {
            let Some(entity) = self.item_entities[index] else {
                continue;
            };

            match (item, entity) {
                (Item::Struct(decl), TopLevelEntity::Struct(id)) => {
                    self.resolve_struct_decl(id, decl);
                }
                (Item::Enum(decl), TopLevelEntity::Enum(id)) => {
                    self.resolve_enum_decl(id, decl);
                }
                (Item::ExternFn(decl), TopLevelEntity::Fn(id)) => {
                    self.resolve_extern_fn_decl(id, decl);
                }
                (Item::Fn(decl), TopLevelEntity::Fn(id)) => {
                    self.resolve_fn_decl(id, decl);
                }
                (Item::Global(_), TopLevelEntity::Global(_))
                | (Item::Class(_), TopLevelEntity::Class(_))
                | (Item::Interface(_), TopLevelEntity::Interface(_)) => {}
                _ => {}
            }
        }

        // Verify overloaded functions have distinct parameter signatures.
        let overload_groups = self.fn_overloads.clone();
        for (fn_name, fids) in overload_groups {
            if fids.len() > 1 && fn_name == "main" {
                for &fid in &fids[1..] {
                    let sp = self.analysis.functions[fid.0 as usize].span;
                    self.error(codes::INVALID_MAIN, "`main` cannot be overloaded", sp);
                }
            }
            for i in 0..fids.len() {
                for j in (i + 1)..fids.len() {
                    let a = &self.analysis.functions[fids[i].0 as usize];
                    let b = &self.analysis.functions[fids[j].0 as usize];
                    if a.type_params.len() == b.type_params.len()
                        && a.has_variadic == b.has_variadic
                        && a.param_types == b.param_types
                    {
                        let sp = b.span;
                        self.error(
                            codes::DUPLICATE_DECL,
                            format!("duplicate overloaded function signature for '{fn_name}'"),
                            sp,
                        );
                    }
                }
            }
        }

        if self.options.require_main && self.analysis.entry_fn.is_none() {
            let has_invalid_main = self.top_level.iter().any(|entry| entry.name == "main");
            if !has_invalid_main {
                self.global_coded_error(
                    codes::INVALID_MAIN,
                    "missing entry point: expected `fn main() => int` or `fn main() => void`",
                );
            } else if let Some(entry) = self.lookup_top_level("main") {
                if !matches!(entry.entity, TopLevelEntity::Fn(_)) {
                    let span = entry.span;
                    self.error(
                        codes::INVALID_MAIN,
                        "`main` must be a function with signature `fn main() => int` or `fn main() => void`",
                        span,
                    );
                }
            }
        }
    }

    fn resolve_interface_by_id(&mut self, id: InterfaceId, state: &mut [u8]) {
        let idx = id.0 as usize;
        if state[idx] == 2 {
            return;
        }
        if state[idx] == 1 {
            let span = self.analysis.interfaces[idx].span;
            let name = self.analysis.interfaces[idx].name.clone();
            self.error(
                codes::INVALID_TYPE,
                format!("cyclic interface inheritance involving '{name}'"),
                span,
            );
            state[idx] = 2;
            return;
        }
        state[idx] = 1;
        let item_index = self.analysis.interfaces[idx].item_index;
        let Item::Interface(decl) = &self.program.items[item_index] else {
            state[idx] = 2;
            return;
        };
        let mut parents = Vec::new();
        let mut methods: Vec<InterfaceMethodInfo> = Vec::new();
        for p in &decl.parents {
            match self.lookup_top_level(p.as_str()).map(|e| e.entity) {
                Some(TopLevelEntity::Interface(pid)) => {
                    self.resolve_interface_by_id(pid, state);
                    if !parents.contains(&pid) {
                        parents.push(pid);
                    }
                    let pmethods = self.analysis.interfaces[pid.0 as usize].methods.clone();
                    for pm in pmethods {
                        if !methods.iter().any(|m| m.name == pm.name) {
                            methods.push(pm);
                        }
                    }
                }
                _ => {
                    self.error(
                        codes::INVALID_TYPE,
                        format!("unknown parent interface '{}'", p),
                        p.span,
                    );
                }
            }
        }
        for m in &decl.methods {
            if methods.iter().any(|existing| existing.name == m.name.name) {
                self.error(
                    codes::DUPLICATE_DECL,
                    format!("duplicate method '{}' in interface '{}'", m.name, decl.name),
                    m.name.span,
                );
                continue;
            }
            let mut param_types = Vec::with_capacity(m.params.len());
            for p in &m.params {
                param_types.push(self.resolve_type(&p.ty, TypeContext::Value));
            }
            let ret = m
                .ret
                .as_ref()
                .map(|r| self.resolve_type(r, TypeContext::Return))
                .unwrap_or(Ty::Void);
            methods.push(InterfaceMethodInfo {
                name: m.name.name.clone(),
                param_types,
                ret,
                span: m.span,
            });
        }
        self.analysis.interfaces[idx].parents = parents;
        self.analysis.interfaces[idx].methods = methods;
        state[idx] = 2;
    }

    fn resolve_class_by_id(&mut self, id: ClassId, state: &mut [u8]) {
        let idx = id.0 as usize;
        if state[idx] == 2 {
            return;
        }
        if state[idx] == 1 {
            let span = self.analysis.classes[idx].span;
            let name = self.analysis.classes[idx].name.clone();
            self.error(
                codes::INVALID_TYPE,
                format!("cyclic class inheritance involving '{name}'"),
                span,
            );
            state[idx] = 2;
            return;
        }
        state[idx] = 1;
        let item_index = self.analysis.classes[idx].item_index;
        let Item::Class(decl) = &self.program.items[item_index] else {
            state[idx] = 2;
            return;
        };

        let mut base_class: Option<ClassId> = None;
        let mut interfaces: Vec<InterfaceId> = Vec::new();
        for b in &decl.bases {
            match self.lookup_top_level(b.as_str()).map(|e| e.entity) {
                Some(TopLevelEntity::Class(bcid)) => {
                    if base_class.is_some() {
                        self.error(
                            codes::INVALID_TYPE,
                            format!(
                                "class '{}' cannot inherit from multiple base classes",
                                decl.name
                            ),
                            b.span,
                        );
                    } else {
                        self.resolve_class_by_id(bcid, state);
                        base_class = Some(bcid);
                    }
                }
                Some(TopLevelEntity::Interface(iid)) => {
                    if !interfaces.contains(&iid) {
                        interfaces.push(iid);
                    }
                    let parents = self.analysis.interfaces[iid.0 as usize].parents.clone();
                    for piid in parents {
                        if !interfaces.contains(&piid) {
                            interfaces.push(piid);
                        }
                    }
                }
                _ => {
                    self.error(
                        codes::INVALID_TYPE,
                        format!("unknown base class or interface '{}'", b),
                        b.span,
                    );
                }
            }
        }

        let mut fields: Vec<ClassFieldInfo> = Vec::new();
        let mut methods: Vec<ClassMethodInfo> = Vec::new();
        let mut vtable_methods: Vec<FnId> = Vec::new();
        let mut is_polymorphic = !interfaces.is_empty();
        let mut dtor_fn: Option<FnId> = None;

        if let Some(bcid) = base_class {
            let binfo = self.analysis.classes[bcid.0 as usize].clone();
            fields.extend(binfo.fields);
            methods.extend(binfo.methods);
            vtable_methods.extend(binfo.vtable_methods);
            for biid in binfo.interfaces {
                if !interfaces.contains(&biid) {
                    interfaces.push(biid);
                }
            }
            if binfo.is_polymorphic {
                is_polymorphic = true;
            }
            dtor_fn = binfo.dtor_fn;
        }

        let mut static_fields: Vec<ClassStaticFieldInfo> = Vec::new();
        let mut own_field_names: Vec<String> = Vec::new();
        for (fidx, f) in decl.fields.iter().enumerate() {
            if own_field_names.contains(&f.name.name) {
                self.error(
                    codes::DUPLICATE_DECL,
                    format!("duplicate field '{}' in class '{}'", f.name, decl.name),
                    f.name.span,
                );
                continue;
            }
            own_field_names.push(f.name.name.clone());
            let fty = self.resolve_type(&f.ty, TypeContext::Value);
            if f.is_static {
                let gid = GlobalId(self.analysis.globals.len() as u32);
                let gname = format!("{}::{}", decl.name.name, f.name.name);
                let sym = self.alloc_symbol(
                    gname.clone(),
                    fty.clone(),
                    f.is_val,
                    SymbolKind::Global(gid),
                    f.name.span,
                );
                self.analysis.globals.push(GlobalInfo {
                    id: gid,
                    symbol: sym,
                    name: gname,
                    ty: fty.clone(),
                    is_val: f.is_val,
                    item_index,
                    class_static_field: Some(fidx),
                    span: f.span,
                });
                static_fields.push(ClassStaticFieldInfo {
                    name: f.name.name.clone(),
                    global_id: gid,
                    symbol: sym,
                    ty: fty,
                    vis: f.vis,
                    span: f.span,
                });
            } else {
                fields.push(ClassFieldInfo {
                    name: f.name.name.clone(),
                    ty: fty,
                    vis: f.vis,
                    is_val: f.is_val,
                    declaring_class: id,
                    span: f.span,
                });
            }
        }

        // Register constructor (if declared).
        let mut ctor_fn = None;
        let mut ctor_vis = Visibility::Pub;
        let mut ctor_params = Vec::new();
        if let Some(ctor) = &decl.ctor {
            ctor_vis = ctor.vis;
            let fid = FnId(self.analysis.functions.len() as u32);
            let self_ptr = Ty::Ptr(Box::new(Ty::Class(id)));
            let this_sym = self.alloc_symbol(
                "this".to_string(),
                self_ptr.clone(),
                true,
                SymbolKind::Param {
                    fn_id: fid,
                    index: 0,
                },
                ctor.span,
            );
            let (mut psyms, mut ptys, _) = self.resolve_params(fid, &ctor.params, false);
            ctor_params = ptys.clone();
            psyms.insert(0, this_sym);
            ptys.insert(0, self_ptr);
            self.analysis.functions.push(FunctionInfo {
                id: fid,
                name: format!("{}::ctor", decl.name.name),
                symbol: None,
                kind: FunctionKind::ClassCtor {
                    class_id: id,
                    item_index,
                },
                export_abi: None,
                type_params: Vec::new(),
                has_variadic: false,
                params: psyms,
                param_types: ptys,
                captures: Vec::new(),
                ret: Ty::Void,
                is_main: false,
                span: ctor.span,
            });
            ctor_fn = Some(fid);
        }

        // Register destructor (if declared).
        let mut own_dtor_fn = None;
        if let Some(dtor) = &decl.dtor {
            let fid = FnId(self.analysis.functions.len() as u32);
            let self_ptr = Ty::Ptr(Box::new(Ty::Class(id)));
            let this_sym = self.alloc_symbol(
                "this".to_string(),
                self_ptr.clone(),
                true,
                SymbolKind::Param {
                    fn_id: fid,
                    index: 0,
                },
                dtor.span,
            );
            self.analysis.functions.push(FunctionInfo {
                id: fid,
                name: format!("{}::dtor", decl.name.name),
                symbol: None,
                kind: FunctionKind::ClassDtor {
                    class_id: id,
                    item_index,
                },
                export_abi: None,
                type_params: Vec::new(),
                has_variadic: false,
                params: vec![this_sym],
                param_types: vec![self_ptr],
                captures: Vec::new(),
                ret: Ty::Void,
                is_main: false,
                span: dtor.span,
            });
            own_dtor_fn = Some(fid);
            dtor_fn = Some(fid);
        }

        // Register methods and build vtable.
        for (midx, m) in decl.methods.iter().enumerate() {
            if (m.is_virtual || m.is_override) && !m.decl.type_params.is_empty() {
                self.error(
                    codes::GENERIC_VIRTUAL,
                    format!(
                        "virtual/override method '{}::{}' cannot have generic type parameters",
                        decl.name, m.decl.name
                    ),
                    m.decl.name.span,
                );
            }
            if m.is_virtual || m.is_override {
                is_polymorphic = true;
            }
            let fid = FnId(self.analysis.functions.len() as u32);
            let (mut psyms, mut ptys, has_variadic) =
                self.resolve_params(fid, &m.decl.params, false);
            let user_ptys = ptys.clone();
            if !m.is_static {
                let self_ptr = Ty::Ptr(Box::new(Ty::Class(id)));
                let this_sym = self.alloc_symbol(
                    "this".to_string(),
                    self_ptr.clone(),
                    true,
                    SymbolKind::Param {
                        fn_id: fid,
                        index: 0,
                    },
                    m.decl.name.span,
                );
                psyms.insert(0, this_sym);
                ptys.insert(0, self_ptr);
            }
            let ret = m
                .decl
                .ret
                .as_ref()
                .map(|r| self.resolve_type(r, TypeContext::Return))
                .unwrap_or(Ty::Void);
            self.analysis.functions.push(FunctionInfo {
                id: fid,
                name: format!("{}::{}", decl.name.name, m.decl.name.name),
                symbol: None,
                kind: FunctionKind::ClassMethod {
                    class_id: id,
                    item_index,
                    method_index: midx,
                },
                export_abi: None,
                type_params: Vec::new(),
                has_variadic,
                params: psyms,
                param_types: ptys,
                captures: Vec::new(),
                ret: ret.clone(),
                is_main: false,
                span: m.decl.span,
            });

            let mut vtable_slot = None;
            if m.is_override {
                if let Some(pos) = methods
                    .iter()
                    .position(|existing| existing.name == m.decl.name.name && !existing.is_static)
                {
                    let existing = &methods[pos];
                    if existing.vtable_slot.is_none() {
                        self.error(
                            codes::INVALID_OVERRIDE,
                            format!("cannot override non-virtual method '{}'", m.decl.name),
                            m.decl.name.span,
                        );
                    } else if existing.param_types != user_ptys || existing.ret != ret {
                        self.error(
                            codes::INVALID_OVERRIDE,
                            format!(
                                "override method '{}::{}' signature does not match base virtual method",
                                decl.name, m.decl.name
                            ),
                            m.decl.name.span,
                        );
                    } else if let Some(slot) = existing.vtable_slot {
                        vtable_methods[slot as usize] = fid;
                        methods[pos] = ClassMethodInfo {
                            name: m.decl.name.name.clone(),
                            fn_id: fid,
                            vis: m.vis,
                            is_static: false,
                            is_virtual: true,
                            is_override: true,
                            vtable_slot: Some(slot),
                            declaring_class: id,
                            param_types: user_ptys,
                            ret,
                            span: m.decl.span,
                        };
                        continue;
                    }
                } else {
                    self.error(
                        codes::INVALID_OVERRIDE,
                        format!(
                            "method '{}::{}' marked `override` does not override any base method",
                            decl.name, m.decl.name
                        ),
                        m.decl.name.span,
                    );
                }
            } else if m.is_virtual {
                let slot = vtable_methods.len() as u32;
                vtable_methods.push(fid);
                vtable_slot = Some(slot);
            }

            if let Some(pos) = methods
                .iter()
                .position(|existing| existing.name == m.decl.name.name)
            {
                if methods[pos].declaring_class == id {
                    self.error(
                        codes::DUPLICATE_DECL,
                        format!(
                            "duplicate method '{}' in class '{}'",
                            m.decl.name, decl.name
                        ),
                        m.decl.name.span,
                    );
                    continue;
                }
                methods[pos] = ClassMethodInfo {
                    name: m.decl.name.name.clone(),
                    fn_id: fid,
                    vis: m.vis,
                    is_static: m.is_static,
                    is_virtual: m.is_virtual,
                    is_override: m.is_override,
                    vtable_slot,
                    declaring_class: id,
                    param_types: user_ptys,
                    ret,
                    span: m.decl.span,
                };
            } else {
                methods.push(ClassMethodInfo {
                    name: m.decl.name.name.clone(),
                    fn_id: fid,
                    vis: m.vis,
                    is_static: m.is_static,
                    is_virtual: m.is_virtual,
                    is_override: m.is_override,
                    vtable_slot,
                    declaring_class: id,
                    param_types: user_ptys,
                    ret,
                    span: m.decl.span,
                });
            }
        }

        // Validate that all declared/inherited interfaces are implemented.
        for &iid in &interfaces {
            let iface = self.analysis.interfaces[iid.0 as usize].clone();
            for im in &iface.methods {
                let found = methods
                    .iter()
                    .find(|cm| !cm.is_static && cm.name == im.name);
                match found {
                    Some(cm) if cm.param_types == im.param_types && cm.ret == im.ret => {}
                    Some(_) => {
                        self.error(
                            codes::MISSING_INTERFACE_METHOD,
                            format!(
                                "class '{}' method '{}' does not match interface '{}' signature",
                                decl.name, im.name, iface.name
                            ),
                            decl.name.span,
                        );
                    }
                    None => {
                        self.error(
                            codes::MISSING_INTERFACE_METHOD,
                            format!(
                                "class '{}' does not implement interface method '{}::{}'",
                                decl.name, iface.name, im.name
                            ),
                            decl.name.span,
                        );
                    }
                }
            }
        }

        let info = &mut self.analysis.classes[idx];
        info.base = base_class;
        info.interfaces = interfaces;
        info.is_polymorphic = is_polymorphic;
        info.fields = fields;
        info.static_fields = static_fields;
        info.methods = methods;
        info.vtable_methods = vtable_methods;
        info.ctor_fn = ctor_fn;
        info.ctor_vis = ctor_vis;
        info.ctor_params = ctor_params;
        info.dtor_fn = dtor_fn;
        info.own_dtor_fn = own_dtor_fn;
        state[idx] = 2;
    }

    fn check_member_visibility(
        &mut self,
        vis: Visibility,
        declaring_class: ClassId,
        member_desc: &str,
        span: Span,
    ) {
        if vis == Visibility::Pub {
            return;
        }
        let caller_class = self.fn_stack.last().and_then(|ctx| ctx.current_class);
        let allowed = match (vis, caller_class) {
            (Visibility::Pub, _) => true,
            (Visibility::Private, Some(c)) => c == declaring_class,
            (Visibility::Protected, Some(c)) => self.analysis.is_subclass_of(c, declaring_class),
            _ => false,
        };
        if !allowed {
            let vname = match vis {
                Visibility::Private => "private",
                Visibility::Protected => "protected",
                Visibility::Pub => "pub",
            };
            self.error(
                codes::VISIBILITY_ERROR,
                format!("cannot access {vname} member {member_desc}"),
                span,
            );
        }
    }

    fn resolve_struct_decl(&mut self, id: StructId, decl: &StructDecl) {
        if decl.fields.is_empty() {
            self.error(
                codes::INVALID_TYPE,
                format!("struct '{}' must have at least one field", decl.name),
                decl.span,
            );
        }

        let mut fields: Vec<FieldInfo> = Vec::with_capacity(decl.fields.len());
        for field in &decl.fields {
            if fields
                .iter()
                .any(|existing| existing.name == field.name.name)
            {
                self.error(
                    codes::DUPLICATE_DECL,
                    format!("duplicate field '{}' in struct '{}'", field.name, decl.name),
                    field.name.span,
                );
                continue;
            }
            let ty = self.resolve_type(&field.ty, TypeContext::Value);
            fields.push(FieldInfo {
                name: field.name.name.clone(),
                ty,
                span: field.name.span,
            });
        }

        self.analysis.structs[id.0 as usize].fields = fields;
    }

    fn resolve_enum_decl(&mut self, id: EnumId, decl: &EnumDecl) {
        if decl.variants.is_empty() {
            self.error(
                codes::INVALID_TYPE,
                format!("enum '{}' must have at least one variant", decl.name),
                decl.span,
            );
        }

        let mut variants: Vec<VariantInfo> = Vec::with_capacity(decl.variants.len());
        for variant in &decl.variants {
            if variants
                .iter()
                .any(|existing| existing.name == variant.name.name)
            {
                self.error(
                    codes::DUPLICATE_DECL,
                    format!(
                        "duplicate variant '{}' in enum '{}'",
                        variant.name, decl.name
                    ),
                    variant.name.span,
                );
                continue;
            }
            let payload = variant
                .payload
                .as_ref()
                .map(|ty| self.resolve_type(ty, TypeContext::Value));
            let tag = variants.len() as u32;
            variants.push(VariantInfo {
                name: variant.name.name.clone(),
                tag,
                payload,
                span: variant.name.span,
            });
        }

        self.analysis.enums[id.0 as usize].variants = variants;
    }

    fn resolve_extern_fn_decl(&mut self, id: FnId, decl: &ExternFnDecl) {
        if decl.abi != "c" && decl.abi != "native" {
            self.error(
                codes::INVALID_EXTERN,
                format!(
                    "unsupported @extern ABI '{}'; only \"native\" and \"c\" are supported",
                    decl.abi
                ),
                decl.span,
            );
        }

        if decl.name.as_str() == "main" {
            self.error(
                codes::INVALID_MAIN,
                "`main` cannot be declared as @extern",
                decl.name.span,
            );
        }

        let (param_syms, param_types, has_variadic) = self.resolve_params(id, &decl.params, true);
        let ret = match &decl.ret {
            Some(ret_ast) => self.resolve_type(ret_ast, TypeContext::ExternReturn),
            None => Ty::Void,
        };

        let fn_ty = Ty::Fn(param_types.clone(), Box::new(ret.clone()));
        let sym_id = self.analysis.functions[id.0 as usize].symbol;
        if let Some(sym_id) = sym_id {
            self.analysis.symbols[sym_id.0 as usize].ty = fn_ty;
        }

        let info = &mut self.analysis.functions[id.0 as usize];
        info.params = param_syms;
        info.param_types = param_types;
        info.has_variadic = has_variadic;
        info.ret = ret;
    }

    fn resolve_fn_decl(&mut self, id: FnId, decl: &FnDecl) {
        let mut seen_tps: Vec<&str> = Vec::new();
        self.active_type_params.clear();
        for tp in &decl.type_params {
            if seen_tps.contains(&tp.as_str()) {
                self.error(
                    codes::DUPLICATE_DECL,
                    format!("duplicate generic type parameter '{}'", tp),
                    tp.span,
                );
            } else {
                seen_tps.push(tp.as_str());
                self.active_type_params.push((tp.name.clone(), None));
            }
        }

        let (param_syms, param_types, has_variadic) = self.resolve_params(id, &decl.params, false);
        let ret = match &decl.ret {
            Some(ret_ast) => self.resolve_type(ret_ast, TypeContext::Return),
            None => Ty::Infer,
        };
        self.active_type_params.clear();

        if let Some(abi) = &decl.export_abi {
            if abi != "c" {
                self.error(
                    codes::INVALID_EXTERN,
                    format!("unsupported @export(\"{abi}\") ABI; only \"c\" is supported"),
                    decl.span,
                );
            }
            if !decl.type_params.is_empty() || has_variadic {
                self.error(
                    codes::NON_FFI_EXPORT,
                    format!(
                        "@export(\"c\") function '{}' cannot be generic or variadic",
                        decl.name
                    ),
                    decl.name.span,
                );
            }
            for (p_ast, p_ty) in decl.params.iter().zip(param_types.iter()) {
                if !p_ty.is_ffi_safe() {
                    self.error(
                        codes::NON_FFI_EXPORT,
                        format!(
                            "@export(\"c\") parameter '{}' has non-FFI-safe type `{}`",
                            p_ast.name,
                            self.analysis.format_ty(p_ty)
                        ),
                        p_ast.name.span,
                    );
                }
            }
            if !matches!(ret, Ty::Infer) && !ret.is_ffi_safe() {
                self.error(
                    codes::NON_FFI_EXPORT,
                    format!(
                        "@export(\"c\") function '{}' has non-FFI-safe return type `{}`",
                        decl.name,
                        self.analysis.format_ty(&ret)
                    ),
                    decl.name.span,
                );
            }
        }

        let is_main = decl.name.as_str() == "main";
        if is_main {
            if !decl.type_params.is_empty() {
                self.error(
                    codes::INVALID_MAIN,
                    "`main` cannot be generic",
                    decl.name.span,
                );
            }
            if self.analysis.entry_fn.is_none() {
                self.analysis.entry_fn = Some(id);
            }
            if !param_types.is_empty()
                || has_variadic
                || !matches!(ret, Ty::Int | Ty::Void | Ty::Infer | Ty::Error)
            {
                self.error(
                    codes::INVALID_MAIN,
                    format!(
                        "invalid `main` signature: expected `fn main() => int` or `fn main() => void`, found `{}`",
                        self.analysis.format_ty(&Ty::Fn(param_types.clone(), Box::new(ret.clone())))
                    ),
                    decl.name.span,
                );
            }
        }

        let fn_ty = Ty::Fn(param_types.clone(), Box::new(ret.clone()));
        let sym_id = self.analysis.functions[id.0 as usize].symbol;
        if let Some(sym_id) = sym_id {
            self.analysis.symbols[sym_id.0 as usize].ty = fn_ty;
        }

        let info = &mut self.analysis.functions[id.0 as usize];
        info.params = param_syms;
        info.param_types = param_types;
        info.has_variadic = has_variadic;
        info.ret = ret;
        info.is_main = is_main;
    }

    fn resolve_params(
        &mut self,
        fn_id: FnId,
        params: &[Param],
        is_extern: bool,
    ) -> (Vec<SymbolId>, Vec<Ty>, bool) {
        let mut syms = Vec::with_capacity(params.len());
        let mut types = Vec::with_capacity(params.len());
        let mut seen_names: Vec<&str> = Vec::with_capacity(params.len());
        let mut has_variadic = false;

        for (index, param) in params.iter().enumerate() {
            let mut ty = self.resolve_type(&param.ty, TypeContext::Value);
            if param.is_variadic {
                if is_extern {
                    self.error(
                        codes::INVALID_EXTERN,
                        "@extern functions cannot use variadic `...` parameters",
                        param.name.span,
                    );
                } else if index + 1 != params.len() {
                    self.error(
                        codes::INVALID_TYPE,
                        "variadic `...` parameter must be the last parameter",
                        param.name.span,
                    );
                }
                has_variadic = true;
                if ty != Ty::Error {
                    ty = Ty::Slice(Box::new(ty));
                }
            }
            if seen_names.contains(&param.name.as_str()) {
                self.error(
                    codes::DUPLICATE_DECL,
                    format!("duplicate parameter '{}'", param.name),
                    param.name.span,
                );
            } else {
                seen_names.push(param.name.as_str());
            }
            let sym = self.alloc_symbol(
                param.name.name.clone(),
                ty.clone(),
                false,
                SymbolKind::Param {
                    fn_id,
                    index: index as u32,
                },
                param.name.span,
            );
            syms.push(sym);
            types.push(ty);
        }

        (syms, types, has_variadic)
    }

    fn resolve_type(&mut self, ty: &Type, ctx: TypeContext) -> Ty {
        match &ty.kind {
            TypeKind::Int => Ty::Int,
            TypeKind::U8 => Ty::U8,
            TypeKind::Float => Ty::Float,
            TypeKind::Bool => Ty::Bool,
            TypeKind::Str => Ty::Str,
            TypeKind::Any => match ctx {
                TypeContext::ExternReturn => {
                    self.error(
                        codes::INVALID_EXTERN,
                        "@extern functions cannot return `any`",
                        ty.span,
                    );
                    Ty::Error
                }
                TypeContext::Value | TypeContext::Return => Ty::Any,
            },
            TypeKind::Void => match ctx {
                TypeContext::Return | TypeContext::ExternReturn => Ty::Void,
                TypeContext::Value => {
                    self.error(
                        codes::INVALID_TYPE,
                        "`void` is only allowed as a function return type",
                        ty.span,
                    );
                    Ty::Error
                }
            },
            TypeKind::Named(name) => {
                if let Some((idx, (_, subst))) = self
                    .active_type_params
                    .iter()
                    .enumerate()
                    .find(|(_, (tp, _))| tp == name)
                {
                    return subst.clone().unwrap_or(Ty::TypeParam(idx as u32));
                }
                match self.lookup_top_level(name) {
                    Some(entry) => match entry.entity {
                        TopLevelEntity::Struct(id) => Ty::Struct(id),
                        TopLevelEntity::Enum(id) => Ty::Enum(id),
                        TopLevelEntity::Class(id) => Ty::Class(id),
                        TopLevelEntity::Interface(id) => Ty::Interface(id),
                        TopLevelEntity::Fn(_) | TopLevelEntity::Global(_) => {
                            self.error(
                                codes::INVALID_TYPE,
                                format!("'{name}' is not a type"),
                                ty.span,
                            );
                            Ty::Error
                        }
                    },
                    None => {
                        self.error(
                            codes::UNDECLARED_IDENT,
                            format!("unknown type '{name}'"),
                            ty.span,
                        );
                        Ty::Error
                    }
                }
            }
            TypeKind::Generic { name, args } => {
                // Resolve generic type arguments and look up base class.
                for a in args {
                    let _ = self.resolve_type(a, TypeContext::Value);
                }
                match self.lookup_top_level(name) {
                    Some(entry) => match entry.entity {
                        TopLevelEntity::Class(id) => Ty::Class(id),
                        _ => {
                            self.error(
                                codes::INVALID_TYPE,
                                format!("'{name}' is not a generic class"),
                                ty.span,
                            );
                            Ty::Error
                        }
                    },
                    None => {
                        self.error(
                            codes::UNDECLARED_IDENT,
                            format!("unknown generic type '{name}'"),
                            ty.span,
                        );
                        Ty::Error
                    }
                }
            }
            TypeKind::Ptr(inner) => {
                let inner_ty = self.resolve_type(inner, TypeContext::Value);
                if inner_ty == Ty::Error {
                    Ty::Error
                } else {
                    Ty::Ptr(Box::new(inner_ty))
                }
            }
            TypeKind::Slice(inner) => {
                let inner_ty = self.resolve_type(inner, TypeContext::Value);
                if inner_ty == Ty::Error {
                    Ty::Error
                } else {
                    Ty::Slice(Box::new(inner_ty))
                }
            }
            TypeKind::Fn { params, ret } => {
                let mut param_tys = Vec::with_capacity(params.len());
                let mut had_err = false;
                for param in params {
                    let resolved = self.resolve_type(param, TypeContext::Value);
                    if resolved == Ty::Error {
                        had_err = true;
                    }
                    param_tys.push(resolved);
                }
                let ret_ty = self.resolve_type(ret, TypeContext::Return);
                if had_err || ret_ty == Ty::Error {
                    Ty::Error
                } else {
                    Ty::Fn(param_tys, Box::new(ret_ty))
                }
            }
            TypeKind::Closure { params, ret } => {
                let mut param_tys = Vec::with_capacity(params.len());
                let mut had_err = false;
                for param in params {
                    let resolved = self.resolve_type(param, TypeContext::Value);
                    if resolved == Ty::Error {
                        had_err = true;
                    }
                    param_tys.push(resolved);
                }
                let ret_ty = self.resolve_type(ret, TypeContext::Return);
                if had_err || ret_ty == Ty::Error {
                    Ty::Error
                } else {
                    Ty::Closure(param_tys, Box::new(ret_ty))
                }
            }
            TypeKind::Tuple(items) => match ctx {
                TypeContext::Return => {
                    let mut item_tys = Vec::with_capacity(items.len());
                    let mut had_err = false;
                    for item in items {
                        let resolved = self.resolve_type(item, TypeContext::Value);
                        if resolved == Ty::Error {
                            had_err = true;
                        }
                        item_tys.push(resolved);
                    }
                    if had_err {
                        Ty::Error
                    } else {
                        Ty::Tuple(item_tys)
                    }
                }
                TypeContext::ExternReturn => {
                    self.error(
                        codes::INVALID_EXTERN,
                        "@extern functions cannot return tuple types",
                        ty.span,
                    );
                    Ty::Error
                }
                TypeContext::Value => {
                    self.error(
                        codes::INVALID_TYPE,
                        "tuple types are only allowed as function return types",
                        ty.span,
                    );
                    Ty::Error
                }
            },
        }
    }

    // -----------------------------------------------------------------------
    // Pass 2b: By-value recursion cycle check across structs & enums
    // -----------------------------------------------------------------------

    fn pass_check_type_cycles(&mut self) {
        let num_structs = self.analysis.structs.len();
        let total_nodes = num_structs + self.analysis.enums.len();
        // 0 = unvisited, 1 = visiting, 2 = visited
        let mut state = vec![0u8; total_nodes];
        let mut reported = vec![false; total_nodes];

        for node in 0..total_nodes {
            if state[node] == 0 {
                self.dfs_type_cycle(node, num_structs, &mut state, &mut reported);
            }
        }
    }

    fn dfs_type_cycle(
        &mut self,
        node: usize,
        num_structs: usize,
        state: &mut [u8],
        reported: &mut [bool],
    ) {
        state[node] = 1;

        let deps: Vec<usize> = if node < num_structs {
            self.analysis.structs[node]
                .fields
                .iter()
                .filter_map(|field| type_value_dependency(&field.ty, num_structs))
                .collect()
        } else {
            let enum_idx = node - num_structs;
            self.analysis.enums[enum_idx]
                .variants
                .iter()
                .filter_map(|variant| {
                    variant
                        .payload
                        .as_ref()
                        .and_then(|ty| type_value_dependency(ty, num_structs))
                })
                .collect()
        };

        for dep in deps {
            if state[dep] == 1 {
                if !reported[dep] {
                    reported[dep] = true;
                    let (kind, name, span) = if dep < num_structs {
                        let s = &self.analysis.structs[dep];
                        ("struct", s.name.clone(), s.span)
                    } else {
                        let e = &self.analysis.enums[dep - num_structs];
                        ("enum", e.name.clone(), e.span)
                    };
                    self.error_with_note(
                        codes::INVALID_TYPE,
                        format!("recursive {kind} '{name}' has infinite size"),
                        span,
                        "insert indirection with '*T' or '[]T' to break the cycle",
                    );
                }
            } else if state[dep] == 0 {
                self.dfs_type_cycle(dep, num_structs, state, reported);
            }
        }

        state[node] = 2;
    }

    // -----------------------------------------------------------------------
    // Pass 2.5: Global variables & constant initializers
    // -----------------------------------------------------------------------

    fn pass_check_globals(&mut self) {
        let count = self.analysis.globals.len();
        for idx in 0..count {
            if self.global_states[idx] == 0 {
                self.check_global(GlobalId(idx as u32));
            }
        }
    }

    fn check_global(&mut self, id: GlobalId) {
        let idx = id.0 as usize;
        if self.global_states[idx] == 2 {
            return;
        }
        self.global_states[idx] = 1;

        let item_index = self.analysis.globals[idx].item_index;
        if let Some(field_idx) = self.analysis.globals[idx].class_static_field {
            let Item::Class(cdecl) = &self.program.items[item_index] else {
                self.global_states[idx] = 2;
                return;
            };
            let fdecl = &cdecl.fields[field_idx];
            let expected = self.analysis.globals[idx].ty.clone();
            if let Some(init) = &fdecl.init {
                let (init_ty, _) = self.check_expr(init, Some(&expected));
                self.expect_assignable(&expected, &init_ty, init.span);
                if !self.check_const_expr(init, Some(id)) {
                    self.error(
                        codes::NON_CONST_GLOBAL,
                        format!(
                            "initializer of static field '{}::{}' must be a constant expression",
                            cdecl.name, fdecl.name
                        ),
                        init.span,
                    );
                }
            }
            self.global_states[idx] = 2;
            return;
        }
        let Item::Global(decl) = &self.program.items[item_index] else {
            self.global_states[idx] = 2;
            return;
        };

        let resolved_ty = if let Some(ast_ty) = &decl.ty {
            let expected = self.resolve_type(ast_ty, TypeContext::Value);
            let (init_ty, _) = self.check_expr(&decl.init, Some(&expected));
            self.expect_assignable(&expected, &init_ty, decl.init.span);
            expected
        } else {
            let (init_ty, _) = self.check_expr(&decl.init, None);
            self.validate_inferred_value_ty(init_ty, decl.init.span)
        };

        if !self.check_const_expr(&decl.init, Some(id)) {
            self.error(
                codes::NON_CONST_GLOBAL,
                format!(
                    "initializer of global '{}' must be a constant expression",
                    decl.name
                ),
                decl.init.span,
            );
        }

        let sym = self.analysis.globals[idx].symbol;
        self.analysis.globals[idx].ty = resolved_ty.clone();
        self.analysis.symbols[sym.0 as usize].ty = resolved_ty;
        self.global_states[idx] = 2;
    }

    fn check_const_expr(&mut self, expr: &Expr, current_global: Option<GlobalId>) -> bool {
        match &expr.kind {
            ExprKind::Literal(_) | ExprKind::Sizeof(_) | ExprKind::Lambda(_) => true,
            ExprKind::Unary {
                op: UnaryOp::Neg | UnaryOp::Not | UnaryOp::BitNot,
                expr: inner,
            } => self.check_const_expr(inner, current_global),
            ExprKind::Binary { lhs, rhs, .. } => {
                self.check_const_expr(lhs, current_global)
                    && self.check_const_expr(rhs, current_global)
            }
            ExprKind::Cast { expr: inner, .. } => self.check_const_expr(inner, current_global),
            ExprKind::StructLit { fields, .. } => fields
                .iter()
                .all(|field| self.check_const_expr(&field.value, current_global)),
            ExprKind::EnumVariant { args, .. } => args
                .iter()
                .all(|arg| self.check_const_expr(arg, current_global)),
            ExprKind::Ident(ident) => match self.lookup_top_level(ident.as_str()) {
                Some(entry) => match entry.entity {
                    TopLevelEntity::Fn(_) => true,
                    TopLevelEntity::Global(gid) => {
                        let is_val = self.analysis.globals[gid.0 as usize].is_val;
                        if !is_val {
                            return false;
                        }
                        let state = self.global_states[gid.0 as usize];
                        if state == 1 {
                            if Some(gid) == current_global || current_global.is_some() {
                                self.error(
                                    codes::NON_CONST_GLOBAL,
                                    format!(
                                        "cyclic global initializer referencing '{}'",
                                        ident.name
                                    ),
                                    ident.span,
                                );
                            }
                            return false;
                        }
                        true
                    }
                    TopLevelEntity::Struct(_)
                    | TopLevelEntity::Enum(_)
                    | TopLevelEntity::Class(_)
                    | TopLevelEntity::Interface(_) => false,
                },
                None => false,
            },
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Pass 3: Function bodies
    // -----------------------------------------------------------------------

    fn pass_check_function_bodies(&mut self) {
        let count = self.program.items.len();
        for index in 0..count {
            match self.item_entities[index] {
                Some(TopLevelEntity::Fn(fn_id)) => {
                    if !matches!(self.program.items[index], Item::Fn(_)) {
                        continue;
                    }
                    if self.analysis.functions[fn_id.0 as usize].is_generic_template() {
                        continue;
                    }
                    self.ensure_fn_checked(fn_id);
                }
                Some(TopLevelEntity::Class(cid)) => {
                    let cinfo = self.analysis.classes[cid.0 as usize].clone();
                    if let Some(ctor_fid) = cinfo.ctor_fn {
                        self.ensure_fn_checked(ctor_fid);
                    }
                    if let Some(dtor_fid) = cinfo.own_dtor_fn {
                        self.ensure_fn_checked(dtor_fid);
                    }
                    for m in &cinfo.methods {
                        if m.declaring_class == cid {
                            self.ensure_fn_checked(m.fn_id);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn ensure_fn_checked(&mut self, fn_id: FnId) {
        let idx = fn_id.0 as usize;
        if idx >= self.fn_states.len() {
            return;
        }
        match self.fn_states[idx] {
            2 => return,
            1 => {
                if self.analysis.functions[idx].ret == Ty::Infer {
                    let name = self.analysis.functions[idx].name.clone();
                    let span = self.analysis.functions[idx].span;
                    self.error(
                        codes::RECURSIVE_INFERRED_RETURN,
                        format!(
                            "cannot infer return type for recursive call to '{name}'; add an explicit `=> Type` annotation"
                        ),
                        span,
                    );
                    self.analysis.functions[idx].ret = Ty::Error;
                }
                return;
            }
            _ => {}
        }

        let kind = self.analysis.functions[idx].kind.clone();
        match kind {
            FunctionKind::Normal { item_index } => {
                let Item::Fn(decl) = &self.program.items[item_index] else {
                    self.fn_states[idx] = 2;
                    return;
                };
                self.check_fn_body_with_subst(fn_id, decl, None);
            }
            FunctionKind::ClassMethod {
                class_id,
                item_index,
                method_index,
            } => {
                let Item::Class(cdecl) = &self.program.items[item_index] else {
                    self.fn_states[idx] = 2;
                    return;
                };
                let m = &cdecl.methods[method_index];
                self.check_class_method_body(fn_id, class_id, !m.is_static, &m.decl);
            }
            FunctionKind::ClassCtor {
                class_id,
                item_index,
            } => {
                let Item::Class(cdecl) = &self.program.items[item_index] else {
                    self.fn_states[idx] = 2;
                    return;
                };
                if let Some(ctor) = &cdecl.ctor {
                    self.check_class_ctor_body(fn_id, class_id, ctor, &cdecl.fields);
                } else {
                    self.fn_states[idx] = 2;
                }
            }
            FunctionKind::ClassDtor {
                class_id,
                item_index,
            } => {
                let Item::Class(cdecl) = &self.program.items[item_index] else {
                    self.fn_states[idx] = 2;
                    return;
                };
                if let Some(dtor) = &cdecl.dtor {
                    self.check_class_dtor_body(fn_id, class_id, dtor);
                } else {
                    self.fn_states[idx] = 2;
                }
            }
            FunctionKind::Extern { .. } | FunctionKind::LiftedLambda { .. } => {
                self.fn_states[idx] = 2;
            }
            FunctionKind::Monomorphized { .. } => {
                // Monomorphized instances are checked immediately on instantiation.
                self.fn_states[idx] = 2;
            }
        }
    }

    fn check_class_method_body(
        &mut self,
        fn_id: FnId,
        class_id: ClassId,
        _has_this: bool,
        decl: &FnDecl,
    ) {
        self.fn_states[fn_id.0 as usize] = 1;
        let ret_ty = self.analysis.functions[fn_id.0 as usize].ret.clone();
        let params = self.analysis.functions[fn_id.0 as usize].params.clone();
        let scope_base = self.scopes.len();
        self.fn_stack.push(FnContext {
            fn_id,
            current_class: Some(class_id),
            ret_ty: ret_ty.clone(),
            inferring_ret: false,
            inferred_ret: None,
            scope_base,
            loop_depth: 0,
            control_flow_depth: 0,
            defer_scopes: Vec::new(),
            scope_id_stack: Vec::new(),
            next_scope_id: 0,
            loop_has_exit: Vec::new(),
            labels: Vec::new(),
            gotos: Vec::new(),
            captures: Vec::new(),
        });
        self.push_scope();
        for &sym in &params {
            let name = self.analysis.symbols[sym.0 as usize].name.clone();
            self.insert_current_scope(name, sym);
        }
        match &decl.body {
            FnBody::Block(block) => {
                let (tail_ty, _) =
                    self.check_block(block, Some(&ret_ty), Some(DeferExitKind::FnExit(fn_id)));
                if ret_ty != Ty::Void && block.tail.is_some() {
                    self.expect_return_ty(&ret_ty, &tail_ty, block.span);
                }
            }
            FnBody::Expr(expr) => {
                let (expr_ty, _) = self.check_expr(expr, Some(&ret_ty));
                if ret_ty != Ty::Void {
                    self.expect_return_ty(&ret_ty, &expr_ty, expr.span);
                }
            }
        }
        self.finalize_fn_gotos();
        self.pop_scope();
        self.fn_stack.pop();
        self.fn_states[fn_id.0 as usize] = 2;
    }

    fn check_class_ctor_body(
        &mut self,
        fn_id: FnId,
        class_id: ClassId,
        ctor: &crate::ast::ClassCtor,
        fields: &[crate::ast::ClassField],
    ) {
        self.fn_states[fn_id.0 as usize] = 1;
        let params = self.analysis.functions[fn_id.0 as usize].params.clone();
        let scope_base = self.scopes.len();
        self.fn_stack.push(FnContext {
            fn_id,
            current_class: Some(class_id),
            ret_ty: Ty::Void,
            inferring_ret: false,
            inferred_ret: None,
            scope_base,
            loop_depth: 0,
            control_flow_depth: 0,
            defer_scopes: Vec::new(),
            scope_id_stack: Vec::new(),
            next_scope_id: 0,
            loop_has_exit: Vec::new(),
            labels: Vec::new(),
            gotos: Vec::new(),
            captures: Vec::new(),
        });
        self.push_scope();
        for &sym in &params {
            let name = self.analysis.symbols[sym.0 as usize].name.clone();
            self.insert_current_scope(name, sym);
        }
        // Check `: super(args...)` against base constructor signature.
        if ctor.has_super {
            if let Some(bcid) = self.analysis.classes[class_id.0 as usize].base {
                let base_params = self.analysis.classes[bcid.0 as usize].ctor_params.clone();
                if ctor.super_args.len() != base_params.len() {
                    self.error(
                        codes::INVALID_CALL,
                        format!(
                            "base constructor expects {} argument(s), found {}",
                            base_params.len(),
                            ctor.super_args.len()
                        ),
                        ctor.span,
                    );
                }
                for (arg, exp) in ctor.super_args.iter().zip(base_params.iter()) {
                    let (aty, _) = self.check_expr(arg, Some(exp));
                    self.expect_assignable(exp, &aty, arg.span);
                }
            } else {
                self.error(
                    codes::INVALID_CALL,
                    "`super(...)` used in class with no base class",
                    ctor.span,
                );
            }
        }
        // Check non-static field default initializers (if any).
        for f in fields {
            if !f.is_static {
                if let Some(init) = &f.init {
                    let fty = self.analysis.classes[class_id.0 as usize]
                        .fields
                        .iter()
                        .find(|fi| fi.name == f.name.name)
                        .map(|fi| fi.ty.clone())
                        .unwrap_or(Ty::Error);
                    let (ity, _) = self.check_expr(init, Some(&fty));
                    self.expect_assignable(&fty, &ity, init.span);
                }
            }
        }
        let _ = self.check_block(&ctor.body, None, Some(DeferExitKind::FnExit(fn_id)));
        self.finalize_fn_gotos();
        self.pop_scope();
        self.fn_stack.pop();
        self.fn_states[fn_id.0 as usize] = 2;
    }

    fn check_class_dtor_body(
        &mut self,
        fn_id: FnId,
        class_id: ClassId,
        dtor: &crate::ast::ClassDtor,
    ) {
        self.fn_states[fn_id.0 as usize] = 1;
        let params = self.analysis.functions[fn_id.0 as usize].params.clone();
        let scope_base = self.scopes.len();
        self.fn_stack.push(FnContext {
            fn_id,
            current_class: Some(class_id),
            ret_ty: Ty::Void,
            inferring_ret: false,
            inferred_ret: None,
            scope_base,
            loop_depth: 0,
            control_flow_depth: 0,
            defer_scopes: Vec::new(),
            scope_id_stack: Vec::new(),
            next_scope_id: 0,
            loop_has_exit: Vec::new(),
            labels: Vec::new(),
            gotos: Vec::new(),
            captures: Vec::new(),
        });
        self.push_scope();
        for &sym in &params {
            let name = self.analysis.symbols[sym.0 as usize].name.clone();
            self.insert_current_scope(name, sym);
        }
        let _ = self.check_block(&dtor.body, None, Some(DeferExitKind::FnExit(fn_id)));
        self.finalize_fn_gotos();
        self.pop_scope();
        self.fn_stack.pop();
        self.fn_states[fn_id.0 as usize] = 2;
    }

    fn check_fn_body_with_subst(&mut self, fn_id: FnId, decl: &FnDecl, type_subst: Option<&[Ty]>) {
        let idx = fn_id.0 as usize;
        self.fn_states[idx] = 1;

        let saved_type_params = std::mem::take(&mut self.active_type_params);
        if let Some(subst) = type_subst {
            for (tp, concrete) in decl.type_params.iter().zip(subst.iter()) {
                self.active_type_params
                    .push((tp.name.clone(), Some(concrete.clone())));
            }
        }

        let param_syms = self.analysis.functions[idx].params.clone();
        let ret_ty = self.analysis.functions[idx].ret.clone();
        let inferring_ret = ret_ty == Ty::Infer;
        let is_main = self.analysis.functions[idx].is_main;

        let saved_scopes = std::mem::take(&mut self.scopes);
        let scope_base = self.scopes.len();
        let inherited_class = self.fn_stack.last().and_then(|c| c.current_class);
        self.fn_stack.push(FnContext {
            fn_id,
            current_class: inherited_class,
            ret_ty: ret_ty.clone(),
            inferring_ret,
            inferred_ret: None,
            scope_base,
            loop_depth: 0,
            control_flow_depth: 0,
            defer_scopes: Vec::new(),
            scope_id_stack: Vec::new(),
            next_scope_id: 0,
            loop_has_exit: Vec::new(),
            labels: Vec::new(),
            gotos: Vec::new(),
            captures: Vec::new(),
        });

        self.push_scope();
        for sym in param_syms {
            let name = self.analysis.symbols[sym.0 as usize].name.clone();
            self.insert_current_scope(name, sym);
        }

        let final_ret = match &decl.body {
            FnBody::Expr(expr) => {
                let expected = if inferring_ret || ret_ty == Ty::Error {
                    None
                } else {
                    Some(&ret_ty)
                };
                let (expr_ty, _) = self.check_expr(expr, expected);
                if inferring_ret {
                    let inferred = match expr_ty {
                        Ty::Never => Ty::Void,
                        Ty::Null => {
                            self.error(
                                codes::CANNOT_INFER_TYPE,
                                "cannot infer return type from `null`; add an explicit `=> Type` annotation",
                                expr.span,
                            );
                            Ty::Error
                        }
                        other => other,
                    };
                    Some(inferred)
                } else {
                    self.expect_return_ty(&ret_ty, &expr_ty, expr.span);
                    None
                }
            }
            FnBody::Block(block) => {
                self.check_fn_block(fn_id, &ret_ty, inferring_ret, block, decl.name.span)
            }
        };

        self.finalize_fn_gotos();
        self.pop_scope();
        self.fn_stack.pop();
        self.scopes = saved_scopes;
        self.active_type_params = saved_type_params;

        if let Some(resolved_ret) = final_ret {
            let resolved_ret = if resolved_ret == Ty::Never {
                Ty::Void
            } else {
                resolved_ret
            };
            self.analysis.functions[idx].ret = resolved_ret.clone();
            if let Some(sym_id) = self.analysis.functions[idx].symbol {
                let param_tys = self.analysis.functions[idx].param_types.clone();
                self.analysis.symbols[sym_id.0 as usize].ty =
                    Ty::Fn(param_tys, Box::new(resolved_ret.clone()));
            }
            if is_main && !matches!(resolved_ret, Ty::Int | Ty::Void | Ty::Error) {
                self.error(
                    codes::INVALID_MAIN,
                    format!(
                        "invalid `main` signature: expected `int` or `void` return, found `{}`",
                        self.analysis.format_ty(&resolved_ret)
                    ),
                    decl.name.span,
                );
            }
        }

        self.fn_states[idx] = 2;
    }

    fn register_class_dtor_cleanup(&mut self, sym: SymbolId, ty: &Ty) {
        if let Ty::Class(cid) = ty {
            if let Some(dtor_fn) = self.analysis.classes[cid.0 as usize].dtor_fn {
                if let Some(ctx) = self.fn_stack.last_mut() {
                    if let Some(scope_defers) = ctx.defer_scopes.last_mut() {
                        scope_defers.push(ScopeCleanup::Dtor { sym, dtor_fn });
                    }
                }
            }
        }
    }

    fn current_defer_snapshot(&self) -> Vec<ScopeCleanup> {
        let mut snap = Vec::new();
        if let Some(ctx) = self.fn_stack.last() {
            for scope in &ctx.defer_scopes {
                snap.extend_from_slice(scope);
            }
        }
        snap
    }

    fn finalize_fn_gotos(&mut self) {
        let Some(ctx) = self.fn_stack.last().cloned() else {
            return;
        };
        for g in &ctx.gotos {
            let Some(target) = ctx.labels.iter().find(|l| l.name == g.name) else {
                self.error(
                    codes::INVALID_CONTROL_FLOW,
                    format!("use of undeclared label `{}`", g.name),
                    g.span,
                );
                continue;
            };
            if !g.scope_path.starts_with(&target.scope_path) {
                self.error(
                    codes::INVALID_CONTROL_FLOW,
                    format!("cannot `goto` into nested scope at label `{}`", g.name),
                    g.span,
                );
                continue;
            }
            if !g.defer_snapshot.starts_with(&target.defer_snapshot) {
                self.error(
                    codes::INVALID_DEFER,
                    format!(
                        "`goto {}` cannot jump across a `defer` registration",
                        g.name
                    ),
                    g.span,
                );
                continue;
            }
            set_node(&mut self.analysis.goto_targets, g.stmt_id, target.id);
            if g.defer_snapshot.len() > target.defer_snapshot.len() {
                let mut to_run: Vec<ScopeCleanup> =
                    g.defer_snapshot[target.defer_snapshot.len()..].to_vec();
                to_run.reverse();
                let defer_stmts = to_run
                    .iter()
                    .filter_map(|c| match c {
                        ScopeCleanup::Defer(id) => Some(*id),
                        ScopeCleanup::Dtor { .. } => None,
                    })
                    .collect();
                self.analysis.defer_plans.push(DeferPlan {
                    fn_id: ctx.fn_id,
                    exit: DeferExitKind::Goto(g.stmt_id),
                    defer_stmts,
                    cleanups: to_run,
                });
            }
        }
    }

    fn unify_inferred_return(&mut self, slot: &mut Option<Ty>, actual: &Ty, span: Span) {
        if *actual == Ty::Never || *actual == Ty::Error {
            if *actual == Ty::Error && slot.is_none() {
                *slot = Some(Ty::Error);
            }
            return;
        }
        match slot {
            None => *slot = Some(actual.clone()),
            Some(prev) => {
                if *prev == Ty::Error {
                    return;
                }
                if prev == actual {
                    return;
                }
                if *actual == Ty::Null && prev.is_nullable() {
                    return;
                }
                if *prev == Ty::Null && actual.is_nullable() {
                    *prev = actual.clone();
                    return;
                }
                if *prev == Ty::Any && actual.is_boxable_to_any() {
                    return;
                }
                if *actual == Ty::Any && prev.is_boxable_to_any() {
                    *prev = Ty::Any;
                    return;
                }
                self.error(
                    codes::TYPE_MISMATCH,
                    format!(
                        "incompatible inferred return types: `{}` vs `{}`",
                        self.analysis.format_ty(prev),
                        self.analysis.format_ty(actual)
                    ),
                    span,
                );
                *prev = Ty::Error;
            }
        }
    }

    fn check_fn_block(
        &mut self,
        fn_id: FnId,
        ret_ty: &Ty,
        inferring_ret: bool,
        block: &Block,
        fn_span: Span,
    ) -> Option<Ty> {
        let expected = if inferring_ret || matches!(ret_ty, Ty::Void | Ty::Error) {
            None
        } else {
            Some(ret_ty)
        };
        let (block_ty, returns) =
            self.check_block(block, expected, Some(DeferExitKind::FnExit(fn_id)));

        if inferring_ret {
            let mut acc = self
                .fn_stack
                .last()
                .and_then(|ctx| ctx.inferred_ret.clone());
            if let Some(tail) = &block.tail {
                if !returns && block_ty == Ty::Void && is_void_control_flow_tail(tail) {
                    if let Some(t) = &acc {
                        if !matches!(t, Ty::Void | Ty::Error) {
                            self.error(
                                codes::INVALID_CONTROL_FLOW,
                                format!(
                                    "not all control paths return a value of type `{}`",
                                    self.analysis.format_ty(t)
                                ),
                                fn_span,
                            );
                        }
                    } else {
                        acc = Some(Ty::Void);
                    }
                } else {
                    self.unify_inferred_return(&mut acc, &block_ty, tail.span);
                }
            } else {
                match &acc {
                    None => acc = Some(Ty::Void),
                    Some(Ty::Void) | Some(Ty::Error) => {}
                    Some(t) => {
                        if !returns {
                            self.error(
                                codes::INVALID_CONTROL_FLOW,
                                format!(
                                    "not all control paths return a value of type `{}`",
                                    self.analysis.format_ty(t)
                                ),
                                fn_span,
                            );
                        }
                    }
                }
            }
            let final_ty = match acc.unwrap_or(Ty::Void) {
                Ty::Null => {
                    self.error(
                        codes::CANNOT_INFER_TYPE,
                        "cannot infer return type from `null`; add an explicit `=> Type` annotation",
                        fn_span,
                    );
                    Ty::Error
                }
                Ty::Never => Ty::Void,
                other => other,
            };
            return Some(final_ty);
        }

        if *ret_ty == Ty::Void {
            if let Some(tail) = &block.tail {
                if !matches!(block_ty, Ty::Void | Ty::Never | Ty::Error) {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "mismatched return type: expected `void`, found `{}`",
                            self.analysis.format_ty(&block_ty)
                        ),
                        tail.span,
                    );
                }
            }
        } else if *ret_ty != Ty::Error {
            if let Some(tail) = &block.tail {
                if !returns && block_ty == Ty::Void && is_void_control_flow_tail(tail) {
                    self.error(
                        codes::INVALID_CONTROL_FLOW,
                        format!(
                            "not all control paths return a value of type `{}`",
                            self.analysis.format_ty(ret_ty)
                        ),
                        fn_span,
                    );
                } else {
                    self.expect_return_ty(ret_ty, &block_ty, tail.span);
                }
            } else if !returns {
                self.error(
                    codes::INVALID_CONTROL_FLOW,
                    format!(
                        "not all control paths return a value of type `{}`",
                        self.analysis.format_ty(ret_ty)
                    ),
                    fn_span,
                );
            }
        }
        None
    }

    /// Check a lexical block. Returns `(value_type, definitely_returns)`.
    fn check_block(
        &mut self,
        block: &Block,
        expected: Option<&Ty>,
        exit_kind: Option<DeferExitKind>,
    ) -> (Ty, bool) {
        self.push_scope();
        let has_fn = !self.fn_stack.is_empty();
        if has_fn {
            self.fn_stack
                .last_mut()
                .expect("fn context")
                .defer_scopes
                .push(Vec::new());
        }

        let mut returns = false;
        for stmt in &block.stmts {
            if self.check_stmt(stmt) {
                returns = true;
            }
        }

        let ty = if let Some(tail) = &block.tail {
            let (tail_ty, tail_returns) = self.check_expr(tail, expected);
            if tail_returns {
                returns = true;
            }
            if returns && tail_ty == Ty::Never {
                Ty::Never
            } else {
                tail_ty
            }
        } else if returns {
            Ty::Never
        } else {
            Ty::Void
        };

        if has_fn {
            let ctx = self.fn_stack.last_mut().expect("fn context");
            let fn_id = ctx.fn_id;
            let mut local_defers = ctx.defer_scopes.pop().unwrap_or_default();
            if !local_defers.is_empty() {
                if let Some(exit) = exit_kind {
                    local_defers.reverse();
                    let defer_stmts = local_defers
                        .iter()
                        .filter_map(|c| match c {
                            ScopeCleanup::Defer(id) => Some(*id),
                            ScopeCleanup::Dtor { .. } => None,
                        })
                        .collect();
                    self.analysis.defer_plans.push(DeferPlan {
                        fn_id,
                        exit,
                        defer_stmts,
                        cleanups: local_defers,
                    });
                }
            }
        }

        self.pop_scope();
        (ty, returns)
    }

    // -----------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------

    /// Check a statement. Returns `true` if the statement unconditionally returns
    /// from the enclosing function.
    fn check_stmt(&mut self, stmt: &Stmt) -> bool {
        match &stmt.kind {
            StmtKind::Block(block) => {
                let (_, returns) =
                    self.check_block(block, None, Some(DeferExitKind::BlockExit(stmt.id)));
                returns
            }
            StmtKind::Loop { body } => {
                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth += 1;
                    ctx.control_flow_depth += 1;
                    ctx.loop_has_exit.push(false);
                }
                let _ = self.check_block(body, None, None);
                let mut exited = true;
                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth -= 1;
                    ctx.control_flow_depth -= 1;
                    exited = ctx.loop_has_exit.pop().unwrap_or(true);
                }
                !exited
            }
            StmtKind::While { cond, body } => {
                let (cond_ty, _) = self.check_expr(cond, Some(&Ty::Bool));
                self.expect_type(&Ty::Bool, &cond_ty, cond.span, "while condition");

                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth += 1;
                    ctx.control_flow_depth += 1;
                    ctx.loop_has_exit.push(false);
                }
                let _ = self.check_block(body, None, None);
                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth -= 1;
                    ctx.control_flow_depth -= 1;
                    ctx.loop_has_exit.pop();
                }
                false
            }
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                self.push_scope();
                if let Some(init_stmt) = init {
                    self.check_stmt(init_stmt);
                }
                if let Some(cond_expr) = cond {
                    let (cond_ty, _) = self.check_expr(cond_expr, Some(&Ty::Bool));
                    self.expect_type(&Ty::Bool, &cond_ty, cond_expr.span, "for condition");
                }
                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth += 1;
                    ctx.control_flow_depth += 1;
                    ctx.loop_has_exit.push(false);
                }
                let _ = self.check_block(body, None, None);
                if let Some(step_stmt) = step {
                    self.check_stmt(step_stmt);
                }
                let mut exited = true;
                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth -= 1;
                    ctx.control_flow_depth -= 1;
                    exited = ctx.loop_has_exit.pop().unwrap_or(true);
                }
                self.pop_scope();
                cond.is_none() && !exited
            }
            StmtKind::ForRange {
                name,
                ty,
                is_val,
                iterable,
                body,
            } => {
                let (iter_ty, _) = self.check_expr(iterable, None);
                let (binding_ty, mode) = match &iter_ty {
                    Ty::Str => {
                        if let Some(ast_ty) = ty {
                            let decl_ty = self.resolve_type(ast_ty, TypeContext::Value);
                            if decl_ty != Ty::U8 && decl_ty != Ty::Error {
                                self.error(
                                    codes::TYPE_MISMATCH,
                                    format!(
                                        "cannot iterate `str` with variable of type `{}` (expected `u8`)",
                                        self.analysis.format_ty(&decl_ty)
                                    ),
                                    ast_ty.span,
                                );
                            }
                            (decl_ty, Some(ForRangeMode::StrByte))
                        } else {
                            (Ty::U8, Some(ForRangeMode::StrByte))
                        }
                    }
                    Ty::Slice(elem_ty) => {
                        if let Some(ast_ty) = ty {
                            let decl_ty = self.resolve_type(ast_ty, TypeContext::Value);
                            if decl_ty == **elem_ty {
                                (decl_ty, Some(ForRangeMode::SliceValue((**elem_ty).clone())))
                            } else if decl_ty == Ty::Ptr(elem_ty.clone()) {
                                (decl_ty, Some(ForRangeMode::SlicePtr((**elem_ty).clone())))
                            } else if decl_ty == Ty::Error {
                                (Ty::Error, None)
                            } else {
                                self.error(
                                    codes::TYPE_MISMATCH,
                                    format!(
                                        "cannot iterate `{}` with variable of type `{}` (expected `{}` or `*{}`)",
                                        self.analysis.format_ty(&iter_ty),
                                        self.analysis.format_ty(&decl_ty),
                                        self.analysis.format_ty(elem_ty),
                                        self.analysis.format_ty(elem_ty)
                                    ),
                                    ast_ty.span,
                                );
                                (Ty::Error, None)
                            }
                        } else {
                            (
                                (**elem_ty).clone(),
                                Some(ForRangeMode::SliceValue((**elem_ty).clone())),
                            )
                        }
                    }
                    other if other.is_error_or_never() => (Ty::Error, None),
                    other => {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "cannot iterate value of type `{}` (expected slice `[]T` or `str`)",
                                self.analysis.format_ty(other)
                            ),
                            iterable.span,
                        );
                        (Ty::Error, None)
                    }
                };

                self.push_scope();
                let sym = self.alloc_symbol(
                    name.name.clone(),
                    binding_ty,
                    *is_val,
                    SymbolKind::Local {
                        is_val: *is_val,
                        implicit: ty.is_none(),
                    },
                    name.span,
                );
                self.insert_current_scope(name.name.clone(), sym);
                set_node(&mut self.analysis.resolutions, stmt.id, sym);
                if let Some(m) = mode {
                    set_node(&mut self.analysis.for_range_modes, stmt.id, m);
                }

                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth += 1;
                    ctx.control_flow_depth += 1;
                    ctx.loop_has_exit.push(false);
                }
                let _ = self.check_block(body, None, None);
                if let Some(ctx) = self.fn_stack.last_mut() {
                    ctx.loop_depth -= 1;
                    ctx.control_flow_depth -= 1;
                    ctx.loop_has_exit.pop();
                }
                self.pop_scope();
                false
            }
            StmtKind::Label(ident) => {
                let defer_snap = self.current_defer_snapshot();
                if let Some(ctx) = self.fn_stack.last_mut() {
                    if ctx.labels.iter().any(|l| l.name == ident.name) {
                        let msg = format!("duplicate label `{}` in this function", ident.name);
                        self.error(codes::DUPLICATE_DECL, msg, ident.span);
                    } else {
                        let id = ctx.labels.len() as u32;
                        let scope_path = ctx.scope_id_stack.clone();
                        ctx.labels.push(LabelInfo {
                            id,
                            name: ident.name.clone(),
                            scope_path,
                            defer_snapshot: defer_snap,
                        });
                        set_node(&mut self.analysis.label_ids, stmt.id, id);
                    }
                }
                false
            }
            StmtKind::Goto(ident) => {
                let defer_snap = self.current_defer_snapshot();
                if let Some(ctx) = self.fn_stack.last_mut() {
                    // Conservatively mark active loops as potentially exited by `goto`.
                    ctx.loop_has_exit.fill(true);
                    let scope_path = ctx.scope_id_stack.clone();
                    ctx.gotos.push(GotoInfo {
                        stmt_id: stmt.id,
                        name: ident.name.clone(),
                        span: stmt.span,
                        scope_path,
                        defer_snapshot: defer_snap,
                    });
                }
                false
            }
            StmtKind::Let {
                name,
                ty,
                init,
                is_val,
            } => {
                let decl_ty = if let Some(ast_ty) = ty {
                    let expected = self.resolve_type(ast_ty, TypeContext::Value);
                    let (init_ty, _) = self.check_expr(init, Some(&expected));
                    self.expect_assignable(&expected, &init_ty, init.span);
                    expected
                } else {
                    let (init_ty, _) = self.check_expr(init, None);
                    self.validate_inferred_value_ty(init_ty, init.span)
                };

                if self.current_scope_contains(name.as_str()) {
                    self.error(
                        codes::DUPLICATE_DECL,
                        format!("duplicate variable '{}' in this scope", name),
                        name.span,
                    );
                }

                let sym = self.alloc_symbol(
                    name.name.clone(),
                    decl_ty.clone(),
                    *is_val,
                    SymbolKind::Local {
                        is_val: *is_val,
                        implicit: false,
                    },
                    name.span,
                );
                self.insert_current_scope(name.name.clone(), sym);
                self.register_class_dtor_cleanup(sym, &decl_ty);
                set_node(&mut self.analysis.resolutions, stmt.id, sym);
                false
            }
            StmtKind::Assign { target, op, value } => {
                self.check_assign_stmt(stmt.id, target, *op, value);
                false
            }
            StmtKind::MultiAssign { names, value } => {
                self.check_multi_assign_stmt(stmt.id, names, value);
                false
            }
            StmtKind::Defer(expr) => {
                self.check_defer_stmt(stmt.id, stmt.span, expr);
                false
            }
            StmtKind::Delete(expr) => {
                let (ety, _) = self.check_expr(expr, None);
                if !ety.is_error_or_never() && !matches!(ety, Ty::Ptr(_) | Ty::Null) {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "`delete` requires a pointer, found `{}`",
                            self.analysis.format_ty(&ety)
                        ),
                        expr.span,
                    );
                }
                false
            }
            StmtKind::Return(opt_expr) => {
                self.check_return_stmt(stmt.id, stmt.span, opt_expr.as_ref());
                true
            }
            StmtKind::Break => {
                let in_loop = if let Some(ctx) = self.fn_stack.last_mut() {
                    if let Some(flag) = ctx.loop_has_exit.last_mut() {
                        *flag = true;
                    }
                    ctx.loop_depth > 0
                } else {
                    false
                };
                if !in_loop {
                    self.error(
                        codes::INVALID_CONTROL_FLOW,
                        "`break` is only allowed inside a loop",
                        stmt.span,
                    );
                }
                false
            }
            StmtKind::Continue => {
                let in_loop = self.fn_stack.last().is_some_and(|ctx| ctx.loop_depth > 0);
                if !in_loop {
                    self.error(
                        codes::INVALID_CONTROL_FLOW,
                        "`continue` is only allowed inside a loop",
                        stmt.span,
                    );
                }
                false
            }
            StmtKind::Expr(expr) => {
                let (_, returns) = self.check_expr(expr, None);
                returns
            }
        }
    }

    fn check_assign_stmt(&mut self, stmt_id: NodeId, target: &Expr, op: AssignOp, value: &Expr) {
        if op == AssignOp::Assign {
            if let ExprKind::Ident(ident) = &target.kind {
                let local = self.lookup_scope(ident.as_str());
                let top = self.lookup_top_level(ident.as_str()).map(|e| e.entity);
                if local.is_none() && top.is_none() {
                    // Implicit new mutable local declaration.
                    let (val_ty, _) = self.check_expr(value, None);
                    let decl_ty = self.validate_inferred_value_ty(val_ty, value.span);
                    let sym = self.alloc_symbol(
                        ident.name.clone(),
                        decl_ty.clone(),
                        false,
                        SymbolKind::Local {
                            is_val: false,
                            implicit: true,
                        },
                        ident.span,
                    );
                    self.insert_current_scope(ident.name.clone(), sym);
                    self.register_class_dtor_cleanup(sym, &decl_ty);
                    set_node(&mut self.analysis.resolutions, target.id, sym);
                    set_node(&mut self.analysis.expr_types, target.id, decl_ty);
                    set_node(
                        &mut self.analysis.assign_resolutions,
                        stmt_id,
                        AssignResolution::ImplicitDecl(sym),
                    );
                    return;
                }
            }
        }

        set_node(
            &mut self.analysis.assign_resolutions,
            stmt_id,
            AssignResolution::Assign,
        );

        let (target_ty, _) = self.check_expr(target, None);
        self.check_mutable_lvalue(target);

        let expected = if target_ty == Ty::Error {
            None
        } else {
            Some(&target_ty)
        };
        let (val_ty, _) = self.check_expr(value, expected);

        if op == AssignOp::Assign {
            self.expect_assignable(&target_ty, &val_ty, value.span);
        } else if !target_ty.is_error_or_never() && !val_ty.is_error_or_never() {
            let int_only = matches!(
                op,
                AssignOp::Mod
                    | AssignOp::BitAnd
                    | AssignOp::BitOr
                    | AssignOp::BitXor
                    | AssignOp::Shl
                    | AssignOp::Shr
            );
            let is_shift = matches!(op, AssignOp::Shl | AssignOp::Shr);
            let valid_target = if int_only {
                target_ty.is_integer()
            } else {
                target_ty.is_numeric()
            };
            if !valid_target {
                self.error(
                    codes::TYPE_MISMATCH,
                    format!(
                        "compound assignment `{}` requires {} target, found `{}`",
                        op.as_str(),
                        if int_only { "an integer" } else { "a numeric" },
                        self.analysis.format_ty(&target_ty)
                    ),
                    target.span,
                );
            } else if is_shift {
                if !val_ty.is_integer() {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "shift assignment `{}` requires an integer shift amount, found `{}`",
                            op.as_str(),
                            self.analysis.format_ty(&val_ty)
                        ),
                        value.span,
                    );
                }
            } else if target_ty != val_ty {
                self.error(
                    codes::TYPE_MISMATCH,
                    format!(
                        "mismatched types in `{}`: expected `{}`, found `{}`",
                        op.as_str(),
                        self.analysis.format_ty(&target_ty),
                        self.analysis.format_ty(&val_ty)
                    ),
                    value.span,
                );
            }
        }
    }

    fn check_multi_assign_stmt(&mut self, stmt_id: NodeId, names: &[Ident], value: &Expr) {
        let (val_ty, _) = self.check_expr(value, None);
        let elem_tys = match val_ty {
            Ty::Tuple(elems) => elems,
            Ty::Error => return,
            other => {
                self.error(
                    codes::INVALID_MULTI_ASSIGN,
                    format!(
                        "multi-assignment requires a tuple value, found `{}`",
                        self.analysis.format_ty(&other)
                    ),
                    value.span,
                );
                return;
            }
        };

        if elem_tys.len() != names.len() {
            self.error(
                codes::INVALID_MULTI_ASSIGN,
                format!(
                    "multi-assignment target count ({}) does not match tuple arity ({})",
                    names.len(),
                    elem_tys.len()
                ),
                value.span,
            );
            return;
        }

        let mut seen_targets: Vec<&str> = Vec::with_capacity(names.len());
        let mut targets = Vec::with_capacity(names.len());
        let scope_base = self.fn_stack.last().map(|ctx| ctx.scope_base).unwrap_or(0);

        for (ident, elem_ty) in names.iter().zip(elem_tys) {
            if seen_targets.contains(&ident.as_str()) {
                self.error(
                    codes::INVALID_MULTI_ASSIGN,
                    format!("duplicate target '{}' in multi-assignment", ident),
                    ident.span,
                );
                continue;
            }
            seen_targets.push(ident.as_str());

            if let Some((scope_idx, sym)) = self.lookup_scope(ident.as_str()) {
                if scope_idx < scope_base {
                    self.record_capture(scope_idx, sym);
                }
                let sym_info = self.analysis.symbols[sym.0 as usize].clone();
                if sym_info.is_val {
                    self.error(
                        codes::IMMUTABLE_ASSIGN,
                        format!("cannot assign to immutable `val` variable '{}'", ident),
                        ident.span,
                    );
                } else {
                    self.expect_assignable(&sym_info.ty, &elem_ty, ident.span);
                }
                targets.push(MultiAssignTarget {
                    symbol: sym,
                    is_decl: false,
                });
            } else if let Some(entry) = self.lookup_top_level(ident.as_str()).cloned() {
                match entry.entity {
                    TopLevelEntity::Global(gid) => {
                        let global = self.analysis.globals[gid.0 as usize].clone();
                        if global.is_val {
                            self.error(
                                codes::IMMUTABLE_ASSIGN,
                                format!("cannot assign to immutable global `val` '{}'", ident),
                                ident.span,
                            );
                        } else {
                            self.expect_assignable(&global.ty, &elem_ty, ident.span);
                        }
                        targets.push(MultiAssignTarget {
                            symbol: global.symbol,
                            is_decl: false,
                        });
                    }
                    TopLevelEntity::Fn(_)
                    | TopLevelEntity::Struct(_)
                    | TopLevelEntity::Enum(_)
                    | TopLevelEntity::Class(_)
                    | TopLevelEntity::Interface(_) => {
                        self.error(
                            codes::INVALID_LVALUE,
                            format!("cannot assign to '{}'", ident),
                            ident.span,
                        );
                    }
                }
            } else {
                let decl_ty = self.validate_inferred_value_ty(elem_ty, ident.span);
                let sym = self.alloc_symbol(
                    ident.name.clone(),
                    decl_ty,
                    false,
                    SymbolKind::Local {
                        is_val: false,
                        implicit: true,
                    },
                    ident.span,
                );
                self.insert_current_scope(ident.name.clone(), sym);
                targets.push(MultiAssignTarget {
                    symbol: sym,
                    is_decl: true,
                });
            }
        }

        set_node(&mut self.analysis.multi_assign_targets, stmt_id, targets);
    }

    fn check_defer_stmt(&mut self, stmt_id: NodeId, stmt_span: Span, expr: &Expr) {
        let cf_depth = self
            .fn_stack
            .last()
            .map(|ctx| ctx.control_flow_depth)
            .unwrap_or(0);
        let mut valid = true;

        if cf_depth > 0 {
            self.error(
                codes::INVALID_DEFER,
                "`defer` is not allowed inside `if`, `while`, or `match` blocks",
                stmt_span,
            );
            valid = false;
        }

        if !matches!(expr.kind, ExprKind::Call { .. }) {
            self.error(
                codes::INVALID_DEFER,
                "`defer` requires a function call expression",
                expr.span,
            );
            valid = false;
        }

        let _ = self.check_expr(expr, None);
        if self.analysis.printf_interp(expr.id).is_some()
            || self.analysis.variadic_call(expr.id).is_some()
        {
            self.error(
                codes::INVALID_DEFER,
                "`defer` does not support `printf` interpolation or variadic calls directly; wrap the call in a helper function",
                expr.span,
            );
            valid = false;
        }

        if valid {
            if let Some(ctx) = self.fn_stack.last_mut() {
                if let Some(scope_defers) = ctx.defer_scopes.last_mut() {
                    scope_defers.push(ScopeCleanup::Defer(stmt_id));
                }
            }
        }
    }

    fn check_return_stmt(&mut self, stmt_id: NodeId, stmt_span: Span, expr: Option<&Expr>) {
        let (ret_ty, inferring_ret) = match self.fn_stack.last() {
            Some(ctx) => (ctx.ret_ty.clone(), ctx.inferring_ret),
            None => {
                self.error(
                    codes::INVALID_CONTROL_FLOW,
                    "`return` is only allowed inside a function",
                    stmt_span,
                );
                return;
            }
        };

        if inferring_ret {
            let mut acc = self
                .fn_stack
                .last()
                .and_then(|ctx| ctx.inferred_ret.clone());
            match expr {
                None => {
                    self.unify_inferred_return(&mut acc, &Ty::Void, stmt_span);
                }
                Some(val) => {
                    let expected = acc
                        .as_ref()
                        .filter(|t| !matches!(t, Ty::Void | Ty::Null | Ty::Error));
                    let (val_ty, _) = self.check_expr(val, expected);
                    self.unify_inferred_return(&mut acc, &val_ty, val.span);
                }
            }
            if let Some(ctx) = self.fn_stack.last_mut() {
                ctx.inferred_ret = acc;
            }
        } else {
            match (&ret_ty, expr) {
                (Ty::Void, None) => {}
                (Ty::Void, Some(val)) => {
                    let (val_ty, _) = self.check_expr(val, Some(&Ty::Void));
                    if !matches!(val_ty, Ty::Void | Ty::Never | Ty::Error) {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "cannot return a value of type `{}` from a `void` function",
                                self.analysis.format_ty(&val_ty)
                            ),
                            val.span,
                        );
                    }
                }
                (expected, None) => {
                    if *expected != Ty::Error {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "missing return value; expected `{}`",
                                self.analysis.format_ty(expected)
                            ),
                            stmt_span,
                        );
                    }
                }
                (expected, Some(val)) => {
                    let exp = if *expected == Ty::Error {
                        None
                    } else {
                        Some(expected)
                    };
                    let (val_ty, _) = self.check_expr(val, exp);
                    self.expect_return_ty(expected, &val_ty, val.span);
                }
            }
        }

        if let Some(ctx) = self.fn_stack.last() {
            let mut active = Vec::new();
            for scope_defers in ctx.defer_scopes.iter().rev() {
                for &defer_id in scope_defers.iter().rev() {
                    active.push(defer_id);
                }
            }
            if !active.is_empty() {
                let defer_stmts = active
                    .iter()
                    .filter_map(|c| match c {
                        ScopeCleanup::Defer(id) => Some(*id),
                        ScopeCleanup::Dtor { .. } => None,
                    })
                    .collect();
                self.analysis.defer_plans.push(DeferPlan {
                    fn_id: ctx.fn_id,
                    exit: DeferExitKind::Return(stmt_id),
                    defer_stmts,
                    cleanups: active,
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Expressions (bidirectional type checking)
    // -----------------------------------------------------------------------

    fn check_expr(&mut self, expr: &Expr, expected: Option<&Ty>) -> (Ty, bool) {
        let (ty, returns) = match &expr.kind {
            ExprKind::Literal(lit) => (self.check_literal(lit, expected, expr.span), false),
            ExprKind::Ident(ident) => (self.check_ident(expr.id, ident, expected), false),
            ExprKind::Unary { op, expr: inner } => {
                (self.check_unary(*op, inner, expected, expr.span), false)
            }
            ExprKind::Binary { op, lhs, rhs } => {
                (self.check_binary(*op, lhs, rhs, expected, expr.span), false)
            }
            ExprKind::Call {
                callee,
                type_args,
                args,
            } => (
                self.check_call(expr.id, callee, type_args, args, expr.span),
                false,
            ),
            ExprKind::Index { base, index } => (self.check_index(base, index, expr.span), false),
            ExprKind::Field { base, name } => (self.check_field(expr.id, base, name), false),
            ExprKind::StructLit { ty, fields } => {
                (self.check_struct_lit(ty, fields, expr.span), false)
            }
            ExprKind::EnumVariant {
                enum_name,
                variant,
                args,
            } => (
                self.check_enum_variant(expr.id, enum_name, variant, args, expr.span),
                false,
            ),
            ExprKind::SliceLit(items) => (self.check_slice_lit(items, expected, expr.span), false),
            ExprKind::Tuple(items) => (self.check_tuple(items, expected), false),
            ExprKind::Cast { expr: inner, ty } => {
                (self.check_cast(expr.id, inner, ty, expr.span), false)
            }
            ExprKind::Is { expr: inner, ty } => {
                (self.check_is_expr(expr.id, inner, ty, expr.span), false)
            }
            ExprKind::This => (self.check_this_expr(expr.id, expr.span), false),
            ExprKind::Super => {
                self.error(
                    codes::INVALID_TYPE,
                    "`super` can only be used in `super.method(...)` or constructor `: super(...)`",
                    expr.span,
                );
                (Ty::Error, false)
            }
            ExprKind::New {
                class_name,
                type_args,
                args,
            } => (
                self.check_new_expr(expr.id, class_name, type_args, args, expr.span),
                false,
            ),
            ExprKind::Sizeof(ast_ty) => {
                let _ = self.resolve_type(ast_ty, TypeContext::Value);
                (Ty::Int, false)
            }
            ExprKind::Lambda(lambda) => (self.check_lambda(expr.id, lambda, expr.span), false),
            ExprKind::Block(block) => {
                self.check_block(block, expected, Some(DeferExitKind::BlockExit(expr.id)))
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => self.check_if(cond, then_block, else_branch.as_ref(), expected, expr.span),
            ExprKind::Match { scrutinee, arms } => {
                self.check_match(expr.id, scrutinee, arms, expected, expr.span)
            }
        };

        set_node(&mut self.analysis.expr_types, expr.id, ty.clone());
        (ty, returns)
    }

    fn check_literal(&mut self, lit: &Literal, expected: Option<&Ty>, span: Span) -> Ty {
        match lit {
            Literal::Int(value) => {
                if matches!(expected, Some(Ty::U8)) {
                    if (0..=255).contains(value) {
                        Ty::U8
                    } else {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!("integer literal {value} is out of range for `u8` (0..=255)"),
                            span,
                        );
                        Ty::Error
                    }
                } else {
                    Ty::Int
                }
            }
            Literal::Float(_) => Ty::Float,
            Literal::Bool(_) => Ty::Bool,
            Literal::Str(_) => Ty::Str,
            Literal::Null => {
                if let Some(exp) = expected {
                    if exp.is_nullable() {
                        return exp.clone();
                    }
                }
                Ty::Null
            }
        }
    }

    fn check_ident(&mut self, expr_id: NodeId, ident: &Ident, expected: Option<&Ty>) -> Ty {
        let scope_base = self.fn_stack.last().map(|ctx| ctx.scope_base).unwrap_or(0);

        if let Some((scope_idx, sym)) = self.lookup_scope(ident.as_str()) {
            if scope_idx < scope_base {
                self.record_capture(scope_idx, sym);
            }
            set_node(&mut self.analysis.resolutions, expr_id, sym);
            return self.analysis.symbols[sym.0 as usize].ty.clone();
        }

        if let Some(entry) = self.lookup_top_level(ident.as_str()).cloned() {
            match entry.entity {
                TopLevelEntity::Global(gid) => {
                    if self.global_states[gid.0 as usize] == 0 {
                        self.check_global(gid);
                    }
                    let global = &self.analysis.globals[gid.0 as usize];
                    let sym = global.symbol;
                    let ty = global.ty.clone();
                    set_node(&mut self.analysis.resolutions, expr_id, sym);
                    return ty;
                }
                TopLevelEntity::Fn(_) => {
                    let candidates = self.lookup_fn_overloads(ident.as_str()).to_vec();
                    let chosen = if candidates.len() == 1 {
                        let fid = candidates[0];
                        let info = &self.analysis.functions[fid.0 as usize];
                        if info.is_generic_template() || info.has_variadic {
                            self.error(
                                codes::INVALID_CALL,
                                format!(
                                    "generic or variadic function '{}' cannot be used as a function value",
                                    ident
                                ),
                                ident.span,
                            );
                            return Ty::Error;
                        }
                        fid
                    } else if let Some(Ty::Fn(exp_params, _)) = expected {
                        let matches: Vec<FnId> = candidates
                            .iter()
                            .copied()
                            .filter(|&fid| {
                                let f = &self.analysis.functions[fid.0 as usize];
                                !f.is_generic_template()
                                    && !f.has_variadic
                                    && &f.param_types == exp_params
                            })
                            .collect();
                        if matches.len() == 1 {
                            matches[0]
                        } else {
                            self.error(
                                codes::INVALID_CALL,
                                format!("ambiguous reference to overloaded function '{}'", ident),
                                ident.span,
                            );
                            return Ty::Error;
                        }
                    } else {
                        self.error(
                            codes::INVALID_CALL,
                            format!(
                                "overloaded function '{}' requires a function type annotation when used as a value",
                                ident
                            ),
                            ident.span,
                        );
                        return Ty::Error;
                    };
                    self.ensure_fn_checked(chosen);
                    let info = &self.analysis.functions[chosen.0 as usize];
                    if let Some(sym) = info.symbol {
                        set_node(&mut self.analysis.resolutions, expr_id, sym);
                    }
                    return Ty::Fn(info.param_types.clone(), Box::new(info.ret.clone()));
                }
                TopLevelEntity::Struct(_)
                | TopLevelEntity::Enum(_)
                | TopLevelEntity::Class(_)
                | TopLevelEntity::Interface(_) => {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!("'{}' is a type, not a value", ident),
                        ident.span,
                    );
                    return Ty::Error;
                }
            }
        }

        self.error(
            codes::UNDECLARED_IDENT,
            format!("undeclared identifier '{}'", ident),
            ident.span,
        );
        Ty::Error
    }

    fn check_unary(&mut self, op: UnaryOp, inner: &Expr, expected: Option<&Ty>, span: Span) -> Ty {
        match op {
            UnaryOp::Neg => {
                let inner_exp = match expected {
                    Some(Ty::Int | Ty::Float) => expected,
                    _ => None,
                };
                let (ty, _) = self.check_expr(inner, inner_exp);
                if ty.is_error_or_never() {
                    return Ty::Error;
                }
                if matches!(ty, Ty::Int | Ty::Float) {
                    ty
                } else {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "unary `-` requires `int` or `float`, found `{}`",
                            self.analysis.format_ty(&ty)
                        ),
                        span,
                    );
                    Ty::Error
                }
            }
            UnaryOp::Not => {
                let (ty, _) = self.check_expr(inner, Some(&Ty::Bool));
                if ty.is_error_or_never() {
                    return Ty::Error;
                }
                if ty == Ty::Bool {
                    Ty::Bool
                } else {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "unary `!` requires `bool`, found `{}`",
                            self.analysis.format_ty(&ty)
                        ),
                        span,
                    );
                    Ty::Error
                }
            }
            UnaryOp::BitNot => {
                let exp = match expected {
                    Some(t) if t.is_integer() => expected,
                    _ => None,
                };
                let (ty, _) = self.check_expr(inner, exp);
                if ty.is_error_or_never() {
                    return Ty::Error;
                }
                if ty.is_integer() {
                    ty
                } else {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "unary `~` requires `int` or `u8`, found `{}`",
                            self.analysis.format_ty(&ty)
                        ),
                        span,
                    );
                    Ty::Error
                }
            }
            UnaryOp::PreInc | UnaryOp::PreDec | UnaryOp::PostInc | UnaryOp::PostDec => {
                let (ty, _) = self.check_expr(inner, None);
                self.check_mutable_lvalue(inner);
                if ty.is_error_or_never() {
                    return Ty::Error;
                }
                if ty.is_integer() {
                    ty
                } else {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "`{}` requires an integer (`int` or `u8`), found `{}`",
                            op.as_str(),
                            self.analysis.format_ty(&ty)
                        ),
                        span,
                    );
                    Ty::Error
                }
            }
            UnaryOp::Deref => {
                let (ty, _) = self.check_expr(inner, None);
                if ty.is_error_or_never() {
                    return Ty::Error;
                }
                match ty {
                    Ty::Ptr(pointee) => *pointee,
                    other => {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "cannot dereference non-pointer type `{}`",
                                self.analysis.format_ty(&other)
                            ),
                            span,
                        );
                        Ty::Error
                    }
                }
            }
            UnaryOp::AddrOf => {
                let (ty, _) = self.check_expr(inner, None);
                self.check_addressable_lvalue(inner);
                if ty.is_error_or_never() {
                    Ty::Error
                } else {
                    Ty::Ptr(Box::new(ty))
                }
            }
        }
    }

    fn check_binary(
        &mut self,
        op: BinaryOp,
        lhs: &Expr,
        rhs: &Expr,
        expected: Option<&Ty>,
        span: Span,
    ) -> Ty {
        match op {
            BinaryOp::And | BinaryOp::Or => {
                let (lty, _) = self.check_expr(lhs, Some(&Ty::Bool));
                let (rty, _) = self.check_expr(rhs, Some(&Ty::Bool));
                self.expect_type(&Ty::Bool, &lty, lhs.span, "logical operand");
                self.expect_type(&Ty::Bool, &rty, rhs.span, "logical operand");
                Ty::Bool
            }
            BinaryOp::Add
            | BinaryOp::Sub
            | BinaryOp::Mul
            | BinaryOp::Div
            | BinaryOp::Mod
            | BinaryOp::BitAnd
            | BinaryOp::BitOr
            | BinaryOp::BitXor => {
                let lhs_exp = match expected {
                    Some(t) if t.is_numeric() => expected,
                    _ => None,
                };
                let (mut lty, _) = self.check_expr(lhs, lhs_exp);
                let rhs_exp = if lty.is_numeric() { Some(&lty) } else { None };
                let (rty, _) = self.check_expr(rhs, rhs_exp);

                // Symmetric integer literal coercion for `1 + byte_val`.
                if lty == Ty::Int && rty == Ty::U8 {
                    if let ExprKind::Literal(Literal::Int(v)) = lhs.kind {
                        if (0..=255).contains(&v) {
                            lty = Ty::U8;
                            set_node(&mut self.analysis.expr_types, lhs.id, Ty::U8);
                        }
                    }
                }

                if lty.is_error_or_never() || rty.is_error_or_never() {
                    return Ty::Error;
                }

                let valid_operand = if op == BinaryOp::Add && lty == Ty::Str && rty == Ty::Str {
                    true
                } else if matches!(
                    op,
                    BinaryOp::Mod | BinaryOp::BitAnd | BinaryOp::BitOr | BinaryOp::BitXor
                ) {
                    lty.is_integer()
                } else {
                    lty.is_numeric()
                };

                if !valid_operand || lty != rty {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "operator `{}` cannot be applied to `{}` and `{}`",
                            op.as_str(),
                            self.analysis.format_ty(&lty),
                            self.analysis.format_ty(&rty)
                        ),
                        span,
                    );
                    Ty::Error
                } else {
                    lty
                }
            }
            BinaryOp::Shl | BinaryOp::Shr => {
                let lhs_exp = match expected {
                    Some(t) if t.is_integer() => expected,
                    _ => None,
                };
                let (lty, _) = self.check_expr(lhs, lhs_exp);
                let (rty, _) = self.check_expr(rhs, Some(&Ty::Int));
                if lty.is_error_or_never() || rty.is_error_or_never() {
                    return Ty::Error;
                }
                if !lty.is_integer() || !rty.is_integer() {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "operator `{}` cannot be applied to `{}` and `{}`",
                            op.as_str(),
                            self.analysis.format_ty(&lty),
                            self.analysis.format_ty(&rty)
                        ),
                        span,
                    );
                    Ty::Error
                } else {
                    lty
                }
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                let (mut lty, _) = self.check_expr(lhs, None);
                let rhs_exp = if lty.is_numeric() { Some(&lty) } else { None };
                let (rty, _) = self.check_expr(rhs, rhs_exp);

                if lty == Ty::Int && rty == Ty::U8 {
                    if let ExprKind::Literal(Literal::Int(v)) = lhs.kind {
                        if (0..=255).contains(&v) {
                            lty = Ty::U8;
                            set_node(&mut self.analysis.expr_types, lhs.id, Ty::U8);
                        }
                    }
                }

                if !lty.is_error_or_never()
                    && !rty.is_error_or_never()
                    && (!lty.is_numeric() || lty != rty)
                {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "comparison `{}` cannot compare `{}` and `{}`",
                            op.as_str(),
                            self.analysis.format_ty(&lty),
                            self.analysis.format_ty(&rty)
                        ),
                        span,
                    );
                }
                Ty::Bool
            }
            BinaryOp::Eq | BinaryOp::Ne => {
                let (mut lty, _) = self.check_expr(lhs, None);
                let rhs_exp = if lty != Ty::Null && !lty.is_error_or_never() {
                    Some(&lty)
                } else {
                    None
                };
                let (rty, _) = self.check_expr(rhs, rhs_exp);

                if lty == Ty::Null && rty.is_nullable() {
                    lty = rty.clone();
                    set_node(&mut self.analysis.expr_types, lhs.id, lty.clone());
                } else if lty == Ty::Int && rty == Ty::U8 {
                    if let ExprKind::Literal(Literal::Int(v)) = lhs.kind {
                        if (0..=255).contains(&v) {
                            lty = Ty::U8;
                            set_node(&mut self.analysis.expr_types, lhs.id, Ty::U8);
                        }
                    }
                }

                if lty.is_error_or_never() || rty.is_error_or_never() {
                    return Ty::Bool;
                }

                if lty == Ty::Null && rty == Ty::Null {
                    self.error(
                        codes::CANNOT_INFER_TYPE,
                        "cannot compare `null` with `null` without a concrete pointer or slice type",
                        span,
                    );
                    return Ty::Bool;
                }

                let comparable = matches!(
                    &lty,
                    Ty::Int
                        | Ty::U8
                        | Ty::Float
                        | Ty::Bool
                        | Ty::Str
                        | Ty::Ptr(_)
                        | Ty::Slice(_)
                        | Ty::Fn(_, _)
                );
                if !comparable || lty != rty {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "equality `{}` cannot compare `{}` and `{}`",
                            op.as_str(),
                            self.analysis.format_ty(&lty),
                            self.analysis.format_ty(&rty)
                        ),
                        span,
                    );
                }
                Ty::Bool
            }
        }
    }

    fn check_call(
        &mut self,
        expr_id: NodeId,
        callee: &Expr,
        type_args: &[Type],
        args: &[Expr],
        span: Span,
    ) -> Ty {
        // Method call: `receiver.method(args...)` or `super.method(args...)`.
        if let ExprKind::Field { base, name } = &callee.kind {
            if matches!(base.kind, ExprKind::Super) {
                let _ = self.check_this_expr(base.id, base.span);
                return self.check_super_method_call(expr_id, name, args, span);
            }
            let (base_ty, _) = self.check_expr(base, None);
            if !base_ty.is_error_or_never() {
                let (is_ptr, inner_ty) = match &base_ty {
                    Ty::Ptr(inner) => (true, (**inner).clone()),
                    other => (false, other.clone()),
                };
                if let Ty::Class(cid) = inner_ty {
                    if let Some(m) = self.analysis.classes[cid.0 as usize]
                        .methods
                        .iter()
                        .find(|m| !m.is_static && m.name == name.name)
                        .cloned()
                    {
                        self.check_member_visibility(
                            m.vis,
                            m.declaring_class,
                            &format!(
                                "method '{}::{}'",
                                self.analysis.classes[cid.0 as usize].name, m.name
                            ),
                            name.span,
                        );
                        if args.len() != m.param_types.len() {
                            self.error(
                                codes::INVALID_CALL,
                                format!(
                                    "method '{}' expects {} argument(s), found {}",
                                    m.name,
                                    m.param_types.len(),
                                    args.len()
                                ),
                                span,
                            );
                        }
                        for (arg, exp) in args.iter().zip(m.param_types.iter()) {
                            let (aty, _) = self.check_expr(arg, Some(exp));
                            self.expect_assignable(exp, &aty, arg.span);
                        }
                        // Devirtualize calls on stack values; use vtable on pointers when virtual.
                        let is_virtual = is_ptr && m.vtable_slot.is_some();
                        let vtable_slot = m.vtable_slot.unwrap_or(0);
                        set_node(
                            &mut self.analysis.call_targets,
                            expr_id,
                            CallTarget::Method {
                                fn_id: m.fn_id,
                                receiver_needs_addr: !is_ptr,
                                is_virtual,
                                vtable_slot,
                            },
                        );
                        return m.ret;
                    }
                } else if let Ty::Interface(iid) = inner_ty {
                    if let Some((midx, im)) = self.analysis.interfaces[iid.0 as usize]
                        .methods
                        .iter()
                        .enumerate()
                        .find(|(_, m)| m.name == name.name)
                        .map(|(i, m)| (i as u32, m.clone()))
                    {
                        if args.len() != im.param_types.len() {
                            self.error(
                                codes::INVALID_CALL,
                                format!(
                                    "interface method '{}' expects {} argument(s), found {}",
                                    im.name,
                                    im.param_types.len(),
                                    args.len()
                                ),
                                span,
                            );
                        }
                        for (arg, exp) in args.iter().zip(im.param_types.iter()) {
                            let (aty, _) = self.check_expr(arg, Some(exp));
                            self.expect_assignable(exp, &aty, arg.span);
                        }
                        set_node(
                            &mut self.analysis.call_targets,
                            expr_id,
                            CallTarget::InterfaceMethod {
                                iface_id: iid,
                                method_index: midx,
                            },
                        );
                        return im.ret;
                    }
                }
            }
        }

        if let ExprKind::Ident(ident) = &callee.kind {
            if self.lookup_scope(ident.as_str()).is_none() {
                // Stack class constructor call: `ClassName(args...)`
                if let Some(TopLevelEntity::Class(cid)) =
                    self.lookup_top_level(ident.as_str()).map(|e| e.entity)
                {
                    return self.check_class_ctor_call(expr_id, cid, args, span);
                }
                // Special case: `printf("...{var}...")` named interpolation lowering.
                if ident.name == "printf" && type_args.is_empty() && args.len() == 1 {
                    if let ExprKind::Literal(Literal::Str(raw)) = &args[0].kind {
                        if raw.contains('{') || raw.contains('}') {
                            return self.check_printf_interp(expr_id, &args[0], raw, span);
                        }
                    }
                }

                let candidates = self.lookup_fn_overloads(ident.as_str()).to_vec();
                if !candidates.is_empty() {
                    return self.check_overloaded_call(
                        expr_id,
                        callee,
                        ident,
                        &candidates,
                        type_args,
                        args,
                        span,
                    );
                }
            }
        }

        if !type_args.is_empty() {
            self.error(
                codes::INVALID_CALL,
                "explicit generic type arguments can only be applied to a generic function",
                callee.span,
            );
        }

        let (callee_ty, _) = self.check_expr(callee, None);
        let (param_tys, ret_ty, is_closure) = match &callee_ty {
            Ty::Fn(params, ret) => (params.clone(), (**ret).clone(), false),
            Ty::Closure(params, ret) => (params.clone(), (**ret).clone(), true),
            Ty::Error => {
                for arg in args {
                    let _ = self.check_expr(arg, None);
                }
                return Ty::Error;
            }
            other => {
                self.error(
                    codes::INVALID_CALL,
                    format!(
                        "cannot call value of non-function type `{}`",
                        self.analysis.format_ty(other)
                    ),
                    callee.span,
                );
                for arg in args {
                    let _ = self.check_expr(arg, None);
                }
                return Ty::Error;
            }
        };

        let target = if is_closure {
            CallTarget::Closure(param_tys.clone(), ret_ty.clone())
        } else {
            match &callee.kind {
                ExprKind::Ident(_) => match self.analysis.resolution(callee.id) {
                    Some(sym) => match self.analysis.symbols[sym.0 as usize].kind {
                        SymbolKind::Function(fn_id) => CallTarget::Direct(fn_id),
                        _ => CallTarget::Indirect(callee_ty.clone()),
                    },
                    None => CallTarget::Indirect(callee_ty.clone()),
                },
                ExprKind::Lambda(_) => match self.analysis.lifted_lambda(callee.id) {
                    Some(fn_id) => CallTarget::Lambda(fn_id),
                    None => CallTarget::Indirect(callee_ty.clone()),
                },
                _ => CallTarget::Indirect(callee_ty.clone()),
            }
        };
        set_node(&mut self.analysis.call_targets, expr_id, target);

        if args.len() != param_tys.len() {
            self.error(
                codes::INVALID_CALL,
                format!(
                    "expected {} argument(s), found {}",
                    param_tys.len(),
                    args.len()
                ),
                span,
            );
        }

        for (index, arg) in args.iter().enumerate() {
            let expected = param_tys.get(index);
            let (arg_ty, _) = self.check_expr(arg, expected);
            if let Some(exp) = expected {
                self.expect_assignable(exp, &arg_ty, arg.span);
            }
        }

        ret_ty
    }

    #[allow(clippy::too_many_arguments)]
    fn check_overloaded_call(
        &mut self,
        expr_id: NodeId,
        callee: &Expr,
        ident: &Ident,
        candidates: &[FnId],
        type_args: &[Type],
        args: &[Expr],
        span: Span,
    ) -> Ty {
        // Fast path: single non-generic candidate preserves full bidirectional inference (e.g. `null`, `[]`, `u8`).
        if candidates.len() == 1 {
            let cand_id = candidates[0];
            let cand_info = self.analysis.functions[cand_id.0 as usize].clone();
            if !cand_info.is_generic_template() {
                if !type_args.is_empty() {
                    self.error(
                        codes::INVALID_CALL,
                        format!("function '{}' is not generic", ident),
                        callee.span,
                    );
                }
                if let Some(sym) = cand_info.symbol {
                    set_node(&mut self.analysis.resolutions, callee.id, sym);
                }
                self.ensure_fn_checked(cand_id);
                let cand_info = self.analysis.functions[cand_id.0 as usize].clone();
                set_node(
                    &mut self.analysis.expr_types,
                    callee.id,
                    Ty::Fn(
                        cand_info.param_types.clone(),
                        Box::new(cand_info.ret.clone()),
                    ),
                );
                set_node(
                    &mut self.analysis.call_targets,
                    expr_id,
                    CallTarget::Direct(cand_id),
                );

                if cand_info.has_variadic {
                    let fixed = cand_info.param_types.len().saturating_sub(1);
                    let elem_ty = match cand_info.param_types.last() {
                        Some(Ty::Slice(inner)) => (**inner).clone(),
                        _ => Ty::Error,
                    };
                    if args.len() < fixed {
                        self.error(
                            codes::INVALID_CALL,
                            format!(
                                "expected at least {fixed} argument(s), found {}",
                                args.len()
                            ),
                            span,
                        );
                    }
                    for (index, arg) in args.iter().enumerate() {
                        let expected = if index < fixed {
                            cand_info.param_types.get(index)
                        } else {
                            Some(&elem_ty)
                        };
                        let (arg_ty, _) = self.check_expr(arg, expected);
                        if let Some(exp) = expected {
                            self.expect_assignable(exp, &arg_ty, arg.span);
                        }
                    }
                    set_node(
                        &mut self.analysis.variadic_calls,
                        expr_id,
                        VariadicCall {
                            fixed_count: fixed,
                            elem_ty,
                        },
                    );
                } else {
                    if args.len() != cand_info.param_types.len() {
                        self.error(
                            codes::INVALID_CALL,
                            format!(
                                "expected {} argument(s), found {}",
                                cand_info.param_types.len(),
                                args.len()
                            ),
                            span,
                        );
                    }
                    for (index, arg) in args.iter().enumerate() {
                        let expected = cand_info.param_types.get(index);
                        let (arg_ty, _) = self.check_expr(arg, expected);
                        if let Some(exp) = expected {
                            self.expect_assignable(exp, &arg_ty, arg.span);
                        }
                    }
                }
                return cand_info.ret;
            }
        }

        let resolved_targs: Vec<Ty> = type_args
            .iter()
            .map(|t| self.resolve_type(t, TypeContext::Value))
            .collect();
        if resolved_targs.contains(&Ty::Error) {
            for arg in args {
                let _ = self.check_expr(arg, None);
            }
            return Ty::Error;
        }

        let mut arg_tys = Vec::with_capacity(args.len());
        let mut arg_had_error = false;
        for arg in args {
            let (ty, _) = self.check_expr(arg, None);
            if ty == Ty::Error {
                arg_had_error = true;
            }
            arg_tys.push(ty);
        }
        if arg_had_error {
            return Ty::Error;
        }

        struct CandidateMatch {
            fn_id: FnId,
            tier: u8,
            generic_rank: u8,
            subst: Vec<Ty>,
        }

        let mut matches: Vec<CandidateMatch> = Vec::new();
        for &cand_id in candidates {
            let cand = self.analysis.functions[cand_id.0 as usize].clone();
            if !resolved_targs.is_empty() && resolved_targs.len() != cand.type_params.len() {
                continue;
            }
            let fixed = if cand.has_variadic {
                cand.param_types.len().saturating_sub(1)
            } else {
                cand.param_types.len()
            };
            if cand.has_variadic {
                if arg_tys.len() < fixed {
                    continue;
                }
            } else if arg_tys.len() != fixed {
                continue;
            }

            let mut subst: Vec<Option<Ty>> = if resolved_targs.is_empty() {
                vec![None; cand.type_params.len()]
            } else {
                resolved_targs.iter().cloned().map(Some).collect()
            };

            let variadic_elem = if cand.has_variadic {
                match cand.param_types.last() {
                    Some(Ty::Slice(inner)) => Some((**inner).clone()),
                    _ => None,
                }
            } else {
                None
            };

            let mut ok = true;
            let mut any_boxed = false;
            for (idx, actual) in arg_tys.iter().enumerate() {
                let expected = if idx < fixed {
                    &cand.param_types[idx]
                } else if let Some(elem) = &variadic_elem {
                    elem
                } else {
                    ok = false;
                    break;
                };
                match unify_call_param(expected, actual, &mut subst) {
                    Ok(boxed) => {
                        if boxed {
                            any_boxed = true;
                        }
                    }
                    Err(()) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            let mut concrete_subst = Vec::with_capacity(subst.len());
            for item in subst {
                let Some(t) = item else {
                    ok = false;
                    break;
                };
                concrete_subst.push(t);
            }
            if !ok {
                continue;
            }

            let tier = match (cand.has_variadic, any_boxed) {
                (false, false) => 0,
                (false, true) => 1,
                (true, false) => 2,
                (true, true) => 3,
            };
            let generic_rank = if cand.is_generic_template() { 1 } else { 0 };
            matches.push(CandidateMatch {
                fn_id: cand_id,
                tier,
                generic_rank,
                subst: concrete_subst,
            });
        }

        if matches.is_empty() {
            self.error(
                codes::INVALID_CALL,
                format!("no matching overload for call to '{}'", ident),
                span,
            );
            return Ty::Error;
        }

        let best_score = matches
            .iter()
            .map(|m| (m.tier, m.generic_rank))
            .min()
            .expect("non-empty matches");
        let best: Vec<CandidateMatch> = matches
            .into_iter()
            .filter(|m| (m.tier, m.generic_rank) == best_score)
            .collect();
        if best.len() > 1 {
            self.error(
                codes::INVALID_CALL,
                format!("ambiguous call to overloaded function '{}'", ident),
                span,
            );
            return Ty::Error;
        }

        let chosen = best.into_iter().next().expect("single best");
        let target_id = if self.analysis.functions[chosen.fn_id.0 as usize].is_generic_template() {
            self.instantiate_generic_fn(chosen.fn_id, chosen.subst)
        } else {
            self.ensure_fn_checked(chosen.fn_id);
            chosen.fn_id
        };

        let target_info = self.analysis.functions[target_id.0 as usize].clone();
        if let Some(sym) = target_info.symbol {
            set_node(&mut self.analysis.resolutions, callee.id, sym);
        }
        set_node(
            &mut self.analysis.expr_types,
            callee.id,
            Ty::Fn(
                target_info.param_types.clone(),
                Box::new(target_info.ret.clone()),
            ),
        );
        set_node(
            &mut self.analysis.call_targets,
            expr_id,
            CallTarget::Direct(target_id),
        );

        if target_info.has_variadic {
            let fixed = target_info.param_types.len().saturating_sub(1);
            let elem_ty = match target_info.param_types.last() {
                Some(Ty::Slice(inner)) => (**inner).clone(),
                _ => Ty::Error,
            };
            set_node(
                &mut self.analysis.variadic_calls,
                expr_id,
                VariadicCall {
                    fixed_count: fixed,
                    elem_ty,
                },
            );
        }

        target_info.ret
    }

    fn instantiate_generic_fn(&mut self, base_fn: FnId, type_args: Vec<Ty>) -> FnId {
        if let Some(existing) = self
            .mono_instances
            .iter()
            .find(|m| m.base_fn == base_fn && m.type_args == type_args)
        {
            return existing.inst_fn;
        }

        let base_info = self.analysis.functions[base_fn.0 as usize].clone();
        let FunctionKind::Normal { item_index } = base_info.kind else {
            return base_fn;
        };
        let Item::Fn(base_decl) = &self.program.items[item_index] else {
            return base_fn;
        };
        let cloned_decl = clone_fn_decl_with_fresh_ids(base_decl, &mut self.next_node_id);

        let inst_idx = self.mono_instances.len();
        let inst_name = format!("__gen_{}_{}", base_info.name, inst_idx);
        let inst_id = FnId(self.analysis.functions.len() as u32);
        let subst_params: Vec<Ty> = base_info
            .param_types
            .iter()
            .map(|p| substitute_ty(p, &type_args))
            .collect();
        let subst_ret = substitute_ty(&base_info.ret, &type_args);

        let mut param_syms = Vec::with_capacity(cloned_decl.params.len());
        for (index, (param, pty)) in cloned_decl
            .params
            .iter()
            .zip(subst_params.iter())
            .enumerate()
        {
            let sym = self.alloc_symbol(
                param.name.name.clone(),
                pty.clone(),
                false,
                SymbolKind::Param {
                    fn_id: inst_id,
                    index: index as u32,
                },
                param.name.span,
            );
            param_syms.push(sym);
        }

        let sym = self.alloc_symbol(
            inst_name.clone(),
            Ty::Fn(subst_params.clone(), Box::new(subst_ret.clone())),
            true,
            SymbolKind::Function(inst_id),
            base_info.span,
        );

        self.analysis.functions.push(FunctionInfo {
            id: inst_id,
            name: inst_name,
            symbol: Some(sym),
            kind: FunctionKind::Monomorphized {
                base_fn,
                item_index,
            },
            export_abi: None,
            type_params: Vec::new(),
            has_variadic: base_info.has_variadic,
            params: param_syms,
            param_types: subst_params,
            captures: Vec::new(),
            ret: subst_ret,
            is_main: false,
            span: base_info.span,
        });
        self.fn_states.push(0);
        self.mono_instances.push(MonoInstance {
            base_fn,
            type_args: type_args.clone(),
            inst_fn: inst_id,
        });

        self.check_fn_body_with_subst(inst_id, &cloned_decl, Some(&type_args));
        self.analysis
            .monomorphized_bodies
            .push((inst_id, cloned_decl));
        inst_id
    }

    fn check_printf_interp(
        &mut self,
        expr_id: NodeId,
        lit_expr: &Expr,
        raw: &str,
        span: Span,
    ) -> Ty {
        let _ = self.check_expr(lit_expr, Some(&Ty::Str));

        // Find `printf(str, ...any)` in `std/console`.
        let printf_candidates = self.lookup_fn_overloads("printf").to_vec();
        let variadic_printf = printf_candidates.iter().copied().find(|&fid| {
            let f = &self.analysis.functions[fid.0 as usize];
            f.has_variadic
                && f.param_types.len() == 2
                && f.param_types[0] == Ty::Str
                && f.param_types[1] == Ty::Slice(Box::new(Ty::Any))
        });
        let Some(target_fn) = variadic_printf else {
            self.error(
                codes::UNDECLARED_IDENT,
                "`printf` requires `std/console` (add `import \"std/console\";`)",
                span,
            );
            return Ty::Error;
        };
        self.ensure_fn_checked(target_fn);

        let bytes = raw.as_bytes();
        let mut i = 0usize;
        let mut template = String::with_capacity(raw.len());
        let mut interp_args: Vec<(SymbolId, Ty)> = Vec::new();
        let scope_base = self.fn_stack.last().map(|ctx| ctx.scope_base).unwrap_or(0);

        while i < bytes.len() {
            if bytes[i] == b'{' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    template.push_str("{{");
                    i += 2;
                    continue;
                }
                let Some(rel_close) = raw[i + 1..].find('}') else {
                    self.error(
                        codes::TYPE_MISMATCH,
                        "unclosed `{` in `printf` format string (use `{{` for literal `{`)",
                        lit_expr.span,
                    );
                    return Ty::Void;
                };
                let ident_name = &raw[i + 1..i + 1 + rel_close];
                if ident_name.is_empty() {
                    self.error(
                        codes::INVALID_CALL,
                        "`printf` placeholder `{}` requires an argument",
                        lit_expr.span,
                    );
                    return Ty::Void;
                }
                if !is_valid_ident_str(ident_name) {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "invalid variable interpolation '{{{ident_name}}}' in `printf` format string"
                        ),
                        lit_expr.span,
                    );
                    return Ty::Void;
                }

                let mut resolved_sym: Option<(SymbolId, Ty)> = None;
                if let Some((scope_idx, sym)) = self.lookup_scope(ident_name) {
                    if scope_idx < scope_base {
                        self.record_capture(scope_idx, sym);
                    }
                    resolved_sym = Some((sym, self.analysis.symbols[sym.0 as usize].ty.clone()));
                } else if let Some(entry) = self.lookup_top_level(ident_name).cloned() {
                    if let TopLevelEntity::Global(gid) = entry.entity {
                        if self.global_states[gid.0 as usize] == 0 {
                            self.check_global(gid);
                        }
                        let g = &self.analysis.globals[gid.0 as usize];
                        resolved_sym = Some((g.symbol, g.ty.clone()));
                    }
                }

                match resolved_sym {
                    Some((sym, ty)) => {
                        if !ty.is_boxable_to_any() && !ty.is_error_or_never() {
                            self.error(
                                codes::TYPE_MISMATCH,
                                format!(
                                    "cannot format value of type `{}` in `printf`",
                                    self.analysis.format_ty(&ty)
                                ),
                                lit_expr.span,
                            );
                        } else if !ty.is_error_or_never() {
                            interp_args.push((sym, ty));
                        }
                    }
                    None => {
                        self.error(
                            codes::UNDECLARED_IDENT,
                            format!("undeclared variable '{ident_name}' in `printf` interpolation"),
                            lit_expr.span,
                        );
                    }
                }

                template.push_str("{}");
                i += 2 + rel_close;
            } else if bytes[i] == b'}' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    template.push_str("}}");
                    i += 2;
                    continue;
                }
                self.error(
                    codes::TYPE_MISMATCH,
                    "unmatched `}` in `printf` format string (use `}}` for literal `}`)",
                    lit_expr.span,
                );
                return Ty::Void;
            } else {
                let ch = raw[i..].chars().next().expect("valid utf8");
                template.push(ch);
                i += ch.len_utf8();
            }
        }

        set_node(
            &mut self.analysis.call_targets,
            expr_id,
            CallTarget::Direct(target_fn),
        );
        set_node(
            &mut self.analysis.printf_interps,
            expr_id,
            PrintfInterpPlan {
                target_fn,
                template,
                args: interp_args,
            },
        );
        Ty::Void
    }

    fn check_index(&mut self, base: &Expr, index: &Expr, span: Span) -> Ty {
        let (base_ty, _) = self.check_expr(base, None);
        let (idx_ty, _) = self.check_expr(index, Some(&Ty::Int));

        if !idx_ty.is_error_or_never() && !idx_ty.is_integer() {
            self.error(
                codes::INVALID_INDEX,
                format!(
                    "index must be an integer (`int` or `u8`), found `{}`",
                    self.analysis.format_ty(&idx_ty)
                ),
                index.span,
            );
        }

        match base_ty {
            Ty::Slice(elem) | Ty::Ptr(elem) => *elem,
            Ty::Str => Ty::U8,
            Ty::Error => Ty::Error,
            other => {
                self.error(
                    codes::INVALID_INDEX,
                    format!(
                        "type `{}` cannot be indexed",
                        self.analysis.format_ty(&other)
                    ),
                    span,
                );
                Ty::Error
            }
        }
    }

    fn check_field(&mut self, expr_id: NodeId, base: &Expr, name: &Ident) -> Ty {
        let (base_ty, _) = self.check_expr(base, None);
        if base_ty.is_error_or_never() {
            return Ty::Error;
        }

        // Single-level pointer auto-dereference only (`ptr.field` -> `ptr->field`).
        let (needs_arrow, target_ty) = match base_ty {
            Ty::Ptr(inner) => (true, *inner),
            other => (false, other),
        };

        match target_ty {
            Ty::Struct(struct_id) => {
                let found = self.analysis.structs[struct_id.0 as usize]
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, f)| f.name == name.name)
                    .map(|(i, f)| (i as u32, f.ty.clone()));
                if let Some((field_index, field_ty)) = found {
                    set_node(
                        &mut self.analysis.field_accesses,
                        expr_id,
                        FieldAccess {
                            needs_arrow,
                            field_index,
                            field_ty: field_ty.clone(),
                            kind: FieldKind::StructField(struct_id),
                        },
                    );
                    field_ty
                } else {
                    let struct_name = self.analysis.structs[struct_id.0 as usize].name.clone();
                    self.error(
                        codes::INVALID_FIELD,
                        format!("struct '{struct_name}' has no field '{}'", name),
                        name.span,
                    );
                    Ty::Error
                }
            }
            Ty::Class(class_id) => {
                let found = self.analysis.classes[class_id.0 as usize]
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, f)| f.name == name.name)
                    .map(|(i, f)| (i as u32, f.clone()));
                if let Some((field_index, finfo)) = found {
                    let cname = self.analysis.classes[class_id.0 as usize].name.clone();
                    self.check_member_visibility(
                        finfo.vis,
                        finfo.declaring_class,
                        &format!("field '{cname}.{}'", finfo.name),
                        name.span,
                    );
                    set_node(
                        &mut self.analysis.field_accesses,
                        expr_id,
                        FieldAccess {
                            needs_arrow,
                            field_index,
                            field_ty: finfo.ty.clone(),
                            kind: FieldKind::ClassField(class_id),
                        },
                    );
                    finfo.ty
                } else {
                    let cname = self.analysis.classes[class_id.0 as usize].name.clone();
                    self.error(
                        codes::INVALID_FIELD,
                        format!("class '{cname}' has no field '{}'", name),
                        name.span,
                    );
                    Ty::Error
                }
            }
            Ty::Str => match name.as_str() {
                "len" => {
                    let access = FieldAccess {
                        needs_arrow,
                        field_index: 0,
                        field_ty: Ty::Int,
                        kind: FieldKind::Builtin(BuiltinField::StrLen),
                    };
                    set_node(&mut self.analysis.field_accesses, expr_id, access);
                    Ty::Int
                }
                "ptr" => {
                    let field_ty = Ty::Ptr(Box::new(Ty::U8));
                    let access = FieldAccess {
                        needs_arrow,
                        field_index: 1,
                        field_ty: field_ty.clone(),
                        kind: FieldKind::Builtin(BuiltinField::StrPtr),
                    };
                    set_node(&mut self.analysis.field_accesses, expr_id, access);
                    field_ty
                }
                _ => {
                    self.error(
                        codes::INVALID_FIELD,
                        format!("`str` has no field '{}'", name),
                        name.span,
                    );
                    Ty::Error
                }
            },
            Ty::Slice(elem) => match name.as_str() {
                "len" => {
                    let access = FieldAccess {
                        needs_arrow,
                        field_index: 0,
                        field_ty: Ty::Int,
                        kind: FieldKind::Builtin(BuiltinField::SliceLen),
                    };
                    set_node(&mut self.analysis.field_accesses, expr_id, access);
                    Ty::Int
                }
                "cap" => {
                    let access = FieldAccess {
                        needs_arrow,
                        field_index: 1,
                        field_ty: Ty::Int,
                        kind: FieldKind::Builtin(BuiltinField::SliceCap),
                    };
                    set_node(&mut self.analysis.field_accesses, expr_id, access);
                    Ty::Int
                }
                "ptr" => {
                    let field_ty = Ty::Ptr(elem);
                    let access = FieldAccess {
                        needs_arrow,
                        field_index: 2,
                        field_ty: field_ty.clone(),
                        kind: FieldKind::Builtin(BuiltinField::SlicePtr),
                    };
                    set_node(&mut self.analysis.field_accesses, expr_id, access);
                    field_ty
                }
                _ => {
                    self.error(
                        codes::INVALID_FIELD,
                        format!("slice has no field '{}'", name),
                        name.span,
                    );
                    Ty::Error
                }
            },
            other => {
                let shown = if needs_arrow {
                    format!("*{}", self.analysis.format_ty(&other))
                } else {
                    self.analysis.format_ty(&other)
                };
                self.error(
                    codes::INVALID_FIELD,
                    format!("cannot access field '{}' on type `{shown}`", name),
                    name.span,
                );
                Ty::Error
            }
        }
    }

    fn check_struct_lit(
        &mut self,
        ty_ident: &Ident,
        fields: &[crate::ast::FieldInit],
        span: Span,
    ) -> Ty {
        let struct_id = match self.lookup_top_level(ty_ident.as_str()) {
            Some(entry) => match entry.entity {
                TopLevelEntity::Struct(id) => id,
                _ => {
                    self.error(
                        codes::INVALID_STRUCT_LITERAL,
                        format!("'{}' is not a struct", ty_ident),
                        ty_ident.span,
                    );
                    for field in fields {
                        let _ = self.check_expr(&field.value, None);
                    }
                    return Ty::Error;
                }
            },
            None => {
                self.error(
                    codes::UNDECLARED_IDENT,
                    format!("unknown struct '{}'", ty_ident),
                    ty_ident.span,
                );
                for field in fields {
                    let _ = self.check_expr(&field.value, None);
                }
                return Ty::Error;
            }
        };

        let declared = self.analysis.structs[struct_id.0 as usize].fields.clone();
        let mut seen = vec![false; declared.len()];

        for init in fields {
            if let Some((idx, decl_field)) = declared
                .iter()
                .enumerate()
                .find(|(_, f)| f.name == init.name.name)
            {
                if seen[idx] {
                    self.error(
                        codes::INVALID_STRUCT_LITERAL,
                        format!(
                            "duplicate field '{}' in struct '{}' initializer",
                            init.name, ty_ident
                        ),
                        init.name.span,
                    );
                } else {
                    seen[idx] = true;
                }
                let expected = if decl_field.ty == Ty::Error {
                    None
                } else {
                    Some(&decl_field.ty)
                };
                let (val_ty, _) = self.check_expr(&init.value, expected);
                self.expect_assignable(&decl_field.ty, &val_ty, init.value.span);
            } else {
                self.error(
                    codes::INVALID_STRUCT_LITERAL,
                    format!("struct '{}' has no field '{}'", ty_ident, init.name),
                    init.name.span,
                );
                let _ = self.check_expr(&init.value, None);
            }
        }

        for (idx, was_seen) in seen.iter().enumerate() {
            if !was_seen {
                self.error(
                    codes::INVALID_STRUCT_LITERAL,
                    format!(
                        "missing field '{}' in initializer of struct '{}'",
                        declared[idx].name, ty_ident
                    ),
                    span,
                );
            }
        }

        Ty::Struct(struct_id)
    }

    fn check_enum_variant(
        &mut self,
        expr_id: NodeId,
        enum_name: &Ident,
        variant: &Ident,
        args: &[Expr],
        span: Span,
    ) -> Ty {
        let enum_id = match self.lookup_top_level(enum_name.as_str()) {
            Some(entry) => match entry.entity {
                TopLevelEntity::Enum(id) => id,
                TopLevelEntity::Class(cid) => {
                    return self.check_class_static_access(expr_id, cid, variant, args, span);
                }
                _ => {
                    self.error(
                        codes::INVALID_ENUM_VARIANT,
                        format!("'{}' is not an enum", enum_name),
                        enum_name.span,
                    );
                    for arg in args {
                        let _ = self.check_expr(arg, None);
                    }
                    return Ty::Error;
                }
            },
            None => {
                self.error(
                    codes::UNDECLARED_IDENT,
                    format!("unknown enum '{}'", enum_name),
                    enum_name.span,
                );
                for arg in args {
                    let _ = self.check_expr(arg, None);
                }
                return Ty::Error;
            }
        };

        let variant_info = self.analysis.enums[enum_id.0 as usize]
            .variants
            .iter()
            .enumerate()
            .find(|(_, v)| v.name == variant.name)
            .map(|(i, v)| (i as u32, v.payload.clone()));

        let Some((variant_idx, payload_ty)) = variant_info else {
            self.error(
                codes::INVALID_ENUM_VARIANT,
                format!("enum '{}' has no variant '{}'", enum_name, variant),
                variant.span,
            );
            for arg in args {
                let _ = self.check_expr(arg, None);
            }
            return Ty::Error;
        };

        set_node(
            &mut self.analysis.enum_variants,
            expr_id,
            (enum_id, variant_idx),
        );

        match (payload_ty, args) {
            (None, []) => {}
            (Some(expected), [arg]) => {
                let exp = if expected == Ty::Error {
                    None
                } else {
                    Some(&expected)
                };
                let (arg_ty, _) = self.check_expr(arg, exp);
                self.expect_assignable(&expected, &arg_ty, arg.span);
            }
            (None, _) => {
                self.error(
                    codes::INVALID_ENUM_VARIANT,
                    format!(
                        "variant '{}::{}' does not take a payload",
                        enum_name, variant
                    ),
                    span,
                );
                for arg in args {
                    let _ = self.check_expr(arg, None);
                }
            }
            (Some(_), _) => {
                self.error(
                    codes::INVALID_ENUM_VARIANT,
                    format!(
                        "variant '{}::{}' expects exactly 1 payload argument, found {}",
                        enum_name,
                        variant,
                        args.len()
                    ),
                    span,
                );
                for arg in args {
                    let _ = self.check_expr(arg, None);
                }
            }
        }

        Ty::Enum(enum_id)
    }

    fn check_slice_lit(&mut self, items: &[Expr], expected: Option<&Ty>, span: Span) -> Ty {
        let expected_elem = match expected {
            Some(Ty::Slice(elem)) => Some((**elem).clone()),
            _ => None,
        };

        if items.is_empty() {
            if let Some(elem) = expected_elem {
                return Ty::Slice(Box::new(elem));
            }
            self.error(
                codes::CANNOT_INFER_TYPE,
                "cannot infer element type for empty slice literal `[]`; add an explicit type",
                span,
            );
            return Ty::Error;
        }

        if let Some(elem) = expected_elem {
            for item in items {
                let (item_ty, _) = self.check_expr(item, Some(&elem));
                self.expect_assignable(&elem, &item_ty, item.span);
            }
            return Ty::Slice(Box::new(elem));
        }

        let (first_ty, _) = self.check_expr(&items[0], None);
        let elem_ty = match first_ty {
            Ty::Null => {
                self.error(
                    codes::CANNOT_INFER_TYPE,
                    "cannot infer slice element type from `null`; add an explicit type",
                    items[0].span,
                );
                for item in &items[1..] {
                    let _ = self.check_expr(item, None);
                }
                return Ty::Error;
            }
            Ty::Void | Ty::Tuple(_) => {
                self.error(
                    codes::INVALID_TYPE,
                    format!(
                        "`{}` cannot be used as a slice element type",
                        self.analysis.format_ty(&first_ty)
                    ),
                    items[0].span,
                );
                for item in &items[1..] {
                    let _ = self.check_expr(item, None);
                }
                return Ty::Error;
            }
            Ty::Error => {
                for item in &items[1..] {
                    let _ = self.check_expr(item, None);
                }
                return Ty::Error;
            }
            other => other,
        };

        for item in &items[1..] {
            let (item_ty, _) = self.check_expr(item, Some(&elem_ty));
            self.expect_assignable(&elem_ty, &item_ty, item.span);
        }

        Ty::Slice(Box::new(elem_ty))
    }

    fn check_tuple(&mut self, items: &[Expr], expected: Option<&Ty>) -> Ty {
        let expected_items = match expected {
            Some(Ty::Tuple(ts)) if ts.len() == items.len() => Some(ts.clone()),
            _ => None,
        };

        let mut elem_tys = Vec::with_capacity(items.len());
        let mut had_err = false;
        for (idx, item) in items.iter().enumerate() {
            let exp = expected_items.as_ref().and_then(|ts| ts.get(idx));
            let (ty, _) = self.check_expr(item, exp);
            let checked = if let Some(exp) = exp {
                self.expect_assignable(exp, &ty, item.span);
                exp.clone()
            } else {
                self.validate_inferred_value_ty(ty, item.span)
            };
            if checked == Ty::Error {
                had_err = true;
            }
            elem_tys.push(checked);
        }

        if had_err {
            Ty::Error
        } else {
            Ty::Tuple(elem_tys)
        }
    }

    fn check_class_ctor_call(
        &mut self,
        expr_id: NodeId,
        cid: ClassId,
        args: &[Expr],
        span: Span,
    ) -> Ty {
        let cinfo = self.analysis.classes[cid.0 as usize].clone();
        self.check_member_visibility(
            cinfo.ctor_vis,
            cid,
            &format!("constructor '{}'", cinfo.name),
            span,
        );
        if args.len() != cinfo.ctor_params.len() {
            self.error(
                codes::INVALID_CALL,
                format!(
                    "constructor '{}' expects {} argument(s), found {}",
                    cinfo.name,
                    cinfo.ctor_params.len(),
                    args.len()
                ),
                span,
            );
        }
        for (arg, exp) in args.iter().zip(cinfo.ctor_params.iter()) {
            let (aty, _) = self.check_expr(arg, Some(exp));
            self.expect_assignable(exp, &aty, arg.span);
        }
        set_node(
            &mut self.analysis.call_targets,
            expr_id,
            CallTarget::ClassCtor {
                class_id: cid,
                ctor_fn: cinfo.ctor_fn,
            },
        );
        Ty::Class(cid)
    }

    fn check_super_method_call(
        &mut self,
        expr_id: NodeId,
        name: &Ident,
        args: &[Expr],
        span: Span,
    ) -> Ty {
        let Some(cur_cid) = self.fn_stack.last().and_then(|c| c.current_class) else {
            self.error(
                codes::INVALID_CALL,
                "`super` is only valid inside a class method",
                span,
            );
            return Ty::Error;
        };
        let Some(base_cid) = self.analysis.classes[cur_cid.0 as usize].base else {
            self.error(
                codes::INVALID_CALL,
                "`super` used in a class without a base class",
                span,
            );
            return Ty::Error;
        };
        let Some(m) = self.analysis.classes[base_cid.0 as usize]
            .methods
            .iter()
            .find(|m| !m.is_static && m.name == name.name)
            .cloned()
        else {
            let bname = self.analysis.classes[base_cid.0 as usize].name.clone();
            self.error(
                codes::INVALID_FIELD,
                format!("base class '{bname}' has no method '{}'", name),
                name.span,
            );
            return Ty::Error;
        };
        if args.len() != m.param_types.len() {
            self.error(
                codes::INVALID_CALL,
                format!(
                    "method '{}' expects {} argument(s), found {}",
                    m.name,
                    m.param_types.len(),
                    args.len()
                ),
                span,
            );
        }
        for (arg, exp) in args.iter().zip(m.param_types.iter()) {
            let (aty, _) = self.check_expr(arg, Some(exp));
            self.expect_assignable(exp, &aty, arg.span);
        }
        // `super.method(...)` is always a non-virtual direct call with `this`.
        set_node(
            &mut self.analysis.call_targets,
            expr_id,
            CallTarget::Method {
                fn_id: m.fn_id,
                receiver_needs_addr: false,
                is_virtual: false,
                vtable_slot: 0,
            },
        );
        m.ret
    }

    fn check_class_static_access(
        &mut self,
        expr_id: NodeId,
        cid: ClassId,
        member: &Ident,
        args: &[Expr],
        span: Span,
    ) -> Ty {
        let cinfo = self.analysis.classes[cid.0 as usize].clone();
        if let Some(sf) = cinfo.static_fields.iter().find(|f| f.name == member.name) {
            self.check_member_visibility(
                sf.vis,
                cid,
                &format!("static field '{}::{}'", cinfo.name, sf.name),
                member.span,
            );
            if !args.is_empty() {
                self.error(
                    codes::INVALID_CALL,
                    format!("static field '{}::{}' is not callable", cinfo.name, sf.name),
                    span,
                );
            }
            set_node(&mut self.analysis.resolutions, expr_id, sf.symbol);
            return sf.ty.clone();
        }
        if let Some(sm) = cinfo
            .methods
            .iter()
            .find(|m| m.is_static && m.name == member.name)
        {
            self.check_member_visibility(
                sm.vis,
                sm.declaring_class,
                &format!("static method '{}::{}'", cinfo.name, sm.name),
                member.span,
            );
            if args.len() != sm.param_types.len() {
                self.error(
                    codes::INVALID_CALL,
                    format!(
                        "static method '{}::{}' expects {} argument(s), found {}",
                        cinfo.name,
                        sm.name,
                        sm.param_types.len(),
                        args.len()
                    ),
                    span,
                );
            }
            for (arg, exp) in args.iter().zip(sm.param_types.iter()) {
                let (aty, _) = self.check_expr(arg, Some(exp));
                self.expect_assignable(exp, &aty, arg.span);
            }
            set_node(
                &mut self.analysis.call_targets,
                expr_id,
                CallTarget::Direct(sm.fn_id),
            );
            return sm.ret.clone();
        }
        self.error(
            codes::INVALID_FIELD,
            format!("class '{}' has no static member '{}'", cinfo.name, member),
            member.span,
        );
        for arg in args {
            let _ = self.check_expr(arg, None);
        }
        Ty::Error
    }

    fn check_this_expr(&mut self, expr_id: NodeId, span: Span) -> Ty {
        let Some((scope_idx, sym)) = self.lookup_scope("this") else {
            self.error(
                codes::UNDECLARED_IDENT,
                "`this` is only valid inside a non-static class method, constructor, or destructor",
                span,
            );
            return Ty::Error;
        };
        let scope_base = self.fn_stack.last().map(|c| c.scope_base).unwrap_or(0);
        if scope_idx < scope_base {
            self.record_capture(scope_idx, sym);
        }
        set_node(&mut self.analysis.resolutions, expr_id, sym);
        self.analysis.symbols[sym.0 as usize].ty.clone()
    }

    fn check_new_expr(
        &mut self,
        expr_id: NodeId,
        class_name: &Ident,
        type_args: &[Type],
        args: &[Expr],
        span: Span,
    ) -> Ty {
        for ta in type_args {
            let _ = self.resolve_type(ta, TypeContext::Value);
        }
        let Some(TopLevelEntity::Class(cid)) =
            self.lookup_top_level(class_name.as_str()).map(|e| e.entity)
        else {
            self.error(
                codes::INVALID_TYPE,
                format!("`new` requires a class type, found '{}'", class_name),
                class_name.span,
            );
            for arg in args {
                let _ = self.check_expr(arg, None);
            }
            return Ty::Error;
        };
        let cinfo = self.analysis.classes[cid.0 as usize].clone();
        self.check_member_visibility(
            cinfo.ctor_vis,
            cid,
            &format!("constructor '{}'", cinfo.name),
            span,
        );
        if args.len() != cinfo.ctor_params.len() {
            self.error(
                codes::INVALID_CALL,
                format!(
                    "constructor '{}' expects {} argument(s), found {}",
                    cinfo.name,
                    cinfo.ctor_params.len(),
                    args.len()
                ),
                span,
            );
        }
        for (arg, exp) in args.iter().zip(cinfo.ctor_params.iter()) {
            let (aty, _) = self.check_expr(arg, Some(exp));
            self.expect_assignable(exp, &aty, arg.span);
        }
        set_node(
            &mut self.analysis.new_targets,
            expr_id,
            (cid, cinfo.ctor_fn),
        );
        Ty::Ptr(Box::new(Ty::Class(cid)))
    }

    fn check_is_expr(
        &mut self,
        expr_id: NodeId,
        inner: &Expr,
        target_ast_ty: &Type,
        span: Span,
    ) -> Ty {
        let (src_ty, _) = self.check_expr(inner, None);
        let dst_ty = self.resolve_type(target_ast_ty, TypeContext::Value);
        if src_ty.is_error_or_never() || dst_ty == Ty::Error {
            return Ty::Bool;
        }
        let valid_src = matches!(src_ty, Ty::Ptr(ref b) if matches!(**b, Ty::Class(_)));
        let valid_dst = matches!(dst_ty, Ty::Class(_) | Ty::Interface(_));
        if !valid_src || !valid_dst {
            self.error(
                codes::INVALID_CAST,
                format!(
                    "`is` requires a class pointer and target class/interface, found `{}` is `{}`",
                    self.analysis.format_ty(&src_ty),
                    self.analysis.format_ty(&dst_ty)
                ),
                span,
            );
        }
        set_node(&mut self.analysis.is_targets, expr_id, dst_ty);
        Ty::Bool
    }

    fn check_cast(
        &mut self,
        expr_id: NodeId,
        inner: &Expr,
        target_ast_ty: &Type,
        span: Span,
    ) -> Ty {
        let (src_ty, _) = self.check_expr(inner, None);
        let dst_ty = self.resolve_type(target_ast_ty, TypeContext::Value);

        if src_ty.is_error_or_never() || dst_ty == Ty::Error {
            return dst_ty;
        }

        // Class pointer upcast / downcast & interface conversions.
        if let (Ty::Ptr(src_inner), Ty::Ptr(dst_inner)) = (&src_ty, &dst_ty) {
            if let (Ty::Class(scid), Ty::Class(dcid)) = (&**src_inner, &**dst_inner) {
                if self.analysis.is_subclass_of(*scid, *dcid) {
                    set_node(
                        &mut self.analysis.cast_kinds,
                        expr_id,
                        CastKind::ClassUpcast,
                    );
                    return dst_ty;
                }
                if self.analysis.is_subclass_of(*dcid, *scid)
                    && self.analysis.classes[scid.0 as usize].is_polymorphic
                {
                    set_node(
                        &mut self.analysis.cast_kinds,
                        expr_id,
                        CastKind::ClassDowncast(*dcid),
                    );
                    return dst_ty;
                }
            }
        }
        if let (Ty::Ptr(src_inner), Ty::Interface(iid)) = (&src_ty, &dst_ty) {
            if let Ty::Class(scid) = &**src_inner {
                if self.analysis.class_implements(*scid, *iid) {
                    set_node(
                        &mut self.analysis.cast_kinds,
                        expr_id,
                        CastKind::StaticInterfaceBox(*scid, *iid),
                    );
                    return dst_ty;
                }
                if self.analysis.classes[scid.0 as usize].is_polymorphic {
                    set_node(
                        &mut self.analysis.cast_kinds,
                        expr_id,
                        CastKind::DynamicInterfaceCast(*iid),
                    );
                    return dst_ty;
                }
            }
        }

        let allowed = src_ty == dst_ty
            || (src_ty.is_numeric() && dst_ty.is_numeric())
            || (src_ty == Ty::Bool && dst_ty.is_integer())
            || (src_ty.is_integer() && dst_ty == Ty::Bool)
            || (src_ty.is_boxable_to_any() && dst_ty == Ty::Any)
            || (matches!(src_ty, Ty::Ptr(_)) && matches!(dst_ty, Ty::Ptr(_)))
            || (src_ty == Ty::Null && dst_ty.is_nullable());

        if !allowed {
            self.error(
                codes::INVALID_CAST,
                format!(
                    "cannot cast `{}` to `{}`",
                    self.analysis.format_ty(&src_ty),
                    self.analysis.format_ty(&dst_ty)
                ),
                span,
            );
        }

        dst_ty
    }

    fn check_lambda(&mut self, expr_id: NodeId, lambda: &LambdaExpr, span: Span) -> Ty {
        let fn_id = FnId(self.analysis.functions.len() as u32);
        let name = format!("__lambda_{}", self.next_lambda_index);
        self.next_lambda_index += 1;

        let (param_syms, param_types, has_variadic) =
            self.resolve_params(fn_id, &lambda.params, false);
        if has_variadic {
            self.error(
                codes::INVALID_TYPE,
                "lambdas cannot use variadic `...` parameters",
                span,
            );
        }
        let explicit_ret = lambda
            .ret
            .as_ref()
            .map(|r| self.resolve_type(r, TypeContext::Return));
        let inferring_ret = explicit_ret.is_none();
        let ret_ty = explicit_ret.unwrap_or(Ty::Infer);

        self.analysis.functions.push(FunctionInfo {
            id: fn_id,
            name,
            symbol: None,
            kind: FunctionKind::LiftedLambda { expr_id },
            export_abi: None,
            type_params: Vec::new(),
            has_variadic: false,
            params: param_syms.clone(),
            param_types: param_types.clone(),
            captures: Vec::new(),
            ret: ret_ty.clone(),
            is_main: false,
            span,
        });
        self.fn_states.push(1);
        set_node(&mut self.analysis.lifted_lambdas, expr_id, fn_id);

        let scope_base = self.scopes.len();
        let inherited_class = self.fn_stack.last().and_then(|c| c.current_class);
        self.fn_stack.push(FnContext {
            fn_id,
            current_class: inherited_class,
            ret_ty: ret_ty.clone(),
            inferring_ret,
            inferred_ret: None,
            scope_base,
            loop_depth: 0,
            control_flow_depth: 0,
            defer_scopes: Vec::new(),
            scope_id_stack: Vec::new(),
            next_scope_id: 0,
            loop_has_exit: Vec::new(),
            labels: Vec::new(),
            gotos: Vec::new(),
            captures: Vec::new(),
        });

        self.push_scope();
        for sym in param_syms {
            let param_name = self.analysis.symbols[sym.0 as usize].name.clone();
            self.insert_current_scope(param_name, sym);
        }

        let resolved_ret = match &lambda.body {
            LambdaBody::Expr(expr) => {
                let exp = if inferring_ret || ret_ty == Ty::Error {
                    None
                } else {
                    Some(&ret_ty)
                };
                let (body_ty, _) = self.check_expr(expr, exp);
                if inferring_ret {
                    match body_ty {
                        Ty::Never => Ty::Void,
                        Ty::Null => {
                            self.error(
                                codes::CANNOT_INFER_TYPE,
                                "cannot infer lambda return type from `null`; add an explicit `=> Type` annotation",
                                expr.span,
                            );
                            Ty::Error
                        }
                        other => other,
                    }
                } else {
                    self.expect_return_ty(&ret_ty, &body_ty, expr.span);
                    ret_ty
                }
            }
            LambdaBody::Block(block) => self
                .check_fn_block(fn_id, &ret_ty, inferring_ret, block, span)
                .unwrap_or(ret_ty),
        };

        self.finalize_fn_gotos();
        self.pop_scope();
        let captures = self.fn_stack.pop().map(|c| c.captures).unwrap_or_default();

        let final_ret = if resolved_ret == Ty::Never {
            Ty::Void
        } else {
            resolved_ret
        };
        self.analysis.functions[fn_id.0 as usize].ret = final_ret.clone();
        self.analysis.functions[fn_id.0 as usize].captures = captures.clone();
        self.fn_states[fn_id.0 as usize] = 2;

        if captures.is_empty() {
            Ty::Fn(param_types, Box::new(final_ret))
        } else {
            Ty::Closure(param_types, Box::new(final_ret))
        }
    }

    fn check_if(
        &mut self,
        cond: &Expr,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
        expected: Option<&Ty>,
        span: Span,
    ) -> (Ty, bool) {
        let (cond_ty, _) = self.check_expr(cond, Some(&Ty::Bool));
        self.expect_type(&Ty::Bool, &cond_ty, cond.span, "if condition");

        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.control_flow_depth += 1;
        }

        let result = match else_branch {
            None => {
                let (then_ty, _) = self.check_block(then_block, None, None);
                if let Some(tail) = &then_block.tail {
                    if !matches!(then_ty, Ty::Void | Ty::Never | Ty::Error) {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "`if` without `else` must evaluate to `void`, found `{}`",
                                self.analysis.format_ty(&then_ty)
                            ),
                            tail.span,
                        );
                    }
                }
                (Ty::Void, false)
            }
            Some(branch) => {
                let (then_ty, then_ret) = self.check_block(then_block, expected, None);
                let else_exp = expected.cloned().or_else(|| {
                    if matches!(then_ty, Ty::Never | Ty::Error | Ty::Null) {
                        None
                    } else {
                        Some(then_ty.clone())
                    }
                });

                let (else_ty, else_ret) = match branch {
                    ElseBranch::Block(block) => self.check_block(block, else_exp.as_ref(), None),
                    ElseBranch::If(else_if) => self.check_expr(else_if, else_exp.as_ref()),
                };

                if then_ret && else_ret {
                    (Ty::Never, true)
                } else if then_ret {
                    (else_ty, false)
                } else if else_ret {
                    (then_ty, false)
                } else {
                    let unified = self.unify_branch_types(&then_ty, &else_ty, span);
                    (unified, false)
                }
            }
        };

        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.control_flow_depth -= 1;
        }
        result
    }

    fn check_match(
        &mut self,
        expr_id: NodeId,
        scrutinee: &Expr,
        arms: &[MatchArm],
        expected: Option<&Ty>,
        span: Span,
    ) -> (Ty, bool) {
        let (scrut_ty, _) = self.check_expr(scrutinee, None);

        if arms.is_empty() {
            self.error(
                codes::NON_EXHAUSTIVE_MATCH,
                "`match` expression must have at least one arm",
                span,
            );
            return (Ty::Error, false);
        }

        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.control_flow_depth += 1;
        }

        let mut covered_variants = match &scrut_ty {
            Ty::Enum(eid) => vec![false; self.analysis.enums[eid.0 as usize].variants.len()],
            _ => Vec::new(),
        };
        let mut covered_any = [false; 5]; // int, u8, float, bool, str
        let mut covered_true = false;
        let mut covered_false = false;
        let mut has_catch_all = false;

        let mut resolved_arms = Vec::with_capacity(arms.len());
        let mut result_ty: Option<Ty> = expected.cloned();
        let mut all_return = true;

        for arm in arms {
            self.push_scope();

            let resolved_pattern = self.resolve_match_pattern(
                &arm.pattern,
                &scrut_ty,
                arm.span,
                &mut covered_variants,
                &mut covered_any,
                &mut covered_true,
                &mut covered_false,
                &mut has_catch_all,
            );
            resolved_arms.push(resolved_pattern);

            let (arm_ty, arm_ret) = self.check_expr(&arm.body, result_ty.as_ref());
            if !arm_ret {
                all_return = false;
                if let Some(current) = &result_ty {
                    let unified = self.unify_branch_types(current, &arm_ty, arm.body.span);
                    if unified != Ty::Error {
                        result_ty = Some(unified);
                    }
                } else if !matches!(arm_ty, Ty::Never | Ty::Null | Ty::Error) {
                    result_ty = Some(arm_ty);
                } else if arm_ty == Ty::Null {
                    result_ty = Some(Ty::Null);
                }
            }

            self.pop_scope();
        }

        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.control_flow_depth -= 1;
        }

        if !scrut_ty.is_error_or_never() && !has_catch_all {
            match &scrut_ty {
                Ty::Enum(eid) => {
                    let missing: Vec<String> = self.analysis.enums[eid.0 as usize]
                        .variants
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| !covered_variants[*i])
                        .map(|(_, v)| v.name.clone())
                        .collect();
                    if !missing.is_empty() {
                        let enum_name = self.analysis.enums[eid.0 as usize].name.clone();
                        self.error(
                            codes::NON_EXHAUSTIVE_MATCH,
                            format!(
                                "non-exhaustive `match` on enum '{enum_name}': missing variant(s) {}",
                                missing.join(", ")
                            ),
                            span,
                        );
                    }
                }
                Ty::Any => {
                    let any_names = ["int", "u8", "float", "bool", "str"];
                    let missing: Vec<&str> = any_names
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| !covered_any[*i])
                        .map(|(_, &name)| name)
                        .collect();
                    if !missing.is_empty() {
                        self.error(
                            codes::NON_EXHAUSTIVE_MATCH,
                            format!(
                                "non-exhaustive `match` on `any`: missing type(s) {} (or add `_`)",
                                missing.join(", ")
                            ),
                            span,
                        );
                    }
                }
                Ty::Bool => {
                    if !(covered_true && covered_false) {
                        self.error(
                            codes::NON_EXHAUSTIVE_MATCH,
                            "non-exhaustive `match` on `bool`: cover both `true` and `false` or add `_`",
                            span,
                        );
                    }
                }
                other => {
                    self.error(
                        codes::NON_EXHAUSTIVE_MATCH,
                        format!(
                            "non-exhaustive `match` on `{}`: add a wildcard `_` arm",
                            self.analysis.format_ty(other)
                        ),
                        span,
                    );
                }
            }
        }

        set_node(
            &mut self.analysis.match_plans,
            expr_id,
            MatchPlan {
                arms: resolved_arms,
            },
        );

        if all_return {
            (Ty::Never, true)
        } else {
            (result_ty.unwrap_or(Ty::Void), false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_match_pattern(
        &mut self,
        pattern: &Pattern,
        scrut_ty: &Ty,
        arm_span: Span,
        covered_variants: &mut [bool],
        covered_any: &mut [bool; 5],
        covered_true: &mut bool,
        covered_false: &mut bool,
        has_catch_all: &mut bool,
    ) -> ResolvedPattern {
        match pattern {
            Pattern::Wildcard => {
                *has_catch_all = true;
                ResolvedPattern::Wildcard
            }
            Pattern::TypedBinding { ty, name } => {
                let pat_ty = self.resolve_type(ty, TypeContext::Value);
                if !scrut_ty.is_error_or_never() && *scrut_ty != Ty::Any {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "typed pattern `{}` can only match `any`, found `{}`",
                            self.analysis.format_ty(&pat_ty),
                            self.analysis.format_ty(scrut_ty)
                        ),
                        ty.span,
                    );
                }
                match &pat_ty {
                    Ty::Int => covered_any[0] = true,
                    Ty::U8 => covered_any[1] = true,
                    Ty::Float => covered_any[2] = true,
                    Ty::Bool => covered_any[3] = true,
                    Ty::Str => covered_any[4] = true,
                    Ty::Error => {}
                    other => {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "`any` cannot hold `{}`; supported types are `int`, `u8`, `float`, `bool`, `str`",
                                self.analysis.format_ty(other)
                            ),
                            ty.span,
                        );
                    }
                }
                let sym = self.alloc_symbol(
                    name.name.clone(),
                    pat_ty.clone(),
                    true,
                    SymbolKind::PatternBinding {
                        enum_id: None,
                        variant_index: None,
                    },
                    name.span,
                );
                self.insert_current_scope(name.name.clone(), sym);
                ResolvedPattern::TypedBinding {
                    ty: pat_ty,
                    symbol: sym,
                }
            }
            Pattern::Binding(ident) => {
                if let Ty::Enum(enum_id) = scrut_ty {
                    let variant_match = self.analysis.enums[enum_id.0 as usize]
                        .variants
                        .iter()
                        .enumerate()
                        .find(|(_, v)| v.name == ident.name)
                        .map(|(i, v)| (i as u32, v.payload.is_some()));

                    if let Some((variant_index, has_payload)) = variant_match {
                        if has_payload {
                            let enum_name = self.analysis.enums[enum_id.0 as usize].name.clone();
                            self.error(
                                codes::NON_EXHAUSTIVE_MATCH,
                                format!(
                                    "variant '{enum_name}::{}' carries a payload; bind it as `{}(x)`",
                                    ident, ident
                                ),
                                ident.span,
                            );
                        }
                        if let Some(slot) = covered_variants.get_mut(variant_index as usize) {
                            *slot = true;
                        }
                        return ResolvedPattern::EnumVariant {
                            enum_id: *enum_id,
                            variant_index,
                            binding: None,
                        };
                    }
                }

                *has_catch_all = true;
                let sym = self.alloc_symbol(
                    ident.name.clone(),
                    scrut_ty.clone(),
                    true,
                    SymbolKind::PatternBinding {
                        enum_id: None,
                        variant_index: None,
                    },
                    ident.span,
                );
                self.insert_current_scope(ident.name.clone(), sym);
                ResolvedPattern::Binding(sym)
            }
            Pattern::Variant { variant, binding } => {
                let Ty::Enum(enum_id) = scrut_ty else {
                    if !scrut_ty.is_error_or_never() {
                        self.error(
                            codes::NON_EXHAUSTIVE_MATCH,
                            format!(
                                "variant pattern '{}' cannot match non-enum type `{}`",
                                variant,
                                self.analysis.format_ty(scrut_ty)
                            ),
                            variant.span,
                        );
                    }
                    return ResolvedPattern::Wildcard;
                };

                let variant_info = self.analysis.enums[enum_id.0 as usize]
                    .variants
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v.name == variant.name)
                    .map(|(i, v)| (i as u32, v.payload.clone()));

                let Some((variant_index, payload_ty)) = variant_info else {
                    let enum_name = self.analysis.enums[enum_id.0 as usize].name.clone();
                    self.error(
                        codes::NON_EXHAUSTIVE_MATCH,
                        format!("enum '{enum_name}' has no variant '{}'", variant),
                        variant.span,
                    );
                    return ResolvedPattern::Wildcard;
                };

                if let Some(slot) = covered_variants.get_mut(variant_index as usize) {
                    *slot = true;
                }

                let bound_sym = match (payload_ty, binding) {
                    (Some(pty), Some(bind_ident)) => {
                        if bind_ident.as_str() == "_" {
                            None
                        } else {
                            let sym = self.alloc_symbol(
                                bind_ident.name.clone(),
                                pty,
                                true,
                                SymbolKind::PatternBinding {
                                    enum_id: Some(*enum_id),
                                    variant_index: Some(variant_index),
                                },
                                bind_ident.span,
                            );
                            self.insert_current_scope(bind_ident.name.clone(), sym);
                            Some(sym)
                        }
                    }
                    (None, Some(_)) => {
                        let enum_name = self.analysis.enums[enum_id.0 as usize].name.clone();
                        self.error(
                            codes::NON_EXHAUSTIVE_MATCH,
                            format!("variant '{enum_name}::{}' has no payload to bind", variant),
                            variant.span,
                        );
                        None
                    }
                    (Some(_), None) => {
                        let enum_name = self.analysis.enums[enum_id.0 as usize].name.clone();
                        self.error(
                            codes::NON_EXHAUSTIVE_MATCH,
                            format!(
                                "variant '{enum_name}::{}' requires a payload binding",
                                variant
                            ),
                            variant.span,
                        );
                        None
                    }
                    (None, None) => None,
                };

                ResolvedPattern::EnumVariant {
                    enum_id: *enum_id,
                    variant_index,
                    binding: bound_sym,
                }
            }
            Pattern::Literal(lit) => {
                if !scrut_ty.is_error_or_never() {
                    let matches = match (lit, scrut_ty) {
                        (Literal::Int(_), Ty::Int) => true,
                        (Literal::Int(v), Ty::U8) => (0..=255).contains(v),
                        (Literal::Float(_), Ty::Float) => true,
                        (Literal::Bool(b), Ty::Bool) => {
                            if *b {
                                *covered_true = true;
                            } else {
                                *covered_false = true;
                            }
                            true
                        }
                        (Literal::Str(_), Ty::Str) => true,
                        (Literal::Null, ty) if ty.is_nullable() => true,
                        _ => false,
                    };
                    if !matches {
                        self.error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "literal pattern does not match scrutinee type `{}`",
                                self.analysis.format_ty(scrut_ty)
                            ),
                            arm_span,
                        );
                    }
                }
                ResolvedPattern::Literal(lit.clone())
            }
        }
    }

    // -----------------------------------------------------------------------
    // Lvalue, mutability, and type compatibility helpers
    // -----------------------------------------------------------------------

    fn check_mutable_lvalue(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Ident(ident) => {
                let Some(sym_id) = self.analysis.resolution(expr.id) else {
                    return;
                };
                let sym = &self.analysis.symbols[sym_id.0 as usize];
                match sym.kind {
                    SymbolKind::Function(_) => {
                        self.error(
                            codes::INVALID_LVALUE,
                            format!("cannot assign to function '{}'", ident),
                            expr.span,
                        );
                    }
                    SymbolKind::PatternBinding { .. } => {
                        self.error(
                            codes::IMMUTABLE_ASSIGN,
                            format!("cannot assign to immutable pattern binding '{}'", ident),
                            expr.span,
                        );
                    }
                    _ if sym.is_val => {
                        self.error(
                            codes::IMMUTABLE_ASSIGN,
                            format!("cannot assign to immutable `val` variable '{}'", ident),
                            expr.span,
                        );
                    }
                    _ => {}
                }
            }
            ExprKind::Unary {
                op: UnaryOp::Deref, ..
            } => {}
            ExprKind::Index { base, .. } => {
                if let Some(Ty::Str) = self.analysis.expr_type(base.id) {
                    self.error(
                        codes::IMMUTABLE_ASSIGN,
                        "cannot mutate characters of immutable `str`",
                        expr.span,
                    );
                }
            }
            ExprKind::Field { base, name } => {
                let Some(access) = self.analysis.field_access(expr.id).cloned() else {
                    return;
                };
                match access.kind {
                    FieldKind::Builtin(_) => {
                        self.error(
                            codes::IMMUTABLE_ASSIGN,
                            format!("cannot assign to read-only property '{}'", name),
                            expr.span,
                        );
                    }
                    FieldKind::StructField(_) | FieldKind::ClassField(_) => {
                        if !access.needs_arrow {
                            self.check_mutable_lvalue(base);
                        }
                    }
                }
            }
            ExprKind::EnumVariant { .. } => {
                if let Some(sym_id) = self.analysis.resolution(expr.id) {
                    if self.analysis.symbols[sym_id.0 as usize].is_val {
                        let name = self.analysis.symbols[sym_id.0 as usize].name.clone();
                        self.error(
                            codes::IMMUTABLE_ASSIGN,
                            format!("cannot assign to immutable static field '{name}'"),
                            expr.span,
                        );
                    }
                } else {
                    self.error(
                        codes::INVALID_LVALUE,
                        "expression is not a valid assignment target",
                        expr.span,
                    );
                }
            }
            _ => {
                self.error(
                    codes::INVALID_LVALUE,
                    "expression is not a valid assignment target",
                    expr.span,
                );
            }
        }
    }

    fn check_addressable_lvalue(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Ident(ident) => {
                if let Some(sym_id) = self.analysis.resolution(expr.id) {
                    if matches!(
                        self.analysis.symbols[sym_id.0 as usize].kind,
                        SymbolKind::Function(_)
                    ) {
                        self.error(
                            codes::INVALID_LVALUE,
                            format!(
                                "cannot take address of function '{}'; use it directly as a function value",
                                ident
                            ),
                            expr.span,
                        );
                    }
                }
            }
            ExprKind::Unary {
                op: UnaryOp::Deref, ..
            } => {}
            ExprKind::Index { base, .. } => {
                if let Some(Ty::Str) = self.analysis.expr_type(base.id) {
                    self.error(
                        codes::INVALID_LVALUE,
                        "cannot take mutable address of an element inside `str`",
                        expr.span,
                    );
                }
            }
            ExprKind::Field { base, name } => {
                let Some(access) = self.analysis.field_access(expr.id).cloned() else {
                    return;
                };
                match access.kind {
                    FieldKind::Builtin(_) => {
                        self.error(
                            codes::INVALID_LVALUE,
                            format!("cannot take address of built-in property '{}'", name),
                            expr.span,
                        );
                    }
                    FieldKind::StructField(_) | FieldKind::ClassField(_) => {
                        if !access.needs_arrow {
                            self.check_addressable_lvalue(base);
                        }
                    }
                }
            }
            ExprKind::EnumVariant { .. } => {
                if self.analysis.resolution(expr.id).is_none() {
                    self.error(
                        codes::INVALID_LVALUE,
                        "cannot take address of a temporary value",
                        expr.span,
                    );
                }
            }
            _ => {
                self.error(
                    codes::INVALID_LVALUE,
                    "cannot take address of a temporary value",
                    expr.span,
                );
            }
        }
    }

    fn validate_inferred_value_ty(&mut self, ty: Ty, span: Span) -> Ty {
        match ty {
            Ty::Null => {
                self.error(
                    codes::CANNOT_INFER_TYPE,
                    "cannot infer type from `null`; add an explicit pointer or slice type",
                    span,
                );
                Ty::Error
            }
            Ty::Void => {
                self.error(
                    codes::INVALID_TYPE,
                    "cannot declare a variable with type `void`",
                    span,
                );
                Ty::Error
            }
            Ty::Tuple(_) => {
                self.error(
                    codes::INVALID_TYPE,
                    "cannot bind a tuple to a single variable; use multi-assignment (`a, b = ...`)",
                    span,
                );
                Ty::Error
            }
            Ty::Never => Ty::Error,
            other => other,
        }
    }

    fn expect_assignable(&mut self, expected: &Ty, actual: &Ty, span: Span) {
        if expected.is_error_or_never() || actual.is_error_or_never() {
            return;
        }
        if expected == actual {
            return;
        }
        if *expected == Ty::Any && actual.is_boxable_to_any() {
            return;
        }
        if *actual == Ty::Null && expected.is_nullable() {
            return;
        }
        if let (Ty::Closure(ep, er), Ty::Fn(ap, ar)) = (expected, actual) {
            if ep == ap && er == ar {
                return;
            }
        }
        if let (Ty::Fn(_, _), Ty::Closure(_, _)) = (expected, actual) {
            self.error(
                codes::LAMBDA_CAPTURE,
                format!(
                    "cannot convert capturing closure `{}` to bare function pointer `{}`",
                    self.analysis.format_ty(actual),
                    self.analysis.format_ty(expected)
                ),
                span,
            );
            return;
        }
        if let (Ty::Ptr(eb), Ty::Ptr(ab)) = (expected, actual) {
            if let (Ty::Class(bcid), Ty::Class(dcid)) = (&**eb, &**ab) {
                if self.analysis.is_subclass_of(*dcid, *bcid) {
                    return;
                }
            }
        }
        if let (Ty::Interface(iid), Ty::Ptr(ab)) = (expected, actual) {
            if let Ty::Class(cid) = &**ab {
                if self.analysis.class_implements(*cid, *iid) {
                    return;
                }
            }
        }
        if let (Ty::Class(bcid), Ty::Class(dcid)) = (expected, actual) {
            if bcid != dcid && self.analysis.is_subclass_of(*dcid, *bcid) {
                self.error(
                    codes::OBJECT_SLICING,
                    format!(
                        "object slicing: cannot assign derived class value `{}` to base class value `{}`; use a pointer or interface instead",
                        self.analysis.format_ty(actual),
                        self.analysis.format_ty(expected)
                    ),
                    span,
                );
                return;
            }
        }
        self.error(
            codes::TYPE_MISMATCH,
            format!(
                "type mismatch: expected `{}`, found `{}`",
                self.analysis.format_ty(expected),
                self.analysis.format_ty(actual)
            ),
            span,
        );
    }

    fn expect_return_ty(&mut self, expected: &Ty, actual: &Ty, span: Span) {
        if expected.is_error_or_never() || actual.is_error_or_never() {
            return;
        }
        if expected == actual
            || (*actual == Ty::Null && expected.is_nullable())
            || (*expected == Ty::Any && actual.is_boxable_to_any())
            || matches!((expected, actual), (Ty::Closure(ep, er), Ty::Fn(ap, ar)) if ep == ap && er == ar)
        {
            return;
        }
        if let (Ty::Ptr(eb), Ty::Ptr(ab)) = (expected, actual) {
            if let (Ty::Class(bcid), Ty::Class(dcid)) = (&**eb, &**ab) {
                if self.analysis.is_subclass_of(*dcid, *bcid) {
                    return;
                }
            }
        }
        if let (Ty::Interface(iid), Ty::Ptr(ab)) = (expected, actual) {
            if let Ty::Class(cid) = &**ab {
                if self.analysis.class_implements(*cid, *iid) {
                    return;
                }
            }
        }
        if let (Ty::Class(bcid), Ty::Class(dcid)) = (expected, actual) {
            if bcid != dcid && self.analysis.is_subclass_of(*dcid, *bcid) {
                self.error(
                    codes::OBJECT_SLICING,
                    format!(
                        "object slicing: cannot return derived class value `{}` as base class value `{}`",
                        self.analysis.format_ty(actual),
                        self.analysis.format_ty(expected)
                    ),
                    span,
                );
                return;
            }
        }
        if let (Ty::Fn(_, _), Ty::Closure(_, _)) = (expected, actual) {
            self.error(
                codes::LAMBDA_CAPTURE,
                format!(
                    "cannot return capturing closure `{}` as bare function pointer `{}`",
                    self.analysis.format_ty(actual),
                    self.analysis.format_ty(expected)
                ),
                span,
            );
            return;
        }
        self.error(
            codes::TYPE_MISMATCH,
            format!(
                "mismatched return type: expected `{}`, found `{}`",
                self.analysis.format_ty(expected),
                self.analysis.format_ty(actual)
            ),
            span,
        );
    }

    fn expect_type(&mut self, expected: &Ty, actual: &Ty, span: Span, context: &str) {
        if expected.is_error_or_never() || actual.is_error_or_never() {
            return;
        }
        if expected != actual {
            self.error(
                codes::TYPE_MISMATCH,
                format!(
                    "{context} must have type `{}`, found `{}`",
                    self.analysis.format_ty(expected),
                    self.analysis.format_ty(actual)
                ),
                span,
            );
        }
    }

    fn unify_branch_types(&mut self, a: &Ty, b: &Ty, span: Span) -> Ty {
        if *a == Ty::Error || *b == Ty::Error {
            return Ty::Error;
        }
        if *a == Ty::Never {
            return b.clone();
        }
        if *b == Ty::Never {
            return a.clone();
        }
        if a == b {
            return a.clone();
        }
        if *a == Ty::Null && b.is_nullable() {
            return b.clone();
        }
        if *b == Ty::Null && a.is_nullable() {
            return a.clone();
        }
        if *a == Ty::Any && b.is_boxable_to_any() {
            return Ty::Any;
        }
        if *b == Ty::Any && a.is_boxable_to_any() {
            return Ty::Any;
        }
        self.error(
            codes::TYPE_MISMATCH,
            format!(
                "incompatible branch types: `{}` vs `{}`",
                self.analysis.format_ty(a),
                self.analysis.format_ty(b)
            ),
            span,
        );
        Ty::Error
    }
}

fn is_void_control_flow_tail(expr: &Expr) -> bool {
    matches!(
        &expr.kind,
        ExprKind::If {
            else_branch: None,
            ..
        } | ExprKind::Block(_)
            | ExprKind::Match { .. }
    )
}

fn type_value_dependency(ty: &Ty, num_structs: usize) -> Option<usize> {
    match ty {
        Ty::Struct(id) => Some(id.0 as usize),
        Ty::Enum(id) => Some(num_structs + id.0 as usize),
        _ => None,
    }
}

fn set_node<T>(table: &mut Vec<Option<T>>, id: NodeId, value: T) {
    let idx = id.0 as usize;
    if table.len() <= idx {
        table.resize_with(idx + 1, || None);
    }
    table[idx] = Some(value);
}

fn is_valid_ident_str(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn unify_call_param(
    param: &Ty,
    actual: &Ty,
    subst: &mut [Option<Ty>],
) -> std::result::Result<bool, ()> {
    match param {
        Ty::TypeParam(idx) => {
            let slot = &mut subst[*idx as usize];
            if let Some(bound) = slot {
                if bound == actual {
                    Ok(false)
                } else if *bound == Ty::Any && actual.is_boxable_to_any() {
                    Ok(true)
                } else {
                    Err(())
                }
            } else if matches!(
                actual,
                Ty::Null | Ty::Void | Ty::Tuple(_) | Ty::Never | Ty::Error
            ) {
                Err(())
            } else {
                *slot = Some(actual.clone());
                Ok(false)
            }
        }
        Ty::Any => {
            if *actual == Ty::Any {
                Ok(false)
            } else if actual.is_boxable_to_any() {
                Ok(true)
            } else {
                Err(())
            }
        }
        Ty::Ptr(pi) => match actual {
            Ty::Ptr(ai) => {
                let _ = unify_call_param(pi, ai, subst)?;
                if substitute_ty_opt(pi, subst).as_ref() == Some(ai.as_ref()) {
                    Ok(false)
                } else {
                    Err(())
                }
            }
            Ty::Null => Ok(false),
            _ => Err(()),
        },
        Ty::Slice(pi) => match actual {
            Ty::Slice(ai) => {
                let _ = unify_call_param(pi, ai, subst)?;
                if substitute_ty_opt(pi, subst).as_ref() == Some(ai.as_ref()) {
                    Ok(false)
                } else {
                    Err(())
                }
            }
            Ty::Null => Ok(false),
            _ => Err(()),
        },
        _ => {
            if param == actual {
                Ok(false)
            } else {
                Err(())
            }
        }
    }
}

fn substitute_ty_opt(ty: &Ty, subst: &[Option<Ty>]) -> Option<Ty> {
    match ty {
        Ty::TypeParam(i) => subst.get(*i as usize).and_then(|o| o.clone()),
        Ty::Ptr(inner) => Some(Ty::Ptr(Box::new(substitute_ty_opt(inner, subst)?))),
        Ty::Slice(inner) => Some(Ty::Slice(Box::new(substitute_ty_opt(inner, subst)?))),
        Ty::Fn(ps, ret) => {
            let mut out = Vec::with_capacity(ps.len());
            for p in ps {
                out.push(substitute_ty_opt(p, subst)?);
            }
            let r = substitute_ty_opt(ret, subst)?;
            Some(Ty::Fn(out, Box::new(r)))
        }
        Ty::Closure(ps, ret) => {
            let mut out = Vec::with_capacity(ps.len());
            for p in ps {
                out.push(substitute_ty_opt(p, subst)?);
            }
            let r = substitute_ty_opt(ret, subst)?;
            Some(Ty::Closure(out, Box::new(r)))
        }
        Ty::Tuple(ts) => {
            let mut out = Vec::with_capacity(ts.len());
            for t in ts {
                out.push(substitute_ty_opt(t, subst)?);
            }
            Some(Ty::Tuple(out))
        }
        other => Some(other.clone()),
    }
}

fn substitute_ty(ty: &Ty, subst: &[Ty]) -> Ty {
    match ty {
        Ty::TypeParam(i) => subst.get(*i as usize).cloned().unwrap_or(Ty::Error),
        Ty::Ptr(inner) => Ty::Ptr(Box::new(substitute_ty(inner, subst))),
        Ty::Slice(inner) => Ty::Slice(Box::new(substitute_ty(inner, subst))),
        Ty::Fn(ps, ret) => Ty::Fn(
            ps.iter().map(|p| substitute_ty(p, subst)).collect(),
            Box::new(substitute_ty(ret, subst)),
        ),
        Ty::Closure(ps, ret) => Ty::Closure(
            ps.iter().map(|p| substitute_ty(p, subst)).collect(),
            Box::new(substitute_ty(ret, subst)),
        ),
        Ty::Tuple(ts) => Ty::Tuple(ts.iter().map(|t| substitute_ty(t, subst)).collect()),
        other => other.clone(),
    }
}

fn max_program_node_id(program: &Program) -> u32 {
    fn max_block(b: &Block, m: &mut u32) {
        for s in &b.stmts {
            max_stmt(s, m);
        }
        if let Some(t) = &b.tail {
            max_expr(t, m);
        }
    }
    fn max_stmt(s: &Stmt, m: &mut u32) {
        *m = (*m).max(s.id.0);
        match &s.kind {
            StmtKind::Block(b) | StmtKind::Loop { body: b } => max_block(b, m),
            StmtKind::While { cond, body } => {
                max_expr(cond, m);
                max_block(body, m);
            }
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(i) = init {
                    max_stmt(i, m);
                }
                if let Some(c) = cond {
                    max_expr(c, m);
                }
                if let Some(st) = step {
                    max_stmt(st, m);
                }
                max_block(body, m);
            }
            StmtKind::ForRange { iterable, body, .. } => {
                max_expr(iterable, m);
                max_block(body, m);
            }
            StmtKind::Let { init, .. } | StmtKind::MultiAssign { value: init, .. } => {
                max_expr(init, m);
            }
            StmtKind::Assign { target, value, .. } => {
                max_expr(target, m);
                max_expr(value, m);
            }
            StmtKind::Defer(e) | StmtKind::Delete(e) | StmtKind::Expr(e) => max_expr(e, m),
            StmtKind::Return(Some(e)) => max_expr(e, m),
            StmtKind::Label(_)
            | StmtKind::Goto(_)
            | StmtKind::Return(None)
            | StmtKind::Break
            | StmtKind::Continue => {}
        }
    }
    fn max_expr(e: &Expr, m: &mut u32) {
        *m = (*m).max(e.id.0);
        match &e.kind {
            ExprKind::Literal(_)
            | ExprKind::Ident(_)
            | ExprKind::Sizeof(_)
            | ExprKind::This
            | ExprKind::Super => {}
            ExprKind::Unary { expr, .. }
            | ExprKind::Cast { expr, .. }
            | ExprKind::Is { expr, .. } => max_expr(expr, m),
            ExprKind::Binary { lhs, rhs, .. } => {
                max_expr(lhs, m);
                max_expr(rhs, m);
            }
            ExprKind::Call { callee, args, .. } => {
                max_expr(callee, m);
                for a in args {
                    max_expr(a, m);
                }
            }
            ExprKind::Index { base, index } => {
                max_expr(base, m);
                max_expr(index, m);
            }
            ExprKind::Field { base, .. } => max_expr(base, m),
            ExprKind::StructLit { fields, .. } => {
                for f in fields {
                    max_expr(&f.value, m);
                }
            }
            ExprKind::EnumVariant { args, .. }
            | ExprKind::SliceLit(args)
            | ExprKind::Tuple(args)
            | ExprKind::New { args, .. } => {
                for a in args {
                    max_expr(a, m);
                }
            }
            ExprKind::Lambda(lam) => match &lam.body {
                LambdaBody::Block(b) => max_block(b, m),
                LambdaBody::Expr(ex) => max_expr(ex, m),
            },
            ExprKind::Block(b) => max_block(b, m),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                max_expr(cond, m);
                max_block(then_block, m);
                match else_branch {
                    Some(ElseBranch::Block(b)) => max_block(b, m),
                    Some(ElseBranch::If(ei)) => max_expr(ei, m),
                    None => {}
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                max_expr(scrutinee, m);
                for arm in arms {
                    max_expr(&arm.body, m);
                }
            }
        }
    }
    let mut m = 0u32;
    for item in &program.items {
        match item {
            Item::Fn(f) => match &f.body {
                FnBody::Block(b) => max_block(b, &mut m),
                FnBody::Expr(e) => max_expr(e, &mut m),
            },
            Item::Global(g) => max_expr(&g.init, &mut m),
            Item::Class(c) => {
                for f in &c.fields {
                    if let Some(init) = &f.init {
                        max_expr(init, &mut m);
                    }
                }
                if let Some(ctor) = &c.ctor {
                    for a in &ctor.super_args {
                        max_expr(a, &mut m);
                    }
                    max_block(&ctor.body, &mut m);
                }
                if let Some(dtor) = &c.dtor {
                    max_block(&dtor.body, &mut m);
                }
                for method in &c.methods {
                    match &method.decl.body {
                        FnBody::Block(b) => max_block(b, &mut m),
                        FnBody::Expr(e) => max_expr(e, &mut m),
                    }
                }
            }
            _ => {}
        }
    }
    m
}

fn clone_fn_decl_with_fresh_ids(decl: &FnDecl, next_id: &mut u32) -> FnDecl {
    fn alloc_id(next: &mut u32) -> NodeId {
        let id = NodeId(*next);
        *next += 1;
        id
    }
    fn clone_block(b: &Block, next: &mut u32) -> Block {
        Block {
            stmts: b.stmts.iter().map(|s| clone_stmt(s, next)).collect(),
            tail: b.tail.as_ref().map(|t| Box::new(clone_expr(t, next))),
            span: b.span,
        }
    }
    fn clone_stmt(s: &Stmt, next: &mut u32) -> Stmt {
        let id = alloc_id(next);
        let kind = match &s.kind {
            StmtKind::Block(b) => StmtKind::Block(clone_block(b, next)),
            StmtKind::Loop { body } => StmtKind::Loop {
                body: clone_block(body, next),
            },
            StmtKind::While { cond, body } => StmtKind::While {
                cond: clone_expr(cond, next),
                body: clone_block(body, next),
            },
            StmtKind::ForC {
                init,
                cond,
                step,
                body,
            } => StmtKind::ForC {
                init: init.as_ref().map(|i| Box::new(clone_stmt(i, next))),
                cond: cond.as_ref().map(|c| clone_expr(c, next)),
                step: step.as_ref().map(|st| Box::new(clone_stmt(st, next))),
                body: clone_block(body, next),
            },
            StmtKind::ForRange {
                name,
                ty,
                is_val,
                iterable,
                body,
            } => StmtKind::ForRange {
                name: name.clone(),
                ty: ty.clone(),
                is_val: *is_val,
                iterable: clone_expr(iterable, next),
                body: clone_block(body, next),
            },
            StmtKind::Label(i) => StmtKind::Label(i.clone()),
            StmtKind::Goto(i) => StmtKind::Goto(i.clone()),
            StmtKind::Let {
                name,
                ty,
                init,
                is_val,
            } => StmtKind::Let {
                name: name.clone(),
                ty: ty.clone(),
                init: clone_expr(init, next),
                is_val: *is_val,
            },
            StmtKind::Assign { target, op, value } => StmtKind::Assign {
                target: clone_expr(target, next),
                op: *op,
                value: clone_expr(value, next),
            },
            StmtKind::MultiAssign { names, value } => StmtKind::MultiAssign {
                names: names.clone(),
                value: clone_expr(value, next),
            },
            StmtKind::Defer(e) => StmtKind::Defer(clone_expr(e, next)),
            StmtKind::Delete(e) => StmtKind::Delete(clone_expr(e, next)),
            StmtKind::Return(e) => StmtKind::Return(e.as_ref().map(|x| clone_expr(x, next))),
            StmtKind::Break => StmtKind::Break,
            StmtKind::Continue => StmtKind::Continue,
            StmtKind::Expr(e) => StmtKind::Expr(clone_expr(e, next)),
        };
        Stmt {
            id,
            kind,
            span: s.span,
        }
    }
    fn clone_expr(e: &Expr, next: &mut u32) -> Expr {
        let id = alloc_id(next);
        let kind = match &e.kind {
            ExprKind::Literal(l) => ExprKind::Literal(l.clone()),
            ExprKind::Ident(i) => ExprKind::Ident(i.clone()),
            ExprKind::Unary { op, expr } => ExprKind::Unary {
                op: *op,
                expr: Box::new(clone_expr(expr, next)),
            },
            ExprKind::Binary { op, lhs, rhs } => ExprKind::Binary {
                op: *op,
                lhs: Box::new(clone_expr(lhs, next)),
                rhs: Box::new(clone_expr(rhs, next)),
            },
            ExprKind::Call {
                callee,
                type_args,
                args,
            } => ExprKind::Call {
                callee: Box::new(clone_expr(callee, next)),
                type_args: type_args.clone(),
                args: args.iter().map(|a| clone_expr(a, next)).collect(),
            },
            ExprKind::Index { base, index } => ExprKind::Index {
                base: Box::new(clone_expr(base, next)),
                index: Box::new(clone_expr(index, next)),
            },
            ExprKind::Field { base, name } => ExprKind::Field {
                base: Box::new(clone_expr(base, next)),
                name: name.clone(),
            },
            ExprKind::StructLit { ty, fields } => ExprKind::StructLit {
                ty: ty.clone(),
                fields: fields
                    .iter()
                    .map(|f| crate::ast::FieldInit {
                        name: f.name.clone(),
                        value: clone_expr(&f.value, next),
                    })
                    .collect(),
            },
            ExprKind::EnumVariant {
                enum_name,
                variant,
                args,
            } => ExprKind::EnumVariant {
                enum_name: enum_name.clone(),
                variant: variant.clone(),
                args: args.iter().map(|a| clone_expr(a, next)).collect(),
            },
            ExprKind::SliceLit(items) => {
                ExprKind::SliceLit(items.iter().map(|a| clone_expr(a, next)).collect())
            }
            ExprKind::Tuple(items) => {
                ExprKind::Tuple(items.iter().map(|a| clone_expr(a, next)).collect())
            }
            ExprKind::Cast { expr, ty } => ExprKind::Cast {
                expr: Box::new(clone_expr(expr, next)),
                ty: ty.clone(),
            },
            ExprKind::Is { expr, ty } => ExprKind::Is {
                expr: Box::new(clone_expr(expr, next)),
                ty: ty.clone(),
            },
            ExprKind::This => ExprKind::This,
            ExprKind::Super => ExprKind::Super,
            ExprKind::New {
                class_name,
                type_args,
                args,
            } => ExprKind::New {
                class_name: class_name.clone(),
                type_args: type_args.clone(),
                args: args.iter().map(|a| clone_expr(a, next)).collect(),
            },
            ExprKind::Sizeof(t) => ExprKind::Sizeof(t.clone()),
            ExprKind::Lambda(lam) => ExprKind::Lambda(LambdaExpr {
                params: lam.params.clone(),
                ret: lam.ret.clone(),
                body: match &lam.body {
                    LambdaBody::Block(b) => LambdaBody::Block(clone_block(b, next)),
                    LambdaBody::Expr(ex) => LambdaBody::Expr(Box::new(clone_expr(ex, next))),
                },
            }),
            ExprKind::Block(b) => ExprKind::Block(clone_block(b, next)),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => ExprKind::If {
                cond: Box::new(clone_expr(cond, next)),
                then_block: clone_block(then_block, next),
                else_branch: else_branch.as_ref().map(|eb| match eb {
                    ElseBranch::Block(b) => ElseBranch::Block(clone_block(b, next)),
                    ElseBranch::If(ei) => ElseBranch::If(Box::new(clone_expr(ei, next))),
                }),
            },
            ExprKind::Match { scrutinee, arms } => ExprKind::Match {
                scrutinee: Box::new(clone_expr(scrutinee, next)),
                arms: arms
                    .iter()
                    .map(|a| MatchArm {
                        pattern: a.pattern.clone(),
                        body: clone_expr(&a.body, next),
                        span: a.span,
                    })
                    .collect(),
            },
        };
        Expr {
            id,
            kind,
            span: e.span,
        }
    }

    FnDecl {
        vis: decl.vis,
        export_abi: decl.export_abi.clone(),
        name: decl.name.clone(),
        type_params: decl.type_params.clone(),
        params: decl.params.clone(),
        ret: decl.ret.clone(),
        body: match &decl.body {
            FnBody::Block(b) => FnBody::Block(clone_block(b, next_id)),
            FnBody::Expr(e) => FnBody::Expr(Box::new(clone_expr(e, next_id))),
        },
        span: decl.span,
    }
}

impl fmt::Display for StructId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "struct#{}", self.0)
    }
}

impl fmt::Display for EnumId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "enum#{}", self.0)
    }
}

impl fmt::Display for FnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fn#{}", self.0)
    }
}

impl fmt::Display for GlobalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "global#{}", self.0)
    }
}

impl fmt::Display for SymbolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sym#{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;
    use crate::span::{FileId, SourceMap};

    fn analyze_ok(source: &str) -> (Program, Analysis) {
        let mut map = SourceMap::new();
        let file = map.add_file("test.zx", source);
        let program = match parser::parse(file, source) {
            Ok(program) => program,
            Err(diags) => panic!("parse failed:\n{}", diags.render(&map)),
        };
        match analyze(&program) {
            Ok(analysis) => (program, analysis),
            Err(diags) => panic!("sema failed:\n{}", diags.render(&map)),
        }
    }

    fn analyze_err(source: &str) -> Diagnostics {
        let mut map = SourceMap::new();
        let file = map.add_file("test.zx", source);
        let program = match parser::parse(file, source) {
            Ok(program) => program,
            Err(diags) => panic!("parse failed:\n{}", diags.render(&map)),
        };
        match analyze(&program) {
            Ok(_) => panic!("expected sema error, but analysis succeeded"),
            Err(diags) => diags,
        }
    }

    fn assert_has_code(diags: &Diagnostics, code: &str) {
        assert!(
            diags.iter().any(|d| d.code == Some(code)),
            "expected diagnostic code {code}, got: {:#?}",
            diags.items
        );
    }

    #[test]
    fn analyzes_minimal_main_and_forward_references() {
        let (_, analysis) = analyze_ok(
            r#"
            fn main() => int {
                return helper(20, 22);
            }
            fn helper(int a, int b) => int => a + b;
            "#,
        );
        assert_eq!(analysis.functions.len(), 2);
        assert_eq!(analysis.entry_fn, Some(FnId(0)));
        assert!(analysis.functions[0].is_main);
    }

    #[test]
    fn analyzes_void_main_and_optional_require_main() {
        let (_, analysis) = analyze_ok("fn main() => void {}");
        assert_eq!(analysis.entry_fn, Some(FnId(0)));

        let program = parser::parse(FileId(0), "fn add(int a, int b) => int => a + b;").unwrap();
        let err = analyze(&program).unwrap_err();
        assert_has_code(&err, codes::INVALID_MAIN);

        let lib_analysis = analyze_with_options(
            &program,
            AnalyzeOptions {
                require_main: false,
            },
        )
        .unwrap();
        assert_eq!(lib_analysis.entry_fn, None);
    }

    #[test]
    fn rejects_invalid_main_signatures() {
        let diags = analyze_err("fn main(int argc) => int { return argc; }");
        assert_has_code(&diags, codes::INVALID_MAIN);

        let diags = analyze_err("fn main() => bool { return true; }");
        assert_has_code(&diags, codes::INVALID_MAIN);

        let diags = analyze_err(r#"@extern("c") fn main() => int;"#);
        assert_has_code(&diags, codes::INVALID_MAIN);
    }

    #[test]
    fn rejects_duplicate_top_level_and_member_declarations() {
        let diags = analyze_err(
            r#"
            struct Foo { int x; }
            fn Foo() => void {}
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::DUPLICATE_DECL);

        let diags = analyze_err(
            r#"
            struct Pair { int a; int a; }
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::DUPLICATE_DECL);

        let diags = analyze_err(
            r#"
            enum Color { Red, Red }
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::DUPLICATE_DECL);

        let diags = analyze_err(
            r#"
            fn f(int x, int x) => int => x;
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::DUPLICATE_DECL);
    }

    #[test]
    fn rejects_empty_struct_and_enum() {
        let diags = analyze_err("struct Empty {} fn main() => void {}");
        assert_has_code(&diags, codes::INVALID_TYPE);

        let diags = analyze_err("enum Empty {} fn main() => void {}");
        assert_has_code(&diags, codes::INVALID_TYPE);
    }

    #[test]
    fn detects_direct_and_mutual_recursive_value_types_while_allowing_pointers() {
        let diags = analyze_err(
            r#"
            struct Bad { Bad next; }
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::INVALID_TYPE);

        let diags = analyze_err(
            r#"
            struct A { B b; }
            enum B { Wrap(A), None }
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::INVALID_TYPE);

        analyze_ok(
            r#"
            struct Node { int value; *Node next; []Node children; }
            enum Tree { Leaf(int), Branch(*Tree) }
            fn main() => void {}
            "#,
        );
    }

    #[test]
    fn resolves_implicit_declarations_assignments_shadowing_and_val() {
        let (program, analysis) = analyze_ok(
            r#"
            fn main() => int {
                x = 1;
                x = x + 2;
                val y = 10;
                {
                    int x = 100;
                    x += y;
                }
                return x + y;
            }
            "#,
        );

        let Item::Fn(main_fn) = &program.items[0] else {
            panic!("expected main fn");
        };
        let FnBody::Block(block) = &main_fn.body else {
            panic!("expected block");
        };
        assert!(matches!(
            analysis.assign_resolution(block.stmts[0].id),
            Some(AssignResolution::ImplicitDecl(_))
        ));
        assert_eq!(
            analysis.assign_resolution(block.stmts[1].id),
            Some(AssignResolution::Assign)
        );
    }

    #[test]
    fn rejects_val_reassignment_and_undeclared_compound_assignment() {
        let diags = analyze_err(
            r#"
            fn main() => void {
                val x = 1;
                x = 2;
            }
            "#,
        );
        assert_has_code(&diags, codes::IMMUTABLE_ASSIGN);

        let diags = analyze_err(
            r#"
            fn main() => void {
                x += 1;
            }
            "#,
        );
        assert_has_code(&diags, codes::UNDECLARED_IDENT);
    }

    #[test]
    fn rejects_duplicate_local_in_same_scope() {
        let diags = analyze_err(
            r#"
            fn main() => void {
                int x = 1;
                int x = 2;
            }
            "#,
        );
        assert_has_code(&diags, codes::DUPLICATE_DECL);
    }

    #[test]
    fn enforces_null_and_empty_slice_inference_rules() {
        let diags = analyze_err(
            r#"
            fn main() => void {
                x = null;
            }
            "#,
        );
        assert_has_code(&diags, codes::CANNOT_INFER_TYPE);

        let diags = analyze_err(
            r#"
            fn main() => void {
                val x = [];
            }
            "#,
        );
        assert_has_code(&diags, codes::CANNOT_INFER_TYPE);

        analyze_ok(
            r#"
            struct Node { int v; *Node next; }
            fn main() => void {
                *Node p = null;
                []u8 buf = [];
                p = null;
                buf = [];
                if p == null && null == p && buf == null {}
            }
            "#,
        );
    }

    #[test]
    fn contextual_u8_literals_and_range_check() {
        analyze_ok(
            r#"
            val u8 OP_ADD = 0x01;
            fn main() => void {
                []u8 data = [1, 2, 255];
                u8 x = data[0] + 1;
                bool ok = x < 200 && 10 < x;
            }
            "#,
        );

        let diags = analyze_err(
            r#"
            fn main() => void {
                u8 x = 256;
            }
            "#,
        );
        assert_has_code(&diags, codes::TYPE_MISMATCH);
    }

    #[test]
    fn marks_pointer_auto_deref_and_rejects_double_pointer_field() {
        let (program, analysis) = analyze_ok(
            r#"
            struct Node { int value; *Node next; }
            fn read(Node a, *Node b, str s, []u8 buf) => int {
                return a.value + b.value + s.len + buf.len + buf.cap;
            }
            fn main() => void {}
            "#,
        );

        let mut saw_dot = false;
        let mut saw_arrow = false;
        let mut saw_str_len = false;
        for access in analysis.field_accesses.iter().flatten() {
            match access.kind {
                FieldKind::StructField(_) if !access.needs_arrow => saw_dot = true,
                FieldKind::StructField(_) if access.needs_arrow => saw_arrow = true,
                FieldKind::Builtin(BuiltinField::StrLen) => saw_str_len = true,
                _ => {}
            }
        }
        assert!(saw_dot && saw_arrow && saw_str_len);
        assert_eq!(program.items.len(), 3);

        let diags = analyze_err(
            r#"
            struct Node { int value; }
            fn bad(**Node pp) => int => pp.value;
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::INVALID_FIELD);
    }

    #[test]
    fn validates_lvalues_and_readonly_properties() {
        let diags = analyze_err(
            r#"
            fn main() => void {
                str s = "hi";
                s[0] = 65;
            }
            "#,
        );
        assert_has_code(&diags, codes::IMMUTABLE_ASSIGN);

        let diags = analyze_err(
            r#"
            fn main() => void {
                str s = "hi";
                s.len = 10;
            }
            "#,
        );
        assert_has_code(&diags, codes::IMMUTABLE_ASSIGN);

        let diags = analyze_err(
            r#"
            fn main() => void {
                *int p = &(1 + 2);
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_LVALUE);
    }

    #[test]
    fn checks_multi_assign_destructuring_and_errors() {
        let (program, analysis) = analyze_ok(
            r#"
            fn divmod(int a, int b) => (int, int) => (a / b, a % b);
            fn main() => int {
                int q = 0;
                q, r = divmod(10, 3);
                return q + r;
            }
            "#,
        );
        let Item::Fn(main_fn) = &program.items[1] else {
            panic!("expected main");
        };
        let FnBody::Block(block) = &main_fn.body else {
            panic!("expected block");
        };
        let targets = analysis.multi_assign(block.stmts[1].id).unwrap();
        assert_eq!(targets.len(), 2);
        assert!(!targets[0].is_decl);
        assert!(targets[1].is_decl);

        let diags = analyze_err(
            r#"
            fn divmod(int a, int b) => (int, int) => (a / b, a % b);
            fn main() => void {
                a, b, c = divmod(10, 3);
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_MULTI_ASSIGN);

        let diags = analyze_err(
            r#"
            fn divmod(int a, int b) => (int, int) => (a / b, a % b);
            fn main() => void {
                a, a = divmod(10, 3);
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_MULTI_ASSIGN);
    }

    #[test]
    fn checks_struct_literals_and_enum_constructors() {
        let diags = analyze_err(
            r#"
            struct Point { int x; int y; }
            fn main() => void {
                Point p = Point { x: 1 };
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_STRUCT_LITERAL);

        let diags = analyze_err(
            r#"
            enum Value { Nil, Int(int) }
            fn main() => void {
                Value a = Value::Int;
                Value b = Value::Nil(1);
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_ENUM_VARIANT);
    }

    #[test]
    fn checks_match_exhaustiveness_and_variant_resolution() {
        let (_, analysis) = analyze_ok(
            r#"
            enum Value { Nil, Int(int), Str(str) }
            fn eval(Value v) => int {
                return match v {
                    Nil => 0,
                    Int(n) => n,
                    Str(s) => s.len,
                };
            }
            fn main() => int => eval(Value::Int(5));
            "#,
        );
        let plan = analysis
            .match_plans
            .iter()
            .flatten()
            .next()
            .expect("match plan");
        assert_eq!(plan.arms.len(), 3);
        assert!(matches!(
            plan.arms[0],
            ResolvedPattern::EnumVariant {
                variant_index: 0,
                binding: None,
                ..
            }
        ));
        assert!(matches!(
            plan.arms[1],
            ResolvedPattern::EnumVariant {
                variant_index: 1,
                binding: Some(_),
                ..
            }
        ));

        let diags = analyze_err(
            r#"
            enum Value { Nil, Int(int) }
            fn eval(Value v) => int => match v {
                Nil => 0,
            };
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::NON_EXHAUSTIVE_MATCH);

        let diags = analyze_err(
            r#"
            fn classify(int n) => int => match n {
                0 => 1,
                1 => 2,
            };
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::NON_EXHAUSTIVE_MATCH);
    }

    #[test]
    fn lifts_non_capturing_lambdas_and_rejects_captures() {
        let (_, analysis) = analyze_ok(
            r#"
            val int SCALE = 2;
            fn helper(int x) => int => x + SCALE;
            fn main() => int {
                f = (int x) => int {
                    g = (int y) => int => helper(y);
                    return g(x);
                };
                direct = ((int z) => int => z * 3)(4);
                return f(direct);
            }
            "#,
        );

        let lifted: Vec<&FunctionInfo> = analysis
            .functions
            .iter()
            .filter(|f| f.is_lifted())
            .collect();
        assert_eq!(lifted.len(), 3);
        assert_eq!(lifted[0].name, "__lambda_0");
        assert_eq!(lifted[1].name, "__lambda_1");
        assert_eq!(lifted[2].name, "__lambda_2");

        assert!(analysis
            .call_targets
            .iter()
            .flatten()
            .any(|t| matches!(t, CallTarget::Lambda(_))));
        assert!(analysis
            .call_targets
            .iter()
            .flatten()
            .any(|t| matches!(t, CallTarget::Indirect(_))));

        // Capturing lambdas infer `Fn(...) => R` and work for both read and write captures.
        let (_, cap_analysis) = analyze_ok(
            r#"
            fn main() => int {
                int local = 7;
                f = (int x) => int => x + local;
                g = (int x) => void { local = x; };
                g(10);
                return f(1);
            }
            "#,
        );
        assert!(cap_analysis
            .functions
            .iter()
            .any(|f| !f.captures.is_empty()));

        // Assigning a capturing lambda to a bare `fn` pointer type must still error with E0217.
        let diags = analyze_err(
            r#"
            fn main() => int {
                int local = 7;
                (int) => int f = (int x) => int => x + local;
                return f(1);
            }
            "#,
        );
        assert_has_code(&diags, codes::LAMBDA_CAPTURE);

        let diags = analyze_err(
            r#"
            fn main() => int {
                int local = 7;
                fn(int) => void f = (int x) => void {
                    local = x;
                };
                f(1);
                return local;
            }
            "#,
        );
        assert_has_code(&diags, codes::LAMBDA_CAPTURE);
    }

    #[test]
    fn collects_defer_plans_in_lifo_order_and_rejects_invalid_defers() {
        let (program, analysis) = analyze_ok(
            r#"
            fn close(int id) => void {}
            fn work(bool early) => int {
                defer close(1);
                if early {
                    return 10;
                }
                defer close(2);
                {
                    defer close(3);
                    if !early {
                        return 20;
                    }
                }
                return 30;
            }
            fn main() => int => work(true);
            "#,
        );

        let Item::Fn(work_fn) = &program.items[1] else {
            panic!("expected work");
        };
        let FnBody::Block(block) = &work_fn.body else {
            panic!("expected block");
        };
        let d1 = block.stmts[0].id;
        let d2 = block.stmts[2].id;
        let StmtKind::Expr(Expr {
            kind: ExprKind::Block(inner),
            ..
        }) = &block.stmts[3].kind
        else {
            panic!("expected nested block expression statement");
        };
        let d3 = inner.stmts[0].id;

        // First return (inside `if early`): only d1 is active.
        // Second return (inside nested block): d3, then d2, then d1.
        // Nested block normal exit: d3.
        // Final return: d2, then d1.
        // Function exit: d2, then d1.
        let return_plans: Vec<&DeferPlan> = analysis
            .defer_plans
            .iter()
            .filter(|p| matches!(p.exit, DeferExitKind::Return(_)))
            .collect();
        assert_eq!(return_plans.len(), 3);
        assert_eq!(return_plans[0].defer_stmts, vec![d1]);
        assert_eq!(return_plans[1].defer_stmts, vec![d3, d2, d1]);
        assert_eq!(return_plans[2].defer_stmts, vec![d2, d1]);

        let block_plans: Vec<&DeferPlan> = analysis
            .defer_plans
            .iter()
            .filter(|p| matches!(p.exit, DeferExitKind::BlockExit(_)))
            .collect();
        assert_eq!(block_plans.len(), 1);
        assert_eq!(block_plans[0].defer_stmts, vec![d3]);

        let diags = analyze_err(
            r#"
            fn close(int id) => void {}
            fn main() => void {
                if true {
                    defer close(1);
                }
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_DEFER);

        let diags = analyze_err(
            r#"
            fn main() => void {
                int x = 1;
                defer x;
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_DEFER);
    }

    #[test]
    fn checks_control_flow_and_definite_return() {
        let diags = analyze_err(
            r#"
            fn main() => void {
                break;
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_CONTROL_FLOW);

        let diags = analyze_err(
            r#"
            fn bad(bool flag) => int {
                if flag {
                    return 1;
                }
            }
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::INVALID_CONTROL_FLOW);

        analyze_ok(
            r#"
            fn good(bool flag) => int {
                if flag {
                    return 1;
                } else {
                    return 2;
                }
            }
            fn main() => int => good(true);
            "#,
        );
    }

    #[test]
    fn checks_globals_const_exprs_and_extern_abi() {
        analyze_ok(
            r#"
            val int A = 10;
            val int B = A + 5;
            int MUT = B * 2;
            fn main() => int => MUT;
            "#,
        );

        let diags = analyze_err(
            r#"
            fn compute() => int => 1;
            val int X = compute();
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::NON_CONST_GLOBAL);

        let diags = analyze_err(
            r#"
            val int A = B;
            val int B = A;
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::NON_CONST_GLOBAL);

        let diags = analyze_err(
            r#"
            @extern("rust") fn foo() => void;
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::INVALID_EXTERN);

        let diags = analyze_err(
            r#"
            @extern("c") fn pair() => (int, int);
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::INVALID_EXTERN);
    }

    #[test]
    fn validates_casts_and_sizeof() {
        analyze_ok(
            r#"
            struct Node { int v; }
            @extern("c") fn alloc(int n) => *u8;
            fn main() => int {
                *Node p = alloc(sizeof(Node)) as *Node;
                bool b = 1 as bool;
                return b as int + sizeof(*Node);
            }
            "#,
        );

        let diags = analyze_err(
            r#"
            struct Node { int v; }
            fn main() => void {
                Node n = Node { v: 1 };
                int x = n as int;
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_CAST);
    }

    #[test]
    fn validates_calls_and_indexing_errors() {
        let diags = analyze_err(
            r#"
            fn add(int a, int b) => int => a + b;
            fn main() => void {
                int x = 1;
                x(2);
                add(1);
            }
            "#,
        );
        assert_eq!(
            diags
                .iter()
                .filter(|d| d.code == Some(codes::INVALID_CALL))
                .count(),
            2
        );

        let diags = analyze_err(
            r#"
            fn main() => void {
                int n = 42;
                int bad1 = n[0];
                []int xs = [1, 2];
                int bad2 = xs[true];
            }
            "#,
        );
        assert_eq!(
            diags
                .iter()
                .filter(|d| d.code == Some(codes::INVALID_INDEX))
                .count(),
            2
        );
    }

    #[test]
    fn isolates_lambda_loop_and_defer_contexts_and_checks_bool_match() {
        analyze_ok(
            r#"
            fn cleanup() => void {}
            fn bool_to_int(bool b) => int => match b {
                true => 1,
                false => 0,
            };
            fn main() => int {
                if true {
                    f = () => void {
                        defer cleanup();
                    };
                    f();
                }
                return bool_to_int(true);
            }
            "#,
        );

        let diags = analyze_err(
            r#"
            fn main() => void {
                while true {
                    f = () => void {
                        break;
                    };
                    f();
                }
            }
            "#,
        );
        assert_has_code(&diags, codes::INVALID_CONTROL_FLOW);

        let diags = analyze_err(
            r#"
            fn bad(bool b) => int => match b {
                true => 1,
            };
            fn main() => void {}
            "#,
        );
        assert_has_code(&diags, codes::NON_EXHAUSTIVE_MATCH);
    }

    #[test]
    fn collects_multiple_diagnostics_in_source_order() {
        let diags = analyze_err(
            r#"
            fn first() => void {
                int a = unknown_a;
            }
            fn second() => void {
                int b = unknown_b;
            }
            fn main() => void {}
            "#,
        );
        assert_eq!(diags.len(), 2);
        assert!(diags.items[0].message.contains("unknown_a"));
        assert!(diags.items[1].message.contains("unknown_b"));
        assert!(diags.items[0].span.unwrap().start < diags.items[1].span.unwrap().start);
    }

    #[test]
    fn checks_loop_for_goto_inc_dec_and_errors() {
        // Positive: diverging `loop` & `for ;;`, C/C++ `for`, `*T` pointer range,
        // `++`/`--` on int/u8, forward/backward `goto` with LIFO `defer` plan.
        let (_, analysis) = analyze_ok(
            r#"
            fn cleanup_fn() => void {}
            fn diverge_loop() => int {
                int i = 0;
                loop {
                    if i > 3 { return i; }
                    i++;
                }
            }
            fn diverge_for() => int {
                for ;; {
                    return 7;
                }
            }
            fn main() => int {
                int acc = 0;
                for int i = 0; i < 4; i++ {
                    acc += i;
                }
                for (int i = 0; i < 2; ++i) {
                    acc += i;
                }
                []int xs = [1, 2, 3];
                for x : xs { acc += x; }
                for *int p : xs { (*p)++; }
                for val ch : "hi" { acc += ch as int; }
                u8 b = 1;
                b++;
                --b;
                {
                    defer cleanup_fn();
                    if acc > 0 { goto done; }
                }
                done:
                return acc + diverge_loop() + diverge_for();
            }
            "#,
        );
        assert!(
            analysis
                .defer_plans
                .iter()
                .any(|p| matches!(p.exit, DeferExitKind::Goto(_))),
            "expected a DeferExitKind::Goto plan"
        );

        // Negative: non-iterable in range-for -> E0202
        let d = analyze_err("fn main() => void { for x : 123 {} }");
        assert_has_code(&d, codes::TYPE_MISMATCH);

        // Negative: wrong element type -> E0202
        let d = analyze_err("fn main() => void { []int a = [1]; for str s : a {} }");
        assert_has_code(&d, codes::TYPE_MISMATCH);

        // Negative: mutating `val` loop variable with `++` -> E0204
        let d = analyze_err("fn main() => void { []int a = [1]; for val x : a { x++; } }");
        assert_has_code(&d, codes::IMMUTABLE_ASSIGN);

        // Negative: `++` on non-lvalue -> E0205
        let d = analyze_err("fn main() => void { int x = (1 + 2)++; }");
        assert_has_code(&d, codes::INVALID_LVALUE);

        // Negative: duplicate label -> E0201
        let d = analyze_err("fn main() => void { a: a: }");
        assert_has_code(&d, codes::DUPLICATE_DECL);

        // Negative: undeclared label -> E0214
        let d = analyze_err("fn main() => void { goto missing; }");
        assert_has_code(&d, codes::INVALID_CONTROL_FLOW);

        // Negative: goto into nested block -> E0214
        let d = analyze_err("fn main() => void { goto inside; { inside: } }");
        assert_has_code(&d, codes::INVALID_CONTROL_FLOW);

        // Negative: forward goto across defer registration -> E0218
        let d = analyze_err("fn f() => void {} fn main() => void { goto skip; defer f(); skip: }");
        assert_has_code(&d, codes::INVALID_DEFER);
    }

    #[test]
    fn checks_implicit_returns_generics_overloads_variadics_any_and_printf() {
        let src = r#"
            @extern("native") fn print(str s) => void;
            fn printf(any v) {
                match v {
                    str s => print(s),
                    int n => {},
                    u8 b => {},
                    float f => {},
                    bool ok => {},
                }
            }
            fn printf(str fmt, ...any args) {
                for a : args { printf(a); }
            }
            fn id<T>(T x) { return x; }
            fn add(int a, int b) { return a + b; }
            fn add(float a, float b) => a + b;
            fn sum(...int xs) {
                int s = 0;
                for x : xs { s += x; }
                return s;
            }
            fn main() {
                int x = id(10);
                str s = id("ok");
                int a = add(x, sum(1, 2, 3));
                float b = add(1.5, 2.5);
                printf(a);
                printf("{s}");
                printf("x={}, b={}", x, b);
                return 0;
            }
        "#;
        let (_prog, analysis) = analyze_ok(src);
        let main_fn = analysis
            .functions
            .iter()
            .find(|f| f.name == "main")
            .unwrap();
        assert_eq!(main_fn.ret, Ty::Int);
        assert!(analysis
            .functions
            .iter()
            .any(|f| matches!(f.kind, FunctionKind::Monomorphized { .. })));
        assert!(analysis.variadic_calls.iter().any(|v| v.is_some()));
        assert!(analysis.printf_interps.iter().any(|p| p.is_some()));

        // Negative: non-exhaustive `match any` missing float/bool
        let d = analyze_err(
            "fn f(any v) { match v { str s => {}, int n => {} } } fn main() => int => 0;",
        );
        assert_has_code(&d, codes::NON_EXHAUSTIVE_MATCH);

        // Negative: printf missing var
        let d = analyze_err("fn printf(str fmt, ...any args) {} fn main() => int { printf(\"{missing}\"); return 0; }");
        assert_has_code(&d, codes::UNDECLARED_IDENT);
    }

    #[test]
    fn recursive_call_with_inferred_return_reports_e0222() {
        let d = analyze_err(
            "fn f(int n) { if n <= 0 { return 0; } return f(n - 1) + 1; } fn main() => int => f(3);",
        );
        assert_has_code(&d, codes::RECURSIVE_INFERRED_RETURN);
    }
}
