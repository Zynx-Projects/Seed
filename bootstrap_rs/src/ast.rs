//! Abstract syntax tree for Zynx v0.1.
//!
//! The tree mirrors the grammar in `docs/grammar.md`. Every expression and
//! statement carries a [`NodeId`]; the parser assigns ids from one monotonic
//! counter and Sema uses them as indices into ordered side tables. Keeping the
//! AST declarative (no resolved types or symbols here) makes both later stages
//! and the eventual Zynx translation easier to reason about.

use std::fmt;

use crate::span::Span;

/// Monotonic identifier shared by expression and statement nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

/// An identifier plus the span it was parsed from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

impl Ident {
    pub fn new(name: impl Into<String>, span: Span) -> Self {
        Self {
            name: name.into(),
            span,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// A whole source file after parsing.
#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub items: Vec<Item>,
}

impl Program {
    pub fn new(items: Vec<Item>) -> Self {
        Self { items }
    }
}

/// Visibility modifier for class members and top-level items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Private,
    Protected,
    Pub,
}

/// Top-level declaration.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Import(ImportDecl),
    Link(LinkDecl),
    Fn(FnDecl),
    ExternFn(ExternFnDecl),
    Struct(StructDecl),
    Enum(EnumDecl),
    Class(ClassDecl),
    Interface(InterfaceDecl),
    Global(GlobalDecl),
}

impl Item {
    pub fn span(&self) -> Span {
        match self {
            Self::Import(item) => item.span,
            Self::Link(item) => item.span,
            Self::Fn(item) => item.span,
            Self::ExternFn(item) => item.span,
            Self::Struct(item) => item.span,
            Self::Enum(item) => item.span,
            Self::Class(item) => item.span,
            Self::Interface(item) => item.span,
            Self::Global(item) => item.span,
        }
    }
}

/// Top-level `import "<path>";` module directive.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportDecl {
    pub path: String,
    pub span: Span,
}

/// Top-level `@extern("c") link "<lib>";` library link directive.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkDecl {
    pub abi: String,
    pub lib: String,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FnDecl {
    pub vis: Visibility,
    pub export_abi: Option<String>,
    pub name: Ident,
    pub type_params: Vec<Ident>,
    pub params: Vec<Param>,
    pub ret: Option<Type>,
    pub body: FnBody,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExternFnDecl {
    /// The string inside `@extern("...")`; Sema accepts `"native"` and `"c"`.
    pub abi: String,
    pub name: Ident,
    pub params: Vec<Param>,
    pub ret: Option<Type>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StructDecl {
    pub name: Ident,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldDecl {
    pub name: Ident,
    pub ty: Type,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnumDecl {
    pub name: Ident,
    pub variants: Vec<EnumVariantDecl>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnumVariantDecl {
    pub name: Ident,
    pub payload: Option<Type>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct InterfaceDecl {
    pub vis: Visibility,
    pub name: Ident,
    pub parents: Vec<Ident>,
    pub methods: Vec<InterfaceMethod>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct InterfaceMethod {
    pub name: Ident,
    pub params: Vec<Param>,
    pub ret: Option<Type>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClassDecl {
    pub vis: Visibility,
    pub name: Ident,
    pub type_params: Vec<Ident>,
    pub bases: Vec<Ident>,
    pub fields: Vec<ClassField>,
    pub methods: Vec<ClassMethod>,
    pub ctor: Option<ClassCtor>,
    pub dtor: Option<ClassDtor>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClassField {
    pub vis: Visibility,
    pub is_static: bool,
    pub is_val: bool,
    pub name: Ident,
    pub ty: Type,
    pub init: Option<Expr>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClassMethod {
    pub vis: Visibility,
    pub is_static: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub decl: FnDecl,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClassCtor {
    pub vis: Visibility,
    pub params: Vec<Param>,
    pub super_args: Vec<Expr>,
    pub has_super: bool,
    pub body: Block,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClassDtor {
    pub vis: Visibility,
    pub body: Block,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GlobalDecl {
    pub name: Ident,
    /// `None` only for `val name = expr;`; Sema requires a type when the
    /// initializer cannot be inferred (notably `null` / empty slices).
    pub ty: Option<Type>,
    pub is_val: bool,
    pub init: Expr,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Param {
    pub name: Ident,
    pub ty: Type,
    pub is_variadic: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum FnBody {
    Block(Block),
    Expr(Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    /// Trailing expression without a semicolon: the block's value.
    pub tail: Option<Box<Expr>>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Stmt {
    pub id: NodeId,
    pub kind: StmtKind,
    pub span: Span,
}

impl Stmt {
    pub fn new(id: NodeId, kind: StmtKind, span: Span) -> Self {
        Self { id, kind, span }
    }

    pub fn span(&self) -> Span {
        self.span
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum StmtKind {
    Block(Block),
    Loop {
        body: Block,
    },
    While {
        cond: Expr,
        body: Block,
    },
    ForC {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        step: Option<Box<Stmt>>,
        body: Block,
    },
    ForRange {
        name: Ident,
        ty: Option<Type>,
        is_val: bool,
        iterable: Expr,
        body: Block,
    },
    Label(Ident),
    Goto(Ident),
    Let {
        name: Ident,
        ty: Option<Type>,
        init: Expr,
        is_val: bool,
    },
    Assign {
        target: Expr,
        op: AssignOp,
        value: Expr,
    },
    MultiAssign {
        names: Vec<Ident>,
        value: Expr,
    },
    Defer(Expr),
    Delete(Expr),
    Return(Option<Expr>),
    Break,
    Continue,
    Expr(Expr),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Expr {
    pub id: NodeId,
    pub kind: ExprKind,
    pub span: Span,
}

impl Expr {
    pub fn new(id: NodeId, kind: ExprKind, span: Span) -> Self {
        Self { id, kind, span }
    }

    pub fn span(&self) -> Span {
        self.span
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ExprKind {
    Literal(Literal),
    Ident(Ident),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        type_args: Vec<Type>,
        args: Vec<Expr>,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Field {
        base: Box<Expr>,
        name: Ident,
    },
    StructLit {
        ty: Ident,
        fields: Vec<FieldInit>,
    },
    EnumVariant {
        enum_name: Ident,
        variant: Ident,
        /// v0.1 variants carry zero or one payload value.
        args: Vec<Expr>,
    },
    SliceLit(Vec<Expr>),
    Tuple(Vec<Expr>),
    Cast {
        expr: Box<Expr>,
        ty: Type,
    },
    Is {
        expr: Box<Expr>,
        ty: Type,
    },
    This,
    Super,
    New {
        class_name: Ident,
        type_args: Vec<Type>,
        args: Vec<Expr>,
    },
    Sizeof(Type),
    Lambda(LambdaExpr),
    Block(Block),
    If {
        cond: Box<Expr>,
        then_block: Block,
        else_branch: Option<ElseBranch>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldInit {
    pub name: Ident,
    pub value: Expr,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LambdaExpr {
    pub params: Vec<Param>,
    pub ret: Option<Type>,
    pub body: LambdaBody,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LambdaBody {
    Block(Block),
    Expr(Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum ElseBranch {
    Block(Block),
    If(Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub body: Expr,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Pattern {
    Wildcard,
    Binding(Ident),
    TypedBinding {
        ty: Type,
        name: Ident,
    },
    Variant {
        variant: Ident,
        binding: Option<Ident>,
    },
    Literal(Literal),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Literal {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Null,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
    Deref,
    AddrOf,
    PreInc,
    PreDec,
    PostInc,
    PostDec,
}

impl UnaryOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Neg => "-",
            Self::Not => "!",
            Self::BitNot => "~",
            Self::Deref => "*",
            Self::AddrOf => "&",
            Self::PreInc => "++",
            Self::PreDec => "--",
            Self::PostInc => "++",
            Self::PostDec => "--",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

impl BinaryOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Mod => "%",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::And => "&&",
            Self::Or => "||",
        }
    }

    /// Pratt binding power used by the parser (higher binds tighter).
    pub fn precedence(self) -> u8 {
        match self {
            Self::Or => 1,
            Self::And => 2,
            Self::BitOr => 3,
            Self::BitXor => 4,
            Self::BitAnd => 5,
            Self::Eq | Self::Ne => 6,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => 7,
            Self::Shl | Self::Shr => 8,
            Self::Add | Self::Sub => 9,
            Self::Mul | Self::Div | Self::Mod => 10,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

impl AssignOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assign => "=",
            Self::Add => "+=",
            Self::Sub => "-=",
            Self::Mul => "*=",
            Self::Div => "/=",
            Self::Mod => "%=",
            Self::BitAnd => "&=",
            Self::BitOr => "|=",
            Self::BitXor => "^=",
            Self::Shl => "<<=",
            Self::Shr => ">>=",
        }
    }
}

/// A type expression as written in source.
#[derive(Clone, Debug, PartialEq)]
pub struct Type {
    pub kind: TypeKind,
    pub span: Span,
}

impl Type {
    pub fn new(kind: TypeKind, span: Span) -> Self {
        Self { kind, span }
    }

    pub fn span(&self) -> Span {
        self.span
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TypeKind {
    Int,
    U8,
    Float,
    Bool,
    Str,
    Void,
    Any,
    Named(String),
    Generic { name: String, args: Vec<Type> },
    Ptr(Box<Type>),
    Slice(Box<Type>),
    Fn { params: Vec<Type>, ret: Box<Type> },
    Closure { params: Vec<Type>, ret: Box<Type> },
    Tuple(Vec<Type>),
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            TypeKind::Int => f.write_str("int"),
            TypeKind::U8 => f.write_str("u8"),
            TypeKind::Float => f.write_str("float"),
            TypeKind::Bool => f.write_str("bool"),
            TypeKind::Str => f.write_str("str"),
            TypeKind::Void => f.write_str("void"),
            TypeKind::Any => f.write_str("any"),
            TypeKind::Named(name) => f.write_str(name),
            TypeKind::Generic { name, args } => {
                write!(f, "{name}<")?;
                for (index, arg) in args.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{arg}")?;
                }
                f.write_str(">")
            }
            TypeKind::Ptr(inner) => write!(f, "*{inner}"),
            TypeKind::Slice(inner) => write!(f, "[]{inner}"),
            TypeKind::Fn { params, ret } => {
                f.write_str("(")?;
                for (index, param) in params.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{param}")?;
                }
                write!(f, ") => {ret}")
            }
            TypeKind::Closure { params, ret } => {
                f.write_str("Fn(")?;
                for (index, param) in params.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{param}")?;
                }
                write!(f, ") => {ret}")
            }
            TypeKind::Tuple(items) => {
                f.write_str("(")?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str(")")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span::FileId;

    fn span() -> Span {
        Span::new(FileId(0), 0, 0)
    }

    fn ty(kind: TypeKind) -> Type {
        Type::new(kind, span())
    }

    #[test]
    fn type_display_round_trips_canonical_syntax() {
        let node = ty(TypeKind::Named("Node".into()));
        assert_eq!(node.to_string(), "Node");
        assert_eq!(ty(TypeKind::Ptr(Box::new(node))).to_string(), "*Node");
        assert_eq!(
            ty(TypeKind::Slice(Box::new(ty(TypeKind::U8)))).to_string(),
            "[]u8"
        );
        assert_eq!(ty(TypeKind::Int).to_string(), "int");
        assert_eq!(
            ty(TypeKind::Fn {
                params: vec![ty(TypeKind::Int), ty(TypeKind::Str)],
                ret: Box::new(ty(TypeKind::Bool)),
            })
            .to_string(),
            "(int, str) => bool"
        );
        assert_eq!(
            ty(TypeKind::Tuple(vec![ty(TypeKind::Int), ty(TypeKind::Str)])).to_string(),
            "(int, str)"
        );
    }

    #[test]
    fn binary_precedence_matches_grammar() {
        assert!(BinaryOp::Or.precedence() < BinaryOp::And.precedence());
        assert!(BinaryOp::And.precedence() < BinaryOp::Eq.precedence());
        assert!(BinaryOp::Eq.precedence() < BinaryOp::Lt.precedence());
        assert!(BinaryOp::Lt.precedence() < BinaryOp::Add.precedence());
        assert!(BinaryOp::Add.precedence() < BinaryOp::Mul.precedence());
        assert_eq!(BinaryOp::Add.as_str(), "+");
        assert_eq!(AssignOp::Add.as_str(), "+=");
        assert_eq!(UnaryOp::AddrOf.as_str(), "&");
    }

    #[test]
    fn identifiers_keep_name_and_span() {
        let ident = Ident::new("vm", span());
        assert_eq!(ident.name, "vm");
        assert_eq!(ident.as_str(), "vm");
        assert_eq!(ident.to_string(), "vm");
    }

    #[test]
    fn program_items_expose_spans() {
        let ident = Ident::new("main", span());
        let function = FnDecl {
            vis: Visibility::Private,
            export_abi: None,
            name: ident,
            type_params: Vec::new(),
            params: Vec::new(),
            ret: Some(ty(TypeKind::Int)),
            body: FnBody::Block(Block {
                stmts: Vec::new(),
                tail: None,
                span: span(),
            }),
            span: Span::new(FileId(0), 10, 20),
        };
        let program = Program::new(vec![Item::Fn(function)]);
        assert_eq!(program.items.len(), 1);
        assert_eq!(program.items[0].span(), Span::new(FileId(0), 10, 20));
    }

    #[test]
    fn blocks_can_have_tail_expressions() {
        let tail = Expr::new(
            NodeId(1),
            ExprKind::Literal(Literal::Int(42)),
            Span::new(FileId(0), 4, 6),
        );
        let block = Block {
            stmts: Vec::new(),
            tail: Some(Box::new(tail)),
            span: Span::new(FileId(0), 0, 7),
        };
        assert!(block.tail.is_some());
        assert_eq!(block.tail.as_ref().unwrap().id, NodeId(1));
    }

    #[test]
    fn patterns_cover_wildcard_binding_variant_and_literal() {
        let ident = Ident::new("n", span());
        let patterns = [
            Pattern::Wildcard,
            Pattern::Binding(ident.clone()),
            Pattern::Variant {
                variant: ident,
                binding: None,
            },
            Pattern::Literal(Literal::Null),
        ];
        assert_eq!(patterns.len(), 4);
    }

    #[test]
    fn literals_include_float_and_null() {
        assert_eq!(Literal::Float(1.5), Literal::Float(1.5));
        assert_eq!(Literal::Null, Literal::Null);
        assert_eq!(Literal::Bool(true), Literal::Bool(true));
        assert_eq!(Literal::Str("x".into()), Literal::Str("x".into()));
    }
}
