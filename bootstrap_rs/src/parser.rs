//! Recursive-descent parser for Zynx v0.1.
//!
//! The parser is intentionally hand-written and deterministic. Expressions are
//! parsed with a small Pratt loop; declarations and statements use recursive
//! descent. The resulting AST is untyped: implicit declarations, pointer
//! auto-deref, defer expansion and Lambda lifting belong to Sema (Task 3).

use crate::ast::{
    AssignOp, BinaryOp, Block, ClassCtor, ClassDecl, ClassDtor, ClassField, ClassMethod,
    ElseBranch, EnumDecl, EnumVariantDecl, Expr, ExprKind, ExternFnDecl, FieldDecl, FieldInit,
    FnBody, FnDecl, GlobalDecl, Ident, ImportDecl, InterfaceDecl, InterfaceMethod, Item,
    LambdaBody, LambdaExpr, LinkDecl, Literal, MatchArm, NodeId, Param, Pattern, Program, Stmt,
    StmtKind, StructDecl, Type, TypeKind, UnaryOp, Visibility,
};
use crate::lexer::{lex, Token, TokenKind};
use crate::span::{Diagnostic, Diagnostics, FileId, Result, Span};

/// Parser diagnostic codes. Lexical codes live in `span::codes`.
pub mod codes {
    pub const EXPECTED_TOKEN: &str = "E0100";
    pub const EXPECTED_IDENT: &str = "E0101";
    pub const EXPECTED_TYPE: &str = "E0102";
    pub const EXPECTED_EXPRESSION: &str = "E0103";
    pub const EXPECTED_PATTERN: &str = "E0104";
    pub const UNEXPECTED_EOF: &str = "E0105";
    pub const INVALID_FUNCTION_BODY: &str = "E0106";
    pub const MODULE_ERROR: &str = "E0107";
}

/// Lex and parse one source file.
pub fn parse(file: FileId, source: &str) -> Result<Program> {
    let (program, _) = parse_with_start_id(file, source, 0)?;
    Ok(program)
}

/// Lex and parse one source file, starting [`NodeId`] allocation at
/// `start_node_id`, and return the parsed [`Program`] plus the next unused ID.
pub fn parse_with_start_id(
    file: FileId,
    source: &str,
    start_node_id: u32,
) -> Result<(Program, u32)> {
    let mut tokens = lex(file, source)?;
    if !matches!(tokens.last().map(|token| &token.kind), Some(TokenKind::Eof)) {
        let (file, end) = tokens
            .last()
            .map(|token| (token.span.file, token.span.end))
            .unwrap_or((file, 0));
        tokens.push(Token {
            kind: TokenKind::Eof,
            span: Span::new(file, end, end),
        });
    }
    let mut parser = Parser::new_with_start_id(tokens, start_node_id);
    let program = parser.parse_program()?;
    Ok((program, parser.next_node_id))
}

/// Parse a token stream produced by [`crate::lexer::lex`].
///
/// A missing trailing `Eof` token is appended so this entry point is also
/// convenient for tests and future tooling.
pub fn parse_tokens(mut tokens: Vec<Token>) -> Result<Program> {
    if !matches!(tokens.last().map(|token| &token.kind), Some(TokenKind::Eof)) {
        let (file, end) = tokens
            .last()
            .map(|token| (token.span.file, token.span.end))
            .unwrap_or((FileId(0), 0));
        tokens.push(Token {
            kind: TokenKind::Eof,
            span: Span::new(file, end, end),
        });
    }
    Parser::new(tokens).parse_program()
}

enum BlockEntry {
    Statement(Stmt),
    Tail(Expr),
}

enum EitherFor {
    Range {
        name: Ident,
        ty: Option<Type>,
        is_val: bool,
        iterable: Expr,
    },
    CStyle {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        step: Option<Box<Stmt>>,
    },
}

/// Return type plus body, used by functions and lambdas. Parsing the return
/// type needs backtracking because `(int, str) => (1, 2)` can mean either a
/// function type followed by a body or a tuple return type followed by an
/// expression body.
enum Body {
    Block(Block),
    Expr(Expr),
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    next_node_id: u32,
    allow_struct_literal: bool,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self::new_with_start_id(tokens, 0)
    }

    fn new_with_start_id(tokens: Vec<Token>, start_node_id: u32) -> Self {
        Self {
            tokens,
            pos: 0,
            next_node_id: start_node_id,
            allow_struct_literal: true,
        }
    }

    // ------------------------------------------------------------------
    // Token helpers
    // ------------------------------------------------------------------

    fn current(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn token_at(&self, offset: usize) -> &Token {
        let index = (self.pos + offset).min(self.tokens.len() - 1);
        &self.tokens[index]
    }

    fn at(&self, kind: &TokenKind) -> bool {
        std::mem::discriminant(&self.current().kind) == std::mem::discriminant(kind)
    }

    fn at_eof(&self) -> bool {
        matches!(&self.current().kind, TokenKind::Eof)
    }

    fn bump(&mut self) -> Token {
        let token = self.current().clone();
        if !matches!(&token.kind, TokenKind::Eof) {
            self.pos += 1;
        }
        token
    }

    fn expect(&mut self, kind: TokenKind, description: &str) -> Result<Token> {
        if self.at(&kind) {
            Ok(self.bump())
        } else {
            Err(self.expected(description, self.current()))
        }
    }

    fn expect_ident(&mut self) -> Result<Ident> {
        let token = self.current().clone();
        match token.kind {
            TokenKind::Ident(name) => {
                self.bump();
                Ok(Ident::new(name, token.span))
            }
            _ => Err(self.error(
                codes::EXPECTED_IDENT,
                format!("expected an identifier, found {}", describe_token(&token)),
                token.span,
            )),
        }
    }

    fn expect_string(&mut self) -> Result<String> {
        let token = self.current().clone();
        match token.kind {
            TokenKind::Str(value) => {
                self.bump();
                Ok(value)
            }
            _ => Err(self.expected("a string literal", &token)),
        }
    }

    fn error(&self, code: &'static str, message: impl Into<String>, span: Span) -> Diagnostics {
        Diagnostics::single(Diagnostic::error(code, message, span))
    }

    fn expected(&self, description: &str, token: &Token) -> Diagnostics {
        self.error(
            codes::EXPECTED_TOKEN,
            format!("expected {description}, found {}", describe_token(token)),
            token.span,
        )
    }

    fn next_id(&mut self) -> NodeId {
        let id = NodeId(self.next_node_id);
        self.next_node_id = self
            .next_node_id
            .checked_add(1)
            .expect("node id space exhausted");
        id
    }

    fn make_expr(&mut self, kind: ExprKind, span: Span) -> Expr {
        Expr::new(self.next_id(), kind, span)
    }

    fn make_stmt(&mut self, kind: StmtKind, span: Span) -> Stmt {
        Stmt::new(self.next_id(), kind, span)
    }

    fn with_struct_literals<T>(
        &mut self,
        allow: bool,
        parse: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let saved = self.allow_struct_literal;
        self.allow_struct_literal = allow;
        let result = parse(self);
        self.allow_struct_literal = saved;
        result
    }

    // ------------------------------------------------------------------
    // Program and declarations
    // ------------------------------------------------------------------

    fn parse_program(&mut self) -> Result<Program> {
        let mut items = Vec::new();
        while !self.at_eof() {
            items.push(self.parse_item()?);
        }
        Ok(Program::new(items))
    }

    fn parse_item(&mut self) -> Result<Item> {
        let vis = if self.at(&TokenKind::Pub) {
            self.bump();
            Visibility::Pub
        } else {
            Visibility::Private
        };
        match &self.current().kind {
            TokenKind::Import => self.parse_import(),
            TokenKind::Link => {
                let start = self.bump().span;
                let lib = self.expect_string()?;
                let semi = self.expect(TokenKind::Semicolon, "`;` after link library name")?;
                Ok(Item::Link(LinkDecl {
                    abi: "c".to_string(),
                    lib,
                    span: start.merge(semi.span),
                }))
            }
            TokenKind::At => self.parse_attr_item(vis),
            TokenKind::Fn => {
                let mut decl = self.parse_fn_decl()?;
                decl.vis = vis;
                Ok(Item::Fn(decl))
            }
            TokenKind::Struct => self.parse_struct(),
            TokenKind::Enum => self.parse_enum(),
            TokenKind::Class => self.parse_class(vis),
            TokenKind::Interface => self.parse_interface(vis),
            TokenKind::Val => self.parse_global(true),
            _ => self.parse_global(false),
        }
    }

    fn parse_import(&mut self) -> Result<Item> {
        let start = self.expect(TokenKind::Import, "`import`")?.span;
        let path = self.expect_string()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after an import path")?;
        Ok(Item::Import(ImportDecl {
            path,
            span: start.merge(semi.span),
        }))
    }

    fn parse_attr_item(&mut self, leading_vis: Visibility) -> Result<Item> {
        let start = self.expect(TokenKind::At, "`@`")?.span;

        let attr_name = match &self.current().kind {
            TokenKind::Ident(name) if name == "extern" || name == "export" => name.clone(),
            _ => {
                return Err(self.error(
                    codes::EXPECTED_TOKEN,
                    "expected `extern` or `export` after `@`",
                    self.current().span,
                ));
            }
        };
        self.bump();

        self.expect(TokenKind::LParen, "`(` after attribute name")?;
        let abi = self.expect_string()?;
        self.expect(TokenKind::RParen, "`)` after the ABI string")?;

        if attr_name == "export" {
            let vis = if self.at(&TokenKind::Pub) {
                self.bump();
                Visibility::Pub
            } else {
                leading_vis
            };
            let mut decl = self.parse_fn_decl()?;
            decl.vis = vis;
            decl.export_abi = Some(abi);
            decl.span = start.merge(decl.span);
            return Ok(Item::Fn(decl));
        }

        if self.at(&TokenKind::Link) {
            self.bump();
            let lib = self.expect_string()?;
            let semi = self.expect(TokenKind::Semicolon, "`;` after link library name")?;
            return Ok(Item::Link(LinkDecl {
                abi,
                lib,
                span: start.merge(semi.span),
            }));
        }

        self.expect(TokenKind::Fn, "`fn` or `link`")?;
        let name = self.expect_ident()?;
        let params = self.parse_params()?;
        let ret = if self.at(&TokenKind::FatArrow) {
            self.bump();
            Some(self.parse_type()?)
        } else {
            None
        };
        let semi = self.expect(TokenKind::Semicolon, "`;` after an extern declaration")?;

        Ok(Item::ExternFn(ExternFnDecl {
            abi,
            name,
            params,
            ret,
            span: start.merge(semi.span),
        }))
    }

    fn parse_type_params(&mut self) -> Result<Vec<Ident>> {
        if !self.at(&TokenKind::Lt) {
            return Ok(Vec::new());
        }
        self.bump(); // <
        let mut type_params = Vec::new();
        if self.at(&TokenKind::Gt) {
            return Err(self.error(
                codes::EXPECTED_IDENT,
                "expected at least one generic type parameter inside `<...>`",
                self.current().span,
            ));
        }
        loop {
            type_params.push(self.expect_ident()?);
            if self.at(&TokenKind::Comma) {
                self.bump();
                continue;
            }
            self.expect(TokenKind::Gt, "`>` after generic type parameters")?;
            break;
        }
        Ok(type_params)
    }

    fn parse_fn_decl(&mut self) -> Result<FnDecl> {
        let start = self.expect(TokenKind::Fn, "`fn`")?.span;
        let name = self.expect_ident()?;
        let type_params = self.parse_type_params()?;
        let params = self.parse_params()?;

        let (ret, body, body_span) = if self.at(&TokenKind::LBrace) {
            let block = self.with_struct_literals(true, |parser| parser.parse_block())?;
            let span = block.span;
            (None, Body::Block(block), span)
        } else if self.at(&TokenKind::FatArrow) {
            self.bump();
            self.parse_return_type_and_body(false)?
        } else {
            return Err(self.error(
                codes::INVALID_FUNCTION_BODY,
                "expected `=>` or `{` after function parameters",
                self.current().span,
            ));
        };

        let (body, end) = match body {
            Body::Block(block) => (FnBody::Block(block), body_span),
            Body::Expr(expr) => {
                let semi = self.expect(TokenKind::Semicolon, "`;` after an expression body")?;
                (FnBody::Expr(Box::new(expr)), semi.span)
            }
        };

        Ok(FnDecl {
            vis: Visibility::Private,
            export_abi: None,
            name,
            type_params,
            params,
            ret,
            body,
            span: start.merge(end),
        })
    }

    fn parse_interface(&mut self, vis: Visibility) -> Result<Item> {
        let start = self.expect(TokenKind::Interface, "`interface`")?.span;
        let name = self.expect_ident()?;
        let mut parents = Vec::new();
        if self.at(&TokenKind::Colon) {
            self.bump();
            loop {
                parents.push(self.expect_ident()?);
                if self.at(&TokenKind::Comma) {
                    self.bump();
                    continue;
                }
                break;
            }
        }
        self.expect(TokenKind::LBrace, "`{` after interface header")?;
        let mut methods = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            if self.at(&TokenKind::Pub) {
                self.bump();
            }
            let m_start = self.expect(TokenKind::Fn, "`fn` in interface")?.span;
            let m_name = self.expect_ident()?;
            let params = self.parse_params()?;
            let ret = if self.at(&TokenKind::FatArrow) {
                self.bump();
                Some(self.parse_type()?)
            } else {
                None
            };
            let semi = self.expect(TokenKind::Semicolon, "`;` after interface method")?;
            methods.push(InterfaceMethod {
                name: m_name,
                params,
                ret,
                span: m_start.merge(semi.span),
            });
        }
        let end = self.expect(TokenKind::RBrace, "`}` after interface body")?;
        Ok(Item::Interface(InterfaceDecl {
            vis,
            name,
            parents,
            methods,
            span: start.merge(end.span),
        }))
    }

    fn parse_class(&mut self, vis: Visibility) -> Result<Item> {
        let start = self.expect(TokenKind::Class, "`class`")?.span;
        let name = self.expect_ident()?;
        let type_params = self.parse_type_params()?;
        let mut bases = Vec::new();
        if self.at(&TokenKind::Colon) {
            self.bump();
            loop {
                bases.push(self.expect_ident()?);
                if self.at(&TokenKind::Comma) {
                    self.bump();
                    continue;
                }
                break;
            }
        }
        self.expect(TokenKind::LBrace, "`{` after class header")?;
        let mut fields = Vec::new();
        let mut methods = Vec::new();
        let mut ctor: Option<ClassCtor> = None;
        let mut dtor: Option<ClassDtor> = None;

        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let m_start = self.current().span;
            let m_vis = match &self.current().kind {
                TokenKind::Pub => {
                    self.bump();
                    Visibility::Pub
                }
                TokenKind::Protected => {
                    self.bump();
                    Visibility::Protected
                }
                TokenKind::Private => {
                    self.bump();
                    Visibility::Private
                }
                _ => Visibility::Private,
            };

            // Destructor: `~ClassName() { ... }`
            if self.at(&TokenKind::Tilde) {
                self.bump();
                let dname = self.expect_ident()?;
                if dname.name != name.name {
                    return Err(self.error(
                        codes::EXPECTED_IDENT,
                        format!("destructor name must match class `{}`", name.name),
                        dname.span,
                    ));
                }
                self.expect(TokenKind::LParen, "`(` after destructor name")?;
                self.expect(TokenKind::RParen, "`)` after destructor parameters")?;
                let body = self.with_struct_literals(true, |p| p.parse_block())?;
                let span = m_start.merge(body.span);
                if dtor.is_some() {
                    return Err(self.error(
                        codes::EXPECTED_TOKEN,
                        format!("duplicate destructor for class `{}`", name.name),
                        span,
                    ));
                }
                dtor = Some(ClassDtor {
                    vis: m_vis,
                    body,
                    span,
                });
                continue;
            }

            // Constructor: `ClassName(params) [: super(args)] { ... }`
            if matches!(&self.current().kind, TokenKind::Ident(id) if *id == name.name)
                && matches!(self.token_at(1).kind, TokenKind::LParen)
            {
                self.bump(); // class name
                let params = self.parse_params()?;
                let mut super_args = Vec::new();
                let mut has_super = false;
                if self.at(&TokenKind::Colon) {
                    self.bump();
                    self.expect(TokenKind::Super, "`super` in constructor initializer")?;
                    let (args, _) = self.parse_call_args()?;
                    super_args = args;
                    has_super = true;
                }
                let body = self.with_struct_literals(true, |p| p.parse_block())?;
                let span = m_start.merge(body.span);
                if ctor.is_some() {
                    return Err(self.error(
                        codes::EXPECTED_TOKEN,
                        format!("duplicate constructor for class `{}`", name.name),
                        span,
                    ));
                }
                ctor = Some(ClassCtor {
                    vis: m_vis,
                    params,
                    super_args,
                    has_super,
                    body,
                    span,
                });
                continue;
            }

            let is_static = if self.at(&TokenKind::Static) {
                self.bump();
                true
            } else {
                false
            };
            let is_virtual = if self.at(&TokenKind::Virtual) {
                self.bump();
                true
            } else {
                false
            };
            let is_override = if self.at(&TokenKind::Override) {
                self.bump();
                true
            } else {
                false
            };

            if self.at(&TokenKind::Fn) {
                let decl = self.parse_fn_decl()?;
                methods.push(ClassMethod {
                    vis: m_vis,
                    is_static,
                    is_virtual,
                    is_override,
                    decl,
                });
                continue;
            }

            if is_virtual || is_override {
                return Err(self.error(
                    codes::EXPECTED_TOKEN,
                    "expected `fn` after `virtual`/`override`",
                    self.current().span,
                ));
            }

            let is_val = if self.at(&TokenKind::Val) {
                self.bump();
                true
            } else {
                false
            };
            let f_ty = self.parse_type()?;
            let f_name = self.expect_ident()?;
            let init = if self.at(&TokenKind::Eq) {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            let semi = self.expect(TokenKind::Semicolon, "`;` after class field")?;
            fields.push(ClassField {
                vis: m_vis,
                is_static,
                is_val,
                name: f_name,
                ty: f_ty,
                init,
                span: m_start.merge(semi.span),
            });
        }

        let end = self.expect(TokenKind::RBrace, "`}` after class body")?;
        Ok(Item::Class(ClassDecl {
            vis,
            name,
            type_params,
            bases,
            fields,
            methods,
            ctor,
            dtor,
            span: start.merge(end.span),
        }))
    }

    fn is_struct_literal_lookahead(&self) -> bool {
        if !self.at(&TokenKind::LBrace) {
            return false;
        }
        let next1 = self.tokens.get(self.pos + 1).map(|t| &t.kind);
        let next2 = self.tokens.get(self.pos + 2).map(|t| &t.kind);
        match (next1, next2) {
            (Some(TokenKind::RBrace), _) => true,
            (Some(TokenKind::Ident(_)), Some(TokenKind::Colon)) => {
                // Distinguish `{ field: expr, ... }` struct literal from `{ label: stmt; }`.
                // Scan balanced braces until `;` (block stmt) or `,` / `}` at depth 1 (struct lit).
                let mut idx = self.pos + 3;
                let mut depth = 1usize;
                while let Some(tok) = self.tokens.get(idx) {
                    match tok.kind {
                        TokenKind::LBrace | TokenKind::LParen | TokenKind::LBracket => depth += 1,
                        TokenKind::RBrace => {
                            depth -= 1;
                            if depth == 0 {
                                return true;
                            }
                        }
                        TokenKind::RParen | TokenKind::RBracket if depth > 1 => {
                            depth -= 1;
                        }
                        TokenKind::Comma if depth == 1 => return true,
                        TokenKind::Semicolon if depth == 1 => return false,
                        TokenKind::Eof => return false,
                        _ => {}
                    }
                    idx += 1;
                }
                false
            }
            _ => false,
        }
    }

    /// Parse an optional return type followed by a function/lambda body.
    ///
    /// Handles both explicit return types (`=> Type { ... }`, `=> Type => Expr`,
    /// `=> (T1, T2) => (e1, e2)`) and omitted return types (`=> Expr`).
    fn parse_return_type_and_body(
        &mut self,
        is_lambda: bool,
    ) -> Result<(Option<Type>, Body, Span)> {
        let saved_pos = self.pos;
        let saved_id = self.next_node_id;

        if let Ok(ret) = self.parse_type() {
            if self.at(&TokenKind::FatArrow) {
                let (body, end) = self.parse_body()?;
                return Ok((Some(ret), body, end));
            }
            if self.at(&TokenKind::LBrace) {
                let looks_like_struct_lit =
                    matches!(ret.kind, TypeKind::Named(_)) && self.is_struct_literal_lookahead();
                if !looks_like_struct_lit {
                    let try_pos = self.pos;
                    let try_id = self.next_node_id;
                    if let Ok((body, end)) = self.parse_body() {
                        if is_lambda || !self.at(&TokenKind::Semicolon) {
                            return Ok((Some(ret), body, end));
                        }
                    }
                    self.pos = try_pos;
                    self.next_node_id = try_id;
                }
            } else if !is_lambda
                && self.at(&TokenKind::Semicolon)
                && !matches!(ret.kind, TypeKind::Named(_))
            {
                return Err(self.error(
                    codes::INVALID_FUNCTION_BODY,
                    "expected a function/lambda body (`{` or `=>`)",
                    self.current().span,
                ));
            }
        }

        self.pos = saved_pos;
        self.next_node_id = saved_id;

        if let Ok(ret) = self.parse_ambiguous_return_type() {
            if self.at(&TokenKind::FatArrow) || self.at(&TokenKind::LBrace) {
                let (body, end) = self.parse_body()?;
                return Ok((Some(ret), body, end));
            }
        }

        // Fall back to implicit return type with expression body (`=> Expr`).
        self.pos = saved_pos;
        self.next_node_id = saved_id;
        let expr = self.with_struct_literals(true, |parser| parser.parse_expr())?;
        let span = expr.span;
        Ok((None, Body::Expr(expr), span))
    }

    /// Parse a return type without allowing a top-level `(T1, T2) => R` to be
    /// consumed as a function type. Pointers and slices are traversed so
    /// `*(int, str)` / `[](int, str)` tuple returns also disambiguate from a
    /// following expression body. Nested function types remain valid.
    fn parse_ambiguous_return_type(&mut self) -> Result<Type> {
        if self.at(&TokenKind::Star) {
            let start = self.bump().span;
            let inner = self.parse_ambiguous_return_type()?;
            let span = start.merge(inner.span);
            return Ok(Type::new(TypeKind::Ptr(Box::new(inner)), span));
        }

        if self.at(&TokenKind::LBracket) {
            let start = self.bump().span;
            self.expect(TokenKind::RBracket, "`]` in slice type")?;
            let inner = self.parse_ambiguous_return_type()?;
            let span = start.merge(inner.span);
            return Ok(Type::new(TypeKind::Slice(Box::new(inner)), span));
        }

        if !self.at(&TokenKind::LParen) {
            return self.parse_type();
        }

        let start = self.bump().span;
        if self.at(&TokenKind::RParen) {
            return Err(self.error(
                codes::EXPECTED_TYPE,
                "expected a tuple type with at least two elements",
                self.current().span,
            ));
        }

        let mut types = vec![self.parse_type()?];
        while self.at(&TokenKind::Comma) {
            self.bump();
            types.push(self.parse_type()?);
        }
        let end = self.expect(TokenKind::RParen, "`)` after the tuple type")?;
        if types.len() < 2 {
            return Err(self.error(
                codes::EXPECTED_TYPE,
                "expected a tuple type with at least two elements",
                end.span,
            ));
        }
        Ok(Type::new(TypeKind::Tuple(types), start.merge(end.span)))
    }

    fn parse_body(&mut self) -> Result<(Body, Span)> {
        if self.at(&TokenKind::LBrace) {
            let block = self.with_struct_literals(true, |parser| parser.parse_block())?;
            let span = block.span;
            Ok((Body::Block(block), span))
        } else if self.at(&TokenKind::FatArrow) {
            self.bump();
            let expr = self.with_struct_literals(true, |parser| parser.parse_expr())?;
            let span = expr.span;
            Ok((Body::Expr(expr), span))
        } else {
            Err(self.error(
                codes::INVALID_FUNCTION_BODY,
                "expected a body (`{` or `=>`)",
                self.current().span,
            ))
        }
    }

    fn parse_params(&mut self) -> Result<Vec<Param>> {
        self.expect(TokenKind::LParen, "`(`")?;
        let mut params = Vec::new();
        if self.at(&TokenKind::RParen) {
            self.bump();
            return Ok(params);
        }

        loop {
            let is_variadic = if self.at(&TokenKind::Ellipsis) {
                self.bump();
                true
            } else {
                false
            };
            let ty = self.parse_type()?;
            let name = self.expect_ident()?;
            params.push(Param {
                name,
                ty,
                is_variadic,
            });

            if self.at(&TokenKind::Comma) {
                if is_variadic {
                    return Err(self.error(
                        codes::EXPECTED_TOKEN,
                        "variadic `...` parameter must be the last parameter",
                        self.current().span,
                    ));
                }
                self.bump();
                continue;
            }
            self.expect(TokenKind::RParen, "`)` after the parameter list")?;
            break;
        }

        Ok(params)
    }

    fn parse_struct(&mut self) -> Result<Item> {
        let start = self.expect(TokenKind::Struct, "`struct`")?.span;
        let name = self.expect_ident()?;
        self.expect(TokenKind::LBrace, "`{` after the struct name")?;

        let mut fields = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            if self.at_eof() {
                return Err(self.error(
                    codes::UNEXPECTED_EOF,
                    "unexpected end of file in struct declaration",
                    self.current().span,
                ));
            }
            let ty = self.parse_type()?;
            let field_name = self.expect_ident()?;
            self.expect(TokenKind::Semicolon, "`;` after a struct field")?;
            fields.push(FieldDecl {
                name: field_name,
                ty,
            });
        }

        let end = self.expect(TokenKind::RBrace, "`}` after struct fields")?;
        Ok(Item::Struct(StructDecl {
            name,
            fields,
            span: start.merge(end.span),
        }))
    }

    fn parse_enum(&mut self) -> Result<Item> {
        let start = self.expect(TokenKind::Enum, "`enum`")?.span;
        let name = self.expect_ident()?;
        self.expect(TokenKind::LBrace, "`{` after the enum name")?;

        let mut variants = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            if self.at_eof() {
                return Err(self.error(
                    codes::UNEXPECTED_EOF,
                    "unexpected end of file in enum declaration",
                    self.current().span,
                ));
            }

            let variant_name = self.expect_ident()?;
            let payload = if self.at(&TokenKind::LParen) {
                self.bump();
                let ty = self.parse_type()?;
                self.expect(TokenKind::RParen, "`)` after the variant payload")?;
                Some(ty)
            } else {
                None
            };
            variants.push(EnumVariantDecl {
                name: variant_name,
                payload,
            });

            if self.at(&TokenKind::Comma) {
                self.bump();
                continue;
            }
            if self.at(&TokenKind::RBrace) {
                break;
            }
            return Err(self.expected("`,` or `}` after an enum variant", self.current()));
        }

        let end = self.expect(TokenKind::RBrace, "`}` after enum variants")?;
        Ok(Item::Enum(EnumDecl {
            name,
            variants,
            span: start.merge(end.span),
        }))
    }

    fn parse_global(&mut self, is_val: bool) -> Result<Item> {
        let start = self.current().span;
        let ty;
        let name;

        if is_val {
            self.bump(); // val
            if let Some((parsed_ty, parsed_name)) = self.try_parse_typed_decl() {
                ty = Some(parsed_ty);
                name = parsed_name;
            } else {
                ty = None;
                name = self.expect_ident()?;
            }
        } else {
            ty = Some(self.parse_type()?);
            name = self.expect_ident()?;
        }

        self.expect(TokenKind::Eq, "`=` in global declaration")?;
        let init = self.parse_expr()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after global declaration")?;

        Ok(Item::Global(GlobalDecl {
            name,
            ty,
            is_val,
            init,
            span: start.merge(semi.span),
        }))
    }

    // ------------------------------------------------------------------
    // Types
    // ------------------------------------------------------------------

    fn parse_type(&mut self) -> Result<Type> {
        let start = self.current().span;
        let kind = self.current().kind.clone();
        match kind {
            TokenKind::IntTy => {
                self.bump();
                Ok(Type::new(TypeKind::Int, start))
            }
            TokenKind::U8Ty => {
                self.bump();
                Ok(Type::new(TypeKind::U8, start))
            }
            TokenKind::FloatTy => {
                self.bump();
                Ok(Type::new(TypeKind::Float, start))
            }
            TokenKind::BoolTy => {
                self.bump();
                Ok(Type::new(TypeKind::Bool, start))
            }
            TokenKind::StrTy => {
                self.bump();
                Ok(Type::new(TypeKind::Str, start))
            }
            TokenKind::VoidTy => {
                self.bump();
                Ok(Type::new(TypeKind::Void, start))
            }
            TokenKind::AnyTy => {
                self.bump();
                Ok(Type::new(TypeKind::Any, start))
            }
            TokenKind::Star => {
                self.bump();
                let inner = self.parse_type()?;
                let span = start.merge(inner.span);
                Ok(Type::new(TypeKind::Ptr(Box::new(inner)), span))
            }
            TokenKind::LBracket => {
                self.bump();
                self.expect(TokenKind::RBracket, "`]` in slice type")?;
                let inner = self.parse_type()?;
                let span = start.merge(inner.span);
                Ok(Type::new(TypeKind::Slice(Box::new(inner)), span))
            }
            TokenKind::Fn => {
                self.bump();
                self.parse_fn_or_closure_type(start, false)
            }
            TokenKind::LParen => self.parse_parenthesized_type(start),
            TokenKind::Ident(name) => {
                if name == "Fn" && self.token_at(1).kind == TokenKind::LParen {
                    self.bump();
                    return self.parse_fn_or_closure_type(start, true);
                }
                self.bump();
                if self.at(&TokenKind::Lt) {
                    self.bump();
                    let mut args = Vec::new();
                    loop {
                        args.push(self.parse_type()?);
                        if self.at(&TokenKind::Comma) {
                            self.bump();
                            continue;
                        }
                        let end = self.expect(TokenKind::Gt, "`>` after generic type arguments")?;
                        return Ok(Type::new(
                            TypeKind::Generic { name, args },
                            start.merge(end.span),
                        ));
                    }
                }
                Ok(Type::new(TypeKind::Named(name), start))
            }
            _ => Err(self.error(
                codes::EXPECTED_TYPE,
                format!("expected a type, found {}", describe_token(self.current())),
                start,
            )),
        }
    }

    fn parse_fn_or_closure_type(&mut self, start: Span, is_closure: bool) -> Result<Type> {
        self.expect(TokenKind::LParen, "`(` in function/closure type")?;
        let mut params = Vec::new();
        if !self.at(&TokenKind::RParen) {
            loop {
                params.push(self.parse_type()?);
                if self.at(&TokenKind::Comma) {
                    self.bump();
                    continue;
                }
                break;
            }
        }
        self.expect(TokenKind::RParen, "`)` after parameter type list")?;
        self.expect(TokenKind::FatArrow, "`=>` in function/closure type")?;
        let ret = self.parse_type()?;
        let span = start.merge(ret.span);
        let kind = if is_closure {
            TypeKind::Closure {
                params,
                ret: Box::new(ret),
            }
        } else {
            TypeKind::Fn {
                params,
                ret: Box::new(ret),
            }
        };
        Ok(Type::new(kind, span))
    }

    fn parse_parenthesized_type(&mut self, start: Span) -> Result<Type> {
        self.bump(); // (
        if self.at(&TokenKind::RParen) {
            self.bump();
            self.expect(TokenKind::FatArrow, "`=>` after `()`")?;
            let ret = self.parse_type()?;
            let span = start.merge(ret.span);
            return Ok(Type::new(
                TypeKind::Fn {
                    params: Vec::new(),
                    ret: Box::new(ret),
                },
                span,
            ));
        }

        let mut types = vec![self.parse_type()?];
        while self.at(&TokenKind::Comma) {
            self.bump();
            types.push(self.parse_type()?);
        }
        let rparen = self.expect(TokenKind::RParen, "`)` after the type list")?;

        if self.at(&TokenKind::FatArrow) {
            self.bump();
            let ret = self.parse_type()?;
            let span = start.merge(ret.span);
            return Ok(Type::new(
                TypeKind::Fn {
                    params: types,
                    ret: Box::new(ret),
                },
                span,
            ));
        }

        if types.len() >= 2 {
            Ok(Type::new(TypeKind::Tuple(types), start.merge(rparen.span)))
        } else {
            Err(self.error(
                codes::EXPECTED_TYPE,
                "expected `=>` after a single parenthesized type",
                rparen.span,
            ))
        }
    }

    /// Try to parse `Type IDENT` followed by `=` without reporting errors.
    /// The identifier and type are consumed on success; `=` is left for the
    /// caller.
    fn try_parse_typed_decl(&mut self) -> Option<(Type, Ident)> {
        let saved = self.pos;
        let ty = match self.parse_type() {
            Ok(ty) => ty,
            Err(_) => {
                self.pos = saved;
                return None;
            }
        };

        let is_decl = matches!(&self.current().kind, TokenKind::Ident(_))
            && matches!(&self.token_at(1).kind, TokenKind::Eq);
        if !is_decl {
            self.pos = saved;
            return None;
        }

        match self.expect_ident() {
            Ok(name) => Some((ty, name)),
            Err(_) => {
                self.pos = saved;
                None
            }
        }
    }

    // ------------------------------------------------------------------
    // Blocks and statements
    // ------------------------------------------------------------------

    fn parse_block(&mut self) -> Result<Block> {
        let start = self.expect(TokenKind::LBrace, "`{`")?.span;
        let mut stmts = Vec::new();
        let mut tail = None;

        loop {
            if self.at(&TokenKind::RBrace) {
                let end = self.bump().span;
                return Ok(Block {
                    stmts,
                    tail,
                    span: start.merge(end),
                });
            }
            if self.at_eof() {
                return Err(self.error(
                    codes::UNEXPECTED_EOF,
                    "unexpected end of file in block",
                    self.current().span,
                ));
            }

            match self.parse_block_entry()? {
                BlockEntry::Statement(stmt) => stmts.push(stmt),
                BlockEntry::Tail(expr) => {
                    if !self.at(&TokenKind::RBrace) {
                        return Err(self.error(
                            codes::EXPECTED_TOKEN,
                            "expected `}` after the block tail expression",
                            self.current().span,
                        ));
                    }
                    tail = Some(Box::new(expr));
                }
            }
        }
    }

    fn parse_block_entry(&mut self) -> Result<BlockEntry> {
        let kind = self.current().kind.clone();
        match kind {
            TokenKind::Val => return Ok(BlockEntry::Statement(self.parse_val_let()?)),
            TokenKind::Loop => return Ok(BlockEntry::Statement(self.parse_loop()?)),
            TokenKind::While => return Ok(BlockEntry::Statement(self.parse_while()?)),
            TokenKind::For => return Ok(BlockEntry::Statement(self.parse_for()?)),
            TokenKind::Goto => return Ok(BlockEntry::Statement(self.parse_goto()?)),
            TokenKind::Defer => return Ok(BlockEntry::Statement(self.parse_defer()?)),
            TokenKind::Delete => {
                let start = self.bump().span;
                let expr = self.parse_expr()?;
                let semi = self.expect(TokenKind::Semicolon, "`;` after `delete`")?;
                return Ok(BlockEntry::Statement(
                    self.make_stmt(StmtKind::Delete(expr), start.merge(semi.span)),
                ));
            }
            TokenKind::Return => return Ok(BlockEntry::Statement(self.parse_return()?)),
            TokenKind::Break => {
                return Ok(BlockEntry::Statement(self.parse_break_or_continue(true)?));
            }
            TokenKind::Continue => {
                return Ok(BlockEntry::Statement(self.parse_break_or_continue(false)?));
            }
            TokenKind::Ident(_) if matches!(self.token_at(1).kind, TokenKind::Colon) => {
                let name = self.expect_ident()?;
                let colon = self.bump().span;
                let span = name.span.merge(colon);
                return Ok(BlockEntry::Statement(
                    self.make_stmt(StmtKind::Label(name), span),
                ));
            }
            TokenKind::If | TokenKind::Match | TokenKind::LBrace => {
                let expr = match kind {
                    TokenKind::If => self.parse_if()?,
                    TokenKind::Match => self.parse_match()?,
                    TokenKind::LBrace => {
                        let block = self.parse_block()?;
                        let span = block.span;
                        self.make_expr(ExprKind::Block(block), span)
                    }
                    _ => unreachable!(),
                };
                if self.at(&TokenKind::Semicolon) {
                    let semi = self.bump().span;
                    let span = expr.span.merge(semi);
                    return Ok(BlockEntry::Statement(
                        self.make_stmt(StmtKind::Expr(expr), span),
                    ));
                }
                if self.at(&TokenKind::RBrace) {
                    return Ok(BlockEntry::Tail(expr));
                }
                let span = expr.span;
                return Ok(BlockEntry::Statement(
                    self.make_stmt(StmtKind::Expr(expr), span),
                ));
            }
            _ => {}
        }

        if let Some((ty, name)) = self.try_parse_typed_decl() {
            return Ok(BlockEntry::Statement(self.parse_explicit_let(ty, name)?));
        }

        if let Some(stmt) = self.try_parse_multiassign()? {
            return Ok(BlockEntry::Statement(stmt));
        }

        let expr = self.parse_expr()?;

        if let Some(op) = self.current_assign_op() {
            self.bump();
            let value = self.parse_expr()?;
            let semi = self.expect(TokenKind::Semicolon, "`;` after assignment")?;
            let span = expr.span.merge(semi.span);
            let stmt = self.make_stmt(
                StmtKind::Assign {
                    target: expr,
                    op,
                    value,
                },
                span,
            );
            return Ok(BlockEntry::Statement(stmt));
        }

        if self.at(&TokenKind::Semicolon) {
            let semi = self.bump().span;
            let span = expr.span.merge(semi);
            let stmt = self.make_stmt(StmtKind::Expr(expr), span);
            return Ok(BlockEntry::Statement(stmt));
        }

        if self.at(&TokenKind::RBrace) {
            return Ok(BlockEntry::Tail(expr));
        }

        if is_block_like(&expr) {
            let span = expr.span;
            let stmt = self.make_stmt(StmtKind::Expr(expr), span);
            return Ok(BlockEntry::Statement(stmt));
        }

        Err(self.error(
            codes::EXPECTED_TOKEN,
            "expected `;` or `}` after expression",
            self.current().span,
        ))
    }

    fn parse_val_let(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::Val, "`val`")?.span;
        let (ty, name) = if let Some((ty, name)) = self.try_parse_typed_decl() {
            (Some(ty), name)
        } else {
            (None, self.expect_ident()?)
        };
        self.expect(TokenKind::Eq, "`=` after the variable name")?;
        let init = self.parse_expr()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after declaration")?;
        let span = start.merge(semi.span);

        Ok(self.make_stmt(
            StmtKind::Let {
                name,
                ty,
                init,
                is_val: true,
            },
            span,
        ))
    }

    fn parse_explicit_let(&mut self, ty: Type, name: Ident) -> Result<Stmt> {
        let start = ty.span;
        self.expect(TokenKind::Eq, "`=` after the variable name")?;
        let init = self.parse_expr()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after declaration")?;
        let span = start.merge(semi.span);

        Ok(self.make_stmt(
            StmtKind::Let {
                name,
                ty: Some(ty),
                init,
                is_val: false,
            },
            span,
        ))
    }

    fn try_parse_multiassign(&mut self) -> Result<Option<Stmt>> {
        let saved = self.pos;
        if !matches!(&self.current().kind, TokenKind::Ident(_)) {
            return Ok(None);
        }

        let mut names = Vec::new();
        loop {
            match self.expect_ident() {
                Ok(name) => names.push(name),
                Err(_) => {
                    self.pos = saved;
                    return Ok(None);
                }
            }
            if self.at(&TokenKind::Comma) {
                self.bump();
                continue;
            }
            break;
        }

        if names.len() < 2 || !self.at(&TokenKind::Eq) {
            self.pos = saved;
            return Ok(None);
        }

        self.bump(); // =
        let value = self.parse_expr()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after multi-assignment")?;
        let span = names[0].span.merge(semi.span);

        Ok(Some(
            self.make_stmt(StmtKind::MultiAssign { names, value }, span),
        ))
    }

    fn parse_loop(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::Loop, "`loop`")?.span;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(self.make_stmt(StmtKind::Loop { body }, span))
    }

    fn parse_while(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::While, "`while`")?.span;
        let cond = self.with_struct_literals(false, |parser| parser.parse_expr())?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(self.make_stmt(StmtKind::While { cond, body }, span))
    }

    fn try_parse_for_range_header(&mut self) -> Option<(bool, Option<Type>, Ident)> {
        let saved = self.pos;
        let is_val = if self.at(&TokenKind::Val) {
            self.bump();
            true
        } else {
            false
        };

        // Case 1: `[val] IDENT :` (inferred element type).
        if matches!(&self.current().kind, TokenKind::Ident(_))
            && matches!(&self.token_at(1).kind, TokenKind::Colon)
        {
            let name = self.expect_ident().ok()?;
            return Some((is_val, None, name));
        }

        // Case 2: `[val] Type IDENT :` (explicit element type).
        let ty = match self.parse_type() {
            Ok(ty) => ty,
            Err(_) => {
                self.pos = saved;
                return None;
            }
        };
        if matches!(&self.current().kind, TokenKind::Ident(_))
            && matches!(&self.token_at(1).kind, TokenKind::Colon)
        {
            let name = self.expect_ident().ok()?;
            return Some((is_val, Some(ty), name));
        }

        self.pos = saved;
        None
    }

    /// Parse a C-style `for` init or step clause without consuming a trailing `;` or `)`.
    fn parse_for_clause(&mut self, allow_decl: bool) -> Result<Stmt> {
        if allow_decl && self.at(&TokenKind::Val) {
            let start = self.bump().span;
            let (ty, name) = if let Some((ty, name)) = self.try_parse_typed_decl() {
                (Some(ty), name)
            } else {
                (None, self.expect_ident()?)
            };
            self.expect(TokenKind::Eq, "`=` after the variable name")?;
            let init = self.parse_expr()?;
            let span = start.merge(init.span);
            return Ok(self.make_stmt(
                StmtKind::Let {
                    name,
                    ty,
                    init,
                    is_val: true,
                },
                span,
            ));
        }

        if allow_decl {
            if let Some((ty, name)) = self.try_parse_typed_decl() {
                let start = ty.span;
                self.expect(TokenKind::Eq, "`=` after the variable name")?;
                let init = self.parse_expr()?;
                let span = start.merge(init.span);
                return Ok(self.make_stmt(
                    StmtKind::Let {
                        name,
                        ty: Some(ty),
                        init,
                        is_val: false,
                    },
                    span,
                ));
            }
        }

        let expr = self.parse_expr()?;
        if let Some(op) = self.current_assign_op() {
            self.bump();
            let value = self.parse_expr()?;
            let span = expr.span.merge(value.span);
            return Ok(self.make_stmt(
                StmtKind::Assign {
                    target: expr,
                    op,
                    value,
                },
                span,
            ));
        }
        let span = expr.span;
        Ok(self.make_stmt(StmtKind::Expr(expr), span))
    }

    fn parse_for(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::For, "`for`")?.span;
        let has_parens = self.at(&TokenKind::LParen);
        if has_parens {
            self.bump();
        }

        let header = self.with_struct_literals(has_parens, |parser| {
            if let Some((is_val, ty, name)) = parser.try_parse_for_range_header() {
                parser.expect(TokenKind::Colon, "`:` in range-based `for`")?;
                let iterable = parser.parse_expr()?;
                if has_parens {
                    parser.expect(TokenKind::RParen, "`)` after `for` header")?;
                }
                return Ok(EitherFor::Range {
                    name,
                    ty,
                    is_val,
                    iterable,
                });
            }

            let init = if parser.at(&TokenKind::Semicolon) {
                None
            } else {
                Some(Box::new(parser.parse_for_clause(true)?))
            };
            parser.expect(TokenKind::Semicolon, "`;` after `for` initializer")?;

            let cond = if parser.at(&TokenKind::Semicolon) {
                None
            } else {
                Some(parser.parse_expr()?)
            };
            parser.expect(TokenKind::Semicolon, "`;` after `for` condition")?;

            let step_empty = if has_parens {
                parser.at(&TokenKind::RParen)
            } else {
                parser.at(&TokenKind::LBrace)
            };
            let step = if step_empty {
                None
            } else {
                Some(Box::new(parser.parse_for_clause(false)?))
            };
            if has_parens {
                parser.expect(TokenKind::RParen, "`)` after `for` header")?;
            }
            Ok(EitherFor::CStyle { init, cond, step })
        })?;

        let body = self.parse_block()?;
        let span = start.merge(body.span);
        match header {
            EitherFor::Range {
                name,
                ty,
                is_val,
                iterable,
            } => Ok(self.make_stmt(
                StmtKind::ForRange {
                    name,
                    ty,
                    is_val,
                    iterable,
                    body,
                },
                span,
            )),
            EitherFor::CStyle { init, cond, step } => Ok(self.make_stmt(
                StmtKind::ForC {
                    init,
                    cond,
                    step,
                    body,
                },
                span,
            )),
        }
    }

    fn parse_goto(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::Goto, "`goto`")?.span;
        let label = self.expect_ident()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after `goto` label")?;
        let span = start.merge(semi.span);
        Ok(self.make_stmt(StmtKind::Goto(label), span))
    }

    fn parse_defer(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::Defer, "`defer`")?.span;
        let expr = self.parse_expr()?;
        let semi = self.expect(TokenKind::Semicolon, "`;` after defer")?;
        let span = start.merge(semi.span);
        Ok(self.make_stmt(StmtKind::Defer(expr), span))
    }

    fn parse_return(&mut self) -> Result<Stmt> {
        let start = self.expect(TokenKind::Return, "`return`")?.span;
        let value = if self.at(&TokenKind::Semicolon) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        let semi = self.expect(TokenKind::Semicolon, "`;` after return")?;
        let span = start.merge(semi.span);
        Ok(self.make_stmt(StmtKind::Return(value), span))
    }

    fn parse_break_or_continue(&mut self, is_break: bool) -> Result<Stmt> {
        let start = if is_break {
            self.expect(TokenKind::Break, "`break`")?.span
        } else {
            self.expect(TokenKind::Continue, "`continue`")?.span
        };
        let semi = self.expect(TokenKind::Semicolon, "`;` after loop control")?;
        let span = start.merge(semi.span);
        let kind = if is_break {
            StmtKind::Break
        } else {
            StmtKind::Continue
        };
        Ok(self.make_stmt(kind, span))
    }

    fn current_assign_op(&self) -> Option<AssignOp> {
        Some(match &self.current().kind {
            TokenKind::Eq => AssignOp::Assign,
            TokenKind::PlusEq => AssignOp::Add,
            TokenKind::MinusEq => AssignOp::Sub,
            TokenKind::StarEq => AssignOp::Mul,
            TokenKind::SlashEq => AssignOp::Div,
            TokenKind::PercentEq => AssignOp::Mod,
            TokenKind::AmpEq => AssignOp::BitAnd,
            TokenKind::PipeEq => AssignOp::BitOr,
            TokenKind::CaretEq => AssignOp::BitXor,
            TokenKind::LtLtEq => AssignOp::Shl,
            TokenKind::GtGtEq => AssignOp::Shr,
            _ => return None,
        })
    }

    // ------------------------------------------------------------------
    // Expressions
    // ------------------------------------------------------------------

    fn parse_expr(&mut self) -> Result<Expr> {
        self.parse_binary(0)
    }

    fn parse_binary(&mut self, min_precedence: u8) -> Result<Expr> {
        let mut lhs = self.parse_cast()?;

        while let Some(op) = self.current_binary_op() {
            let precedence = op.precedence();
            if precedence < min_precedence {
                break;
            }
            self.bump();
            let rhs = self.parse_binary(precedence + 1)?;
            let span = lhs.span.merge(rhs.span);
            lhs = self.make_expr(
                ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            );
        }

        Ok(lhs)
    }

    fn current_binary_op(&self) -> Option<BinaryOp> {
        Some(match &self.current().kind {
            TokenKind::Plus => BinaryOp::Add,
            TokenKind::Minus => BinaryOp::Sub,
            TokenKind::Star => BinaryOp::Mul,
            TokenKind::Slash => BinaryOp::Div,
            TokenKind::Percent => BinaryOp::Mod,
            TokenKind::Amp => BinaryOp::BitAnd,
            TokenKind::Pipe => BinaryOp::BitOr,
            TokenKind::Caret => BinaryOp::BitXor,
            TokenKind::LtLt => BinaryOp::Shl,
            TokenKind::GtGt => BinaryOp::Shr,
            TokenKind::EqEq => BinaryOp::Eq,
            TokenKind::NotEq => BinaryOp::Ne,
            TokenKind::Lt => BinaryOp::Lt,
            TokenKind::LtEq => BinaryOp::Le,
            TokenKind::Gt => BinaryOp::Gt,
            TokenKind::GtEq => BinaryOp::Ge,
            TokenKind::AmpAmp => BinaryOp::And,
            TokenKind::PipePipe => BinaryOp::Or,
            _ => return None,
        })
    }

    fn parse_cast(&mut self) -> Result<Expr> {
        let mut expr = self.parse_unary()?;
        while self.at(&TokenKind::As) || self.at(&TokenKind::Is) {
            let is_check = self.at(&TokenKind::Is);
            self.bump();
            let ty = self.parse_type()?;
            let span = expr.span.merge(ty.span);
            let kind = if is_check {
                ExprKind::Is {
                    expr: Box::new(expr),
                    ty,
                }
            } else {
                ExprKind::Cast {
                    expr: Box::new(expr),
                    ty,
                }
            };
            expr = self.make_expr(kind, span);
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        let start = self.current().span;
        let op = match &self.current().kind {
            TokenKind::Bang => Some(UnaryOp::Not),
            TokenKind::Tilde => Some(UnaryOp::BitNot),
            TokenKind::Minus => Some(UnaryOp::Neg),
            TokenKind::Star => Some(UnaryOp::Deref),
            TokenKind::Amp => Some(UnaryOp::AddrOf),
            TokenKind::PlusPlus => Some(UnaryOp::PreInc),
            TokenKind::MinusMinus => Some(UnaryOp::PreDec),
            _ => None,
        };

        if let Some(op) = op {
            self.bump();
            let expr = self.parse_unary()?;
            let span = start.merge(expr.span);
            return Ok(self.make_expr(
                ExprKind::Unary {
                    op,
                    expr: Box::new(expr),
                },
                span,
            ));
        }

        if self.at(&TokenKind::New) {
            self.bump();
            let class_name = self.expect_ident()?;
            let type_args = if self.at(&TokenKind::Lt) {
                self.bump();
                let mut targs = Vec::new();
                loop {
                    targs.push(self.parse_type()?);
                    if self.at(&TokenKind::Comma) {
                        self.bump();
                        continue;
                    }
                    self.expect(TokenKind::Gt, "`>` after `new` type arguments")?;
                    break;
                }
                targs
            } else {
                Vec::new()
            };
            let (args, end) = self.parse_call_args()?;
            let span = start.merge(end);
            return Ok(self.make_expr(
                ExprKind::New {
                    class_name,
                    type_args,
                    args,
                },
                span,
            ));
        }

        if self.at(&TokenKind::Sizeof) {
            self.bump();
            self.expect(TokenKind::LParen, "`(` after `sizeof`")?;
            let ty = self.parse_type()?;
            let rparen = self.expect(TokenKind::RParen, "`)` after `sizeof` type")?;
            let span = start.merge(rparen.span);
            return Ok(self.make_expr(ExprKind::Sizeof(ty), span));
        }

        self.parse_postfix()
    }

    fn try_parse_generic_type_args(&mut self) -> Option<Vec<Type>> {
        if !self.at(&TokenKind::Lt) {
            return None;
        }
        let saved_pos = self.pos;
        let saved_id = self.next_node_id;
        self.bump(); // <
        let mut type_args = Vec::new();
        loop {
            let Ok(ty) = self.parse_type() else {
                self.pos = saved_pos;
                self.next_node_id = saved_id;
                return None;
            };
            type_args.push(ty);
            if self.at(&TokenKind::Comma) {
                self.bump();
                continue;
            }
            if !self.at(&TokenKind::Gt) {
                self.pos = saved_pos;
                self.next_node_id = saved_id;
                return None;
            }
            self.bump(); // >
            break;
        }
        if !self.at(&TokenKind::LParen) {
            self.pos = saved_pos;
            self.next_node_id = saved_id;
            return None;
        }
        Some(type_args)
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;

        loop {
            if let Some(type_args) = if matches!(expr.kind, ExprKind::Ident(_)) {
                self.try_parse_generic_type_args()
            } else {
                None
            } {
                let (args, end) = self.parse_call_args()?;
                let span = expr.span.merge(end);
                expr = self.make_expr(
                    ExprKind::Call {
                        callee: Box::new(expr),
                        type_args,
                        args,
                    },
                    span,
                );
            } else if self.at(&TokenKind::LParen) {
                let (args, end) = self.parse_call_args()?;
                let span = expr.span.merge(end);
                expr = self.make_expr(
                    ExprKind::Call {
                        callee: Box::new(expr),
                        type_args: Vec::new(),
                        args,
                    },
                    span,
                );
            } else if self.at(&TokenKind::LBracket) {
                self.bump();
                let index = self.with_struct_literals(true, |parser| parser.parse_expr())?;
                let end = self.expect(TokenKind::RBracket, "`]` after index")?;
                let span = expr.span.merge(end.span);
                expr = self.make_expr(
                    ExprKind::Index {
                        base: Box::new(expr),
                        index: Box::new(index),
                    },
                    span,
                );
            } else if self.at(&TokenKind::Dot) {
                self.bump();
                let name = self.expect_ident()?;
                let span = expr.span.merge(name.span);
                expr = self.make_expr(
                    ExprKind::Field {
                        base: Box::new(expr),
                        name,
                    },
                    span,
                );
            } else if self.at(&TokenKind::PlusPlus) || self.at(&TokenKind::MinusMinus) {
                let op = if self.at(&TokenKind::PlusPlus) {
                    UnaryOp::PostInc
                } else {
                    UnaryOp::PostDec
                };
                let op_span = self.bump().span;
                let span = expr.span.merge(op_span);
                expr = self.make_expr(
                    ExprKind::Unary {
                        op,
                        expr: Box::new(expr),
                    },
                    span,
                );
            } else {
                break;
            }
        }

        Ok(expr)
    }

    fn parse_call_args(&mut self) -> Result<(Vec<Expr>, Span)> {
        self.expect(TokenKind::LParen, "`(`")?;
        let mut args = Vec::new();

        if self.at(&TokenKind::RParen) {
            let end = self.bump().span;
            return Ok((args, end));
        }

        self.with_struct_literals(true, |parser| {
            loop {
                args.push(parser.parse_expr()?);
                if parser.at(&TokenKind::Comma) {
                    parser.bump();
                    continue;
                }
                break;
            }
            Ok(())
        })?;

        let end = self.expect(TokenKind::RParen, "`)` after call arguments")?;
        Ok((args, end.span))
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        let token = self.current().clone();
        let span = token.span;

        match &token.kind {
            TokenKind::Int(value) => {
                let value = *value;
                self.bump();
                Ok(self.make_expr(ExprKind::Literal(Literal::Int(value)), span))
            }
            TokenKind::Float(value) => {
                let value = *value;
                self.bump();
                Ok(self.make_expr(ExprKind::Literal(Literal::Float(value)), span))
            }
            TokenKind::Str(value) => {
                let value = value.clone();
                self.bump();
                Ok(self.make_expr(ExprKind::Literal(Literal::Str(value)), span))
            }
            TokenKind::True => {
                self.bump();
                Ok(self.make_expr(ExprKind::Literal(Literal::Bool(true)), span))
            }
            TokenKind::False => {
                self.bump();
                Ok(self.make_expr(ExprKind::Literal(Literal::Bool(false)), span))
            }
            TokenKind::Null => {
                self.bump();
                Ok(self.make_expr(ExprKind::Literal(Literal::Null), span))
            }
            TokenKind::This => {
                self.bump();
                Ok(self.make_expr(ExprKind::This, span))
            }
            TokenKind::Super => {
                self.bump();
                Ok(self.make_expr(ExprKind::Super, span))
            }
            TokenKind::Ident(name) => {
                let name = name.clone();
                self.parse_ident_primary(name, span)
            }
            TokenKind::LParen => self.parse_paren_or_lambda(),
            TokenKind::LBrace => {
                let block = self.parse_block()?;
                let span = block.span;
                Ok(self.make_expr(ExprKind::Block(block), span))
            }
            TokenKind::If => self.parse_if(),
            TokenKind::Match => self.parse_match(),
            TokenKind::LBracket => self.parse_slice_literal(),
            _ => Err(self.error(
                codes::EXPECTED_EXPRESSION,
                format!("expected an expression, found {}", describe_token(&token)),
                span,
            )),
        }
    }

    fn parse_ident_primary(&mut self, name: String, start: Span) -> Result<Expr> {
        self.bump(); // identifier
        let ident = Ident::new(name, start);

        if self.at(&TokenKind::ColonColon) {
            self.bump();
            let variant = self.expect_ident()?;
            let (args, end) = if self.at(&TokenKind::LParen) {
                self.parse_call_args()?
            } else {
                (Vec::new(), variant.span)
            };
            let span = start.merge(end);
            return Ok(self.make_expr(
                ExprKind::EnumVariant {
                    enum_name: ident,
                    variant,
                    args,
                },
                span,
            ));
        }

        if self.at(&TokenKind::LBrace) && self.allow_struct_literal {
            return self.parse_struct_literal(ident);
        }

        Ok(self.make_expr(ExprKind::Ident(ident), start))
    }

    fn parse_struct_literal(&mut self, ty: Ident) -> Result<Expr> {
        let start = ty.span;
        self.expect(TokenKind::LBrace, "`{` after the struct name")?;
        let mut fields = Vec::new();

        if !self.at(&TokenKind::RBrace) {
            loop {
                let name = self.expect_ident()?;
                self.expect(TokenKind::Colon, "`:` after the field name")?;
                let value = self.with_struct_literals(true, |parser| parser.parse_expr())?;
                fields.push(FieldInit { name, value });

                if self.at(&TokenKind::Comma) {
                    self.bump();
                    if self.at(&TokenKind::RBrace) {
                        break;
                    }
                    continue;
                }
                break;
            }
        }

        let end = self.expect(TokenKind::RBrace, "`}` after struct literal fields")?;
        let span = start.merge(end.span);
        Ok(self.make_expr(ExprKind::StructLit { ty, fields }, span))
    }

    fn parse_paren_or_lambda(&mut self) -> Result<Expr> {
        if let Some(lambda) = self.try_parse_lambda()? {
            return Ok(lambda);
        }

        let start = self.expect(TokenKind::LParen, "`(`")?.span;
        if self.at(&TokenKind::RParen) {
            return Err(self.error(
                codes::EXPECTED_EXPRESSION,
                "empty parentheses are not an expression",
                self.current().span,
            ));
        }

        let first = self.with_struct_literals(true, |parser| parser.parse_expr())?;

        if self.at(&TokenKind::Comma) {
            let mut items = vec![first];
            while self.at(&TokenKind::Comma) {
                self.bump();
                if self.at(&TokenKind::RParen) {
                    break;
                }
                items.push(self.with_struct_literals(true, |parser| parser.parse_expr())?);
            }
            let end = self.expect(TokenKind::RParen, "`)` after tuple elements")?;
            if items.len() < 2 {
                return Err(self.error(
                    codes::EXPECTED_EXPRESSION,
                    "a tuple needs at least two elements",
                    end.span,
                ));
            }
            let span = start.merge(end.span);
            return Ok(self.make_expr(ExprKind::Tuple(items), span));
        }

        let end = self.expect(TokenKind::RParen, "`)` after expression")?;
        let mut expr = first;
        expr.span = start.merge(end.span);
        Ok(expr)
    }

    fn try_parse_lambda(&mut self) -> Result<Option<Expr>> {
        let saved = self.pos;
        let saved_id = self.next_node_id;
        let start = self.current().span;

        let params = match self.parse_params() {
            Ok(params) => params,
            Err(_) => {
                self.pos = saved;
                self.next_node_id = saved_id;
                return Ok(None);
            }
        };

        let (ret, body, body_span) = if self.at(&TokenKind::LBrace) {
            let block = self.with_struct_literals(true, |parser| parser.parse_block())?;
            let span = block.span;
            (None, Body::Block(block), span)
        } else if self.at(&TokenKind::FatArrow) {
            self.bump();
            self.parse_return_type_and_body(true)?
        } else {
            self.pos = saved;
            self.next_node_id = saved_id;
            return Ok(None);
        };

        let body = match body {
            Body::Block(block) => LambdaBody::Block(block),
            Body::Expr(expr) => LambdaBody::Expr(Box::new(expr)),
        };

        let span = start.merge(body_span);
        Ok(Some(self.make_expr(
            ExprKind::Lambda(LambdaExpr { params, ret, body }),
            span,
        )))
    }

    fn parse_if(&mut self) -> Result<Expr> {
        let start = self.expect(TokenKind::If, "`if`")?.span;
        let cond = self.with_struct_literals(false, |parser| parser.parse_expr())?;
        let then_block = self.parse_block()?;

        let else_branch = if self.at(&TokenKind::Else) {
            self.bump();
            if self.at(&TokenKind::If) {
                let else_if = self.parse_if()?;
                Some(ElseBranch::If(Box::new(else_if)))
            } else {
                Some(ElseBranch::Block(self.parse_block()?))
            }
        } else {
            None
        };

        let end = match &else_branch {
            Some(ElseBranch::Block(block)) => block.span,
            Some(ElseBranch::If(expr)) => expr.span,
            None => then_block.span,
        };
        let span = start.merge(end);

        Ok(self.make_expr(
            ExprKind::If {
                cond: Box::new(cond),
                then_block,
                else_branch,
            },
            span,
        ))
    }

    fn parse_match(&mut self) -> Result<Expr> {
        let start = self.expect(TokenKind::Match, "`match`")?.span;
        let scrutinee = self.with_struct_literals(false, |parser| parser.parse_expr())?;
        self.expect(TokenKind::LBrace, "`{` after match scrutinee")?;

        let mut arms = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            if self.at_eof() {
                return Err(self.error(
                    codes::UNEXPECTED_EOF,
                    "unexpected end of file in match expression",
                    self.current().span,
                ));
            }

            let arm_start = self.current().span;
            let pattern = self.parse_pattern()?;
            self.expect(TokenKind::FatArrow, "`=>` after match pattern")?;

            let body = if self.at(&TokenKind::LBrace) {
                let block = self.parse_block()?;
                let span = block.span;
                self.make_expr(ExprKind::Block(block), span)
            } else {
                self.with_struct_literals(true, |parser| parser.parse_expr())?
            };
            let span = arm_start.merge(body.span);
            arms.push(MatchArm {
                pattern,
                body,
                span,
            });

            if self.at(&TokenKind::Comma) {
                self.bump();
            }
        }

        let end = self.expect(TokenKind::RBrace, "`}` after match arms")?;
        let span = start.merge(end.span);
        Ok(self.make_expr(
            ExprKind::Match {
                scrutinee: Box::new(scrutinee),
                arms,
            },
            span,
        ))
    }

    fn parse_pattern(&mut self) -> Result<Pattern> {
        let token = self.current().clone();
        match &token.kind {
            TokenKind::Ident(name) if name == "_" => {
                self.bump();
                Ok(Pattern::Wildcard)
            }
            TokenKind::IntTy
            | TokenKind::U8Ty
            | TokenKind::FloatTy
            | TokenKind::BoolTy
            | TokenKind::StrTy
            | TokenKind::VoidTy
            | TokenKind::AnyTy
            | TokenKind::Star
            | TokenKind::LBracket
            | TokenKind::LParen => {
                let ty = self.parse_type()?;
                let name = self.expect_ident()?;
                Ok(Pattern::TypedBinding { ty, name })
            }
            TokenKind::Ident(name) => {
                if matches!(
                    self.tokens.get(self.pos + 1).map(|t| &t.kind),
                    Some(TokenKind::Ident(_))
                ) {
                    let ty = self.parse_type()?;
                    let binding = self.expect_ident()?;
                    return Ok(Pattern::TypedBinding { ty, name: binding });
                }
                let name = name.clone();
                self.bump();
                if self.at(&TokenKind::LParen) {
                    self.bump();
                    let binding = self.expect_ident()?;
                    self.expect(TokenKind::RParen, "`)` after the pattern binding")?;
                    Ok(Pattern::Variant {
                        variant: Ident::new(name, token.span),
                        binding: Some(binding),
                    })
                } else {
                    Ok(Pattern::Binding(Ident::new(name, token.span)))
                }
            }
            TokenKind::True => {
                self.bump();
                Ok(Pattern::Literal(Literal::Bool(true)))
            }
            TokenKind::False => {
                self.bump();
                Ok(Pattern::Literal(Literal::Bool(false)))
            }
            TokenKind::Null => {
                self.bump();
                Ok(Pattern::Literal(Literal::Null))
            }
            TokenKind::Int(value) => {
                let value = *value;
                self.bump();
                Ok(Pattern::Literal(Literal::Int(value)))
            }
            TokenKind::Float(value) => {
                let value = *value;
                self.bump();
                Ok(Pattern::Literal(Literal::Float(value)))
            }
            TokenKind::Str(value) => {
                let value = value.clone();
                self.bump();
                Ok(Pattern::Literal(Literal::Str(value)))
            }
            _ => Err(self.error(
                codes::EXPECTED_PATTERN,
                format!("expected a pattern, found {}", describe_token(&token)),
                token.span,
            )),
        }
    }

    fn parse_slice_literal(&mut self) -> Result<Expr> {
        let start = self.expect(TokenKind::LBracket, "`[`")?.span;
        let mut items = Vec::new();

        if !self.at(&TokenKind::RBracket) {
            loop {
                items.push(self.with_struct_literals(true, |parser| parser.parse_expr())?);
                if self.at(&TokenKind::Comma) {
                    self.bump();
                    if self.at(&TokenKind::RBracket) {
                        break;
                    }
                    continue;
                }
                break;
            }
        }

        let end = self.expect(TokenKind::RBracket, "`]` after slice elements")?;
        let span = start.merge(end.span);
        Ok(self.make_expr(ExprKind::SliceLit(items), span))
    }
}

fn is_block_like(expr: &Expr) -> bool {
    matches!(
        &expr.kind,
        ExprKind::If { .. } | ExprKind::Match { .. } | ExprKind::Block(_)
    )
}

fn describe_token(token: &Token) -> String {
    match &token.kind {
        TokenKind::Ident(name) => format!("identifier `{name}`"),
        TokenKind::Int(value) => format!("integer `{value}`"),
        TokenKind::Float(value) => format!("float `{value:?}`"),
        TokenKind::Str(_) => "a string literal".to_string(),
        TokenKind::Eof => "end of file".to_string(),
        other => format!("`{}`", other.name()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::ElseBranch;
    use crate::span::{codes as lex_codes, SourceMap};

    fn parse_ok(source: &str) -> Program {
        match parse(FileId(0), source) {
            Ok(program) => program,
            Err(diagnostics) => {
                let mut map = SourceMap::new();
                map.add_file("test.zx", source);
                panic!("parse failed:\n{}", diagnostics.render(&map));
            }
        }
    }

    fn parse_error(source: &str) -> Diagnostics {
        parse(FileId(0), source).expect_err("expected a parse error")
    }

    fn error_code(source: &str) -> &'static str {
        parse_error(source).items[0].code.expect("diagnostic code")
    }

    fn first_fn(program: &Program) -> &FnDecl {
        match &program.items[0] {
            Item::Fn(function) => function,
            other => panic!("expected a function item, got {other:?}"),
        }
    }

    fn block(function: &FnDecl) -> &Block {
        match &function.body {
            FnBody::Block(block) => block,
            FnBody::Expr(_) => panic!("expected a block body"),
        }
    }

    fn expr_body(function: &FnDecl) -> &Expr {
        match &function.body {
            FnBody::Expr(expr) => expr,
            FnBody::Block(_) => panic!("expected an expression body"),
        }
    }

    fn stmt_expr(stmt: &Stmt) -> &Expr {
        match &stmt.kind {
            StmtKind::Expr(expr) => expr,
            other => panic!("expected an expression statement, got {other:?}"),
        }
    }

    #[test]
    fn empty_program_is_valid() {
        assert!(parse_ok("").items.is_empty());
    }

    #[test]
    fn parses_extern_declaration() {
        let program = parse_ok(r#"@extern("c") fn print(str msg) => void;"#);
        let Item::ExternFn(function) = &program.items[0] else {
            panic!("expected extern function");
        };

        assert_eq!(function.abi, "c");
        assert_eq!(function.name.name, "print");
        assert_eq!(function.params.len(), 1);
        assert_eq!(function.params[0].name.name, "msg");
        assert!(matches!(&function.params[0].ty.kind, TypeKind::Str));
        assert!(matches!(
            function.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Void)
        ));
    }

    #[test]
    fn parses_block_and_expression_function_bodies() {
        let program = parse_ok(
            "fn add(int a, int b) => int { return a + b; }\n\
             fn one() => int => 1;",
        );
        assert_eq!(program.items.len(), 2);

        let add = first_fn(&program);
        assert_eq!(add.params.len(), 2);
        let body = block(add);
        assert_eq!(body.stmts.len(), 1);
        let StmtKind::Return(Some(expr)) = &body.stmts[0].kind else {
            panic!("expected return statement");
        };
        assert!(matches!(
            &expr.kind,
            ExprKind::Binary {
                op: BinaryOp::Add,
                ..
            }
        ));

        let Item::Fn(one) = &program.items[1] else {
            panic!("expected fn one");
        };
        assert!(matches!(
            &expr_body(one).kind,
            ExprKind::Literal(Literal::Int(1))
        ));
    }

    #[test]
    fn parses_if_else_chain_as_expression() {
        let program =
            parse_ok("fn sign(int x) => int => if x > 0 { 1 } else if x < 0 { -1 } else { 0 };");
        let expr = expr_body(first_fn(&program));
        let ExprKind::If {
            cond,
            then_block,
            else_branch,
        } = &expr.kind
        else {
            panic!("expected if expression");
        };
        assert!(matches!(
            &cond.kind,
            ExprKind::Binary {
                op: BinaryOp::Gt,
                ..
            }
        ));
        assert!(then_block.tail.is_some());

        let Some(ElseBranch::If(inner)) = else_branch else {
            panic!("expected else-if branch");
        };
        let ExprKind::If {
            else_branch: Some(ElseBranch::Block(else_block)),
            ..
        } = &inner.kind
        else {
            panic!("expected final else block");
        };
        assert!(else_block.tail.is_some());
    }

    #[test]
    fn parses_struct_and_enum_declarations() {
        let program = parse_ok(
            "struct Node { int value; *Node next; }\n\
             enum Value { Nil, Int(int), Str(str), }",
        );
        let Item::Struct(node) = &program.items[0] else {
            panic!("expected struct");
        };
        assert_eq!(node.name.name, "Node");
        assert_eq!(node.fields.len(), 2);
        assert!(matches!(&node.fields[0].ty.kind, TypeKind::Int));
        let TypeKind::Ptr(inner) = &node.fields[1].ty.kind else {
            panic!("expected pointer field");
        };
        assert!(matches!(&inner.kind, TypeKind::Named(name) if name == "Node"));

        let Item::Enum(value) = &program.items[1] else {
            panic!("expected enum");
        };
        assert_eq!(value.variants.len(), 3);
        assert!(value.variants[0].payload.is_none());
        let payload = value.variants[1].payload.as_ref().expect("payload");
        assert!(matches!(&payload.kind, TypeKind::Int));
        let payload = value.variants[2].payload.as_ref().expect("payload");
        assert!(matches!(&payload.kind, TypeKind::Str));
    }

    #[test]
    fn parses_global_declarations() {
        let program = parse_ok(
            "val int OP_ADD = 0x01;\n\
             val max_stack = 256;\n\
             int counter = 0;",
        );
        assert_eq!(program.items.len(), 3);

        let Item::Global(op_add) = &program.items[0] else {
            panic!("expected global");
        };
        assert!(op_add.is_val);
        assert!(op_add.ty.is_some());
        assert!(matches!(
            &op_add.init.kind,
            ExprKind::Literal(Literal::Int(1))
        ));

        let Item::Global(max_stack) = &program.items[1] else {
            panic!("expected global");
        };
        assert!(max_stack.is_val);
        assert!(max_stack.ty.is_none());

        let Item::Global(counter) = &program.items[2] else {
            panic!("expected global");
        };
        assert!(!counter.is_val);
        assert!(counter.ty.is_some());
    }

    #[test]
    fn parses_declarations_assignments_and_compound_assignment() {
        let program = parse_ok(
            "fn main() => int {\n\
                 int count = 0;\n\
                 val u8 op = 0x01;\n\
                 count = count + 1;\n\
                 count += 2;\n\
                 return count;\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 5);

        let StmtKind::Let {
            ty: Some(ty),
            is_val: false,
            ..
        } = &body.stmts[0].kind
        else {
            panic!("expected mutable let");
        };
        assert!(matches!(&ty.kind, TypeKind::Int));

        let StmtKind::Let {
            ty: Some(ty),
            is_val: true,
            ..
        } = &body.stmts[1].kind
        else {
            panic!("expected val");
        };
        assert!(matches!(&ty.kind, TypeKind::U8));

        let StmtKind::Assign {
            target,
            op: AssignOp::Assign,
            ..
        } = &body.stmts[2].kind
        else {
            panic!("expected assignment");
        };
        assert!(matches!(&target.kind, ExprKind::Ident(name) if name.name == "count"));

        let StmtKind::Assign {
            op: AssignOp::Add, ..
        } = &body.stmts[3].kind
        else {
            panic!("expected compound assignment");
        };
    }

    #[test]
    fn parses_multi_assignment_and_tuple_returns() {
        let program = parse_ok(
            "fn pair() => (int, bool) => (1, true);\n\
             fn main() => int { data, ok = pair(); return 0; }",
        );

        let pair = first_fn(&program);
        assert!(matches!(
            pair.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Tuple(items)) if items.len() == 2
        ));
        assert!(matches!(
            &expr_body(pair).kind,
            ExprKind::Tuple(items) if items.len() == 2
        ));

        let Item::Fn(main) = &program.items[1] else {
            panic!("expected main");
        };
        let body = block(main);
        let StmtKind::MultiAssign { names, value } = &body.stmts[0].kind else {
            panic!("expected multi-assignment");
        };
        assert_eq!(names.len(), 2);
        assert_eq!(names[0].name, "data");
        assert_eq!(names[1].name, "ok");
        assert!(matches!(&value.kind, ExprKind::Call { .. }));
    }

    #[test]
    fn parses_expression_precedence() {
        let program = parse_ok("fn main() => int { return 1 + 2 * 3 == 7 && true; }");
        let body = block(first_fn(&program));
        let StmtKind::Return(Some(expr)) = &body.stmts[0].kind else {
            panic!("expected return");
        };

        let ExprKind::Binary {
            op: BinaryOp::And,
            lhs,
            rhs,
        } = &expr.kind
        else {
            panic!("expected &&");
        };
        assert!(matches!(&rhs.kind, ExprKind::Literal(Literal::Bool(true))));

        let ExprKind::Binary {
            op: BinaryOp::Eq,
            lhs: add,
            ..
        } = &lhs.kind
        else {
            panic!("expected ==");
        };
        let ExprKind::Binary {
            op: BinaryOp::Add,
            rhs: mul,
            ..
        } = &add.kind
        else {
            panic!("expected +");
        };
        assert!(matches!(
            &mul.kind,
            ExprKind::Binary {
                op: BinaryOp::Mul,
                ..
            }
        ));
    }

    #[test]
    fn parses_while_break_and_continue() {
        let program = parse_ok(
            "fn main() => int {\n\
                 int i = 0;\n\
                 while i < 10 {\n\
                     i += 1;\n\
                     if i == 5 { continue; }\n\
                     if i == 8 { break; }\n\
                     i += 0;\n\
                 }\n\
                 return i;\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 3);
        let StmtKind::While {
            cond,
            body: loop_body,
        } = &body.stmts[1].kind
        else {
            panic!("expected while");
        };
        assert!(matches!(
            &cond.kind,
            ExprKind::Binary {
                op: BinaryOp::Lt,
                ..
            }
        ));
        assert_eq!(loop_body.stmts.len(), 4);

        let first_if = stmt_expr(&loop_body.stmts[1]);
        let ExprKind::If { then_block, .. } = &first_if.kind else {
            panic!("expected if");
        };
        assert!(matches!(&then_block.stmts[0].kind, StmtKind::Continue));

        let second_if = stmt_expr(&loop_body.stmts[2]);
        let ExprKind::If { then_block, .. } = &second_if.kind else {
            panic!("expected if");
        };
        assert!(matches!(&then_block.stmts[0].kind, StmtKind::Break));
    }

    #[test]
    fn parses_defer_and_pointer_declaration() {
        let program = parse_ok(
            "fn process() => void {\n\
                 *u8 buf = alloc(4096);\n\
                 defer free(buf);\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 2);

        let StmtKind::Let {
            ty: Some(ty), init, ..
        } = &body.stmts[0].kind
        else {
            panic!("expected pointer declaration");
        };
        assert!(matches!(
            &ty.kind,
            TypeKind::Ptr(inner) if matches!(&inner.kind, TypeKind::U8)
        ));
        assert!(matches!(&init.kind, ExprKind::Call { .. }));

        let StmtKind::Defer(expr) = &body.stmts[1].kind else {
            panic!("expected defer");
        };
        assert!(matches!(&expr.kind, ExprKind::Call { args, .. } if args.len() == 1));
    }

    #[test]
    fn parses_postfix_calls_indexing_and_field_assignment() {
        let program = parse_ok(
            "fn main() => int {\n\
                 vm.ip = 1;\n\
                 buf[0] = 2;\n\
                 return f(1, 2);\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 3);

        let StmtKind::Assign { target, .. } = &body.stmts[0].kind else {
            panic!("expected field assignment");
        };
        assert!(matches!(&target.kind, ExprKind::Field { .. }));

        let StmtKind::Assign { target, .. } = &body.stmts[1].kind else {
            panic!("expected index assignment");
        };
        assert!(matches!(&target.kind, ExprKind::Index { .. }));

        let StmtKind::Return(Some(expr)) = &body.stmts[2].kind else {
            panic!("expected return");
        };
        assert!(matches!(&expr.kind, ExprKind::Call { args, .. } if args.len() == 2));
    }

    #[test]
    fn parses_struct_literals_and_enum_constructors() {
        let program = parse_ok(
            "enum Value { Nil, Int(int), }\n\
             fn main() => int {\n\
                 Value v = Value::Int(42);\n\
                 Value nil = Value::Nil;\n\
                 Node n = Node { value: 1, next: null };\n\
                 return n.value;\n\
             }",
        );
        let Item::Fn(main) = &program.items[1] else {
            panic!("expected main");
        };
        let body = block(main);
        assert_eq!(body.stmts.len(), 4);

        let StmtKind::Let { init, .. } = &body.stmts[0].kind else {
            panic!("expected let");
        };
        assert!(matches!(
            &init.kind,
            ExprKind::EnumVariant { args, .. } if args.len() == 1
        ));

        let StmtKind::Let { init, .. } = &body.stmts[1].kind else {
            panic!("expected let");
        };
        assert!(matches!(
            &init.kind,
            ExprKind::EnumVariant { args, .. } if args.is_empty()
        ));

        let StmtKind::Let { init, .. } = &body.stmts[2].kind else {
            panic!("expected let");
        };
        assert!(matches!(
            &init.kind,
            ExprKind::StructLit { fields, .. } if fields.len() == 2
        ));

        let StmtKind::Return(Some(expr)) = &body.stmts[3].kind else {
            panic!("expected return");
        };
        assert!(matches!(&expr.kind, ExprKind::Field { .. }));
    }

    #[test]
    fn parses_slice_literals() {
        let program = parse_ok(
            "fn main() => int {\n\
                 []u8 empty = [];\n\
                 []u8 data = [1, 2, 3,];\n\
                 return 0;\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 3);

        let StmtKind::Let { init, .. } = &body.stmts[0].kind else {
            panic!("expected let");
        };
        assert!(matches!(&init.kind, ExprKind::SliceLit(items) if items.is_empty()));

        let StmtKind::Let { init, .. } = &body.stmts[1].kind else {
            panic!("expected let");
        };
        assert!(matches!(&init.kind, ExprKind::SliceLit(items) if items.len() == 3));
    }

    #[test]
    fn parses_lambda_block_and_expression_bodies() {
        let program = parse_ok(
            "fn main() => int {\n\
                 handler = (int code) => void {\n\
                     print_int(code);\n\
                 };\n\
                 twice = (int x) => int => x * 2;\n\
                 return 0;\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 3);

        let StmtKind::Assign { target, value, .. } = &body.stmts[0].kind else {
            panic!("expected assignment");
        };
        assert!(matches!(&target.kind, ExprKind::Ident(name) if name.name == "handler"));
        let ExprKind::Lambda(lambda) = &value.kind else {
            panic!("expected lambda");
        };
        assert_eq!(lambda.params.len(), 1);
        assert!(matches!(
            lambda.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Void)
        ));
        assert!(matches!(&lambda.body, LambdaBody::Block(block) if block.stmts.len() == 1));

        let StmtKind::Assign { value, .. } = &body.stmts[1].kind else {
            panic!("expected assignment");
        };
        let ExprKind::Lambda(lambda) = &value.kind else {
            panic!("expected lambda");
        };
        assert!(matches!(
            lambda.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Int)
        ));
        assert!(matches!(&lambda.body, LambdaBody::Expr(_)));
    }

    #[test]
    fn disambiguates_tuple_return_lambda_bodies() {
        let program = parse_ok(
            "fn main() => int {\n\
                 f = (int x) => (int, bool) => (x, true);\n\
                 return 0;\n\
             }",
        );
        let body = block(first_fn(&program));
        let StmtKind::Assign { value, .. } = &body.stmts[0].kind else {
            panic!("expected assignment");
        };
        let ExprKind::Lambda(lambda) = &value.kind else {
            panic!("expected lambda");
        };
        assert!(matches!(
            lambda.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Tuple(items)) if items.len() == 2
        ));
        assert!(matches!(
            &lambda.body,
            LambdaBody::Expr(expr) if matches!(&expr.kind, ExprKind::Tuple(items) if items.len() == 2)
        ));
    }

    #[test]
    fn parses_pointer_slice_and_function_types() {
        let program = parse_ok(
            "fn apply(*Node head, []u8 buf, (int, str) => bool cb) => (int, str) {\n\
                 return (0, \"ok\");\n\
             }",
        );
        let function = first_fn(&program);
        assert_eq!(function.params.len(), 3);

        let TypeKind::Ptr(inner) = &function.params[0].ty.kind else {
            panic!("expected pointer");
        };
        assert!(matches!(&inner.kind, TypeKind::Named(name) if name == "Node"));

        let TypeKind::Slice(inner) = &function.params[1].ty.kind else {
            panic!("expected slice");
        };
        assert!(matches!(&inner.kind, TypeKind::U8));

        let TypeKind::Fn { params, ret } = &function.params[2].ty.kind else {
            panic!("expected function type");
        };
        assert_eq!(params.len(), 2);
        assert!(matches!(&params[0].kind, TypeKind::Int));
        assert!(matches!(&params[1].kind, TypeKind::Str));
        assert!(matches!(&ret.kind, TypeKind::Bool));

        assert!(matches!(
            function.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Tuple(items)) if items.len() == 2
        ));
    }

    #[test]
    fn allows_struct_literals_in_parenthesized_conditions() {
        let program = parse_ok(
            "struct Node { int value; }\n\
             fn main() => int {\n\
                 if (Node { value: 1 } != null) { return 1; }\n\
                 return 0;\n\
             }",
        );
        let Item::Fn(main) = &program.items[1] else {
            panic!("expected main");
        };
        let body = block(main);
        assert_eq!(body.stmts.len(), 2);

        let condition = stmt_expr(&body.stmts[0]);
        let ExprKind::If { cond, .. } = &condition.kind else {
            panic!("expected if");
        };
        let ExprKind::Binary {
            op: BinaryOp::Ne,
            lhs,
            ..
        } = &cond.kind
        else {
            panic!("expected !=");
        };
        assert!(matches!(&lhs.kind, ExprKind::StructLit { .. }));
    }

    #[test]
    fn assigns_unique_ids_and_spans() {
        let source = "fn main() => int { 1 + 2; }";
        let program = parse_ok(source);
        let body = block(first_fn(&program));
        let stmt = &body.stmts[0];
        let expr = stmt_expr(stmt);

        let ExprKind::Binary { lhs, rhs, .. } = &expr.kind else {
            panic!("expected binary");
        };
        assert_ne!(stmt.id, expr.id);
        assert_ne!(expr.id, lhs.id);
        assert_ne!(expr.id, rhs.id);
        assert_ne!(lhs.id, rhs.id);
        assert!(expr.id.0 > lhs.id.0);
        assert!(stmt.id.0 > expr.id.0);

        let start = source.find('1').expect("first literal") as u32;
        assert_eq!(expr.span.start, start);
        assert_eq!(expr.span.end, start + 5);
        assert!(stmt.span.end > expr.span.end);
    }

    #[test]
    fn parses_match_patterns_and_bodies() {
        let program = parse_ok(
            "enum Value { Nil, Int(int), Str(str), }\n\
             fn is_truthy(Value v) => bool {\n\
                 return match v {\n\
                     Nil => false,\n\
                     Int(n) => n != 0,\n\
                     Str(s) => s.len > 0,\n\
                 };\n\
             }",
        );
        let Item::Fn(function) = &program.items[1] else {
            panic!("expected function");
        };
        let body = block(function);
        let StmtKind::Return(Some(expr)) = &body.stmts[0].kind else {
            panic!("expected return match");
        };
        let ExprKind::Match { scrutinee, arms } = &expr.kind else {
            panic!("expected match expression");
        };
        assert!(matches!(&scrutinee.kind, ExprKind::Ident(name) if name.name == "v"));
        assert_eq!(arms.len(), 3);
        assert!(matches!(
            &arms[0].pattern,
            Pattern::Binding(name) if name.name == "Nil"
        ));

        let Pattern::Variant { variant, binding } = &arms[1].pattern else {
            panic!("expected payload pattern");
        };
        assert_eq!(variant.name, "Int");
        assert!(binding.is_some());
        assert!(matches!(
            &arms[1].body.kind,
            ExprKind::Binary {
                op: BinaryOp::Ne,
                ..
            }
        ));

        let Pattern::Variant { variant, .. } = &arms[2].pattern else {
            panic!("expected payload pattern");
        };
        assert_eq!(variant.name, "Str");
        let ExprKind::Binary {
            op: BinaryOp::Gt,
            lhs,
            ..
        } = &arms[2].body.kind
        else {
            panic!("expected comparison");
        };
        assert!(matches!(&lhs.kind, ExprKind::Field { name, .. } if name.name == "len"));
    }

    #[test]
    fn parses_casts_sizeof_and_unary_expressions() {
        let program = parse_ok(
            "fn main() => int {\n\
                 int size = sizeof(Node) as int;\n\
                 u8 byte = 255 as u8;\n\
                 bool flag = !false;\n\
                 return -size;\n\
             }",
        );
        let body = block(first_fn(&program));
        assert_eq!(body.stmts.len(), 4);

        let StmtKind::Let { init, .. } = &body.stmts[0].kind else {
            panic!("expected let");
        };
        let ExprKind::Cast { expr, ty } = &init.kind else {
            panic!("expected cast");
        };
        assert!(matches!(&expr.kind, ExprKind::Sizeof(_)));
        assert!(matches!(&ty.kind, TypeKind::Int));

        let StmtKind::Let { init, .. } = &body.stmts[1].kind else {
            panic!("expected let");
        };
        assert!(matches!(
            &init.kind,
            ExprKind::Cast { ty, .. } if matches!(&ty.kind, TypeKind::U8)
        ));

        let StmtKind::Let { init, .. } = &body.stmts[2].kind else {
            panic!("expected let");
        };
        assert!(matches!(
            &init.kind,
            ExprKind::Unary {
                op: UnaryOp::Not,
                ..
            }
        ));

        let StmtKind::Return(Some(expr)) = &body.stmts[3].kind else {
            panic!("expected return");
        };
        assert!(matches!(
            &expr.kind,
            ExprKind::Unary {
                op: UnaryOp::Neg,
                ..
            }
        ));
    }

    #[test]
    fn parses_function_type_returns() {
        let program = parse_ok(
            "fn identity() => (int) => int => (int x) => int => x;\n\
             fn identity_block() => (int) => int { return (int x) => int => x; }",
        );

        let identity = first_fn(&program);
        let Some(TypeKind::Fn { params, ret }) = identity.ret.as_ref().map(|t| &t.kind) else {
            panic!("expected function type return");
        };
        assert_eq!(params.len(), 1);
        assert!(matches!(&params[0].kind, TypeKind::Int));
        assert!(matches!(&ret.kind, TypeKind::Int));
        let ExprKind::Lambda(lambda) = &expr_body(identity).kind else {
            panic!("expected lambda body");
        };
        assert!(matches!(&lambda.body, LambdaBody::Expr(_)));

        let Item::Fn(identity_block) = &program.items[1] else {
            panic!("expected second function");
        };
        assert!(matches!(
            identity_block.ret.as_ref().map(|t| &t.kind),
            Some(TypeKind::Fn { .. })
        ));
        let block_body = block(identity_block);
        let StmtKind::Return(Some(expr)) = &block_body.stmts[0].kind else {
            panic!("expected return");
        };
        assert!(matches!(&expr.kind, ExprKind::Lambda(_)));
    }

    #[test]
    fn disambiguates_pointer_and_slice_tuple_returns() {
        let program = parse_ok(
            "fn pointer() => *(int, int) => (1, 2);\n\
             fn slice() => [](int, int) => [(1, 2)];",
        );

        let pointer = first_fn(&program);
        let Some(TypeKind::Ptr(inner)) = pointer.ret.as_ref().map(|t| &t.kind) else {
            panic!("expected pointer return");
        };
        assert!(matches!(
            &inner.kind,
            TypeKind::Tuple(items) if items.len() == 2
        ));
        assert!(matches!(
            &expr_body(pointer).kind,
            ExprKind::Tuple(items) if items.len() == 2
        ));

        let Item::Fn(slice) = &program.items[1] else {
            panic!("expected slice function");
        };
        let Some(TypeKind::Slice(inner)) = slice.ret.as_ref().map(|t| &t.kind) else {
            panic!("expected slice return");
        };
        assert!(matches!(
            &inner.kind,
            TypeKind::Tuple(items) if items.len() == 2
        ));
        assert!(matches!(
            &expr_body(slice).kind,
            ExprKind::SliceLit(items) if items.len() == 1
        ));
    }

    #[test]
    fn reports_parser_errors() {
        assert_eq!(
            error_code("fn main() => int { return 1 }"),
            codes::EXPECTED_TOKEN
        );
        assert_eq!(
            error_code("fn main() => int { val 1 = 2; }"),
            codes::EXPECTED_IDENT
        );
        assert_eq!(
            error_code("fn main() => int { 1 + ; }"),
            codes::EXPECTED_EXPRESSION
        );
        assert_eq!(error_code("fn main() => int {"), codes::UNEXPECTED_EOF);
        assert_eq!(
            error_code("@extern(1) fn f() => void;"),
            codes::EXPECTED_TOKEN
        );
        assert_eq!(error_code("struct S { int x }"), codes::EXPECTED_TOKEN);
        assert_eq!(error_code("enum E { A B }"), codes::EXPECTED_TOKEN);
        assert_eq!(
            error_code("fn main() => int;"),
            codes::INVALID_FUNCTION_BODY
        );
        assert_eq!(error_code("$"), lex_codes::UNEXPECTED_CHAR);
    }

    #[test]
    fn parses_pointer_decl_immediately_after_if_statement() {
        let program = parse_ok(
            "fn main() => void {\n\
                 if true { }\n\
                 *u8 buf = null;\n\
                 []u8 slice = [];\n\
             }\n",
        );
        let Item::Fn(main_fn) = &program.items[0] else {
            panic!("expected fn");
        };
        let FnBody::Block(block) = &main_fn.body else {
            panic!("expected block");
        };
        assert_eq!(block.stmts.len(), 3);
        assert!(matches!(block.stmts[1].kind, StmtKind::Let { .. }));
        assert!(matches!(block.stmts[2].kind, StmtKind::Let { .. }));
    }

    #[test]
    fn parses_loop_for_goto_and_inc_dec() {
        let program = parse_ok(
            r#"
            fn main() => int {
                int i = 0;
                loop {
                    i++;
                    if i > 2 { break; }
                }
                for int a = 0; a < 5; a++ {
                    continue;
                }
                for (int b = 5; b > 0; --b) { }
                for ;; { break; }
                for (;;) { break; }
                []int xs = [1, 2, 3];
                for x : xs { }
                for (val int y : xs) { }
                for *int p : xs { (*p)++; }
                retry:
                if i < 5 { ++i; goto retry; }
                done:
                return i;
            }
            "#,
        );
        let Item::Fn(main_fn) = &program.items[0] else {
            panic!("expected fn");
        };
        let FnBody::Block(block) = &main_fn.body else {
            panic!("expected block");
        };
        assert!(matches!(block.stmts[1].kind, StmtKind::Loop { .. }));
        assert!(matches!(block.stmts[2].kind, StmtKind::ForC { .. }));
        assert!(matches!(block.stmts[3].kind, StmtKind::ForC { .. }));
        assert!(matches!(
            block.stmts[4].kind,
            StmtKind::ForC {
                init: None,
                cond: None,
                step: None,
                ..
            }
        ));
        assert!(matches!(
            block.stmts[5].kind,
            StmtKind::ForC {
                init: None,
                cond: None,
                step: None,
                ..
            }
        ));
        assert!(matches!(
            block.stmts[7].kind,
            StmtKind::ForRange {
                ty: None,
                is_val: false,
                ..
            }
        ));
        assert!(matches!(
            block.stmts[8].kind,
            StmtKind::ForRange {
                ty: Some(_),
                is_val: true,
                ..
            }
        ));
        assert!(matches!(
            block.stmts[9].kind,
            StmtKind::ForRange {
                ty: Some(_),
                is_val: false,
                ..
            }
        ));
        assert!(matches!(block.stmts[10].kind, StmtKind::Label(_)));
        assert!(matches!(block.stmts[12].kind, StmtKind::Label(_)));
    }
}
