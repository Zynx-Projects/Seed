//! Hand-written lexer for Zynx v0.1.
//!
//! The lexer is deliberately small and dependency-free so it can later be
//! translated to Zynx itself. It operates on UTF-8 source text and produces
//! tokens whose spans are byte offsets into the original source.

use crate::span::{codes, Diagnostic, Diagnostics, FileId, Result, Span};

/// One lexed token.
#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// All token kinds of Zynx v0.1.
#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    // Literals and identifiers.
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),

    // Keywords (42 total: core + OOP/visibility/link).
    Import,
    Fn,
    Struct,
    Enum,
    Class,
    Interface,
    Pub,
    Private,
    Protected,
    Virtual,
    Override,
    Static,
    This,
    Super,
    New,
    Delete,
    Is,
    Link,
    Match,
    Defer,
    Return,
    If,
    Else,
    Loop,
    While,
    For,
    Goto,
    Break,
    Continue,
    Val,
    True,
    False,
    Null,
    As,
    Sizeof,
    IntTy,
    U8Ty,
    FloatTy,
    BoolTy,
    StrTy,
    VoidTy,
    AnyTy,

    // Delimiters and punctuation.
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    ColonColon,
    Dot,
    Ellipsis,
    FatArrow,
    At,

    // Arithmetic.
    Plus,
    Minus,
    PlusPlus,
    MinusMinus,
    Star,
    Slash,
    Percent,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    AmpEq,
    PipeEq,
    CaretEq,
    LtLtEq,
    GtGtEq,

    // Comparison, bitwise, and logic.
    Eq,
    EqEq,
    NotEq,
    Lt,
    LtEq,
    LtLt,
    Gt,
    GtEq,
    GtGt,
    Amp,
    AmpAmp,
    Pipe,
    PipePipe,
    Caret,
    Tilde,
    Bang,

    Eof,
}

impl TokenKind {
    /// Stable, human-readable label used by the `lex` CLI and tests.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Ident(_) => "ident",
            Self::Int(_) => "int_lit",
            Self::Float(_) => "float_lit",
            Self::Str(_) => "str_lit",
            Self::Import => "import",
            Self::Fn => "fn",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Class => "class",
            Self::Interface => "interface",
            Self::Pub => "pub",
            Self::Private => "private",
            Self::Protected => "protected",
            Self::Virtual => "virtual",
            Self::Override => "override",
            Self::Static => "static",
            Self::This => "this",
            Self::Super => "super",
            Self::New => "new",
            Self::Delete => "delete",
            Self::Is => "is",
            Self::Link => "link",
            Self::Match => "match",
            Self::Defer => "defer",
            Self::Return => "return",
            Self::If => "if",
            Self::Else => "else",
            Self::Loop => "loop",
            Self::While => "while",
            Self::For => "for",
            Self::Goto => "goto",
            Self::Break => "break",
            Self::Continue => "continue",
            Self::Val => "val",
            Self::True => "true",
            Self::False => "false",
            Self::Null => "null",
            Self::As => "as",
            Self::Sizeof => "sizeof",
            Self::IntTy => "int",
            Self::U8Ty => "u8",
            Self::FloatTy => "float",
            Self::BoolTy => "bool",
            Self::StrTy => "str",
            Self::VoidTy => "void",
            Self::AnyTy => "any",
            Self::LParen => "(",
            Self::RParen => ")",
            Self::LBrace => "{",
            Self::RBrace => "}",
            Self::LBracket => "[",
            Self::RBracket => "]",
            Self::Comma => ",",
            Self::Semicolon => ";",
            Self::Colon => ":",
            Self::ColonColon => "::",
            Self::Dot => ".",
            Self::Ellipsis => "...",
            Self::FatArrow => "=>",
            Self::At => "@",
            Self::Plus => "+",
            Self::Minus => "-",
            Self::PlusPlus => "++",
            Self::MinusMinus => "--",
            Self::Star => "*",
            Self::Slash => "/",
            Self::Percent => "%",
            Self::PlusEq => "+=",
            Self::MinusEq => "-=",
            Self::StarEq => "*=",
            Self::SlashEq => "/=",
            Self::PercentEq => "%=",
            Self::AmpEq => "&=",
            Self::PipeEq => "|=",
            Self::CaretEq => "^=",
            Self::LtLtEq => "<<=",
            Self::GtGtEq => ">>=",
            Self::Eq => "=",
            Self::EqEq => "==",
            Self::NotEq => "!=",
            Self::Lt => "<",
            Self::LtEq => "<=",
            Self::LtLt => "<<",
            Self::Gt => ">",
            Self::GtEq => ">=",
            Self::GtGt => ">>",
            Self::Amp => "&",
            Self::AmpAmp => "&&",
            Self::Pipe => "|",
            Self::PipePipe => "||",
            Self::Caret => "^",
            Self::Tilde => "~",
            Self::Bang => "!",
            Self::Eof => "eof",
        }
    }
}

/// The 42 reserved keywords of Zynx.
pub const KEYWORDS: [&str; 42] = [
    "import",
    "fn",
    "struct",
    "enum",
    "class",
    "interface",
    "pub",
    "private",
    "protected",
    "virtual",
    "override",
    "static",
    "this",
    "super",
    "new",
    "delete",
    "is",
    "link",
    "match",
    "defer",
    "return",
    "if",
    "else",
    "loop",
    "while",
    "for",
    "goto",
    "break",
    "continue",
    "val",
    "true",
    "false",
    "null",
    "as",
    "sizeof",
    "int",
    "u8",
    "float",
    "bool",
    "str",
    "void",
    "any",
];

/// Map a keyword string to its token kind; `None` for ordinary identifiers.
pub fn keyword_kind(keyword: &str) -> Option<TokenKind> {
    Some(match keyword {
        "import" => TokenKind::Import,
        "fn" => TokenKind::Fn,
        "struct" => TokenKind::Struct,
        "enum" => TokenKind::Enum,
        "class" => TokenKind::Class,
        "interface" => TokenKind::Interface,
        "pub" => TokenKind::Pub,
        "private" => TokenKind::Private,
        "protected" => TokenKind::Protected,
        "virtual" => TokenKind::Virtual,
        "override" => TokenKind::Override,
        "static" => TokenKind::Static,
        "this" => TokenKind::This,
        "super" => TokenKind::Super,
        "new" => TokenKind::New,
        "delete" => TokenKind::Delete,
        "is" => TokenKind::Is,
        "link" => TokenKind::Link,
        "match" => TokenKind::Match,
        "defer" => TokenKind::Defer,
        "return" => TokenKind::Return,
        "if" => TokenKind::If,
        "else" => TokenKind::Else,
        "loop" => TokenKind::Loop,
        "while" => TokenKind::While,
        "for" => TokenKind::For,
        "goto" => TokenKind::Goto,
        "break" => TokenKind::Break,
        "continue" => TokenKind::Continue,
        "val" => TokenKind::Val,
        "true" => TokenKind::True,
        "false" => TokenKind::False,
        "null" => TokenKind::Null,
        "as" => TokenKind::As,
        "sizeof" => TokenKind::Sizeof,
        "int" => TokenKind::IntTy,
        "u8" => TokenKind::U8Ty,
        "float" => TokenKind::FloatTy,
        "bool" => TokenKind::BoolTy,
        "str" => TokenKind::StrTy,
        "void" => TokenKind::VoidTy,
        "any" => TokenKind::AnyTy,
        _ => return None,
    })
}

/// Lexer state. Construct with [`Lexer::new`] and call [`Lexer::tokenize`].
pub struct Lexer<'a> {
    file: FileId,
    source: &'a str,
    pos: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(file: FileId, source: &'a str) -> Self {
        assert!(
            source.len() <= u32::MAX as usize,
            "source file exceeds the 4 GiB span limit"
        );
        Self {
            file,
            source,
            pos: 0,
        }
    }

    /// Tokenize the whole input, always ending with an [`TokenKind::Eof`].
    pub fn tokenize(mut self) -> Result<Vec<Token>> {
        let mut tokens = Vec::new();
        loop {
            self.skip_trivia()?;
            if self.is_eof() {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span: self.span(self.pos, self.pos),
                });
                return Ok(tokens);
            }
            tokens.push(self.next_token()?);
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.source.len()
    }

    fn peek(&self) -> Option<char> {
        self.source[self.pos..].chars().next()
    }

    fn peek_second(&self) -> Option<char> {
        self.source[self.pos..].chars().nth(1)
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn eat(&mut self, expected: char) -> bool {
        if self.peek() == Some(expected) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.source[self.pos..].starts_with(prefix)
    }

    fn span(&self, start: usize, end: usize) -> Span {
        Span::new(self.file, start as u32, end as u32)
    }

    fn error(&self, code: &'static str, message: impl Into<String>, span: Span) -> Diagnostics {
        Diagnostics::single(Diagnostic::error(code, message, span))
    }

    fn error_with_note(
        &self,
        code: &'static str,
        message: impl Into<String>,
        span: Span,
        note: impl Into<String>,
    ) -> Diagnostics {
        Diagnostics::single(Diagnostic::error(code, message, span).with_note(note))
    }

    fn skip_trivia(&mut self) -> Result<()> {
        loop {
            match self.peek() {
                Some(ch) if ch.is_whitespace() => {
                    self.bump();
                }
                Some('/') if self.starts_with("//") => {
                    while let Some(ch) = self.peek() {
                        if ch == '\n' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some('/') if self.starts_with("/*") => {
                    let start = self.pos;
                    self.bump();
                    self.bump();
                    let mut depth = 1usize;
                    while depth > 0 {
                        if self.is_eof() {
                            return Err(Diagnostics::single(
                                Diagnostic::error(
                                    codes::UNTERMINATED_COMMENT,
                                    "unterminated block comment",
                                    self.span(start, self.pos),
                                )
                                .with_note(r"add '*/' to close the comment"),
                            ));
                        }
                        if self.starts_with("/*") {
                            self.bump();
                            self.bump();
                            depth += 1;
                        } else if self.starts_with("*/") {
                            self.bump();
                            self.bump();
                            depth -= 1;
                        } else {
                            self.bump();
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn next_token(&mut self) -> Result<Token> {
        let start = self.pos;
        let Some(ch) = self.bump() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: self.span(start, start),
            });
        };

        let kind = match ch {
            'a'..='z' | 'A'..='Z' | '_' => self.scan_ident(start)?,
            '0'..='9' => self.scan_number(start)?,
            '"' => self.scan_string(start)?,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            ',' => TokenKind::Comma,
            ';' => TokenKind::Semicolon,
            '.' => {
                if self.starts_with("..") {
                    self.bump();
                    self.bump();
                    TokenKind::Ellipsis
                } else {
                    TokenKind::Dot
                }
            }
            '@' => TokenKind::At,
            ':' => {
                if self.eat(':') {
                    TokenKind::ColonColon
                } else {
                    TokenKind::Colon
                }
            }
            '=' => {
                if self.eat('>') {
                    TokenKind::FatArrow
                } else if self.eat('=') {
                    TokenKind::EqEq
                } else {
                    TokenKind::Eq
                }
            }
            '+' => {
                if self.eat('=') {
                    TokenKind::PlusEq
                } else if self.eat('+') {
                    TokenKind::PlusPlus
                } else {
                    TokenKind::Plus
                }
            }
            '-' => {
                if self.eat('=') {
                    TokenKind::MinusEq
                } else if self.eat('-') {
                    TokenKind::MinusMinus
                } else {
                    TokenKind::Minus
                }
            }
            '*' => {
                if self.eat('=') {
                    TokenKind::StarEq
                } else {
                    TokenKind::Star
                }
            }
            '/' => {
                if self.eat('=') {
                    TokenKind::SlashEq
                } else {
                    TokenKind::Slash
                }
            }
            '%' => {
                if self.eat('=') {
                    TokenKind::PercentEq
                } else {
                    TokenKind::Percent
                }
            }
            '!' => {
                if self.eat('=') {
                    TokenKind::NotEq
                } else {
                    TokenKind::Bang
                }
            }
            '<' => {
                if self.eat('<') {
                    if self.eat('=') {
                        TokenKind::LtLtEq
                    } else {
                        TokenKind::LtLt
                    }
                } else if self.eat('=') {
                    TokenKind::LtEq
                } else {
                    TokenKind::Lt
                }
            }
            '>' => {
                if self.eat('>') {
                    if self.eat('=') {
                        TokenKind::GtGtEq
                    } else {
                        TokenKind::GtGt
                    }
                } else if self.eat('=') {
                    TokenKind::GtEq
                } else {
                    TokenKind::Gt
                }
            }
            '&' => {
                if self.eat('&') {
                    TokenKind::AmpAmp
                } else if self.eat('=') {
                    TokenKind::AmpEq
                } else {
                    TokenKind::Amp
                }
            }
            '|' => {
                if self.eat('|') {
                    TokenKind::PipePipe
                } else if self.eat('=') {
                    TokenKind::PipeEq
                } else {
                    TokenKind::Pipe
                }
            }
            '^' => {
                if self.eat('=') {
                    TokenKind::CaretEq
                } else {
                    TokenKind::Caret
                }
            }
            '~' => TokenKind::Tilde,
            '\'' => {
                return Err(self.error(
                    codes::UNEXPECTED_CHAR,
                    "character literals are not supported",
                    self.span(start, self.pos),
                ));
            }
            _ => {
                return Err(self.error(
                    codes::UNEXPECTED_CHAR,
                    format!("unexpected character {ch:?}"),
                    self.span(start, self.pos),
                ));
            }
        };

        Ok(Token {
            kind,
            span: self.span(start, self.pos),
        })
    }

    fn scan_ident(&mut self, start: usize) -> Result<TokenKind> {
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.bump();
            } else {
                break;
            }
        }
        let text = &self.source[start..self.pos];
        Ok(keyword_kind(text).unwrap_or_else(|| TokenKind::Ident(text.to_string())))
    }

    fn scan_number(&mut self, start: usize) -> Result<TokenKind> {
        if self.source[start..].starts_with("0x") || self.source[start..].starts_with("0X") {
            self.bump(); // 'x' / 'X'
            let mut digits = String::new();
            while let Some(ch) = self.peek() {
                if ch.is_ascii_hexdigit() {
                    digits.push(ch);
                    self.bump();
                } else if ch == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
            if digits.is_empty() {
                return Err(self.error(
                    codes::INVALID_NUMBER,
                    "hexadecimal literal requires at least one digit",
                    self.span(start, self.pos),
                ));
            }
            if let Some(ch) = self.peek() {
                if ch.is_ascii_alphanumeric() || ch == '_' {
                    self.bump();
                    return Err(self.error(
                        codes::INVALID_NUMBER,
                        "invalid suffix on hexadecimal literal",
                        self.span(start, self.pos),
                    ));
                }
            }
            let value = u64::from_str_radix(&digits, 16).map_err(|_| {
                self.error(
                    codes::INTEGER_OVERFLOW,
                    "integer literal does not fit in a signed 64-bit integer",
                    self.span(start, self.pos),
                )
            })?;
            if value > i64::MAX as u64 {
                return Err(self.error(
                    codes::INTEGER_OVERFLOW,
                    "integer literal does not fit in a signed 64-bit integer",
                    self.span(start, self.pos),
                ));
            }
            return Ok(TokenKind::Int(value as i64));
        }

        if self.source[start..].starts_with("0b") || self.source[start..].starts_with("0B") {
            self.bump();
            return Err(self.error(
                codes::INVALID_NUMBER,
                "binary literals are not supported in Zynx v0.1",
                self.span(start, self.pos),
            ));
        }
        if self.source[start..].starts_with("0o") || self.source[start..].starts_with("0O") {
            self.bump();
            return Err(self.error(
                codes::INVALID_NUMBER,
                "octal literals are not supported in Zynx v0.1",
                self.span(start, self.pos),
            ));
        }

        let mut digits = String::new();
        digits.push(
            self.source[start..]
                .chars()
                .next()
                .expect("scan_number starts on a digit"),
        );
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                digits.push(ch);
                self.bump();
            } else if ch == '_' {
                self.bump();
            } else {
                break;
            }
        }

        let mut is_float = false;
        if self.peek() == Some('.') && self.peek_second().is_some_and(|ch| ch.is_ascii_digit()) {
            is_float = true;
            digits.push('.');
            self.bump();
            while let Some(ch) = self.peek() {
                if ch.is_ascii_digit() {
                    digits.push(ch);
                    self.bump();
                } else if ch == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
        }

        if matches!(self.peek(), Some('e' | 'E')) {
            is_float = true;
            digits.push('e');
            self.bump();
            if matches!(self.peek(), Some('+' | '-')) {
                let sign = self.bump().expect("peeked sign");
                digits.push(sign);
            }
            let mut exponent_digits = 0usize;
            while let Some(ch) = self.peek() {
                if ch.is_ascii_digit() {
                    exponent_digits += 1;
                    digits.push(ch);
                    self.bump();
                } else if ch == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
            if exponent_digits == 0 {
                return Err(self.error(
                    codes::INVALID_FLOAT,
                    "floating-point exponent requires at least one digit",
                    self.span(start, self.pos),
                ));
            }
        }

        if let Some(ch) = self.peek() {
            if ch.is_ascii_alphabetic() || ch == '_' {
                self.bump();
                return Err(self.error(
                    codes::INVALID_NUMBER,
                    "invalid suffix on numeric literal",
                    self.span(start, self.pos),
                ));
            }
        }

        let text: String = digits.chars().filter(|ch| *ch != '_').collect();
        if is_float {
            let value = text.parse::<f64>().map_err(|_| {
                self.error(
                    codes::INVALID_FLOAT,
                    "invalid floating-point literal",
                    self.span(start, self.pos),
                )
            })?;
            if !value.is_finite() {
                return Err(self.error(
                    codes::INVALID_FLOAT,
                    "floating-point literal is not finite",
                    self.span(start, self.pos),
                ));
            }
            Ok(TokenKind::Float(value))
        } else {
            let value = text.parse::<i64>().map_err(|_| {
                self.error(
                    codes::INTEGER_OVERFLOW,
                    "integer literal does not fit in a signed 64-bit integer",
                    self.span(start, self.pos),
                )
            })?;
            Ok(TokenKind::Int(value))
        }
    }

    fn scan_string(&mut self, start: usize) -> Result<TokenKind> {
        let mut value = String::new();
        loop {
            let Some(ch) = self.peek() else {
                return Err(self.error(
                    codes::UNTERMINATED_STRING,
                    "unterminated string literal",
                    self.span(start, self.pos),
                ));
            };
            match ch {
                '"' => {
                    self.bump();
                    return Ok(TokenKind::Str(value));
                }
                '\\' => {
                    let escape_start = self.pos;
                    self.bump();
                    let Some(escaped) = self.bump() else {
                        return Err(self.error(
                            codes::UNTERMINATED_STRING,
                            "unterminated string literal",
                            self.span(start, self.pos),
                        ));
                    };
                    match escaped {
                        '\\' => value.push('\\'),
                        '"' => value.push('"'),
                        '\'' => value.push('\''),
                        'n' => value.push('\n'),
                        'r' => value.push('\r'),
                        't' => value.push('\t'),
                        '0' => value.push('\0'),
                        'x' => {
                            let mut code = 0u32;
                            for _ in 0..2 {
                                let Some(hex) = self.peek() else {
                                    return Err(self.error(
                                        codes::INVALID_ESCAPE,
                                        "incomplete hexadecimal escape",
                                        self.span(escape_start, self.pos),
                                    ));
                                };
                                let Some(digit) = hex.to_digit(16) else {
                                    return Err(self.error(
                                        codes::INVALID_ESCAPE,
                                        "hexadecimal escape requires two hex digits",
                                        self.span(escape_start, self.pos),
                                    ));
                                };
                                self.bump();
                                code = code * 16 + digit;
                            }
                            value
                                .push(char::from_u32(code).expect("\\xNN is a valid scalar value"));
                        }
                        other => {
                            return Err(self.error_with_note(
                                codes::INVALID_ESCAPE,
                                format!("invalid escape sequence '\\{other}'"),
                                self.span(escape_start, self.pos),
                                r#"valid escapes: \\, \", \', \n, \r, \t, \0, \xNN"#,
                            ));
                        }
                    }
                }
                '\n' | '\r' => {
                    return Err(self.error_with_note(
                        codes::UNTERMINATED_STRING,
                        "newline in string literal",
                        self.span(start, self.pos),
                        r"use \n for a newline",
                    ));
                }
                _ => {
                    value.push(ch);
                    self.bump();
                }
            }
        }
    }
}

/// Tokenize `source`, which must be registered as `file` in the caller's
/// [`crate::span::SourceMap`] for diagnostics to render correctly.
pub fn lex(file: FileId, source: &str) -> Result<Vec<Token>> {
    Lexer::new(file, source).tokenize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span::SourceMap;
    use TokenKind::*;

    fn lex_ok(source: &str) -> Vec<Token> {
        lex(FileId(0), source).expect("lexing failed")
    }

    fn kinds(source: &str) -> Vec<TokenKind> {
        lex_ok(source).into_iter().map(|token| token.kind).collect()
    }

    fn error_code(source: &str) -> &'static str {
        let diagnostics = lex(FileId(0), source).expect_err("expected a lexer error");
        diagnostics.items[0].code.expect("diagnostic code")
    }

    #[test]
    fn all_keywords_are_reserved() {
        assert_eq!(KEYWORDS.len(), 42);
        for keyword in KEYWORDS {
            let tokens = lex_ok(keyword);
            assert_eq!(tokens.len(), 2, "keyword {keyword}");
            assert_eq!(tokens[0].kind.name(), keyword);
            assert_ne!(tokens[0].kind, TokenKind::Ident(keyword.to_string()));
            assert!(keyword_kind(keyword).is_some());
        }
        assert!(keyword_kind("extern").is_none());
        assert_eq!(kinds("extern"), vec![Ident("extern".into()), Eof]);
    }

    #[test]
    fn operators_use_maximal_munch() {
        let expected = vec![
            FatArrow, Eq, EqEq, NotEq, Bang, LtEq, Lt, GtEq, Gt, AmpAmp, Amp, PipePipe, Plus,
            PlusEq, Minus, MinusEq, Star, StarEq, Slash, SlashEq, Percent, ColonColon, Colon, At,
            Eof,
        ];
        let source = "=> = == != ! <= < >= > && & || + += - -= * *= / /= % :: : @";
        assert_eq!(kinds(source), expected);
    }

    #[test]
    fn delimiters_and_identifiers() {
        assert_eq!(
            kinds("( ) { } [ ] , ; . foo _bar Baz9 _"),
            vec![
                LParen,
                RParen,
                LBrace,
                RBrace,
                LBracket,
                RBracket,
                Comma,
                Semicolon,
                Dot,
                Ident("foo".into()),
                Ident("_bar".into()),
                Ident("Baz9".into()),
                Ident("_".into()),
                Eof,
            ]
        );
    }

    #[test]
    fn integer_literals() {
        assert_eq!(
            kinds("0 42 1_000 0x1F 0XFF"),
            vec![Int(0), Int(42), Int(1_000), Int(31), Int(255), Eof]
        );
    }

    #[test]
    fn float_literals() {
        assert_eq!(
            kinds("1.5 1e9 1.5e-3 0.0"),
            vec![Float(1.5), Float(1e9), Float(1.5e-3), Float(0.0), Eof]
        );
    }

    #[test]
    fn integer_followed_by_dot_is_not_a_float() {
        assert_eq!(kinds("1.foo"), vec![Int(1), Dot, Ident("foo".into()), Eof]);
    }

    #[test]
    fn string_escapes_and_unicode() {
        assert_eq!(kinds(r#""hello""#), vec![Str("hello".into()), Eof]);
        assert_eq!(kinds(r#""a\nb""#), vec![Str("a\nb".into()), Eof]);
        assert_eq!(kinds(r#""\x41""#), vec![Str("A".into()), Eof]);
        assert_eq!(kinds(r#""\xE9""#), vec![Str("é".into()), Eof]);
        assert_eq!(kinds(r#""你好""#), vec![Str("你好".into()), Eof]);
        assert_eq!(kinds(r#""a\x41\"\\""#), vec![Str("aA\"\\".into()), Eof]);
        assert_eq!(
            kinds(r#""\'hello\' \n\r\t\0""#),
            vec![Str("'hello' \n\r\t\0".into()), Eof]
        );
        assert_eq!(kinds("any ..."), vec![AnyTy, Ellipsis, Eof]);
    }

    #[test]
    fn comments_are_skipped_and_nested() {
        assert_eq!(
            kinds("a // comment\nb"),
            vec![Ident("a".into()), Ident("b".into()), Eof]
        );
        assert_eq!(
            kinds("a /* x /* nested */ y */ b"),
            vec![Ident("a".into()), Ident("b".into()), Eof]
        );
        assert_eq!(kinds("// only a comment"), vec![Eof]);
        assert_eq!(kinds("/* only a comment */"), vec![Eof]);
    }

    #[test]
    fn empty_input_produces_eof() {
        let tokens = lex_ok("");
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].kind, Eof);
        assert_eq!(tokens[0].span, Span::new(FileId(0), 0, 0));
    }

    #[test]
    fn token_spans_are_byte_offsets() {
        let tokens = lex_ok("fn main");
        assert_eq!(tokens[0].span, Span::new(FileId(0), 0, 2));
        assert_eq!(tokens[1].span, Span::new(FileId(0), 3, 7));
        assert_eq!(tokens[2].span, Span::new(FileId(0), 7, 7));
    }

    #[test]
    fn crlf_is_whitespace() {
        let tokens = lex_ok("fn\r\nmain");
        assert_eq!(tokens[0].kind, Fn);
        assert_eq!(tokens[1].kind, Ident("main".into()));
        assert_eq!(tokens[1].span, Span::new(FileId(0), 4, 8));
    }

    #[test]
    fn source_map_locations_match_tokens() {
        let source = "fn main\n";
        let mut map = SourceMap::new();
        let file = map.add_file("test.zx", source);
        let tokens = lex(file, source).unwrap();
        let location = map.location(tokens[1].span).unwrap();
        assert_eq!(location.line, 1);
        assert_eq!(location.column, 4);
    }

    #[test]
    fn token_labels_are_stable() {
        assert_eq!(Ident("x".into()).name(), "ident");
        assert_eq!(Int(1).name(), "int_lit");
        assert_eq!(Float(1.0).name(), "float_lit");
        assert_eq!(Str("x".into()).name(), "str_lit");
        assert_eq!(Eof.name(), "eof");
    }

    #[test]
    fn lexes_bitwise_and_compound_operators() {
        assert_eq!(
            kinds("~ & | ^ << >> %= &= |= ^= <<= >>="),
            vec![
                Tilde, Amp, Pipe, Caret, LtLt, GtGt, PercentEq, AmpEq, PipeEq, CaretEq, LtLtEq,
                GtGtEq, Eof
            ]
        );
    }

    #[test]
    fn error_unexpected_character() {
        assert_eq!(error_code("$"), codes::UNEXPECTED_CHAR);
        assert_eq!(error_code("é"), codes::UNEXPECTED_CHAR);
        assert_eq!(error_code("'a'"), codes::UNEXPECTED_CHAR);
    }

    #[test]
    fn error_unterminated_string() {
        assert_eq!(error_code("\"abc"), codes::UNTERMINATED_STRING);
        assert_eq!(error_code("\"a\nb\""), codes::UNTERMINATED_STRING);
    }

    #[test]
    fn error_unterminated_comment() {
        assert_eq!(error_code("/*"), codes::UNTERMINATED_COMMENT);
        assert_eq!(error_code("/* /* */"), codes::UNTERMINATED_COMMENT);
    }

    #[test]
    fn error_invalid_escape() {
        assert_eq!(error_code(r#""\q""#), codes::INVALID_ESCAPE);
        assert_eq!(error_code(r#""\x""#), codes::INVALID_ESCAPE);
        assert_eq!(error_code(r#""\xG1""#), codes::INVALID_ESCAPE);
    }

    #[test]
    fn error_invalid_number() {
        assert_eq!(error_code("0x"), codes::INVALID_NUMBER);
        assert_eq!(error_code("0b101"), codes::INVALID_NUMBER);
        assert_eq!(error_code("0o77"), codes::INVALID_NUMBER);
        assert_eq!(error_code("123abc"), codes::INVALID_NUMBER);
        assert_eq!(error_code("0x1G"), codes::INVALID_NUMBER);
    }

    #[test]
    fn error_integer_overflow() {
        assert_eq!(error_code("9223372036854775808"), codes::INTEGER_OVERFLOW);
        assert_eq!(error_code("0xFFFFFFFFFFFFFFFF"), codes::INTEGER_OVERFLOW);
    }

    #[test]
    fn error_invalid_float() {
        assert_eq!(error_code("1e"), codes::INVALID_FLOAT);
        assert_eq!(error_code("1e+"), codes::INVALID_FLOAT);
        assert_eq!(error_code("1e999"), codes::INVALID_FLOAT);
    }
}
