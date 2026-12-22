//! Zynx bootstrap compiler library (Tasks 1-4: source locations, lexer,
//! parser, AST, semantic analysis, and C99 code generation).
//!
//! The binary target in `main.rs` is a thin CLI around this library.

#![forbid(unsafe_code)]

pub mod ast;
pub mod codegen_c;
pub mod lexer;
pub mod module;
pub mod native;
pub mod parser;
pub mod sema;
pub mod span;

/// Compiler version, sourced from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
