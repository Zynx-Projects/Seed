//! Source locations and the unified diagnostic system for `zynxc-seed`.
//!
//! Byte offsets are stored in [`Span`] values (32-bit, so a single source file
//! is limited to 4 GiB). All user-facing positions are 1-based line/column
//! pairs; columns count Unicode scalar values.

use std::fmt;

/// Identifier of a file registered in a [`SourceMap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub u32);

/// A half-open byte range inside one source file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub const fn new(file: FileId, start: u32, end: u32) -> Self {
        Self { file, start, end }
    }

    /// Smallest span covering both inputs. Both must belong to the same file.
    pub fn merge(self, other: Self) -> Self {
        debug_assert_eq!(
            self.file, other.file,
            "cannot merge spans from different files"
        );
        Self {
            file: self.file,
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    pub fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.start == self.end
    }
}

/// 1-based line/column pair. Columns count Unicode scalar values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    pub line: u32,
    pub column: u32,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// One source file plus cached line-start offsets.
#[derive(Clone, Debug)]
pub struct SourceFile {
    pub name: String,
    pub source: String,
    line_starts: Vec<u32>,
}

impl SourceFile {
    fn new(name: String, source: String) -> Self {
        let mut line_starts = vec![0u32];
        for (index, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                line_starts.push((index + 1) as u32);
            }
        }
        Self {
            name,
            source,
            line_starts,
        }
    }

    pub fn location(&self, offset: u32) -> Location {
        let offset = offset.min(self.source.len() as u32);
        let line_index = match self.line_starts.binary_search(&offset) {
            Ok(index) => index,
            Err(index) => index.saturating_sub(1),
        };
        let line_start = self.line_starts[line_index] as usize;
        let column = self
            .source
            .get(line_start..offset as usize)
            .map(|text| text.chars().count())
            .unwrap_or(0) as u32
            + 1;
        Location {
            line: line_index as u32 + 1,
            column,
        }
    }

    /// Byte offset at which `line` starts, if the line exists.
    pub fn line_start(&self, line: u32) -> Option<u32> {
        if line == 0 {
            return None;
        }
        self.line_starts.get((line - 1) as usize).copied()
    }

    /// Source text for `line` without its trailing `\n` or `\r\n`.
    pub fn line_text(&self, line: u32) -> &str {
        let Some(start) = self.line_start(line) else {
            return "";
        };
        let index = (line - 1) as usize;
        let end = self
            .line_starts
            .get(index + 1)
            .copied()
            .unwrap_or(self.source.len() as u32);
        let text = &self.source[start as usize..end as usize];
        text.trim_end_matches(['\n', '\r'])
    }

    pub fn line_count(&self) -> u32 {
        self.line_starts.len() as u32
    }
}

/// Owns all source files referenced by spans and diagnostics.
#[derive(Clone, Debug, Default)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

impl SourceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_file(&mut self, name: impl Into<String>, source: impl Into<String>) -> FileId {
        let source = source.into();
        assert!(
            source.len() <= u32::MAX as usize,
            "source file exceeds the 4 GiB span limit"
        );
        let id = FileId(self.files.len() as u32);
        self.files.push(SourceFile::new(name.into(), source));
        id
    }

    pub fn get(&self, file: FileId) -> Option<&SourceFile> {
        self.files.get(file.0 as usize)
    }

    pub fn location(&self, span: Span) -> Option<Location> {
        self.get(span.file).map(|file| file.location(span.start))
    }

    pub fn line_text(&self, file: FileId, line: u32) -> Option<&str> {
        self.get(file).map(|source| source.line_text(line))
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Diagnostic severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable diagnostic codes. Parser/Sema/Codegen reserve their own ranges.
pub mod codes {
    pub const UNEXPECTED_CHAR: &str = "E0001";
    pub const UNTERMINATED_COMMENT: &str = "E0002";
    pub const UNTERMINATED_STRING: &str = "E0003";
    pub const INVALID_ESCAPE: &str = "E0004";
    pub const INVALID_NUMBER: &str = "E0005";
    pub const INTEGER_OVERFLOW: &str = "E0006";
    pub const INVALID_FLOAT: &str = "E0007";
}

/// One diagnostic message, optionally attached to a source span.
#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: Option<&'static str>,
    pub message: String,
    pub span: Option<Span>,
    pub notes: Vec<String>,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            code: Some(code),
            message: message.into(),
            span: Some(span),
            notes: Vec::new(),
        }
    }

    pub fn warning(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            code: Some(code),
            message: message.into(),
            span: Some(span),
            notes: Vec::new(),
        }
    }

    /// A diagnostic that is not tied to a source location.
    pub fn global_error(message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code: None,
            message: message.into(),
            span: None,
            notes: Vec::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }
}

/// An ordered collection of diagnostics. Order is always source/creation
/// order so output remains deterministic.
#[derive(Clone, Debug, Default)]
pub struct Diagnostics {
    pub items: Vec<Diagnostic>,
}

impl Diagnostics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn single(diagnostic: Diagnostic) -> Self {
        Self {
            items: vec![diagnostic],
        }
    }

    pub fn push(&mut self, diagnostic: Diagnostic) {
        self.items.push(diagnostic);
    }

    pub fn extend(&mut self, diagnostics: impl IntoIterator<Item = Diagnostic>) {
        self.items.extend(diagnostics);
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Diagnostic> {
        self.items.iter()
    }

    pub fn has_errors(&self) -> bool {
        self.items
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    }

    /// Render all diagnostics in a stable, plain-text format.
    pub fn render(&self, map: &SourceMap) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        for diagnostic in &self.items {
            match (diagnostic.severity, diagnostic.code) {
                (severity, Some(code)) => {
                    let _ = writeln!(out, "{severity}[{code}]: {}", diagnostic.message);
                }
                (severity, None) => {
                    let _ = writeln!(out, "{severity}: {}", diagnostic.message);
                }
            }

            if let Some(span) = diagnostic.span {
                if let Some(file) = map.get(span.file) {
                    let location = file.location(span.start);
                    let line_text = file.line_text(location.line);
                    let (display_line, pad, width) =
                        snippet_layout(file, location, span, line_text);
                    let number = location.line.to_string();
                    let number_width = number.len();

                    let _ = writeln!(
                        out,
                        "  --> {}:{}:{}",
                        file.name, location.line, location.column
                    );
                    let _ = writeln!(out, "{}|", " ".repeat(number_width + 2));
                    let _ = writeln!(out, " {} | {}", number, display_line);
                    let _ = writeln!(
                        out,
                        "{}| {}{}",
                        " ".repeat(number_width + 2),
                        " ".repeat(pad),
                        "^".repeat(width)
                    );
                } else {
                    let _ = writeln!(out, "  = note: source file is unavailable");
                }
            }

            for note in &diagnostic.notes {
                let _ = writeln!(out, "  = note: {note}");
            }
        }
        out
    }
}

impl From<Diagnostic> for Diagnostics {
    fn from(diagnostic: Diagnostic) -> Self {
        Self::single(diagnostic)
    }
}

/// Result type used by all compiler stages that can emit diagnostics.
pub type Result<T> = std::result::Result<T, Diagnostics>;

/// Compute the expanded source line plus caret padding/width for a span.
///
/// Tabs are rendered as four spaces. A zero-length span still receives one
/// caret so EOF diagnostics remain visible.
fn snippet_layout(
    file: &SourceFile,
    location: Location,
    span: Span,
    line_text: &str,
) -> (String, usize, usize) {
    let line_start = file.line_start(location.line).unwrap_or(0);
    let line_end = line_start + line_text.len() as u32;
    let start = span.start.clamp(line_start, line_end);
    let end = span.end.clamp(start, line_end);

    let start_chars = file
        .source
        .get(line_start as usize..start as usize)
        .map(|text| text.chars().count())
        .unwrap_or_else(|| line_text.chars().count());
    let end_chars = file
        .source
        .get(line_start as usize..end as usize)
        .map(|text| text.chars().count())
        .unwrap_or_else(|| line_text.chars().count());
    let line_chars = line_text.chars().count();

    let mut display = String::new();
    let mut pad = 0usize;
    let mut width = 0usize;
    let mut column = 0usize;

    for (index, ch) in line_text.chars().enumerate() {
        if index == start_chars {
            pad = column;
        }
        if index == end_chars {
            width = column.saturating_sub(pad);
        }
        if ch == '\t' {
            display.push_str("    ");
            column += 4;
        } else {
            display.push(ch);
            column += 1;
        }
    }

    if start_chars >= line_chars {
        pad = column;
    }
    if end_chars >= line_chars {
        width = column.saturating_sub(pad);
    }
    if width == 0 {
        width = 1;
    }

    (display, pad, width)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_one_based_and_count_chars() {
        let mut map = SourceMap::new();
        let file = map.add_file("test.zx", "let x = 0;\n");
        let source = map.get(file).unwrap();

        assert_eq!(source.location(0), Location { line: 1, column: 1 });
        assert_eq!(source.location(4), Location { line: 1, column: 5 });
        assert_eq!(
            source.location(10),
            Location {
                line: 1,
                column: 11
            }
        );
        assert_eq!(source.location(11), Location { line: 2, column: 1 });
    }

    #[test]
    fn unicode_columns_are_scalar_values() {
        let mut map = SourceMap::new();
        let file = map.add_file("unicode.zx", "é\nx");
        let source = map.get(file).unwrap();

        assert_eq!(source.location(0), Location { line: 1, column: 1 });
        assert_eq!(source.location(2), Location { line: 1, column: 2 });
        assert_eq!(source.location(3), Location { line: 2, column: 1 });
    }

    #[test]
    fn crlf_lines_are_trimmed_for_display() {
        let mut map = SourceMap::new();
        let file = map.add_file("crlf.zx", "a\r\nb\r\n");
        let source = map.get(file).unwrap();

        assert_eq!(source.line_text(1), "a");
        assert_eq!(source.line_text(2), "b");
        assert_eq!(source.line_text(3), "");
        assert_eq!(source.location(3), Location { line: 2, column: 1 });
    }

    #[test]
    fn spans_merge_and_report_length() {
        let span = Span::new(FileId(0), 2, 4);
        let merged = span.merge(Span::new(FileId(0), 1, 7));
        assert_eq!(merged, Span::new(FileId(0), 1, 7));
        assert_eq!(merged.len(), 6);
        assert!(!merged.is_empty());
        assert!(Span::new(FileId(0), 3, 3).is_empty());
    }

    #[test]
    fn renders_span_with_note() {
        let mut map = SourceMap::new();
        let file = map.add_file("test.zx", "let x = 0;\n");
        let diagnostics = Diagnostics::single(
            Diagnostic::error(
                codes::UNEXPECTED_CHAR,
                "unexpected character '$'",
                Span::new(file, 4, 5),
            )
            .with_note("remove the character"),
        );

        let expected = "\
error[E0001]: unexpected character '$'
  --> test.zx:1:5
   |
 1 | let x = 0;
   |     ^
  = note: remove the character
";
        assert_eq!(diagnostics.render(&map), expected);
    }

    #[test]
    fn renders_global_error() {
        let map = SourceMap::new();
        let diagnostics =
            Diagnostics::single(Diagnostic::global_error("disk full").with_note("free some space"));

        assert_eq!(
            diagnostics.render(&map),
            "error: disk full\n  = note: free some space\n"
        );
    }

    #[test]
    fn renders_tabs_as_four_spaces() {
        let mut map = SourceMap::new();
        let file = map.add_file("tabs.zx", "\tlet x;\n");
        let diagnostics = Diagnostics::single(Diagnostic::error(
            codes::UNEXPECTED_CHAR,
            "boom",
            Span::new(file, 5, 6),
        ));

        let rendered = diagnostics.render(&map);
        assert!(rendered.contains("|     let x;"), "{rendered}");
        assert!(rendered.contains("|         ^"), "{rendered}");
    }

    #[test]
    fn renders_multiline_span_on_first_line() {
        let mut map = SourceMap::new();
        let file = map.add_file("multi.zx", "abc\ndef\n");
        let diagnostics = Diagnostics::single(Diagnostic::error(
            codes::UNEXPECTED_CHAR,
            "boom",
            Span::new(file, 2, 6),
        ));

        let rendered = diagnostics.render(&map);
        assert!(rendered.contains(" 1 | abc"), "{rendered}");
        assert!(rendered.contains("   |   ^"), "{rendered}");
    }
}
