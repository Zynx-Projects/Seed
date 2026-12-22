//! Pure hand-encoded x86-64 native runtime stubs (zero `libc`, zero `zynx_rt.h`).
//!
//! - On [`NativeTarget::WindowsX64`], imports only `kernel32.dll` functions.
//! - On [`NativeTarget::LinuxX64`], emits zero dynamic imports and invokes Linux
//!   x86-64 `syscall`s directly.

use crate::native::x64_asm::{Cond, Label, Reg, RelocTarget, X64Emitter};
use crate::native::NativeTarget;

/// Ordered `kernel32.dll` imports for PE32+ executables.
pub const WIN_IMPORTS: &[&str] = &[
    "ExitProcess",               // 0
    "GetStdHandle",              // 1
    "WriteFile",                 // 2
    "GetProcessHeap",            // 3
    "HeapAlloc",                 // 4
    "HeapFree",                  // 5
    "HeapReAlloc",               // 6
    "CreateFileW",               // 7
    "ReadFile",                  // 8
    "GetFileSizeEx",             // 9
    "CloseHandle",               // 10
    "DeleteFileW",               // 11
    "GetFileAttributesW",        // 12
    "GetCommandLineW",           // 13
    "MoveFileExW",               // 14
    "CreateProcessW",            // 15
    "WaitForSingleObject",       // 16
    "GetExitCodeProcess",        // 17
    "GetConsoleOutputCP",        // 18
    "SetConsoleOutputCP",        // 19
    "GetConsoleCP",              // 20
    "SetConsoleCP",              // 21
    "MultiByteToWideChar",       // 22
    "WideCharToMultiByte",       // 23
    "GetEnvironmentVariableW",   // 24
    "CreateDirectoryW",          // 25
    "RemoveDirectoryW",          // 26
    "FindFirstFileW",            // 27
    "FindNextFileW",             // 28
    "FindClose",                 // 29
    "GetLastError",              // 30
    "GetCurrentDirectoryW",      // 31
    "SetCurrentDirectoryW",      // 32
    "CreatePipe",                // 33
    "SetHandleInformation",      // 34
    "PeekNamedPipe",             // 35
    "GetEnvironmentStringsW",    // 36
    "FreeEnvironmentStringsW",   // 37
    "Sleep",                     // 38
    "QueryPerformanceCounter",   // 39
    "QueryPerformanceFrequency", // 40
    "CreateThread",              // 41
];

const IMP_EXIT_PROCESS: usize = 0;
const IMP_GET_STD_HANDLE: usize = 1;
const IMP_WRITE_FILE: usize = 2;
const IMP_GET_PROCESS_HEAP: usize = 3;
const IMP_HEAP_ALLOC: usize = 4;
const IMP_HEAP_FREE: usize = 5;
const IMP_HEAP_REALLOC: usize = 6;
const IMP_CREATE_FILE_W: usize = 7;
const IMP_READ_FILE: usize = 8;
const IMP_GET_FILE_SIZE_EX: usize = 9;
const IMP_CLOSE_HANDLE: usize = 10;
const IMP_DELETE_FILE_W: usize = 11;
const IMP_GET_FILE_ATTRIBUTES_W: usize = 12;
const IMP_GET_COMMAND_LINE_W: usize = 13;
const IMP_MOVE_FILE_EX_W: usize = 14;
const IMP_CREATE_PROCESS_W: usize = 15;
const IMP_WAIT_FOR_SINGLE_OBJECT: usize = 16;
const IMP_GET_EXIT_CODE_PROCESS: usize = 17;
const IMP_GET_CONSOLE_OUTPUT_CP: usize = 18;
const IMP_SET_CONSOLE_OUTPUT_CP: usize = 19;
const IMP_GET_CONSOLE_CP: usize = 20;
const IMP_SET_CONSOLE_CP: usize = 21;
const IMP_MULTI_BYTE_TO_WIDE_CHAR: usize = 22;
const IMP_WIDE_CHAR_TO_MULTI_BYTE: usize = 23;
const IMP_GET_ENVIRONMENT_VARIABLE_W: usize = 24;
const IMP_CREATE_DIRECTORY_W: usize = 25;
const IMP_REMOVE_DIRECTORY_W: usize = 26;
const IMP_FIND_FIRST_FILE_W: usize = 27;
const IMP_FIND_NEXT_FILE_W: usize = 28;
const IMP_FIND_CLOSE: usize = 29;
const IMP_GET_LAST_ERROR: usize = 30;
const IMP_GET_CURRENT_DIRECTORY_W: usize = 31;
const IMP_SET_CURRENT_DIRECTORY_W: usize = 32;
const IMP_CREATE_PIPE: usize = 33;
const IMP_SET_HANDLE_INFORMATION: usize = 34;
const IMP_PEEK_NAMED_PIPE: usize = 35;
const IMP_GET_ENVIRONMENT_STRINGS_W: usize = 36;
const IMP_FREE_ENVIRONMENT_STRINGS_W: usize = 37;
const IMP_SLEEP: usize = 38;
const IMP_QUERY_PERFORMANCE_COUNTER: usize = 39;
const IMP_QUERY_PERFORMANCE_FREQUENCY: usize = 40;
const IMP_CREATE_THREAD: usize = 41;

/// Maximum number of captured command-line arguments (process argv).
const MAX_ARGS: usize = 64;

/// Labels of minimal built-in runtime primitives emitted into `.text`.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeLabels {
    pub entry_start: Label,
    pub print: Label,
    pub eprint: Label,
    pub read_byte: Label,
    pub str_eq: Label,
    pub alloc: Label,
    pub free: Label,
    /// Frees the heap buffer behind a `str` (alias of [`Self::free`]).
    pub str_free: Label,
    pub slice_dup: Label,
    pub copy_bytes: Label,
    pub exit_proc: Label,
    pub os_id: Label,
    /// CPU architecture: x86-64 = 1, AArch64 = 2.
    pub arch_id: Label,
    pub realloc_bytes: Label,
    pub str_from_parts: Label,
    pub arg_count: Label,
    pub arg_get: Label,
    pub env_get: Label,
    pub read_file: Label,
    pub write_file: Label,
    pub append_file: Label,
    pub file_exists: Label,
    pub file_size: Label,
    pub remove_file: Label,
    pub rename_file: Label,
    pub is_dir: Label,
    pub is_file: Label,
    pub is_symlink: Label,
    pub mkdir: Label,
    pub rmdir: Label,
    pub dir_open: Label,
    pub dir_next_raw: Label,
    pub dir_close: Label,
    pub getcwd_raw: Label,
    pub chdir: Label,
    pub run_cmd: Label,
    pub run_cmd_capture_raw: Label,
    pub clock_monotonic_ns: Label,
    pub sleep_ms: Label,
    pub atomic_add: Label,
    pub atomic_cas: Label,
    pub thread_spawn: Label,
    pub thread_join: Label,
    pub str_concat_rt: Label,
    /// Internal helper: NUL-terminated heap copy (UTF-16LE on Windows, UTF-8 on Linux).
    pub cstr_copy: Label,
    /// Internal helper: `strlen(ptr) -> len`.
    pub str_len: Label,
    /// Internal helper (Windows): restore saved console output/input code pages before exit.
    pub restore_console_cp: Label,
}

impl RuntimeLabels {
    pub fn allocate(asm: &mut X64Emitter) -> Self {
        Self {
            entry_start: asm.new_label(),
            print: asm.new_label(),
            eprint: asm.new_label(),
            read_byte: asm.new_label(),
            str_eq: asm.new_label(),
            alloc: asm.new_label(),
            free: asm.new_label(),
            str_free: asm.new_label(),
            slice_dup: asm.new_label(),
            copy_bytes: asm.new_label(),
            exit_proc: asm.new_label(),
            os_id: asm.new_label(),
            arch_id: asm.new_label(),
            realloc_bytes: asm.new_label(),
            str_from_parts: asm.new_label(),
            arg_count: asm.new_label(),
            arg_get: asm.new_label(),
            env_get: asm.new_label(),
            read_file: asm.new_label(),
            write_file: asm.new_label(),
            append_file: asm.new_label(),
            file_exists: asm.new_label(),
            file_size: asm.new_label(),
            remove_file: asm.new_label(),
            rename_file: asm.new_label(),
            is_dir: asm.new_label(),
            is_file: asm.new_label(),
            is_symlink: asm.new_label(),
            mkdir: asm.new_label(),
            rmdir: asm.new_label(),
            dir_open: asm.new_label(),
            dir_next_raw: asm.new_label(),
            dir_close: asm.new_label(),
            getcwd_raw: asm.new_label(),
            chdir: asm.new_label(),
            run_cmd: asm.new_label(),
            run_cmd_capture_raw: asm.new_label(),
            clock_monotonic_ns: asm.new_label(),
            sleep_ms: asm.new_label(),
            atomic_add: asm.new_label(),
            atomic_cas: asm.new_label(),
            thread_spawn: asm.new_label(),
            thread_join: asm.new_label(),
            str_concat_rt: asm.new_label(),
            cstr_copy: asm.new_label(),
            str_len: asm.new_label(),
            restore_console_cp: asm.new_label(),
        }
    }

    /// Map a minimal built-in `@extern` primitive name to its native runtime stub label.
    pub fn lookup_extern(&self, name: &str) -> Option<Label> {
        match name {
            "print" => Some(self.print),
            "eprint" => Some(self.eprint),
            "read_byte" => Some(self.read_byte),
            "alloc" => Some(self.alloc),
            "free" => Some(self.free),
            "str_free" => Some(self.str_free),
            "copy_bytes" => Some(self.copy_bytes),
            "exit_proc" => Some(self.exit_proc),
            "os_id" => Some(self.os_id),
            "arch_id" => Some(self.arch_id),
            "realloc_bytes" => Some(self.realloc_bytes),
            "str_from_parts" => Some(self.str_from_parts),
            "arg_count" => Some(self.arg_count),
            "arg_get" => Some(self.arg_get),
            "env_get" => Some(self.env_get),
            "read_file" => Some(self.read_file),
            "write_file" => Some(self.write_file),
            "append_file" => Some(self.append_file),
            "file_exists" => Some(self.file_exists),
            "file_size" => Some(self.file_size),
            "remove_file" => Some(self.remove_file),
            "rename_file" => Some(self.rename_file),
            "is_dir" => Some(self.is_dir),
            "is_file" => Some(self.is_file),
            "is_symlink" => Some(self.is_symlink),
            "mkdir" => Some(self.mkdir),
            "rmdir" => Some(self.rmdir),
            "dir_open" => Some(self.dir_open),
            "dir_next_raw" => Some(self.dir_next_raw),
            "dir_close" => Some(self.dir_close),
            "getcwd_raw" => Some(self.getcwd_raw),
            "chdir" => Some(self.chdir),
            "run_cmd" => Some(self.run_cmd),
            "run_cmd_capture_raw" => Some(self.run_cmd_capture_raw),
            "clock_monotonic_ns" => Some(self.clock_monotonic_ns),
            "sleep_ms" => Some(self.sleep_ms),
            "atomic_add" => Some(self.atomic_add),
            "atomic_cas" => Some(self.atomic_cas),
            "thread_spawn" => Some(self.thread_spawn),
            "thread_join" => Some(self.thread_join),
            _ => None,
        }
    }
}

/// Emit `_start` and all built-in runtime stubs for `target`.
pub fn emit_runtime(
    asm: &mut X64Emitter,
    target: NativeTarget,
    rt: &RuntimeLabels,
    init_globals_label: Label,
    main_label: Label,
    main_returns_int: bool,
) {
    // Windows runtime handles & saved console code pages stored in `.data` (unused on Linux).
    let h_stdin_off = asm.alloc_data(8, 8);
    let h_stdout_off = asm.alloc_data(8, 8);
    let h_stderr_off = asm.alloc_data(8, 8);
    let h_heap_off = asm.alloc_data(8, 8);
    let orig_out_cp_off = asm.alloc_data(8, 8);
    let linux_slab_cur_off = asm.alloc_data(8, 8);
    let linux_slab_end_off = asm.alloc_data(8, 8);
    let orig_in_cp_off = asm.alloc_data(8, 8);

    // Captured process argument vector & Linux envp pointer.
    let argc_off = asm.alloc_data(8, 8);
    let envp_off = asm.alloc_data(8, 8);
    let argv_ptrs_off = asm.alloc_data(MAX_ARGS * 8, 8);
    let argv_lens_off = asm.alloc_data(MAX_ARGS * 8, 8);

    // -----------------------------------------------------------------------
    // _start (process entry point)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.entry_start);
    match target {
        NativeTarget::WindowsX64 => {
            // Entry rsp % 16 == 8; push rbp makes rsp % 16 == 0.
            // 96B frame: [rsp+0..64] shadow+args5..8 for WideCharToMultiByte, [rbp-24..rbp] locals.
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.sub_ri32_patchable(Reg::Rsp, 96);

            // hStdIn = GetStdHandle(-10)
            asm.mov_ri64(Reg::Rcx, -10);
            asm.call_iat(IMP_GET_STD_HANDLE);
            asm.mov_rip_data_r(h_stdin_off, Reg::Rax);

            // hStdOut = GetStdHandle(-11)
            asm.mov_ri64(Reg::Rcx, -11);
            asm.call_iat(IMP_GET_STD_HANDLE);
            asm.mov_rip_data_r(h_stdout_off, Reg::Rax);

            // hStdErr = GetStdHandle(-12)
            asm.mov_ri64(Reg::Rcx, -12);
            asm.call_iat(IMP_GET_STD_HANDLE);
            asm.mov_rip_data_r(h_stderr_off, Reg::Rax);

            // hHeap = GetProcessHeap()
            asm.call_iat(IMP_GET_PROCESS_HEAP);
            asm.mov_rip_data_r(h_heap_off, Reg::Rax);

            // Save original console code pages and switch console I/O to UTF-8 (65001).
            asm.call_iat(IMP_GET_CONSOLE_OUTPUT_CP);
            asm.mov_rip_data_r(orig_out_cp_off, Reg::Rax);
            asm.call_iat(IMP_GET_CONSOLE_CP);
            asm.mov_rip_data_r(orig_in_cp_off, Reg::Rax);
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.call_iat(IMP_SET_CONSOLE_OUTPUT_CP);
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.call_iat(IMP_SET_CONSOLE_CP);

            // Capture `argc`/`argv` from the Unicode command line (converted to UTF-8).
            emit_capture_args(
                asm,
                target,
                h_heap_off,
                argc_off,
                argv_ptrs_off,
                argv_lens_off,
            );

            // Initialize Zynx globals and call `fn main`
            asm.call_label(init_globals_label);
            asm.call_label(main_label);
            if !main_returns_int {
                asm.mov_ri64(Reg::Rax, 0);
            }
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.call_label(rt.restore_console_cp);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.call_iat(IMP_EXIT_PROCESS);
            asm.ret();
        }
        NativeTarget::LinuxX64 => {
            // On Linux ELF entry, rsp is 16-byte aligned and holds argc/argv/envp.
            asm.mov_rm64(Reg::Rax, Reg::Rsp, 0);
            asm.imul_ri32(Reg::Rax, Reg::Rax, 8);
            asm.lea(Reg::Rdx, Reg::Rsp, 16);
            asm.add_rr(Reg::Rdx, Reg::Rax);
            asm.mov_rip_data_r(envp_off, Reg::Rdx);
            emit_capture_args(
                asm,
                target,
                h_heap_off,
                argc_off,
                argv_ptrs_off,
                argv_lens_off,
            );
            asm.mov_ri64(Reg::Rbp, 0);
            asm.call_label(init_globals_label);
            asm.call_label(main_label);
            if !main_returns_int {
                asm.mov_ri64(Reg::Rax, 0);
            }
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 60); // SYS_exit
            asm.syscall();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    // -----------------------------------------------------------------------
    // znx_print(str msg)  [rbp+16] = ptr, [rbp+24] = len
    // znx_eprint(str msg)
    // -----------------------------------------------------------------------
    emit_write_stub(asm, target, rt.print, h_stdout_off, 1);
    emit_write_stub(asm, target, rt.eprint, h_stderr_off, 2);

    // restore_console_cp() => void (Windows: restore original console output/input code pages)
    asm.bind_label(rt.restore_console_cp);
    match target {
        NativeTarget::WindowsX64 => {
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            let skip_out = asm.new_label();
            asm.mov_r_rip_data(Reg::Rcx, orig_out_cp_off);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, skip_out);
            asm.cmp_ri32(Reg::Rcx, 65001);
            asm.jcc(Cond::E, skip_out);
            asm.call_iat(IMP_SET_CONSOLE_OUTPUT_CP);
            asm.bind_label(skip_out);
            let skip_in = asm.new_label();
            asm.mov_r_rip_data(Reg::Rcx, orig_in_cp_off);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, skip_in);
            asm.cmp_ri32(Reg::Rcx, 65001);
            asm.jcc(Cond::E, skip_in);
            asm.call_iat(IMP_SET_CONSOLE_CP);
            asm.bind_label(skip_in);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::LinuxX64 => {
            asm.ret();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    // znx_exit_proc(int64 code) => void   [rbp+16] = code
    asm.bind_label(rt.exit_proc);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 48);
            asm.call_label(rt.restore_console_cp);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
            asm.call_iat(IMP_EXIT_PROCESS);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::LinuxX64 => {
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, 16);
            asm.mov_ri64(Reg::Rax, 60); // SYS_exit
            asm.syscall();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    // -----------------------------------------------------------------------
    // znx_read_byte() => int64   (0..255 or -1 on EOF/error)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.read_byte);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let rb_eof = asm.new_label();
    let rb_end = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 64);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // byte_buf
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // bytes_read
            asm.mov_r_rip_data(Reg::Rcx, h_stdin_off);
            asm.lea(Reg::Rdx, Reg::Rbp, -8);
            asm.mov_ri64(Reg::R8, 1);
            asm.lea(Reg::R9, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax); // lpOverlapped = NULL
            asm.call_iat(IMP_READ_FILE);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, rb_eof);
            asm.movsxd_rm32(Reg::Rcx, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::Le, rb_eof);
            asm.movzx_rm8(Reg::Rax, Reg::Rbp, -8);
            asm.jmp(rb_end);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 16);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_ri64(Reg::Rdi, 0); // stdin fd
            asm.lea(Reg::Rsi, Reg::Rbp, -8);
            asm.mov_ri64(Reg::Rdx, 1);
            asm.mov_ri64(Reg::Rax, 0); // SYS_read
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Le, rb_eof);
            asm.movzx_rm8(Reg::Rax, Reg::Rbp, -8);
            asm.jmp(rb_end);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(rb_eof);
    asm.mov_ri64(Reg::Rax, -1);
    asm.bind_label(rb_end);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_str_eq(str a, str b) => int64 (1 if equal, 0 otherwise)
    // [rbp+16]=a.ptr, [rbp+24]=a.len, [rbp+32]=b.ptr, [rbp+40]=b.len
    // -----------------------------------------------------------------------
    asm.bind_label(rt.str_eq);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let eq_false = asm.new_label();
    let eq_true = asm.new_label();
    let eq_loop = asm.new_label();

    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // a.len
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 40); // b.len
    asm.cmp_rr(Reg::Rcx, Reg::Rdx);
    asm.jcc(Cond::Ne, eq_false);
    asm.cmp_ri32(Reg::Rcx, 0);
    asm.jcc(Cond::Le, eq_true);

    asm.mov_rm64(Reg::Rsi, Reg::Rbp, 16); // a.ptr
    asm.mov_rm64(Reg::Rdi, Reg::Rbp, 32); // b.ptr
    asm.cmp_rr(Reg::Rsi, Reg::Rdi);
    asm.jcc(Cond::E, eq_true);
    asm.test_rr(Reg::Rsi, Reg::Rsi);
    asm.jcc(Cond::E, eq_false);
    asm.test_rr(Reg::Rdi, Reg::Rdi);
    asm.jcc(Cond::E, eq_false);

    asm.bind_label(eq_loop);
    asm.movzx_rm8(Reg::Rax, Reg::Rsi, 0);
    asm.movzx_rm8(Reg::Rdx, Reg::Rdi, 0);
    asm.cmp_rr(Reg::Rax, Reg::Rdx);
    asm.jcc(Cond::Ne, eq_false);
    asm.add_ri32(Reg::Rsi, 1);
    asm.add_ri32(Reg::Rdi, 1);
    asm.add_ri32(Reg::Rcx, -1);
    asm.test_rr(Reg::Rcx, Reg::Rcx);
    asm.jcc(Cond::Ne, eq_loop);

    asm.bind_label(eq_true);
    asm.mov_ri64(Reg::Rax, 1);
    asm.pop(Reg::Rbp);
    asm.ret();

    asm.bind_label(eq_false);
    asm.mov_ri64(Reg::Rax, 0);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_alloc(int64 bytes) => *u8  [rbp+16]=bytes
    // -----------------------------------------------------------------------
    asm.bind_label(rt.alloc);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let alloc_ok_sz = asm.new_label();
    asm.mov_rm64(Reg::R8, Reg::Rbp, 16);
    asm.cmp_ri32(Reg::R8, 0);
    asm.jcc(Cond::G, alloc_ok_sz);
    asm.mov_ri64(Reg::R8, 1);
    asm.bind_label(alloc_ok_sz);

    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 32); // 32B shadow space
            asm.mov_r_rip_data(Reg::Rcx, h_heap_off);
            asm.mov_ri64(Reg::Rdx, 8); // HEAP_ZERO_MEMORY
                                       // r8 already holds bytes >= 1
            asm.call_iat(IMP_HEAP_ALLOC);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::LinuxX64 => {
            // Fast 2 MiB bump-slab for allocations <= 64 KiB (header bit 0 = 1);
            // larger blocks use direct page-aligned SYS_mmap (header bit 0 = 0).
            let big_mmap = asm.new_label();
            let slab_take = asm.new_label();
            asm.cmp_ri32(Reg::R8, 65536);
            asm.jcc(Cond::G, big_mmap);

            // need = align_up(bytes + 8, 16)
            asm.mov_rr(Reg::Rcx, Reg::R8);
            asm.add_ri32(Reg::Rcx, 23);
            asm.and_ri32(Reg::Rcx, -16);

            asm.mov_r_rip_data(Reg::Rax, linux_slab_cur_off);
            asm.mov_r_rip_data(Reg::Rdx, linux_slab_end_off);
            asm.test_rr(Reg::Rax, Reg::Rax);
            let slab_refill = asm.new_label();
            asm.jcc(Cond::E, slab_refill);
            asm.mov_rr(Reg::R9, Reg::Rax);
            asm.add_rr(Reg::R9, Reg::Rcx);
            asm.cmp_rr(Reg::R9, Reg::Rdx);
            asm.jcc(Cond::Le, slab_take);

            asm.bind_label(slab_refill);
            asm.sub_ri32_patchable(Reg::Rsp, 16);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rcx);
            asm.mov_ri64(Reg::Rdi, 0);
            asm.mov_ri64(Reg::Rsi, 2_097_152); // 2 MiB slab
            asm.mov_ri64(Reg::Rdx, 3); // PROT_READ | PROT_WRITE
            asm.mov_ri64(Reg::R10, 0x22); // MAP_PRIVATE | MAP_ANONYMOUS
            asm.mov_ri64(Reg::R8, -1);
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 9); // SYS_mmap
            asm.syscall();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            asm.add_ri32(Reg::Rdx, 2_097_152);
            asm.mov_rip_data_r(linux_slab_end_off, Reg::Rdx);
            asm.mov_rr(Reg::R9, Reg::Rax);
            asm.add_rr(Reg::R9, Reg::Rcx);

            asm.bind_label(slab_take);
            asm.mov_rip_data_r(linux_slab_cur_off, Reg::R9);
            asm.mov_rr(Reg::Rdx, Reg::Rcx);
            asm.add_ri32(Reg::Rdx, 1); // bit 0 = 1 marks slab block
            asm.mov_mr64(Reg::Rax, 0, Reg::Rdx);
            asm.add_ri32(Reg::Rax, 8);
            asm.pop(Reg::Rbp);
            asm.ret();

            asm.bind_label(big_mmap);
            // total = align_up(bytes + 8, 4096)
            asm.mov_rr(Reg::Rsi, Reg::R8);
            asm.add_ri32(Reg::Rsi, 8 + 4095);
            asm.and_ri32(Reg::Rsi, !4095);
            asm.mov_ri64(Reg::Rdi, 0); // addr = NULL
            asm.mov_ri64(Reg::Rdx, 3); // PROT_READ | PROT_WRITE
            asm.mov_ri64(Reg::R10, 0x22); // MAP_PRIVATE | MAP_ANONYMOUS
            asm.mov_ri64(Reg::R8, -1); // fd = -1
            asm.mov_ri64(Reg::R9, 0); // offset = 0
            asm.mov_ri64(Reg::Rax, 9); // SYS_mmap
            asm.syscall();
            asm.mov_mr64(Reg::Rax, 0, Reg::Rsi); // store total mapped length (bit 0 = 0)
            asm.add_ri32(Reg::Rax, 8);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    // -----------------------------------------------------------------------
    // znx_free(*u8 ptr)  [rbp+16]=ptr
    // -----------------------------------------------------------------------
    asm.bind_label(rt.free);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let free_done = asm.new_label();
    asm.mov_rm64(Reg::R8, Reg::Rbp, 16);
    asm.test_rr(Reg::R8, Reg::R8);
    asm.jcc(Cond::E, free_done);

    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.mov_r_rip_data(Reg::Rcx, h_heap_off);
            asm.mov_ri64(Reg::Rdx, 0);
            // r8 already holds ptr
            asm.call_iat(IMP_HEAP_FREE);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
        }
        NativeTarget::LinuxX64 => {
            asm.mov_rr(Reg::Rdi, Reg::R8);
            asm.add_ri32(Reg::Rdi, -8);
            asm.mov_rm64(Reg::Rsi, Reg::Rdi, 0);
            asm.mov_rr(Reg::Rax, Reg::Rsi);
            asm.and_ri32(Reg::Rax, 1);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, free_done); // slab-allocated block: no-op
            asm.mov_ri64(Reg::Rax, 11); // SYS_munmap
            asm.syscall();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(free_done);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_str_free(str s)  [rbp+16]=ptr, [rbp+24]=len
    // The pointer occupies the same first argument slot as `free`, so this is
    // a tail-call alias; the length is ignored.
    // -----------------------------------------------------------------------
    asm.bind_label(rt.str_free);
    asm.jmp(rt.free);

    // -----------------------------------------------------------------------
    // znx_slice_dup(*u8 src, int64 elem_size, int64 len) => *u8
    // [rbp+16]=src, [rbp+24]=elem_size, [rbp+32]=len
    // -----------------------------------------------------------------------
    asm.bind_label(rt.slice_dup);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.sub_ri32_patchable(Reg::Rsp, 32);
    let dup_null = asm.new_label();

    asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
    asm.imul_rr(Reg::Rax, Reg::Rcx);
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::Le, dup_null);
    asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // total bytes
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
    asm.call_label(rt.alloc);
    asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // save dst

    asm.mov_rr(Reg::Rdi, Reg::Rax);
    asm.mov_rm64(Reg::Rsi, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
    asm.rep_movsb();

    asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    asm.bind_label(dup_null);
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_copy_bytes(*u8 dst, *u8 src, int64 len)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.copy_bytes);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let cp_done = asm.new_label();
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
    asm.cmp_ri32(Reg::Rcx, 0);
    asm.jcc(Cond::Le, cp_done);
    asm.mov_rm64(Reg::Rdi, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rsi, Reg::Rbp, 24);
    asm.rep_movsb();
    asm.bind_label(cp_done);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_os_id() => int64  (Linux = 1, Windows = 2, macOS = 3)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.os_id);
    let os_val = match target {
        NativeTarget::LinuxX64 => 1,
        NativeTarget::WindowsX64 => 2,
        NativeTarget::MacosArm64 => 3,
    };
    asm.mov_ri64(Reg::Rax, os_val);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_arch_id() => int64  (x86-64 = 1; this runtime only serves x64 targets)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.arch_id);
    asm.mov_ri64(Reg::Rax, 1);
    asm.ret();

    emit_extended_runtime(
        asm,
        target,
        rt,
        ExtendedDataSlots {
            argc_off,
            envp_off,
            ptrs_off: argv_ptrs_off,
            lens_off: argv_lens_off,
            h_heap_off,
            h_stdin_off,
        },
    );
}

/// Capture `argc`/`argv` (pointer + length tables) into `.data`.
fn emit_capture_args(
    asm: &mut X64Emitter,
    target: NativeTarget,
    h_heap_off: usize,
    argc_off: usize,
    ptrs_off: usize,
    lens_off: usize,
) {
    match target {
        NativeTarget::WindowsX64 => {
            // GetCommandLineW() -> UTF-16LE, convert to UTF-8 heap buffer via WideCharToMultiByte(CP_UTF8).
            asm.call_iat(IMP_GET_COMMAND_LINE_W);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // wptr

            // Pass 1: query required UTF-8 byte count (includes NUL because cchWideChar = -1).
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -8);
            asm.mov_ri64(Reg::R9, -1);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);
            asm.cmp_ri32(Reg::Rax, 1);
            let cap_sz_ok = asm.new_label();
            asm.jcc(Cond::Ge, cap_sz_ok);
            asm.mov_ri64(Reg::Rax, 1);
            asm.bind_label(cap_sz_ok);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // nbytes

            // Allocate UTF-8 buffer via HeapAlloc(hHeap, HEAP_ZERO_MEMORY, nbytes).
            asm.mov_r_rip_data(Reg::Rcx, h_heap_off);
            asm.mov_ri64(Reg::Rdx, 8);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -16);
            asm.call_iat(IMP_HEAP_ALLOC);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // utf8_buf

            // Pass 2: convert UTF-16LE command line into UTF-8 buffer.
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -8);
            asm.mov_ri64(Reg::R9, -1);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);

            asm.mov_rm64(Reg::R12, Reg::Rbp, -24); // cursor into the UTF-8 command line
            asm.mov_ri64(Reg::R13, 0); // captured argument count

            let skip_ws = asm.new_label();
            let ws_skip = asm.new_label();
            let not_ws = asm.new_label();
            let done = asm.new_label();
            let quoted = asm.new_label();
            let qloop = asm.new_label();
            let qend = asm.new_label();
            let unquoted = asm.new_label();
            let uloop = asm.new_label();
            let uend = asm.new_label();
            let record = asm.new_label();

            asm.bind_label(skip_ws);
            asm.movzx_rm8(Reg::Rax, Reg::R12, 0);
            asm.cmp_ri32(Reg::Rax, 32);
            asm.jcc(Cond::E, ws_skip);
            asm.cmp_ri32(Reg::Rax, 9);
            asm.jcc(Cond::E, ws_skip);
            asm.jmp(not_ws);
            asm.bind_label(ws_skip);
            asm.add_ri32(Reg::R12, 1);
            asm.jmp(skip_ws);

            asm.bind_label(not_ws);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, done);
            asm.cmp_ri32(Reg::R13, MAX_ARGS as i32);
            asm.jcc(Cond::Ge, done);
            asm.cmp_ri32(Reg::Rax, 34); // '"'
            asm.jcc(Cond::E, quoted);
            asm.jmp(unquoted);

            asm.bind_label(quoted);
            asm.add_ri32(Reg::R12, 1);
            asm.mov_rr(Reg::R14, Reg::R12); // token start (quotes stripped)
            asm.bind_label(qloop);
            asm.movzx_rm8(Reg::Rax, Reg::R12, 0);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, qend);
            asm.cmp_ri32(Reg::Rax, 34);
            asm.jcc(Cond::E, qend);
            asm.add_ri32(Reg::R12, 1);
            asm.jmp(qloop);
            asm.bind_label(qend);
            asm.mov_rr(Reg::R15, Reg::R12);
            asm.sub_rr(Reg::R15, Reg::R14);
            asm.add_ri32(Reg::R12, 1);
            asm.jmp(record);

            asm.bind_label(unquoted);
            asm.mov_rr(Reg::R14, Reg::R12);
            asm.bind_label(uloop);
            asm.movzx_rm8(Reg::Rax, Reg::R12, 0);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, uend);
            asm.cmp_ri32(Reg::Rax, 32);
            asm.jcc(Cond::E, uend);
            asm.cmp_ri32(Reg::Rax, 9);
            asm.jcc(Cond::E, uend);
            asm.add_ri32(Reg::R12, 1);
            asm.jmp(uloop);
            asm.bind_label(uend);
            asm.mov_rr(Reg::R15, Reg::R12);
            asm.sub_rr(Reg::R15, Reg::R14);

            asm.bind_label(record);
            asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(ptrs_off));
            asm.mov_rr(Reg::Rcx, Reg::R13);
            asm.imul_ri32(Reg::Rcx, Reg::Rcx, 8);
            asm.add_rr(Reg::Rax, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 0, Reg::R14);
            asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(lens_off));
            asm.mov_rr(Reg::Rcx, Reg::R13);
            asm.imul_ri32(Reg::Rcx, Reg::Rcx, 8);
            asm.add_rr(Reg::Rax, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 0, Reg::R15);
            asm.add_ri32(Reg::R13, 1);
            asm.jmp(skip_ws);

            asm.bind_label(done);
            asm.mov_rip_data_r(argc_off, Reg::R13);
        }
        NativeTarget::LinuxX64 => {
            // At ELF entry `[rsp] = argc`, `[rsp + 8] = argv[0]`.
            asm.mov_rm64(Reg::R13, Reg::Rsp, 0);
            let clamped = asm.new_label();
            asm.cmp_ri32(Reg::R13, MAX_ARGS as i32);
            asm.jcc(Cond::Le, clamped);
            asm.mov_ri64(Reg::R13, MAX_ARGS as i64);
            asm.bind_label(clamped);
            asm.mov_rip_data_r(argc_off, Reg::R13);
            asm.mov_rr(Reg::R12, Reg::Rsp);
            asm.add_ri32(Reg::R12, 8);
            asm.mov_ri64(Reg::R14, 0);

            let lloop = asm.new_label();
            let ldone = asm.new_label();
            let sloop = asm.new_label();
            let send = asm.new_label();

            asm.bind_label(lloop);
            asm.cmp_rr(Reg::R14, Reg::R13);
            asm.jcc(Cond::Ge, ldone);
            asm.mov_rr(Reg::Rax, Reg::R14);
            asm.imul_ri32(Reg::Rax, Reg::Rax, 8);
            asm.add_rr(Reg::Rax, Reg::R12);
            asm.mov_rm64(Reg::Rax, Reg::Rax, 0);
            asm.lea_rip_reloc(Reg::Rcx, RelocTarget::Data(ptrs_off));
            asm.mov_rr(Reg::Rdx, Reg::R14);
            asm.imul_ri32(Reg::Rdx, Reg::Rdx, 8);
            asm.add_rr(Reg::Rcx, Reg::Rdx);
            asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            asm.mov_ri64(Reg::Rcx, 0);
            asm.bind_label(sloop);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 0);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, send);
            asm.add_ri32(Reg::Rdx, 1);
            asm.add_ri32(Reg::Rcx, 1);
            asm.jmp(sloop);
            asm.bind_label(send);
            asm.lea_rip_reloc(Reg::Rax, RelocTarget::Data(lens_off));
            asm.mov_rr(Reg::Rdx, Reg::R14);
            asm.imul_ri32(Reg::Rdx, Reg::Rdx, 8);
            asm.add_rr(Reg::Rax, Reg::Rdx);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.add_ri32(Reg::R14, 1);
            asm.jmp(lloop);
            asm.bind_label(ldone);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
}

/// Emit the extended runtime: string helpers, heap realloc, argument access and
/// file-system primitives used by the self-hosted compiler.
#[derive(Clone, Copy)]
struct ExtendedDataSlots {
    argc_off: usize,
    envp_off: usize,
    ptrs_off: usize,
    lens_off: usize,
    h_heap_off: usize,
    h_stdin_off: usize,
}

fn emit_extended_runtime(
    asm: &mut X64Emitter,
    target: NativeTarget,
    rt: &RuntimeLabels,
    slots: ExtendedDataSlots,
) {
    let ExtendedDataSlots {
        argc_off,
        envp_off,
        ptrs_off,
        lens_off,
        h_heap_off,
        h_stdin_off,
    } = slots;
    // -----------------------------------------------------------------------
    // strlen(ptr) => int64   [rbp+16] = ptr
    // -----------------------------------------------------------------------
    asm.bind_label(rt.str_len);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 16);
    asm.mov_ri64(Reg::Rcx, 0);
    let sl_loop = asm.new_label();
    let sl_done = asm.new_label();
    asm.test_rr(Reg::Rdx, Reg::Rdx);
    asm.jcc(Cond::E, sl_done);
    asm.bind_label(sl_loop);
    asm.movzx_rm8(Reg::Rax, Reg::Rdx, 0);
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::E, sl_done);
    asm.add_ri32(Reg::Rdx, 1);
    asm.add_ri32(Reg::Rcx, 1);
    asm.jmp(sl_loop);
    asm.bind_label(sl_done);
    asm.mov_rr(Reg::Rax, Reg::Rcx);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // cstr_copy(ptr, len) => *u8
    //   Windows: NUL-terminated UTF-16LE heap copy (for Unicode *W APIs)
    //   Linux:   NUL-terminated UTF-8 heap copy
    // -----------------------------------------------------------------------
    asm.bind_label(rt.cstr_copy);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    match target {
        NativeTarget::WindowsX64 => {
            // [rbp-8] = wchars, [rbp-16] = buf, [rsp+0..48] = shadow + args 5..6 (80B aligned)
            asm.sub_ri32_patchable(Reg::Rsp, 80);
            let empty_wstr = asm.new_label();
            let done_wstr = asm.new_label();

            asm.mov_rm64(Reg::R9, Reg::Rbp, 24); // len
            asm.cmp_ri32(Reg::R9, 0);
            asm.jcc(Cond::Le, empty_wstr);

            // Pass 1: wchars = MultiByteToWideChar(65001, 0, ptr, len, NULL, 0)
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, 16);
            // r9 already = len
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.call_iat(IMP_MULTI_BYTE_TO_WIDE_CHAR);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Le, empty_wstr);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // wchars

            // buf = alloc((wchars + 1) * 2)
            asm.add_ri32(Reg::Rax, 1);
            asm.imul_ri32(Reg::Rax, Reg::Rax, 2);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // buf

            // Pass 2: MultiByteToWideChar(65001, 0, ptr, len, buf, wchars)
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, 16);
            asm.mov_rm64(Reg::R9, Reg::Rbp, 24);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.call_iat(IMP_MULTI_BYTE_TO_WIDE_CHAR);

            // Write UTF-16 NUL terminator at buf[wchars * 2 .. wchars * 2 + 2]
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.add_rr(Reg::Rcx, Reg::Rcx);
            asm.add_rr(Reg::Rax, Reg::Rcx);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_mr8(Reg::Rax, 0, Reg::Rdx);
            asm.mov_mr8(Reg::Rax, 1, Reg::Rdx);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.jmp(done_wstr);

            asm.bind_label(empty_wstr);
            asm.mov_ri64(Reg::Rax, 2);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_mr8(Reg::Rax, 0, Reg::Rdx);
            asm.mov_mr8(Reg::Rax, 1, Reg::Rdx);

            asm.bind_label(done_wstr);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.add_ri32(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 16, Reg::Rcx);
            asm.call_label(rt.copy_bytes);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24);
            asm.add_rr(Reg::Rax, Reg::Rcx);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_mr8(Reg::Rax, 0, Reg::Rdx);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    // -----------------------------------------------------------------------
    // znx_str_from_parts(ptr, len) => str   sret at [rbp+16]
    // -----------------------------------------------------------------------
    asm.bind_label(rt.str_from_parts);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24);
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
    let sfp_ok = asm.new_label();
    asm.cmp_ri32(Reg::Rdx, 0);
    asm.jcc(Cond::G, sfp_ok);
    asm.mov_ri64(Reg::Rdx, 0);
    asm.mov_ri64(Reg::Rcx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
    asm.bind_label(sfp_ok);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_realloc_bytes(ptr, bytes) => *u8
    // -----------------------------------------------------------------------
    asm.bind_label(rt.realloc_bytes);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.sub_ri32_patchable(Reg::Rsp, 64);
    asm.mov_rm64(Reg::R9, Reg::Rbp, 24); // bytes
    asm.cmp_ri32(Reg::R9, 0);
    let rb_sz_ok = asm.new_label();
    asm.jcc(Cond::G, rb_sz_ok);
    asm.mov_ri64(Reg::R9, 1);
    asm.bind_label(rb_sz_ok);
    asm.mov_rm64(Reg::R8, Reg::Rbp, 16); // ptr
    let rb_have = asm.new_label();
    let rb_done = asm.new_label();
    asm.test_rr(Reg::R8, Reg::R8);
    asm.jcc(Cond::Ne, rb_have);
    asm.mov_mr64(Reg::Rsp, 0, Reg::R9);
    asm.call_label(rt.alloc);
    asm.jmp(rb_done);
    asm.bind_label(rb_have);
    match target {
        NativeTarget::WindowsX64 => {
            asm.mov_r_rip_data(Reg::Rcx, h_heap_off);
            asm.mov_ri64(Reg::Rdx, 8); // HEAP_ZERO_MEMORY
            asm.call_iat(IMP_HEAP_REALLOC); // rcx=heap, rdx=flags, r8=mem, r9=bytes
        }
        NativeTarget::LinuxX64 => {
            let rb_reuse = asm.new_label();
            asm.mov_rm64(Reg::Rax, Reg::R8, -8); // block total | slab_bit
            asm.and_ri32(Reg::Rax, -2);
            asm.add_ri32(Reg::Rax, -8);
            asm.cmp_rr(Reg::R9, Reg::Rax);
            asm.jcc(Cond::Le, rb_reuse);
            // Grow: allocate a fresh block, copy the old payload, free the old block.
            asm.mov_mr64(Reg::Rbp, -8, Reg::R9);
            asm.mov_mr64(Reg::Rbp, -16, Reg::R8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::R9);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rcx, Reg::Rcx, -8);
            asm.and_ri32(Reg::Rcx, -2);
            asm.add_ri32(Reg::Rcx, -8);
            asm.mov_mr64(Reg::Rsp, 16, Reg::Rcx);
            asm.call_label(rt.copy_bytes);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.jmp(rb_done);
            asm.bind_label(rb_reuse);
            asm.mov_rr(Reg::Rax, Reg::R8);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(rb_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_arg_count() => int64
    // -----------------------------------------------------------------------
    asm.bind_label(rt.arg_count);
    asm.mov_r_rip_data(Reg::Rax, argc_off);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_arg_get(index) => str   sret at [rbp+16], index at [rbp+24]
    // -----------------------------------------------------------------------
    asm.bind_label(rt.arg_get);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // sret
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // index
    let ag_zero = asm.new_label();
    let ag_done = asm.new_label();
    asm.cmp_ri32(Reg::Rcx, 0);
    asm.jcc(Cond::L, ag_zero);
    asm.mov_r_rip_data(Reg::Rdx, argc_off);
    asm.cmp_rr(Reg::Rcx, Reg::Rdx);
    asm.jcc(Cond::Ge, ag_zero);
    asm.mov_rr(Reg::Rsi, Reg::Rcx);
    asm.imul_ri32(Reg::Rsi, Reg::Rsi, 8);
    asm.lea_rip_reloc(Reg::Rdx, RelocTarget::Data(ptrs_off));
    asm.add_rr(Reg::Rdx, Reg::Rsi);
    asm.mov_rm64(Reg::Rdx, Reg::Rdx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rdx);
    asm.lea_rip_reloc(Reg::Rdx, RelocTarget::Data(lens_off));
    asm.add_rr(Reg::Rdx, Reg::Rsi);
    asm.mov_rm64(Reg::Rdx, Reg::Rdx, 0);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
    asm.jmp(ag_done);
    asm.bind_label(ag_zero);
    asm.mov_ri64(Reg::Rdx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rdx);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
    asm.bind_label(ag_done);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_env_get(str name) => str   sret at [rbp+16], name at [rbp+24..32]
    // -----------------------------------------------------------------------
    asm.bind_label(rt.env_get);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let eg_empty = asm.new_label();
    let eg_done = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 112);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, eg_empty);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::Le, eg_empty);

            // wname = cstr_copy(name.ptr, name.len)
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // wname

            // needed_wchars = GetEnvironmentVariableW(wname, NULL, 0)
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::R8, 0);
            asm.call_iat(IMP_GET_ENVIRONMENT_VARIABLE_W);
            asm.cmp_ri32(Reg::Rax, 0);
            let eg_win_have_len = asm.new_label();
            asm.jcc(Cond::G, eg_win_have_len);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.jmp(eg_empty);

            asm.bind_label(eg_win_have_len);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // wcap
            asm.imul_ri32(Reg::Rax, Reg::Rax, 2);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // wbuf

            // wchar_len = GetEnvironmentVariableW(wname, wbuf, wcap)
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -16);
            asm.call_iat(IMP_GET_ENVIRONMENT_VARIABLE_W);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // wchar_len

            // free(wname)
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, -32);
            asm.cmp_ri32(Reg::Rax, 0);
            let eg_win_nonempty = asm.new_label();
            asm.jcc(Cond::G, eg_win_nonempty);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.jmp(eg_empty);

            asm.bind_label(eg_win_nonempty);
            // utf8_len = WideCharToMultiByte(65001, 0, wbuf, wchar_len, NULL, 0, NULL, NULL)
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -24);
            asm.mov_rm64(Reg::R9, Reg::Rbp, -32);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);
            asm.cmp_ri32(Reg::Rax, 0);
            let eg_win_utf8_ok = asm.new_label();
            asm.jcc(Cond::G, eg_win_utf8_ok);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.jmp(eg_empty);

            asm.bind_label(eg_win_utf8_ok);
            asm.mov_mr64(Reg::Rbp, -40, Reg::Rax); // utf8_len
            asm.add_ri32(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -48, Reg::Rax); // ubuf

            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -24);
            asm.mov_rm64(Reg::R9, Reg::Rbp, -32);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -48);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -40);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);

            // free(wbuf)
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // sret
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -48);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -40);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.jmp(eg_done);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 64);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, eg_empty);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::Le, eg_empty);

            asm.mov_r_rip_data(Reg::Rax, envp_off);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, eg_empty);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // envp cursor

            let eg_loop = asm.new_label();
            let eg_cmp = asm.new_label();
            let eg_next = asm.new_label();
            let eg_eq_check = asm.new_label();

            asm.bind_label(eg_loop);
            asm.mov_rm64(Reg::Rsi, Reg::Rbp, -8);
            asm.mov_rm64(Reg::Rsi, Reg::Rsi, 0); // *envp
            asm.test_rr(Reg::Rsi, Reg::Rsi);
            asm.jcc(Cond::E, eg_empty);

            asm.mov_rm64(Reg::Rdi, Reg::Rbp, 24); // name.ptr
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32); // name.len
            asm.bind_label(eg_cmp);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, eg_eq_check);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 0);
            asm.movzx_rm8(Reg::Rdx, Reg::Rdi, 0);
            asm.cmp_rr(Reg::Rax, Reg::Rdx);
            asm.jcc(Cond::Ne, eg_next);
            asm.add_ri32(Reg::Rsi, 1);
            asm.add_ri32(Reg::Rdi, 1);
            asm.add_ri32(Reg::Rcx, -1);
            asm.jmp(eg_cmp);

            asm.bind_label(eg_eq_check);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 0);
            asm.cmp_ri32(Reg::Rax, 61); // '='
            asm.jcc(Cond::Ne, eg_next);

            // Matched: val starts at rsi + 1
            asm.add_ri32(Reg::Rsi, 1);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rsi); // val_ptr
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rsi);
            asm.call_label(rt.str_len);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Le, eg_empty);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // val_len
            asm.add_ri32(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // buf
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 16, Reg::Rdx);
            asm.call_label(rt.copy_bytes);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // sret
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.jmp(eg_done);

            asm.bind_label(eg_next);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.add_ri32(Reg::Rax, 8);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.jmp(eg_loop);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(eg_empty);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_ri64(Reg::Rcx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);
    asm.bind_label(eg_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    emit_file_runtime(asm, target, rt, envp_off, h_stdin_off);
}

/// Emit basic file-system primitives (`read_file`/`write_file`/`append_file`/
/// `file_exists`/`file_size`/`remove_file`/`rename_file`) and `run_cmd`.
fn emit_file_runtime(
    asm: &mut X64Emitter,
    target: NativeTarget,
    rt: &RuntimeLabels,
    envp_off: usize,
    h_stdin_off: usize,
) {
    // -----------------------------------------------------------------------
    // znx_read_file(str path) => str   sret at [rbp+16], path.ptr at [rbp+24]
    // -----------------------------------------------------------------------
    asm.bind_label(rt.read_file);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let rf_fail = asm.new_label();
    let rf_done = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 160);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 32);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // cpath
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 0x8000_0000); // GENERIC_READ
            asm.mov_ri64(Reg::R8, 1); // FILE_SHARE_READ
            asm.mov_ri64(Reg::R9, 0); // lpSecurityAttributes
            asm.mov_ri64(Reg::Rax, 3); // OPEN_EXISTING
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0x80); // FILE_ATTRIBUTE_NORMAL
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0); // hTemplateFile
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.call_iat(IMP_CREATE_FILE_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // handle
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, -1);
            asm.jcc(Cond::E, rf_fail);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.lea(Reg::Rdx, Reg::Rbp, -24);
            asm.call_iat(IMP_GET_FILE_SIZE_EX);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.add_ri32(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // buf
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -40, Reg::Rax); // bytes read
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -32);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -24);
            asm.lea(Reg::R9, Reg::Rbp, -40);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.call_iat(IMP_READ_FILE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -40);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);
            asm.jmp(rf_done);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 32);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // cpath
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 0); // O_RDONLY
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::Rax, 2); // SYS_open
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // fd
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, rf_fail);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rsi, 0);
            asm.mov_ri64(Reg::Rdx, 2); // SEEK_END
            asm.mov_ri64(Reg::Rax, 8); // SYS_lseek
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // size
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rsi, 0);
            asm.mov_ri64(Reg::Rdx, 0); // SEEK_SET
            asm.mov_ri64(Reg::Rax, 8);
            asm.syscall();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.add_ri32(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // buf
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rsi, Reg::Rbp, -32);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 0); // SYS_read
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -40, Reg::Rax); // bytes read
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 3); // SYS_close
            asm.syscall();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -40);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);
            asm.jmp(rf_done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(rf_fail);
    {
        let sret = Reg::Rax;
        asm.mov_rm64(sret, Reg::Rbp, 16);
        asm.mov_ri64(Reg::Rcx, 0);
        asm.mov_mr64(sret, 0, Reg::Rcx);
        asm.mov_mr64(sret, 8, Reg::Rcx);
    }
    asm.bind_label(rf_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_write_file(str path, str content) => bool
    // [rbp+16]=path.ptr, [rbp+24]=path.len, [rbp+32]=content.ptr, [rbp+40]=content.len
    // -----------------------------------------------------------------------
    asm.bind_label(rt.write_file);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let wf_bad = asm.new_label();
    let wf_good = asm.new_label();
    let wf_out = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 160);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // cpath
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 0x4000_0000); // GENERIC_WRITE
            asm.mov_ri64(Reg::R8, 0);
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 2); // CREATE_ALWAYS
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0x80);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.call_iat(IMP_CREATE_FILE_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // handle
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, -1);
            asm.jcc(Cond::E, wf_bad);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // written
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32);
            asm.mov_rm64(Reg::R8, Reg::Rbp, 40);
            asm.lea(Reg::R9, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.call_iat(IMP_WRITE_FILE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 40);
            asm.cmp_rr(Reg::Rax, Reg::Rcx);
            asm.jcc(Cond::E, wf_good);
            asm.jmp(wf_bad);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // cpath
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 577); // O_WRONLY|O_CREAT|O_TRUNC
            asm.mov_ri64(Reg::Rdx, 420); // 0644
            asm.mov_ri64(Reg::Rax, 2); // SYS_open
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // fd
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, wf_bad);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rsi, Reg::Rbp, 32);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 40);
            asm.mov_ri64(Reg::Rax, 1); // SYS_write
            asm.syscall();
            // If payload starts with ELF magic (\x7F 'E'), mark fd executable (0755).
            let wf_no_chmod = asm.new_label();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 40);
            asm.cmp_ri32(Reg::Rcx, 4);
            asm.jcc(Cond::L, wf_no_chmod);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 0);
            asm.cmp_ri32(Reg::Rax, 0x7F);
            asm.jcc(Cond::Ne, wf_no_chmod);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 1);
            asm.cmp_ri32(Reg::Rax, 0x45); // 'E'
            asm.jcc(Cond::Ne, wf_no_chmod);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rsi, 0o755);
            asm.mov_ri64(Reg::Rax, 91); // SYS_fchmod
            asm.syscall();
            asm.bind_label(wf_no_chmod);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 3); // SYS_close
            asm.syscall();
            asm.jmp(wf_good);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(wf_bad);
    asm.mov_ri64(Reg::Rax, 0);
    asm.jmp(wf_out);
    asm.bind_label(wf_good);
    asm.mov_ri64(Reg::Rax, 1);
    asm.bind_label(wf_out);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_file_exists(str path) => bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.file_exists);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let fe_bad = asm.new_label();
    let fe_out = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.call_iat(IMP_GET_FILE_ATTRIBUTES_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, -1);
            asm.jcc(Cond::E, fe_bad);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(fe_out);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 0); // F_OK
            asm.mov_ri64(Reg::Rax, 21); // SYS_access
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Ne, fe_bad);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(fe_out);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(fe_bad);
    asm.mov_ri64(Reg::Rax, 0);
    asm.bind_label(fe_out);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_remove_file(str path) => bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.remove_file);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let rm_bad = asm.new_label();
    let rm_out = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.call_iat(IMP_DELETE_FILE_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, rm_bad);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(rm_out);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 87); // SYS_unlink
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Ne, rm_bad);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(rm_out);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(rm_bad);
    asm.mov_ri64(Reg::Rax, 0);
    asm.bind_label(rm_out);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_append_file(str path, str content) => bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.append_file);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let af_bad = asm.new_label();
    let af_good = asm.new_label();
    let af_out = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 160);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 4); // FILE_APPEND_DATA
            asm.mov_ri64(Reg::R8, 1); // FILE_SHARE_READ
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 4); // OPEN_ALWAYS
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0x80);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.call_iat(IMP_CREATE_FILE_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, -1);
            asm.jcc(Cond::E, af_bad);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32);
            asm.mov_rm64(Reg::R8, Reg::Rbp, 40);
            asm.lea(Reg::R9, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.call_iat(IMP_WRITE_FILE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 40);
            asm.cmp_rr(Reg::Rax, Reg::Rcx);
            asm.jcc(Cond::E, af_good);
            asm.jmp(af_bad);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 0x441); // O_WRONLY|O_CREAT|O_APPEND
            asm.mov_ri64(Reg::Rdx, 420); // 0644
            asm.mov_ri64(Reg::Rax, 2); // SYS_open
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, af_bad);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_rm64(Reg::Rsi, Reg::Rbp, 32);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 40);
            asm.mov_ri64(Reg::Rax, 1); // SYS_write
            asm.syscall();
            // If payload starts with ELF magic (\x7F 'E'), mark fd executable (0755).
            let wf_no_chmod = asm.new_label();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 40);
            asm.cmp_ri32(Reg::Rcx, 4);
            asm.jcc(Cond::L, wf_no_chmod);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 0);
            asm.cmp_ri32(Reg::Rax, 0x7F);
            asm.jcc(Cond::Ne, wf_no_chmod);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 1);
            asm.cmp_ri32(Reg::Rax, 0x45); // 'E'
            asm.jcc(Cond::Ne, wf_no_chmod);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rsi, 0o755);
            asm.mov_ri64(Reg::Rax, 91); // SYS_fchmod
            asm.syscall();
            asm.bind_label(wf_no_chmod);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 3); // SYS_close
            asm.syscall();
            asm.jmp(af_good);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(af_bad);
    asm.mov_ri64(Reg::Rax, 0);
    asm.jmp(af_out);
    asm.bind_label(af_good);
    asm.mov_ri64(Reg::Rax, 1);
    asm.bind_label(af_out);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_file_size(str path) => int64   (-1 on error/missing)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.file_size);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let fs_bad = asm.new_label();
    let fs_out = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 160);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 0x8000_0000); // GENERIC_READ
            asm.mov_ri64(Reg::R8, 1); // FILE_SHARE_READ
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 3); // OPEN_EXISTING
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0x80);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.call_iat(IMP_CREATE_FILE_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, -1);
            asm.jcc(Cond::E, fs_bad);
            asm.mov_ri64(Reg::Rcx, -1);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rcx);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.lea(Reg::Rdx, Reg::Rbp, -24);
            asm.call_iat(IMP_GET_FILE_SIZE_EX);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -32);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, fs_bad);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.jmp(fs_out);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 0); // O_RDONLY
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::Rax, 2); // SYS_open
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, fs_bad);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 0);
            asm.mov_ri64(Reg::Rdx, 2); // SEEK_END
            asm.mov_ri64(Reg::Rax, 8); // SYS_lseek
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 3); // SYS_close
            asm.syscall();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, fs_bad);
            asm.jmp(fs_out);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(fs_bad);
    asm.mov_ri64(Reg::Rax, -1);
    asm.bind_label(fs_out);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_rename_file(str old_path, str new_path) => bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.rename_file);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let rn_bad = asm.new_label();
    let rn_out = asm.new_label();
    asm.sub_ri32_patchable(Reg::Rsp, 96);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
    asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
    asm.call_label(rt.cstr_copy);
    asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // old_c
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 32);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 40);
    asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
    asm.call_label(rt.cstr_copy);
    asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // new_c
    match target {
        NativeTarget::WindowsX64 => {
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -16);
            asm.mov_ri64(Reg::R8, 1); // MOVEFILE_REPLACE_EXISTING
            asm.call_iat(IMP_MOVE_FILE_EX_W);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax);
        }
        NativeTarget::LinuxX64 => {
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -8);
            asm.mov_rm64(Reg::Rsi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 82); // SYS_rename
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
    asm.call_label(rt.free);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
    asm.call_label(rt.free);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
    match target {
        NativeTarget::WindowsX64 => {
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, rn_bad);
        }
        NativeTarget::LinuxX64 => {
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Ne, rn_bad);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.mov_ri64(Reg::Rax, 1);
    asm.jmp(rn_out);
    asm.bind_label(rn_bad);
    asm.mov_ri64(Reg::Rax, 0);
    asm.bind_label(rn_out);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_run_cmd(str cmd) => int64
    //   Windows: CreateProcessA + WaitForSingleObject + GetExitCodeProcess
    //   Linux:   SYS_fork + SYS_execve (+ /bin/sh -c if spaces) + SYS_wait4
    // -----------------------------------------------------------------------
    asm.bind_label(rt.run_cmd);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    match target {
        NativeTarget::WindowsX64 => {
            // [rbp-8]=cmd_c, [rbp-16]=exit_code, [rbp-120..-16]=STARTUPINFOA(104B),
            // [rbp-144..-120]=PROCESS_INFORMATION(24B), [rsp+0..80]=shadow+args5..10
            asm.sub_ri32_patchable(Reg::Rsp, 240);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);

            // Zero [rbp-144 .. rbp-8) -> 17 qwords (covers PI, SI, exit_code)
            asm.lea(Reg::Rdi, Reg::Rbp, -144);
            asm.mov_ri64(Reg::Rcx, 17);
            asm.mov_ri64(Reg::Rax, 0);
            let rc_zero = asm.new_label();
            asm.bind_label(rc_zero);
            asm.mov_mr64(Reg::Rdi, 0, Reg::Rax);
            asm.add_ri32(Reg::Rdi, 8);
            asm.add_ri32(Reg::Rcx, -1);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::Ne, rc_zero);

            // STARTUPINFOA.cb = 104
            asm.mov_ri64(Reg::Rax, 104);
            asm.mov_mr32(Reg::Rbp, -120, Reg::Rax);

            // CreateProcessA(NULL, cmd_c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -8);
            asm.mov_ri64(Reg::R8, 0);
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax); // bInheritHandles = TRUE
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax); // dwCreationFlags = 0
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax); // lpEnvironment = NULL
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax); // lpCurrentDirectory = NULL
            asm.lea(Reg::Rax, Reg::Rbp, -120);
            asm.mov_mr64(Reg::Rsp, 64, Reg::Rax); // &si
            asm.lea(Reg::Rax, Reg::Rbp, -144);
            asm.mov_mr64(Reg::Rsp, 72, Reg::Rax); // &pi
            asm.call_iat(IMP_CREATE_PROCESS_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // temporarily hold ok flag

            // Free cmd_c
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            let rc_fail = asm.new_label();
            let rc_done = asm.new_label();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, rc_fail);

            // WaitForSingleObject(pi.hProcess, INFINITE)
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -144);
            asm.mov_ri64(Reg::Rdx, 0xFFFF_FFFF);
            asm.call_iat(IMP_WAIT_FOR_SINGLE_OBJECT);

            // GetExitCodeProcess(pi.hProcess, &exit_code)
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -144);
            asm.lea(Reg::Rdx, Reg::Rbp, -16);
            asm.call_iat(IMP_GET_EXIT_CODE_PROCESS);

            // CloseHandle(pi.hProcess); CloseHandle(pi.hThread)
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -144);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -136);
            asm.call_iat(IMP_CLOSE_HANDLE);

            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -16);
            asm.jmp(rc_done);

            asm.bind_label(rc_fail);
            asm.mov_ri64(Reg::Rax, -1);
            asm.bind_label(rc_done);
        }
        NativeTarget::LinuxX64 => {
            let sh_off = asm.add_rodata(b"/bin/sh\0", 1);
            let dashc_off = asm.add_rodata(b"-c\0", 1);
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // cmd_c

            // Scan cmd_c for space (0x20) -> [rbp-16] = has_space
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            asm.mov_ri64(Reg::Rcx, 0);
            let sp_loop = asm.new_label();
            let sp_found = asm.new_label();
            let sp_done = asm.new_label();
            asm.bind_label(sp_loop);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 0);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, sp_done);
            asm.cmp_ri32(Reg::Rax, 32);
            asm.jcc(Cond::E, sp_found);
            asm.add_ri32(Reg::Rdx, 1);
            asm.jmp(sp_loop);
            asm.bind_label(sp_found);
            asm.mov_ri64(Reg::Rcx, 1);
            asm.bind_label(sp_done);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rcx);

            // pid = SYS_fork (57)
            asm.mov_ri64(Reg::Rax, 57);
            asm.syscall();
            let rc_child = asm.new_label();
            let rc_fail = asm.new_label();
            let rc_done = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::E, rc_child);
            asm.jcc(Cond::L, rc_fail);

            // Parent: SYS_wait4(pid, &status, 0, NULL)
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // pid
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rcx); // status
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.lea(Reg::Rsi, Reg::Rbp, -32);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::R10, 0);
            asm.mov_ri64(Reg::Rax, 61); // SYS_wait4
            asm.syscall();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            // Decode POSIX wait status: if (status & 0x7F) == 0 -> (status / 256) & 0xFF else 1
            let rc_sig = asm.new_label();
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -32);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.and_ri32(Reg::Rcx, 0x7F);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::Ne, rc_sig);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::Rcx, 256);
            asm.div_r(Reg::Rcx);
            asm.and_ri32(Reg::Rax, 0xFF);
            asm.jmp(rc_done);
            asm.bind_label(rc_sig);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(rc_done);

            // Child: execve directly if no spaces, else /bin/sh -c cmd_c
            asm.bind_label(rc_child);
            let ch_sh = asm.new_label();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::Ne, ch_sh);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rbp, -64, Reg::Rdi);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -56, Reg::Rax);
            asm.lea(Reg::Rsi, Reg::Rbp, -64);
            asm.mov_r_rip_data(Reg::Rdx, envp_off);
            asm.mov_ri64(Reg::Rax, 59); // SYS_execve
            asm.syscall();
            asm.mov_ri64(Reg::Rdi, 127);
            asm.mov_ri64(Reg::Rax, 60); // SYS_exit
            asm.syscall();

            asm.bind_label(ch_sh);
            asm.lea_rip_reloc(Reg::Rdi, RelocTarget::Rodata(sh_off));
            asm.mov_mr64(Reg::Rbp, -64, Reg::Rdi);
            asm.lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(dashc_off));
            asm.mov_mr64(Reg::Rbp, -56, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rbp, -48, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -40, Reg::Rax);
            asm.lea(Reg::Rsi, Reg::Rbp, -64);
            asm.mov_r_rip_data(Reg::Rdx, envp_off);
            asm.mov_ri64(Reg::Rax, 59); // SYS_execve
            asm.syscall();
            asm.mov_ri64(Reg::Rdi, 127);
            asm.mov_ri64(Reg::Rax, 60); // SYS_exit
            asm.syscall();

            asm.bind_label(rc_fail);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_ri64(Reg::Rax, -1);
            asm.bind_label(rc_done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    emit_dir_runtime(asm, target, rt);
    emit_process_runtime_x64(asm, target, rt, envp_off, h_stdin_off);
}

#[derive(Clone, Copy)]
enum StatKind {
    Dir,
    File,
    Symlink,
}

fn emit_stat_kind_x64(
    asm: &mut X64Emitter,
    target: NativeTarget,
    rt: &RuntimeLabels,
    label: Label,
    kind: StatKind,
) {
    asm.bind_label(label);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let false_lbl = asm.new_label();
    let done_lbl = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.call_iat(IMP_GET_FILE_ATTRIBUTES_W);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, -1);
            asm.jcc(Cond::E, false_lbl);
            match kind {
                StatKind::Symlink => {
                    asm.and_ri32(Reg::Rax, 0x400);
                    asm.test_rr(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::E, false_lbl);
                }
                StatKind::Dir => {
                    asm.mov_rr(Reg::Rcx, Reg::Rax);
                    asm.and_ri32(Reg::Rcx, 0x400);
                    asm.test_rr(Reg::Rcx, Reg::Rcx);
                    asm.jcc(Cond::Ne, false_lbl);
                    asm.and_ri32(Reg::Rax, 0x10);
                    asm.test_rr(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::E, false_lbl);
                }
                StatKind::File => {
                    asm.mov_rr(Reg::Rcx, Reg::Rax);
                    asm.and_ri32(Reg::Rcx, 0x400);
                    asm.test_rr(Reg::Rcx, Reg::Rcx);
                    asm.jcc(Cond::Ne, false_lbl);
                    asm.and_ri32(Reg::Rax, 0x10);
                    asm.test_rr(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::Ne, false_lbl);
                }
            }
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(done_lbl);
        }
        NativeTarget::LinuxX64 => {
            // [rbp-160..-16] = struct stat (144 bytes); st_mode at offset 24 -> [rbp-136]
            asm.sub_ri32_patchable(Reg::Rsp, 224);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_ri64(Reg::Rdi, -100); // AT_FDCWD
            asm.mov_rr(Reg::Rsi, Reg::Rax);
            asm.lea(Reg::Rdx, Reg::Rbp, -160);
            asm.mov_ri64(Reg::R10, 0x100); // AT_SYMLINK_NOFOLLOW
            asm.mov_ri64(Reg::Rax, 262); // SYS_newfstatat
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, false_lbl);
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -136); // st_mode
            asm.and_ri32(Reg::Rax, 0xF000);
            let want = match kind {
                StatKind::Dir => 0x4000,
                StatKind::File => 0x8000,
                StatKind::Symlink => 0xA000,
            };
            asm.cmp_ri32(Reg::Rax, want);
            asm.jcc(Cond::Ne, false_lbl);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(done_lbl);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(false_lbl);
    asm.mov_ri64(Reg::Rax, 0);
    asm.bind_label(done_lbl);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();
}

#[derive(Clone, Copy)]
struct PathBoolSpec {
    win_imp: usize,
    win_has_second_null: bool,
    linux_sysno: i64,
    linux_mode_arg: Option<i64>,
}

fn emit_path_bool_x64(
    asm: &mut X64Emitter,
    target: NativeTarget,
    rt: &RuntimeLabels,
    label: Label,
    spec: PathBoolSpec,
) {
    asm.bind_label(label);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let bad = asm.new_label();
    let done = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            if spec.win_has_second_null {
                asm.mov_ri64(Reg::Rdx, 0);
            }
            asm.call_iat(spec.win_imp);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -16);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, bad);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(done);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            if let Some(mode) = spec.linux_mode_arg {
                asm.mov_ri64(Reg::Rsi, mode);
            }
            asm.mov_ri64(Reg::Rax, spec.linux_sysno);
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, bad);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(bad);
    asm.mov_ri64(Reg::Rax, 0);
    asm.bind_label(done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();
}

/// Emit directory primitives (`is_dir`, `is_file`, `is_symlink`, `mkdir`, `rmdir`,
/// `dir_open`, `dir_next`, `dir_close`, `getcwd`, `chdir`).
fn emit_dir_runtime(asm: &mut X64Emitter, target: NativeTarget, rt: &RuntimeLabels) {
    emit_stat_kind_x64(asm, target, rt, rt.is_dir, StatKind::Dir);
    emit_stat_kind_x64(asm, target, rt, rt.is_file, StatKind::File);
    emit_stat_kind_x64(asm, target, rt, rt.is_symlink, StatKind::Symlink);

    emit_path_bool_x64(
        asm,
        target,
        rt,
        rt.mkdir,
        PathBoolSpec {
            win_imp: IMP_CREATE_DIRECTORY_W,
            win_has_second_null: true,
            linux_sysno: 83,
            linux_mode_arg: Some(0o755),
        },
    );
    emit_path_bool_x64(
        asm,
        target,
        rt,
        rt.rmdir,
        PathBoolSpec {
            win_imp: IMP_REMOVE_DIRECTORY_W,
            win_has_second_null: false,
            linux_sysno: 84,
            linux_mode_arg: None,
        },
    );
    emit_path_bool_x64(
        asm,
        target,
        rt,
        rt.chdir,
        PathBoolSpec {
            win_imp: IMP_SET_CURRENT_DIRECTORY_W,
            win_has_second_null: false,
            linux_sysno: 80,
            linux_mode_arg: None,
        },
    );

    // -----------------------------------------------------------------------
    // znx_dir_open(str path) => int  (-1 on failure, heap DirState* on success)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.dir_open);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let do_fail = asm.new_label();
    let do_done = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            // [rbp-8]=pat_buf, [rbp-16]=pat_len, [rbp-24]=wpattern, [rbp-32]=state, [rbp-40]=handle
            asm.sub_ri32_patchable(Reg::Rsp, 112);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // path.ptr
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // path.len
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, do_fail);
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::Le, do_fail);

            // Build "<path>\*" (or "<path>*" if trailing '/' or '\')
            asm.add_ri32(Reg::Rcx, 3);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 16, Reg::Rdx);
            asm.call_label(rt.copy_bytes);

            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -8); // pat_buf
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // path.len
            asm.add_rr(Reg::Rdx, Reg::Rcx);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, -1); // last char
            let append_star = asm.new_label();
            let after_sep = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 47); // '/'
            asm.jcc(Cond::E, append_star);
            asm.cmp_ri32(Reg::Rax, 92); // '\'
            asm.jcc(Cond::E, append_star);
            asm.mov_ri64(Reg::Rax, 92);
            asm.mov_mr8(Reg::Rdx, 0, Reg::Rax);
            asm.add_ri32(Reg::Rcx, 1);
            asm.add_ri32(Reg::Rdx, 1);
            asm.bind_label(append_star);
            asm.mov_ri64(Reg::Rax, 42); // '*'
            asm.mov_mr8(Reg::Rdx, 0, Reg::Rax);
            asm.add_ri32(Reg::Rcx, 1);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr8(Reg::Rdx, 1, Reg::Rax);
            asm.bind_label(after_sep);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rcx);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // wpattern

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            // state (640 bytes): [0]=HANDLE, [8..600]=WIN32_FIND_DATAW, [600]=has_first
            asm.mov_ri64(Reg::Rax, 640);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24); // lpFileName
            asm.lea(Reg::Rdx, Reg::Rax, 8); // lpFindFileData
            asm.call_iat(IMP_FIND_FIRST_FILE_W);
            asm.mov_mr64(Reg::Rbp, -40, Reg::Rax);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, -40);
            asm.cmp_ri32(Reg::Rax, -1);
            let win_ok = asm.new_label();
            asm.jcc(Cond::Ne, win_ok);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.jmp(do_fail);

            asm.bind_label(win_ok);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 1);
            asm.mov_mr64(Reg::Rcx, 600, Reg::Rdx);
            asm.mov_rr(Reg::Rax, Reg::Rcx);
            asm.jmp(do_done);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 96);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_ri64(Reg::Rdi, -100); // AT_FDCWD
            asm.mov_rr(Reg::Rsi, Reg::Rax);
            asm.mov_ri64(Reg::Rdx, 0x10000); // O_RDONLY | O_DIRECTORY
            asm.mov_ri64(Reg::R10, 0);
            asm.mov_ri64(Reg::Rax, 257); // SYS_openat
            asm.syscall();
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, do_fail);

            // state (4128 bytes): [0]=fd, [8]=pos, [16]=end, [24]=reserved, [32..4128]=buf
            asm.mov_ri64(Reg::Rax, 4128);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 16, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 24, Reg::Rcx);
            asm.jmp(do_done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(do_fail);
    asm.mov_ri64(Reg::Rax, -1);
    asm.bind_label(do_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_dir_next_raw(int handle, *int status_out) => str
    // sret at [rbp+16]: { ptr@0, len@8 }
    // handle at [rbp+24], status_out at [rbp+32] (1=ok, 0=eof, -1=err)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.dir_next_raw);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let dn_eof = asm.new_label();
    let dn_err = asm.new_label();
    let dn_done = asm.new_label();
    asm.sub_ri32_patchable(Reg::Rsp, 96);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 24); // state handle
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::Le, dn_err);
    asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // state

    match target {
        NativeTarget::WindowsX64 => {
            let dn_loop = asm.new_label();
            let dn_have = asm.new_label();
            let dn_check_dot2 = asm.new_label();
            let dn_emit = asm.new_label();

            asm.bind_label(dn_loop);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_rm64(Reg::Rax, Reg::Rcx, 600); // has_first
            asm.test_rr(Reg::Rax, Reg::Rax);
            let dn_next_call = asm.new_label();
            asm.jcc(Cond::E, dn_next_call);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rcx, 600, Reg::Rax);
            asm.jmp(dn_have);

            asm.bind_label(dn_next_call);
            asm.lea(Reg::Rdx, Reg::Rcx, 8); // &find_data
            asm.mov_rm64(Reg::Rcx, Reg::Rcx, 0); // HANDLE
            asm.call_iat(IMP_FIND_NEXT_FILE_W);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, dn_have);
            asm.call_iat(IMP_GET_LAST_ERROR);
            asm.cmp_ri32(Reg::Rax, 18); // ERROR_NO_MORE_FILES
            asm.jcc(Cond::E, dn_eof);
            asm.jmp(dn_err);

            asm.bind_label(dn_have);
            // cFileName is at state + 8 + 44 = state + 52
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.lea(Reg::Rsi, Reg::Rcx, 52);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rsi); // wname
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 0);
            asm.cmp_ri32(Reg::Rax, 46); // '.'
            asm.jcc(Cond::Ne, dn_emit);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 1);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, dn_emit);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 2);
            asm.movzx_rm8(Reg::Rdx, Reg::Rsi, 3);
            asm.add_rr(Reg::Rax, Reg::Rdx);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, dn_loop); // skip "."
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 2);
            asm.cmp_ri32(Reg::Rax, 46); // '.'
            asm.jcc(Cond::Ne, dn_emit);
            asm.bind_label(dn_check_dot2);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 3);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, dn_emit);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 4);
            asm.movzx_rm8(Reg::Rdx, Reg::Rsi, 5);
            asm.add_rr(Reg::Rax, Reg::Rdx);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, dn_loop); // skip ".."

            asm.bind_label(dn_emit);
            // utf8_bytes_incl_nul = WideCharToMultiByte(65001, 0, wname, -1, NULL, 0, NULL, NULL)
            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -16);
            asm.mov_ri64(Reg::R9, -1);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);
            asm.cmp_ri32(Reg::Rax, 1);
            asm.jcc(Cond::L, dn_err);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // utf8_len_with_nul

            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // ubuf

            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -16);
            asm.mov_ri64(Reg::R9, -1);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32); // status_out
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            let skip_st1 = asm.new_label();
            asm.jcc(Cond::E, skip_st1);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            asm.bind_label(skip_st1);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // sret
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.add_ri32(Reg::Rdx, -1);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.jmp(dn_done);
        }
        NativeTarget::LinuxX64 => {
            let dn_loop = asm.new_label();
            let dn_parse = asm.new_label();
            let dn_emit = asm.new_label();

            asm.bind_label(dn_loop);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8); // state
            asm.mov_rm64(Reg::Rax, Reg::Rcx, 8); // pos
            asm.mov_rm64(Reg::Rdx, Reg::Rcx, 16); // end
            asm.cmp_rr(Reg::Rax, Reg::Rdx);
            asm.jcc(Cond::L, dn_parse);

            asm.mov_rm64(Reg::Rdi, Reg::Rcx, 0); // fd
            asm.lea(Reg::Rsi, Reg::Rcx, 32); // buf
            asm.mov_ri64(Reg::Rdx, 4096);
            asm.mov_ri64(Reg::Rax, 217); // SYS_getdents64
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::E, dn_eof);
            asm.jcc(Cond::L, dn_err);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_mr64(Reg::Rcx, 8, Reg::Rdx);
            asm.mov_mr64(Reg::Rcx, 16, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);

            asm.bind_label(dn_parse);
            asm.lea(Reg::Rsi, Reg::Rcx, 32);
            asm.add_rr(Reg::Rsi, Reg::Rax); // entry = state + 32 + pos
            asm.movzx_rm8(Reg::Rdx, Reg::Rsi, 16);
            asm.movzx_rm8(Reg::R8, Reg::Rsi, 17);
            asm.imul_ri32(Reg::R8, Reg::R8, 256);
            asm.add_rr(Reg::Rdx, Reg::R8); // d_reclen
            asm.add_rr(Reg::Rax, Reg::Rdx);
            asm.mov_mr64(Reg::Rcx, 8, Reg::Rax); // state.pos += d_reclen

            asm.lea(Reg::Rsi, Reg::Rsi, 19); // d_name
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rsi);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 0);
            asm.cmp_ri32(Reg::Rax, 46); // '.'
            asm.jcc(Cond::Ne, dn_emit);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 1);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, dn_loop); // "."
            asm.cmp_ri32(Reg::Rax, 46);
            asm.jcc(Cond::Ne, dn_emit);
            asm.movzx_rm8(Reg::Rax, Reg::Rsi, 2);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, dn_loop); // ".."

            asm.bind_label(dn_emit);
            asm.mov_rm64(Reg::Rsi, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rsi);
            asm.call_label(rt.str_len);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // len
            asm.add_ri32(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // buf
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 16, Reg::Rdx);
            asm.call_label(rt.copy_bytes);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -32);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.add_rr(Reg::Rax, Reg::Rdx);
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_mr8(Reg::Rax, 0, Reg::Rcx);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32); // status_out
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            let skip_st2 = asm.new_label();
            asm.jcc(Cond::E, skip_st2);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            asm.bind_label(skip_st2);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // sret
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.jmp(dn_done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    asm.bind_label(dn_eof);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
    asm.test_rr(Reg::Rcx, Reg::Rcx);
    let skip_st3 = asm.new_label();
    asm.jcc(Cond::E, skip_st3);
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
    asm.bind_label(skip_st3);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_ri64(Reg::Rcx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);
    asm.jmp(dn_done);

    asm.bind_label(dn_err);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
    asm.test_rr(Reg::Rcx, Reg::Rcx);
    let skip_st4 = asm.new_label();
    asm.jcc(Cond::E, skip_st4);
    asm.mov_ri64(Reg::Rax, -1);
    asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
    asm.bind_label(skip_st4);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_ri64(Reg::Rcx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);

    asm.bind_label(dn_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_dir_close(int handle) => void
    // -----------------------------------------------------------------------
    asm.bind_label(rt.dir_close);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let dc_done = asm.new_label();
    asm.sub_ri32_patchable(Reg::Rsp, 64);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::Le, dc_done);
    asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
    match target {
        NativeTarget::WindowsX64 => {
            asm.mov_rm64(Reg::Rcx, Reg::Rax, 0);
            asm.call_iat(IMP_FIND_CLOSE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
        }
        NativeTarget::LinuxX64 => {
            asm.mov_rm64(Reg::Rdi, Reg::Rax, 0);
            asm.mov_ri64(Reg::Rax, 3); // SYS_close
            asm.syscall();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(dc_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // znx_getcwd_raw(*bool ok_out) => str  sret at [rbp+16]: { ptr@0, len@8 }, ok_out at [rbp+24]
    // -----------------------------------------------------------------------
    asm.bind_label(rt.getcwd_raw);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let gw_bad = asm.new_label();
    let gw_done = asm.new_label();
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 112);
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.call_iat(IMP_GET_CURRENT_DIRECTORY_W);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::E, gw_bad);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax); // wlen_with_nul
            asm.imul_ri32(Reg::Rax, Reg::Rax, 2);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // wbuf
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            asm.call_iat(IMP_GET_CURRENT_DIRECTORY_W);
            asm.cmp_ri32(Reg::Rax, 0);
            let gw_free_wbuf = asm.new_label();
            asm.jcc(Cond::E, gw_free_wbuf);

            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -16);
            asm.mov_ri64(Reg::R9, -1);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);
            asm.cmp_ri32(Reg::Rax, 1);
            asm.jcc(Cond::L, gw_free_wbuf);
            asm.mov_mr64(Reg::Rbp, -24, Reg::Rax); // utf8_len_with_nul

            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -32, Reg::Rax); // ubuf

            asm.mov_ri64(Reg::Rcx, 65001);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rm64(Reg::R8, Reg::Rbp, -16);
            asm.mov_ri64(Reg::R9, -1);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -24);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 48, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.call_iat(IMP_WIDE_CHAR_TO_MULTI_BYTE);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // ok_out
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            let skip_ok1 = asm.new_label();
            asm.jcc(Cond::E, skip_ok1);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr8(Reg::Rcx, 0, Reg::Rax);
            asm.bind_label(skip_ok1);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16); // sret
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -24);
            asm.add_ri32(Reg::Rdx, -1);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.jmp(gw_done);

            asm.bind_label(gw_free_wbuf);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.jmp(gw_bad);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 64);
            asm.mov_ri64(Reg::Rax, 4096);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rdi, Reg::Rax);
            asm.mov_ri64(Reg::Rsi, 4096);
            asm.mov_ri64(Reg::Rax, 79); // SYS_getcwd
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, 1);
            let gw_free = asm.new_label();
            asm.jcc(Cond::Le, gw_free);
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            asm.add_ri32(Reg::Rdx, -1);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // ok_out
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            let skip_ok2 = asm.new_label();
            asm.jcc(Cond::E, skip_ok2);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr8(Reg::Rcx, 0, Reg::Rax);
            asm.bind_label(skip_ok2);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.jmp(gw_done);

            asm.bind_label(gw_free);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.bind_label(gw_bad);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24);
    asm.test_rr(Reg::Rcx, Reg::Rcx);
    let skip_ok3 = asm.new_label();
    asm.jcc(Cond::E, skip_ok3);
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr8(Reg::Rcx, 0, Reg::Rax);
    asm.bind_label(skip_ok3);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_ri64(Reg::Rcx, 0);
    asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
    asm.mov_mr64(Reg::Rax, 8, Reg::Rcx);
    asm.bind_label(gw_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();
}

fn emit_write_stub(
    asm: &mut X64Emitter,
    target: NativeTarget,
    label: Label,
    win_handle_data_off: usize,
    linux_fd: i64,
) {
    asm.bind_label(label);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    let done = asm.new_label();

    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 16); // ptr
    asm.mov_rm64(Reg::R8, Reg::Rbp, 24); // len
    asm.test_rr(Reg::Rdx, Reg::Rdx);
    asm.jcc(Cond::E, done);
    asm.cmp_ri32(Reg::R8, 0);
    asm.jcc(Cond::Le, done);

    match target {
        NativeTarget::WindowsX64 => {
            // 32B shadow space + 8B 5th arg ([rsp+32]) + 8B written ([rbp-8]) -> 64B aligned
            asm.sub_ri32_patchable(Reg::Rsp, 64);
            asm.mov_r_rip_data(Reg::Rcx, win_handle_data_off);
            // rdx = ptr, r8 = len
            asm.lea(Reg::R9, Reg::Rbp, -8); // lpNumberOfBytesWritten
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax); // lpOverlapped = NULL
            asm.call_iat(IMP_WRITE_FILE);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
        }
        NativeTarget::LinuxX64 => {
            asm.mov_rr(Reg::Rsi, Reg::Rdx); // buf = ptr
            asm.mov_rr(Reg::Rdx, Reg::R8); // count = len
            asm.mov_ri64(Reg::Rdi, linux_fd);
            asm.mov_ri64(Reg::Rax, 1); // SYS_write
            asm.syscall();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    asm.bind_label(done);
    asm.pop(Reg::Rbp);
    asm.ret();
}

struct X64DrainSlots {
    fd_off: i32,
    open_off: i32,
    revents_off: i32,
    buf_off: i32,
    len_off: i32,
    cap_off: i32,
}

fn emit_drain_stream_linux_x64(asm: &mut X64Emitter, cap_append: Label, slots: X64DrainSlots) {
    let skip_stream = asm.new_label();
    let try_read = asm.new_label();
    let do_close = asm.new_label();
    let after_stream = asm.new_label();

    asm.mov_rm64(Reg::Rax, Reg::Rbp, slots.open_off);
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::E, skip_stream);

    asm.movzx_rm8(Reg::Rax, Reg::Rbp, slots.revents_off);
    asm.mov_rr(Reg::Rcx, Reg::Rax);
    asm.and_ri32(Reg::Rcx, 0x11); // POLLIN | POLLHUP
    asm.test_rr(Reg::Rcx, Reg::Rcx);
    asm.jcc(Cond::Ne, try_read);
    asm.and_ri32(Reg::Rax, 0x28); // POLLERR | POLLNVAL
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::Ne, do_close);
    asm.jmp(after_stream);

    asm.bind_label(try_read);
    asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, slots.fd_off);
    asm.lea(Reg::Rsi, Reg::Rsp, 64);
    asm.mov_ri64(Reg::Rdx, 1024);
    asm.mov_ri64(Reg::Rax, 0); // SYS_read
    asm.syscall();
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::E, do_close);
    let read_ok = asm.new_label();
    asm.jcc(Cond::G, read_ok);
    asm.cmp_ri32(Reg::Rax, -4); // -EINTR
    asm.jcc(Cond::E, after_stream);
    asm.jmp(do_close);

    asm.bind_label(read_ok);
    asm.lea(Reg::Rcx, Reg::Rbp, slots.buf_off);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
    asm.lea(Reg::Rcx, Reg::Rbp, slots.len_off);
    asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
    asm.lea(Reg::Rcx, Reg::Rbp, slots.cap_off);
    asm.mov_mr64(Reg::Rsp, 16, Reg::Rcx);
    asm.lea(Reg::Rcx, Reg::Rsp, 64);
    asm.mov_mr64(Reg::Rsp, 24, Reg::Rcx);
    asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
    asm.call_label(cap_append);
    asm.jmp(after_stream);

    asm.bind_label(do_close);
    asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, slots.fd_off);
    asm.mov_ri64(Reg::Rax, 3); // SYS_close
    asm.syscall();
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rbp, slots.open_off, Reg::Rax);

    asm.bind_label(skip_stream);
    asm.bind_label(after_stream);
}

fn emit_win_drain_pipe_x64(
    asm: &mut X64Emitter,
    cap_append: Label,
    handle_off: i32,
    open_off: i32,
    buf_off: i32,
    len_off: i32,
    cap_off: i32,
) {
    let skip_pipe = asm.new_label();
    let close_pipe = asm.new_label();
    let next_pipe = asm.new_label();

    asm.mov_rm64(Reg::Rax, Reg::Rbp, open_off);
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::E, skip_pipe);

    // PeekNamedPipe(hRead, NULL, 0, NULL, &avail, NULL)
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rbp, -272, Reg::Rax); // avail = 0
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, handle_off);
    asm.mov_ri64(Reg::Rdx, 0);
    asm.mov_ri64(Reg::R8, 0);
    asm.mov_ri64(Reg::R9, 0);
    asm.lea(Reg::Rax, Reg::Rbp, -272);
    asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
    asm.call_iat(IMP_PEEK_NAMED_PIPE);
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::E, close_pipe);

    asm.mov_rm64(Reg::Rax, Reg::Rbp, -272); // avail (DWORD zero-extended)
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::E, next_pipe);

    // ReadFile(hRead, chunk, 1024, &avail, NULL)
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rbp, -272, Reg::Rax);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, handle_off);
    asm.lea(Reg::Rdx, Reg::Rsp, 96);
    asm.mov_ri64(Reg::R8, 1024);
    asm.lea(Reg::R9, Reg::Rbp, -272);
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
    asm.call_iat(IMP_READ_FILE);
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::E, close_pipe);

    asm.mov_rm64(Reg::Rax, Reg::Rbp, -272);
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::Le, next_pipe);

    asm.lea(Reg::Rcx, Reg::Rbp, buf_off);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
    asm.lea(Reg::Rcx, Reg::Rbp, len_off);
    asm.mov_mr64(Reg::Rsp, 8, Reg::Rcx);
    asm.lea(Reg::Rcx, Reg::Rbp, cap_off);
    asm.mov_mr64(Reg::Rsp, 16, Reg::Rcx);
    asm.lea(Reg::Rcx, Reg::Rsp, 96);
    asm.mov_mr64(Reg::Rsp, 24, Reg::Rcx);
    asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
    asm.call_label(cap_append);
    asm.mov_ri64(Reg::Rax, 1);
    asm.mov_mr64(Reg::Rbp, -280, Reg::Rax); // did_work = 1
    asm.jmp(next_pipe);

    asm.bind_label(close_pipe);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, handle_off);
    asm.call_iat(IMP_CLOSE_HANDLE);
    asm.mov_ri64(Reg::Rax, 0);
    asm.mov_mr64(Reg::Rbp, open_off, Reg::Rax);

    asm.bind_label(skip_pipe);
    asm.bind_label(next_pipe);
}

fn emit_process_runtime_x64(
    asm: &mut X64Emitter,
    target: NativeTarget,
    rt: &RuntimeLabels,
    envp_off: usize,
    h_stdin_off: usize,
) {
    // Internal helper: cap_append(buf_slot, len_slot, cap_slot, chunk, n)
    let cap_append = asm.new_label();
    asm.bind_label(cap_append);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.sub_ri32_patchable(Reg::Rsp, 48);
    let ca_done = asm.new_label();
    let ca_copy = asm.new_label();
    let ca_grow_loop = asm.new_label();
    let ca_do_realloc = asm.new_label();
    let ca_cap_ok = asm.new_label();

    asm.mov_rm64(Reg::R9, Reg::Rbp, 48); // n
    asm.cmp_ri32(Reg::R9, 0);
    asm.jcc(Cond::Le, ca_done);
    asm.mov_rm64(Reg::R10, Reg::Rbp, 24); // len_slot
    asm.mov_rm64(Reg::R10, Reg::R10, 0); // old_len
    asm.mov_rr(Reg::R11, Reg::R10);
    asm.add_rr(Reg::R11, Reg::R9); // new_len
    asm.add_ri32(Reg::R11, 1); // need = new_len + 1
    asm.mov_rm64(Reg::R8, Reg::Rbp, 32); // cap_slot
    asm.mov_rm64(Reg::R8, Reg::R8, 0); // cur_cap
    asm.cmp_rr(Reg::R11, Reg::R8);
    asm.jcc(Cond::Le, ca_copy);

    asm.cmp_ri32(Reg::R8, 0);
    asm.jcc(Cond::G, ca_cap_ok);
    asm.mov_ri64(Reg::R8, 1024);
    asm.bind_label(ca_cap_ok);
    asm.bind_label(ca_grow_loop);
    asm.cmp_rr(Reg::R8, Reg::R11);
    asm.jcc(Cond::Ge, ca_do_realloc);
    asm.add_rr(Reg::R8, Reg::R8);
    asm.jmp(ca_grow_loop);

    asm.bind_label(ca_do_realloc);
    asm.mov_mr64(Reg::Rbp, -8, Reg::R8); // new_cap
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16); // buf_slot
    asm.mov_rm64(Reg::Rcx, Reg::Rcx, 0); // old_buf
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
    asm.mov_mr64(Reg::Rsp, 8, Reg::R8);
    asm.call_label(rt.realloc_bytes);
    asm.test_rr(Reg::Rax, Reg::Rax);
    asm.jcc(Cond::E, ca_done);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
    asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32);
    asm.mov_rm64(Reg::R8, Reg::Rbp, -8);
    asm.mov_mr64(Reg::Rcx, 0, Reg::R8);

    asm.bind_label(ca_copy);
    if matches!(target, NativeTarget::WindowsX64) {
        asm.mov_mr64(Reg::Rbp, -16, Reg::Rsi);
        asm.mov_mr64(Reg::Rbp, -24, Reg::Rdi);
    }
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rax, Reg::Rax, 0); // buf
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24);
    asm.mov_rm64(Reg::Rcx, Reg::Rcx, 0); // old_len
    asm.add_rr(Reg::Rax, Reg::Rcx);
    asm.mov_mr64(Reg::Rsp, 0, Reg::Rax); // dst
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 40);
    asm.mov_mr64(Reg::Rsp, 8, Reg::Rdx); // chunk
    asm.mov_rm64(Reg::R8, Reg::Rbp, 48);
    asm.mov_mr64(Reg::Rsp, 16, Reg::R8); // n
    asm.call_label(rt.copy_bytes);
    if matches!(target, NativeTarget::WindowsX64) {
        asm.mov_rm64(Reg::Rsi, Reg::Rbp, -16);
        asm.mov_rm64(Reg::Rdi, Reg::Rbp, -24);
    }

    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 24); // len_slot
    asm.mov_rm64(Reg::Rdx, Reg::Rcx, 0);
    asm.mov_rm64(Reg::R8, Reg::Rbp, 48);
    asm.add_rr(Reg::Rdx, Reg::R8);
    asm.mov_mr64(Reg::Rcx, 0, Reg::Rdx);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rax, Reg::Rax, 0);
    asm.add_rr(Reg::Rax, Reg::Rdx);
    asm.mov_ri64(Reg::R9, 0);
    asm.mov_mr8(Reg::Rax, 0, Reg::R9);

    asm.bind_label(ca_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // run_cmd_capture_raw(str cmd, bool clear_path, *str stdout_out, *str stderr_out) => int
    //   [rbp+16]=cmd.ptr, +24=cmd.len, +32=clear_path, +40=stdout_out, +48=stderr_out
    // -----------------------------------------------------------------------
    asm.bind_label(rt.run_cmd_capture_raw);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 1440);
            let fail_early = asm.new_label();
            let fail_close_out = asm.new_label();
            let fail_close_all = asm.new_label();
            let done_lbl = asm.new_label();

            // Zero [rbp-288 .. rbp-0) -> 36 qwords (covers handles, sa, si, pi, bufs, state).
            asm.lea(Reg::R10, Reg::Rbp, -288);
            asm.mov_ri64(Reg::Rcx, 36);
            asm.mov_ri64(Reg::Rax, 0);
            let zloop = asm.new_label();
            asm.bind_label(zloop);
            asm.mov_mr64(Reg::R10, 0, Reg::Rax);
            asm.add_ri32(Reg::R10, 8);
            asm.add_ri32(Reg::Rcx, -1);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::Ne, zloop);

            // Clear *stdout_out and *stderr_out
            asm.mov_rm64(Reg::R10, Reg::Rbp, 40);
            asm.mov_mr64(Reg::R10, 0, Reg::Rax);
            asm.mov_mr64(Reg::R10, 8, Reg::Rax);
            asm.mov_rm64(Reg::R10, Reg::Rbp, 48);
            asm.mov_mr64(Reg::R10, 0, Reg::Rax);
            asm.mov_mr64(Reg::R10, 8, Reg::Rax);

            // cmd_w = cstr_copy(cmd)
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, fail_early);

            // SECURITY_ATTRIBUTES sa at [rbp-72]: nLength=24, bInheritHandle=1
            asm.mov_ri64(Reg::Rax, 24);
            asm.mov_mr32(Reg::Rbp, -72, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr32(Reg::Rbp, -56, Reg::Rax);

            // CreatePipe(&hOutRead, &hOutWrite, &sa, 0)
            asm.lea(Reg::Rcx, Reg::Rbp, -24);
            asm.lea(Reg::Rdx, Reg::Rbp, -32);
            asm.lea(Reg::R8, Reg::Rbp, -72);
            asm.mov_ri64(Reg::R9, 0);
            asm.call_iat(IMP_CREATE_PIPE);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, fail_early);

            // SetHandleInformation(hOutRead, HANDLE_FLAG_INHERIT=1, 0)
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rdx, 1);
            asm.mov_ri64(Reg::R8, 0);
            asm.call_iat(IMP_SET_HANDLE_INFORMATION);

            // CreatePipe(&hErrRead, &hErrWrite, &sa, 0)
            asm.lea(Reg::Rcx, Reg::Rbp, -40);
            asm.lea(Reg::Rdx, Reg::Rbp, -48);
            asm.lea(Reg::R8, Reg::Rbp, -72);
            asm.mov_ri64(Reg::R9, 0);
            asm.call_iat(IMP_CREATE_PIPE);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, fail_close_out);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -40);
            asm.mov_ri64(Reg::Rdx, 1);
            asm.mov_ri64(Reg::R8, 0);
            asm.call_iat(IMP_SET_HANDLE_INFORMATION);

            // Optional filtered UTF-16LE env block for clear_path != 0
            let no_clear_env = asm.new_label();
            let env_ready = asm.new_label();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 32);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, no_clear_env);

            asm.call_iat(IMP_GET_ENVIRONMENT_STRINGS_W);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, no_clear_env);
            asm.mov_mr64(Reg::Rbp, -280, Reg::Rax); // raw env ptr

            // Compute total byte size of double-NUL-terminated UTF-16 block.
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            let measure_loop = asm.new_label();
            let measure_done = asm.new_label();
            asm.bind_label(measure_loop);
            asm.movzx_rm8(Reg::R8, Reg::Rdx, 0);
            asm.movzx_rm8(Reg::R9, Reg::Rdx, 1);
            asm.test_rr(Reg::R8, Reg::R8);
            let m_not_end = asm.new_label();
            asm.jcc(Cond::Ne, m_not_end);
            asm.test_rr(Reg::R9, Reg::R9);
            asm.jcc(Cond::E, measure_done);
            asm.bind_label(m_not_end);
            let m_entry = asm.new_label();
            asm.bind_label(m_entry);
            asm.movzx_rm8(Reg::R8, Reg::Rdx, 0);
            asm.movzx_rm8(Reg::R9, Reg::Rdx, 1);
            asm.add_ri32(Reg::Rdx, 2);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, m_entry);
            asm.test_rr(Reg::R9, Reg::R9);
            asm.jcc(Cond::Ne, m_entry);
            asm.jmp(measure_loop);
            asm.bind_label(measure_done);
            asm.sub_rr(Reg::Rdx, Reg::Rax);
            asm.add_ri32(Reg::Rdx, 24);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rdx);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // filtered_env

            let env_free_raw = asm.new_label();
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, env_free_raw);

            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -280); // src
            asm.mov_rr(Reg::Rdx, Reg::Rax); // dst
            let wc_loop = asm.new_label();
            let wc_keep = asm.new_label();
            let wc_skip = asm.new_label();
            let wc_done = asm.new_label();
            asm.bind_label(wc_loop);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 0);
            asm.movzx_rm8(Reg::R9, Reg::Rcx, 1);
            asm.test_rr(Reg::R8, Reg::R8);
            let wc_nonempty = asm.new_label();
            asm.jcc(Cond::Ne, wc_nonempty);
            asm.test_rr(Reg::R9, Reg::R9);
            asm.jcc(Cond::E, wc_done);
            asm.bind_label(wc_nonempty);
            // Case-insensitive UTF-16 "PATH=" check
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 0);
            asm.and_ri32(Reg::R8, 0xDF);
            asm.cmp_ri32(Reg::R8, 80); // 'P'
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 1);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 2);
            asm.and_ri32(Reg::R8, 0xDF);
            asm.cmp_ri32(Reg::R8, 65); // 'A'
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 3);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 4);
            asm.and_ri32(Reg::R8, 0xDF);
            asm.cmp_ri32(Reg::R8, 84); // 'T'
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 5);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 6);
            asm.and_ri32(Reg::R8, 0xDF);
            asm.cmp_ri32(Reg::R8, 72); // 'H'
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 7);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 8);
            asm.cmp_ri32(Reg::R8, 61); // '='
            asm.jcc(Cond::Ne, wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 9);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::E, wc_skip);

            asm.bind_label(wc_keep);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 0);
            asm.movzx_rm8(Reg::R9, Reg::Rcx, 1);
            asm.mov_mr8(Reg::Rdx, 0, Reg::R8);
            asm.mov_mr8(Reg::Rdx, 1, Reg::R9);
            asm.add_ri32(Reg::Rcx, 2);
            asm.add_ri32(Reg::Rdx, 2);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, wc_keep);
            asm.test_rr(Reg::R9, Reg::R9);
            asm.jcc(Cond::Ne, wc_keep);
            asm.jmp(wc_loop);

            asm.bind_label(wc_skip);
            asm.movzx_rm8(Reg::R8, Reg::Rcx, 0);
            asm.movzx_rm8(Reg::R9, Reg::Rcx, 1);
            asm.add_ri32(Reg::Rcx, 2);
            asm.test_rr(Reg::R8, Reg::R8);
            asm.jcc(Cond::Ne, wc_skip);
            asm.test_rr(Reg::R9, Reg::R9);
            asm.jcc(Cond::Ne, wc_skip);
            asm.jmp(wc_loop);

            asm.bind_label(wc_done);
            // Append UTF-16LE "PATH=\0\0"
            for (idx, ch) in [80i64, 65, 84, 72, 61, 0, 0].iter().enumerate() {
                asm.mov_ri64(Reg::R8, *ch);
                asm.mov_mr8(Reg::Rdx, (idx * 2) as i32, Reg::R8);
                asm.mov_ri64(Reg::R8, 0);
                asm.mov_mr8(Reg::Rdx, (idx * 2 + 1) as i32, Reg::R8);
            }

            asm.bind_label(env_free_raw);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -280);
            asm.call_iat(IMP_FREE_ENVIRONMENT_STRINGS_W);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -280, Reg::Rax);
            asm.jmp(env_ready);

            asm.bind_label(no_clear_env);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);

            asm.bind_label(env_ready);
            // STARTUPINFOW at [rbp-176]: cb=104, dwFlags=0x100 (STARTF_USESTDHANDLES)
            asm.mov_ri64(Reg::Rax, 104);
            asm.mov_mr32(Reg::Rbp, -176, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0x100);
            asm.mov_mr32(Reg::Rbp, -116, Reg::Rax); // -176 + 60
            asm.mov_r_rip_data(Reg::Rax, h_stdin_off);
            asm.mov_mr64(Reg::Rbp, -96, Reg::Rax); // -176 + 80: hStdInput
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -32);
            asm.mov_mr64(Reg::Rbp, -88, Reg::Rax); // -176 + 88: hStdOutput = hOutWrite
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -48);
            asm.mov_mr64(Reg::Rbp, -80, Reg::Rax); // -176 + 96: hStdError = hErrWrite

            // CreateProcessW(NULL, cmd_w, NULL, NULL, TRUE, flags, env, NULL, &si, &pi)
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -8);
            asm.mov_ri64(Reg::R8, 0);
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rsp, 32, Reg::Rax); // bInheritHandles = TRUE
            asm.mov_rm64(Reg::R10, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 0);
            let no_uenv = asm.new_label();
            asm.test_rr(Reg::R10, Reg::R10);
            asm.jcc(Cond::E, no_uenv);
            asm.mov_ri64(Reg::Rax, 0x400); // CREATE_UNICODE_ENVIRONMENT
            asm.bind_label(no_uenv);
            asm.mov_mr64(Reg::Rsp, 40, Reg::Rax);
            asm.mov_mr64(Reg::Rsp, 48, Reg::R10); // lpEnvironment
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rsp, 56, Reg::Rax);
            asm.lea(Reg::Rax, Reg::Rbp, -176);
            asm.mov_mr64(Reg::Rsp, 64, Reg::Rax); // &si
            asm.lea(Reg::Rax, Reg::Rbp, -200);
            asm.mov_mr64(Reg::Rsp, 72, Reg::Rax); // &pi
            asm.call_iat(IMP_CREATE_PROCESS_W);
            asm.mov_mr64(Reg::Rbp, -272, Reg::Rax); // ok

            // Close parent write ends and free temporary cmd_w / filtered_env
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -48);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, -272);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, fail_close_all);

            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rbp, -256, Reg::Rax); // out_open = 1
            asm.mov_mr64(Reg::Rbp, -264, Reg::Rax); // err_open = 1

            let win_loop = asm.new_label();
            let win_drain_done = asm.new_label();
            asm.bind_label(win_loop);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -256);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -264);
            asm.test_rr(Reg::Rax, Reg::Rax);
            let win_have = asm.new_label();
            asm.jcc(Cond::Ne, win_have);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, win_drain_done);
            asm.bind_label(win_have);

            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -280, Reg::Rax); // did_work = 0
            emit_win_drain_pipe_x64(asm, cap_append, -24, -256, -208, -216, -224);
            emit_win_drain_pipe_x64(asm, cap_append, -40, -264, -232, -240, -248);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, -280);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::Ne, win_loop);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -256);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -264);
            asm.test_rr(Reg::Rax, Reg::Rax);
            let win_sleep = asm.new_label();
            asm.jcc(Cond::Ne, win_sleep);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, win_drain_done);
            asm.bind_label(win_sleep);
            asm.mov_ri64(Reg::Rcx, 1);
            asm.call_iat(IMP_SLEEP);
            asm.jmp(win_loop);

            asm.bind_label(win_drain_done);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -200); // pi.hProcess
            asm.mov_ri64(Reg::Rdx, 0xFFFF_FFFF);
            asm.call_iat(IMP_WAIT_FOR_SINGLE_OBJECT);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -272, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -200);
            asm.lea(Reg::Rdx, Reg::Rbp, -272);
            asm.call_iat(IMP_GET_EXIT_CODE_PROCESS);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -200);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -192); // pi.hThread
            asm.call_iat(IMP_CLOSE_HANDLE);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, 40);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -208);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -216);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 48);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -232);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -240);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -272);
            asm.jmp(done_lbl);

            asm.bind_label(fail_close_all);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -40);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.jmp(fail_early);

            asm.bind_label(fail_close_out);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -24);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -32);
            asm.call_iat(IMP_CLOSE_HANDLE);

            asm.bind_label(fail_early);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_ri64(Reg::Rax, -1);
            asm.bind_label(done_lbl);
        }
        NativeTarget::LinuxX64 => {
            let sh_off = asm.add_rodata(b"/bin/sh\0", 1);
            let dashc_off = asm.add_rodata(b"-c\0", 1);
            let empty_path_off = asm.add_rodata(b"PATH=\0", 1);
            asm.sub_ri32_patchable(Reg::Rsp, 1280);
            let fail_early = asm.new_label();
            let fail_close_out = asm.new_label();
            let fail_close_all = asm.new_label();
            let done_lbl = asm.new_label();

            // Zero capture locals [-160..-8] and output *str slots
            asm.mov_ri64(Reg::Rax, 0);
            for slot in (-160..=0).step_by(8) {
                if slot < 0 {
                    asm.mov_mr64(Reg::Rbp, slot, Reg::Rax);
                }
            }
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 40);
            asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 48);
            asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
            asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);

            // cmd_c = cstr_copy(cmd)
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rsp, 8, Reg::Rax);
            asm.call_label(rt.cstr_copy);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);

            // Check has_space -> [rbp-16]
            asm.mov_rr(Reg::Rdx, Reg::Rax);
            asm.mov_ri64(Reg::Rcx, 0);
            let sp_loop = asm.new_label();
            let sp_found = asm.new_label();
            let sp_done = asm.new_label();
            asm.bind_label(sp_loop);
            asm.movzx_rm8(Reg::Rax, Reg::Rdx, 0);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, sp_done);
            asm.cmp_ri32(Reg::Rax, 32);
            asm.jcc(Cond::E, sp_found);
            asm.add_ri32(Reg::Rdx, 1);
            asm.jmp(sp_loop);
            asm.bind_label(sp_found);
            asm.mov_ri64(Reg::Rcx, 1);
            asm.bind_label(sp_done);
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rcx);

            // Optional clear_path filtered envp -> [rbp-40]
            let no_env = asm.new_label();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 32);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, no_env);
            asm.mov_r_rip_data(Reg::R8, envp_off);
            asm.mov_ri64(Reg::R9, 0);
            let ec_loop = asm.new_label();
            let ec_done = asm.new_label();
            asm.bind_label(ec_loop);
            asm.mov_rm64(Reg::Rax, Reg::R8, 0);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, ec_done);
            asm.add_ri32(Reg::R8, 8);
            asm.add_ri32(Reg::R9, 1);
            asm.jmp(ec_loop);
            asm.bind_label(ec_done);
            asm.add_ri32(Reg::R9, 2);
            asm.imul_ri32(Reg::R9, Reg::R9, 8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::R9);
            asm.call_label(rt.alloc);
            asm.mov_mr64(Reg::Rbp, -40, Reg::Rax);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, no_env);

            asm.mov_r_rip_data(Reg::R8, envp_off); // src**
            asm.mov_rr(Reg::R9, Reg::Rax); // dst**
            let cp_loop = asm.new_label();
            let cp_keep = asm.new_label();
            let cp_next = asm.new_label();
            let cp_done = asm.new_label();
            asm.bind_label(cp_loop);
            asm.mov_rm64(Reg::Rcx, Reg::R8, 0);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, cp_done);
            asm.movzx_rm8(Reg::Rdx, Reg::Rcx, 0);
            asm.cmp_ri32(Reg::Rdx, 80); // 'P'
            asm.jcc(Cond::Ne, cp_keep);
            asm.movzx_rm8(Reg::Rdx, Reg::Rcx, 1);
            asm.cmp_ri32(Reg::Rdx, 65); // 'A'
            asm.jcc(Cond::Ne, cp_keep);
            asm.movzx_rm8(Reg::Rdx, Reg::Rcx, 2);
            asm.cmp_ri32(Reg::Rdx, 84); // 'T'
            asm.jcc(Cond::Ne, cp_keep);
            asm.movzx_rm8(Reg::Rdx, Reg::Rcx, 3);
            asm.cmp_ri32(Reg::Rdx, 72); // 'H'
            asm.jcc(Cond::Ne, cp_keep);
            asm.movzx_rm8(Reg::Rdx, Reg::Rcx, 4);
            asm.cmp_ri32(Reg::Rdx, 61); // '='
            asm.jcc(Cond::E, cp_next);
            asm.bind_label(cp_keep);
            asm.mov_mr64(Reg::R9, 0, Reg::Rcx);
            asm.add_ri32(Reg::R9, 8);
            asm.bind_label(cp_next);
            asm.add_ri32(Reg::R8, 8);
            asm.jmp(cp_loop);
            asm.bind_label(cp_done);
            asm.lea_rip_reloc(Reg::Rdx, RelocTarget::Rodata(empty_path_off));
            asm.mov_mr64(Reg::R9, 0, Reg::Rdx);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_mr64(Reg::R9, 8, Reg::Rdx);
            asm.bind_label(no_env);

            // pipe(out_fds) & pipe(err_fds)
            asm.lea(Reg::Rdi, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 22); // SYS_pipe
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, fail_early);

            asm.lea(Reg::Rdi, Reg::Rbp, -32);
            asm.mov_ri64(Reg::Rax, 22); // SYS_pipe
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, fail_close_out);

            // fork
            asm.mov_ri64(Reg::Rax, 57); // SYS_fork
            asm.syscall();
            let child_lbl = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::E, child_lbl);
            asm.jcc(Cond::L, fail_close_all);

            // Parent
            asm.mov_mr64(Reg::Rbp, -48, Reg::Rax); // pid
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -20);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -28);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();

            // Parent poll/read loop
            asm.mov_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rbp, -104, Reg::Rax); // out_open = 1
            asm.mov_mr64(Reg::Rbp, -112, Reg::Rax); // err_open = 1

            let poll_loop = asm.new_label();
            let poll_done = asm.new_label();
            asm.bind_label(poll_loop);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -104);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -112);
            asm.test_rr(Reg::Rax, Reg::Rax);
            let poll_have = asm.new_label();
            asm.jcc(Cond::Ne, poll_have);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, poll_done);
            asm.bind_label(poll_have);

            let out_neg = asm.new_label();
            let out_fd_set = asm.new_label();
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, out_neg);
            asm.movsxd_rm32(Reg::Rdx, Reg::Rbp, -24);
            asm.jmp(out_fd_set);
            asm.bind_label(out_neg);
            asm.mov_ri64(Reg::Rdx, -1);
            asm.bind_label(out_fd_set);
            asm.mov_mr32(Reg::Rbp, -128, Reg::Rdx);
            asm.mov_ri64(Reg::Rdx, 1);
            asm.mov_mr32(Reg::Rbp, -124, Reg::Rdx);

            let err_neg = asm.new_label();
            let err_fd_set = asm.new_label();
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, err_neg);
            asm.movsxd_rm32(Reg::Rdx, Reg::Rbp, -32);
            asm.jmp(err_fd_set);
            asm.bind_label(err_neg);
            asm.mov_ri64(Reg::Rdx, -1);
            asm.bind_label(err_fd_set);
            asm.mov_mr32(Reg::Rbp, -120, Reg::Rdx);
            asm.mov_ri64(Reg::Rdx, 1);
            asm.mov_mr32(Reg::Rbp, -116, Reg::Rdx);

            asm.lea(Reg::Rdi, Reg::Rbp, -128);
            asm.mov_ri64(Reg::Rsi, 2);
            asm.mov_ri64(Reg::Rdx, -1);
            asm.mov_ri64(Reg::Rax, 7); // SYS_poll
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, -4); // -EINTR
            asm.jcc(Cond::E, poll_loop);
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, poll_done);

            emit_drain_stream_linux_x64(
                asm,
                cap_append,
                X64DrainSlots {
                    fd_off: -24,
                    open_off: -104,
                    revents_off: -122,
                    buf_off: -56,
                    len_off: -64,
                    cap_off: -72,
                },
            );
            emit_drain_stream_linux_x64(
                asm,
                cap_append,
                X64DrainSlots {
                    fd_off: -32,
                    open_off: -112,
                    revents_off: -114,
                    buf_off: -80,
                    len_off: -88,
                    cap_off: -96,
                },
            );
            asm.jmp(poll_loop);

            asm.bind_label(poll_done);
            let skip_clo = asm.new_label();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -104);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, skip_clo);
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.bind_label(skip_clo);

            let skip_cle = asm.new_label();
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -112);
            asm.test_rr(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, skip_cle);
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -32);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.bind_label(skip_cle);

            let wait_retry = asm.new_label();
            asm.bind_label(wait_retry);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -48);
            asm.lea(Reg::Rsi, Reg::Rbp, -136);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::R10, 0);
            asm.mov_ri64(Reg::Rax, 61); // SYS_wait4
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, -4);
            asm.jcc(Cond::E, wait_retry);

            // Free parent copies of cmd_c and env_alloc
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -40);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);

            asm.mov_rm64(Reg::Rax, Reg::Rbp, 40);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -56);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -64);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 48);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -80);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -88);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_mr64(Reg::Rax, 8, Reg::Rdx);

            let sig_lbl = asm.new_label();
            asm.movsxd_rm32(Reg::Rax, Reg::Rbp, -136);
            asm.mov_rr(Reg::Rcx, Reg::Rax);
            asm.and_ri32(Reg::Rcx, 0x7F);
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::Ne, sig_lbl);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_ri64(Reg::R8, 256);
            asm.div_r(Reg::R8);
            asm.and_ri32(Reg::Rax, 0xFF);
            asm.jmp(done_lbl);
            asm.bind_label(sig_lbl);
            asm.add_ri32(Reg::Rcx, 128);
            asm.mov_rr(Reg::Rax, Reg::Rcx);
            asm.jmp(done_lbl);

            // Child
            asm.bind_label(child_lbl);
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -32);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -20);
            asm.mov_ri64(Reg::Rsi, 1);
            asm.mov_ri64(Reg::Rax, 33); // SYS_dup2
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -28);
            asm.mov_ri64(Reg::Rsi, 2);
            asm.mov_ri64(Reg::Rax, 33);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -20);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -28);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();

            // Select envp in Rdx: env_alloc if non-zero, else *envp_off
            let child_saved_env = asm.new_label();
            let child_env_ok = asm.new_label();
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -40);
            asm.test_rr(Reg::Rdx, Reg::Rdx);
            asm.jcc(Cond::E, child_saved_env);
            asm.jmp(child_env_ok);
            asm.bind_label(child_saved_env);
            asm.mov_r_rip_data(Reg::Rdx, envp_off);
            asm.bind_label(child_env_ok);

            let ch_sh = asm.new_label();
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16); // has_space
            asm.test_rr(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::Ne, ch_sh);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rbp, -160, Reg::Rdi);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -152, Reg::Rax);
            asm.lea(Reg::Rsi, Reg::Rbp, -160);
            asm.mov_ri64(Reg::Rax, 59); // SYS_execve
            asm.syscall();
            asm.mov_ri64(Reg::Rdi, 127);
            asm.mov_ri64(Reg::Rax, 60);
            asm.syscall();

            asm.bind_label(ch_sh);
            asm.lea_rip_reloc(Reg::Rdi, RelocTarget::Rodata(sh_off));
            asm.mov_mr64(Reg::Rbp, -160, Reg::Rdi);
            asm.lea_rip_reloc(Reg::Rax, RelocTarget::Rodata(dashc_off));
            asm.mov_mr64(Reg::Rbp, -152, Reg::Rax);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rbp, -144, Reg::Rax);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_mr64(Reg::Rbp, -136, Reg::Rax);
            asm.lea(Reg::Rsi, Reg::Rbp, -160);
            asm.mov_ri64(Reg::Rax, 59);
            asm.syscall();
            asm.mov_ri64(Reg::Rdi, 127);
            asm.mov_ri64(Reg::Rax, 60);
            asm.syscall();

            asm.bind_label(fail_close_all);
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -32);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -28);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.bind_label(fail_close_out);
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -24);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.movsxd_rm32(Reg::Rdi, Reg::Rbp, -20);
            asm.mov_ri64(Reg::Rax, 3);
            asm.syscall();
            asm.bind_label(fail_early);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -40);
            asm.mov_mr64(Reg::Rsp, 0, Reg::Rcx);
            asm.call_label(rt.free);
            asm.mov_ri64(Reg::Rax, -1);
            asm.bind_label(done_lbl);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // clock_monotonic_ns() => int
    // -----------------------------------------------------------------------
    asm.bind_label(rt.clock_monotonic_ns);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    match target {
        NativeTarget::WindowsX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 64);
            asm.lea(Reg::Rcx, Reg::Rbp, -8);
            asm.call_iat(IMP_QUERY_PERFORMANCE_COUNTER);
            asm.lea(Reg::Rcx, Reg::Rbp, -16);
            asm.call_iat(IMP_QUERY_PERFORMANCE_FREQUENCY);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -16);
            let clk_zero = asm.new_label();
            let clk_done = asm.new_label();
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::Le, clk_zero);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.div_r(Reg::Rcx); // rax = secs, rdx = rem
            asm.imul_ri32(Reg::Rax, Reg::Rax, 1_000_000_000);
            asm.mov_rr(Reg::R8, Reg::Rax);
            asm.imul_ri32(Reg::Rax, Reg::Rdx, 1_000_000_000);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.div_r(Reg::Rcx);
            asm.add_rr(Reg::Rax, Reg::R8);
            asm.jmp(clk_done);
            asm.bind_label(clk_zero);
            asm.mov_ri64(Reg::Rax, 0);
            asm.bind_label(clk_done);
        }
        NativeTarget::LinuxX64 => {
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.mov_ri64(Reg::Rdi, 1); // CLOCK_MONOTONIC
            asm.lea(Reg::Rsi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rax, 228); // SYS_clock_gettime
            asm.syscall();
            let clk_zero = asm.new_label();
            let clk_done = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::L, clk_zero);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -16);
            asm.imul_ri32(Reg::Rax, Reg::Rax, 1_000_000_000);
            asm.mov_rm64(Reg::Rdx, Reg::Rbp, -8);
            asm.add_rr(Reg::Rax, Reg::Rdx);
            asm.jmp(clk_done);
            asm.bind_label(clk_zero);
            asm.mov_ri64(Reg::Rax, 0);
            asm.bind_label(clk_done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // sleep_ms(int ms) => void
    // -----------------------------------------------------------------------
    asm.bind_label(rt.sleep_ms);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    match target {
        NativeTarget::WindowsX64 => {
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
            let slp_done = asm.new_label();
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::Le, slp_done);
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.call_iat(IMP_SLEEP);
            asm.bind_label(slp_done);
        }
        NativeTarget::LinuxX64 => {
            asm.mov_rm64(Reg::Rax, Reg::Rbp, 16);
            let slp_done = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Le, slp_done);
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.mov_ri64(Reg::Rcx, 1000);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.div_r(Reg::Rcx); // rax = sec, rdx = rem_ms
            asm.mov_mr64(Reg::Rbp, -16, Reg::Rax);
            asm.imul_ri32(Reg::Rdx, Reg::Rdx, 1_000_000);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rdx);
            asm.lea(Reg::Rdi, Reg::Rbp, -16);
            asm.mov_ri64(Reg::Rsi, 0);
            asm.mov_ri64(Reg::Rax, 35); // SYS_nanosleep
            asm.syscall();
            asm.bind_label(slp_done);
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // atomic_add(*int ptr, int delta) => int
    // -----------------------------------------------------------------------
    asm.bind_label(rt.atomic_add);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
    asm.emit_raw_bytes(&[0xF0, 0x48, 0x0F, 0xC1, 0x01]); // lock xadd [rcx], rax
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // atomic_cas(*int ptr, int expected, int desired) => bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.atomic_cas);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 24);
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32);
    asm.emit_raw_bytes(&[0xF0, 0x48, 0x0F, 0xB1, 0x11]); // lock cmpxchg [rcx], rdx
    asm.setcc_rax(Cond::E);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // -----------------------------------------------------------------------
    // thread_spawn(fn(*u8)=>void entry, *u8 arg) => int  &  thread_join(int) => bool
    // -----------------------------------------------------------------------
    match target {
        NativeTarget::WindowsX64 => {
            let win_tramp = asm.new_label();
            asm.bind_label(win_tramp);
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.mov_rm64(Reg::R10, Reg::Rcx, 0);
            asm.mov_rm64(Reg::R11, Reg::Rcx, 8);
            asm.mov_mr64(Reg::Rbp, -8, Reg::R10);
            asm.mov_mr64(Reg::Rbp, -16, Reg::R11);
            asm.push(Reg::Rcx);
            asm.call_label(rt.free);
            asm.add_ri32(Reg::Rsp, 8);
            asm.mov_rm64(Reg::R11, Reg::Rbp, -16);
            asm.push(Reg::R11);
            asm.mov_rm64(Reg::R10, Reg::Rbp, -8);
            asm.call_reg(Reg::R10);
            asm.add_ri32(Reg::Rsp, 8);
            asm.mov_ri64(Reg::Rax, 0);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();

            asm.bind_label(rt.thread_spawn);
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.sub_ri32_patchable(Reg::Rsp, 64);
            asm.mov_ri64(Reg::Rax, 16);
            asm.push(Reg::Rax);
            asm.call_label(rt.alloc);
            asm.add_ri32(Reg::Rsp, 8);
            let ts_fail = asm.new_label();
            let ts_done = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::E, ts_fail);
            asm.mov_rm64(Reg::R10, Reg::Rbp, 16);
            asm.mov_rm64(Reg::R11, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rax, 0, Reg::R10);
            asm.mov_mr64(Reg::Rax, 8, Reg::R11);
            asm.mov_ri64(Reg::Rcx, 0);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.lea_rip_label(Reg::R8, win_tramp);
            asm.mov_rr(Reg::R9, Reg::Rax);
            asm.mov_ri64(Reg::R10, 0);
            asm.mov_mr64(Reg::Rsp, 32, Reg::R10);
            asm.mov_mr64(Reg::Rsp, 40, Reg::R10);
            asm.call_iat(IMP_CREATE_THREAD);
            asm.jmp(ts_done);
            asm.bind_label(ts_fail);
            asm.mov_ri64(Reg::Rax, 0);
            asm.bind_label(ts_done);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();

            asm.bind_label(rt.thread_join);
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.sub_ri32_patchable(Reg::Rsp, 48);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
            let tj_fail = asm.new_label();
            let tj_done = asm.new_label();
            asm.cmp_ri32(Reg::Rcx, 0);
            asm.jcc(Cond::E, tj_fail);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rcx);
            asm.mov_ri64(Reg::Rdx, -1);
            asm.call_iat(IMP_WAIT_FOR_SINGLE_OBJECT);
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, -8);
            asm.call_iat(IMP_CLOSE_HANDLE);
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(tj_done);
            asm.bind_label(tj_fail);
            asm.mov_ri64(Reg::Rax, 0);
            asm.bind_label(tj_done);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::LinuxX64 => {
            asm.bind_label(rt.thread_spawn);
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.sub_ri32_patchable(Reg::Rsp, 32);
            asm.mov_ri64(Reg::Rdi, 0);
            asm.mov_ri64(Reg::Rsi, 1_048_576);
            asm.mov_ri64(Reg::Rdx, 3);
            asm.mov_ri64(Reg::R10, 0x22);
            asm.mov_ri64(Reg::R8, -1);
            asm.mov_ri64(Reg::R9, 0);
            asm.mov_ri64(Reg::Rax, 9); // SYS_mmap
            asm.syscall();
            let ts_fail = asm.new_label();
            let ts_done = asm.new_label();
            let ts_child = asm.new_label();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::Le, ts_fail);
            asm.mov_ri64(Reg::Rcx, 1);
            asm.mov_mr64(Reg::Rax, 0, Reg::Rcx);
            asm.mov_rm64(Reg::R10, Reg::Rbp, 16);
            asm.mov_rm64(Reg::R11, Reg::Rbp, 24);
            asm.mov_mr64(Reg::Rax, 8, Reg::R10);
            asm.mov_mr64(Reg::Rax, 16, Reg::R11);
            asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
            asm.mov_rr(Reg::Rsi, Reg::Rax);
            asm.add_ri32(Reg::Rsi, 1_048_560);
            asm.mov_mr64(Reg::Rsi, 0, Reg::Rax);
            asm.mov_ri64(Reg::Rdi, 0x0021_0F00);
            asm.mov_ri64(Reg::Rdx, 0);
            asm.mov_rr(Reg::R10, Reg::Rax);
            asm.mov_ri64(Reg::R8, 0);
            asm.mov_ri64(Reg::Rax, 56); // SYS_clone
            asm.syscall();
            asm.cmp_ri32(Reg::Rax, 0);
            asm.jcc(Cond::E, ts_child);
            asm.jcc(Cond::L, ts_fail);
            asm.mov_rm64(Reg::Rax, Reg::Rbp, -8);
            asm.jmp(ts_done);
            asm.bind_label(ts_child);
            asm.pop(Reg::Rbx);
            asm.mov_rm64(Reg::R11, Reg::Rbx, 16);
            asm.push(Reg::R11);
            asm.mov_rm64(Reg::R10, Reg::Rbx, 8);
            asm.call_reg(Reg::R10);
            asm.mov_ri64(Reg::Rdi, 0);
            asm.mov_ri64(Reg::Rax, 60); // SYS_exit
            asm.syscall();
            asm.bind_label(ts_fail);
            asm.mov_ri64(Reg::Rax, 0);
            asm.bind_label(ts_done);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();

            asm.bind_label(rt.thread_join);
            asm.push(Reg::Rbp);
            asm.mov_rr(Reg::Rbp, Reg::Rsp);
            asm.mov_rm64(Reg::Rdi, Reg::Rbp, 16);
            let tj_fail = asm.new_label();
            let tj_wait = asm.new_label();
            let tj_done = asm.new_label();
            asm.cmp_ri32(Reg::Rdi, 0);
            asm.jcc(Cond::E, tj_fail);
            asm.bind_label(tj_wait);
            asm.mov_rm64(Reg::Rdx, Reg::Rdi, 0);
            asm.mov_ri64(Reg::R8, 0xFFFF_FFFF);
            asm.and_rr(Reg::Rdx, Reg::R8);
            asm.cmp_ri32(Reg::Rdx, 0);
            let tj_free = asm.new_label();
            asm.jcc(Cond::E, tj_free);
            asm.mov_ri64(Reg::Rsi, 0);
            asm.mov_ri64(Reg::R10, 0);
            asm.mov_ri64(Reg::Rax, 202); // SYS_futex
            asm.syscall();
            asm.jmp(tj_wait);
            asm.bind_label(tj_free);
            asm.mov_ri64(Reg::Rsi, 1_048_576);
            asm.mov_ri64(Reg::Rax, 11); // SYS_munmap
            asm.syscall();
            asm.mov_ri64(Reg::Rax, 1);
            asm.jmp(tj_done);
            asm.bind_label(tj_fail);
            asm.mov_ri64(Reg::Rax, 0);
            asm.bind_label(tj_done);
            asm.mov_rr(Reg::Rsp, Reg::Rbp);
            asm.pop(Reg::Rbp);
            asm.ret();
        }
        NativeTarget::MacosArm64 => unreachable!(),
    }

    // Internal helper: str_concat_rt([rbp+16]=dst, [rbp+24]=a_ptr, [rbp+32]=a_len, [rbp+40]=b_ptr, [rbp+48]=b_len)
    asm.bind_label(rt.str_concat_rt);
    asm.push(Reg::Rbp);
    asm.mov_rr(Reg::Rbp, Reg::Rsp);
    asm.sub_ri32_patchable(Reg::Rsp, 32);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, 32); // a_len
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 48); // b_len
    asm.add_rr(Reg::Rax, Reg::Rdx); // total
    asm.mov_mr64(Reg::Rbp, -8, Reg::Rax);
    let sc_nonempty = asm.new_label();
    let sc_done = asm.new_label();
    asm.cmp_ri32(Reg::Rax, 0);
    asm.jcc(Cond::Ne, sc_nonempty);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16);
    asm.mov_ri64(Reg::Rdx, 0);
    asm.mov_mr64(Reg::Rcx, 0, Reg::Rdx);
    asm.mov_mr64(Reg::Rcx, 8, Reg::Rdx);
    asm.jmp(sc_done);
    asm.bind_label(sc_nonempty);
    asm.push(Reg::Rax);
    asm.call_label(rt.alloc);
    asm.add_ri32(Reg::Rsp, 8);
    asm.mov_mr64(Reg::Rbp, -16, Reg::Rax); // buf
    let sc_skip_a = asm.new_label();
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 32); // a_len
    asm.cmp_ri32(Reg::Rcx, 0);
    asm.jcc(Cond::E, sc_skip_a);
    asm.push(Reg::Rcx);
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 24); // a_ptr
    asm.push(Reg::Rdx);
    asm.push(Reg::Rax);
    asm.call_label(rt.copy_bytes);
    asm.add_ri32(Reg::Rsp, 24);
    asm.bind_label(sc_skip_a);
    let sc_skip_b = asm.new_label();
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 48); // b_len
    asm.cmp_ri32(Reg::Rcx, 0);
    asm.jcc(Cond::E, sc_skip_b);
    asm.push(Reg::Rcx);
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 40); // b_ptr
    asm.push(Reg::Rdx);
    asm.mov_rm64(Reg::Rax, Reg::Rbp, -16); // buf
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, 32); // a_len
    asm.add_rr(Reg::Rax, Reg::Rdx);
    asm.push(Reg::Rax);
    asm.call_label(rt.copy_bytes);
    asm.add_ri32(Reg::Rsp, 24);
    asm.bind_label(sc_skip_b);
    asm.mov_rm64(Reg::Rcx, Reg::Rbp, 16); // dst
    asm.mov_rm64(Reg::Rax, Reg::Rbp, -16); // buf
    asm.mov_rm64(Reg::Rdx, Reg::Rbp, -8); // total
    asm.mov_mr64(Reg::Rcx, 0, Reg::Rax);
    asm.mov_mr64(Reg::Rcx, 8, Reg::Rdx);
    asm.bind_label(sc_done);
    asm.mov_rr(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();
}
