//! Pure hand-encoded AArch64 (ARM64) native runtime stubs for macOS Mach-O.
//!
//! Dynamically binds 16 standard symbols from `/usr/lib/libSystem.B.dylib` via
//! Mach-O `LC_DYLD_CHAINED_FIXUPS` GOT slots and provides the 21 Zynx native
//! runtime primitives (`os_id() == 3` for macOS).

use crate::native::arm64_asm::{AReg, Arm64Emitter, ArmCond, ArmLabel, ArmRelocTarget};

/// Ordered `/usr/lib/libSystem.B.dylib` imports (leading `_` per Mach-O ABI).
pub const MACOS_IMPORTS: &[&str] = &[
    "_exit",                              // 0
    "_read",                              // 1
    "_write",                             // 2
    "_open",                              // 3
    "_close",                             // 4
    "_lseek",                             // 5
    "_unlink",                            // 6
    "_rename",                            // 7
    "_malloc",                            // 8
    "_realloc",                           // 9
    "_free",                              // 10
    "_getenv",                            // 11
    "_posix_spawn",                       // 12
    "_waitpid",                           // 13
    "_fchmod",                            // 14
    "_access",                            // 15
    "_lstat",                             // 16
    "_mkdir",                             // 17
    "_rmdir",                             // 18
    "_opendir",                           // 19
    "_readdir",                           // 20
    "_closedir",                          // 21
    "_getcwd",                            // 22
    "_chdir",                             // 23
    "___error",                           // 24
    "_pipe",                              // 25
    "_poll",                              // 26
    "_posix_spawn_file_actions_init",     // 27
    "_posix_spawn_file_actions_adddup2",  // 28
    "_posix_spawn_file_actions_addclose", // 29
    "_posix_spawn_file_actions_destroy",  // 30
    "_clock_gettime_nsec_np",             // 31
    "_usleep",                            // 32
    "_pthread_create",                    // 33
    "_pthread_join",                      // 34
];

const IMP_EXIT: usize = 0;
const IMP_READ: usize = 1;
const IMP_WRITE: usize = 2;
const IMP_OPEN: usize = 3;
const IMP_CLOSE: usize = 4;
const IMP_LSEEK: usize = 5;
const IMP_UNLINK: usize = 6;
const IMP_RENAME: usize = 7;
const IMP_MALLOC: usize = 8;
const IMP_REALLOC: usize = 9;
const IMP_FREE: usize = 10;
const IMP_GETENV: usize = 11;
const IMP_POSIX_SPAWN: usize = 12;
const IMP_WAITPID: usize = 13;
const IMP_FCHMOD: usize = 14;
const IMP_ACCESS: usize = 15;
const IMP_LSTAT: usize = 16;
const IMP_MKDIR: usize = 17;
const IMP_RMDIR: usize = 18;
const IMP_OPENDIR: usize = 19;
const IMP_READDIR: usize = 20;
const IMP_CLOSEDIR: usize = 21;
const IMP_GETCWD: usize = 22;
const IMP_CHDIR: usize = 23;
const IMP_ERROR: usize = 24;
const IMP_PIPE: usize = 25;
const IMP_POLL: usize = 26;
const IMP_POSIX_SPAWN_FA_INIT: usize = 27;
const IMP_POSIX_SPAWN_FA_ADDDUP2: usize = 28;
const IMP_POSIX_SPAWN_FA_ADDCLOSE: usize = 29;
const IMP_POSIX_SPAWN_FA_DESTROY: usize = 30;
const IMP_CLOCK_GETTIME_NSEC_NP: usize = 31;
const IMP_USLEEP: usize = 32;
const IMP_PTHREAD_CREATE: usize = 33;
const IMP_PTHREAD_JOIN: usize = 34;

// macOS <fcntl.h> & <unistd.h> flags on arm64
const O_WRONLY_CREAT_TRUNC: i64 = 0x0601; // O_WRONLY(1) | O_CREAT(0x200) | O_TRUNC(0x400)
const O_WRONLY_CREAT_APPEND: i64 = 0x0209; // O_WRONLY(1) | O_CREAT(0x200) | O_APPEND(0x8)

/// Labels of the built-in runtime primitives emitted into `__text`.
#[derive(Clone, Copy, Debug)]
pub struct ArmRuntimeLabels {
    pub entry_start: ArmLabel,
    pub print: ArmLabel,
    pub eprint: ArmLabel,
    pub read_byte: ArmLabel,
    pub str_eq: ArmLabel,
    pub alloc: ArmLabel,
    pub free: ArmLabel,
    /// Frees the heap buffer behind a `str` (alias of [`Self::free`]).
    pub str_free: ArmLabel,
    pub slice_dup: ArmLabel,
    pub copy_bytes: ArmLabel,
    pub exit_proc: ArmLabel,
    pub os_id: ArmLabel,
    /// CPU architecture: x86-64 = 1, AArch64 = 2.
    pub arch_id: ArmLabel,
    pub realloc_bytes: ArmLabel,
    pub str_from_parts: ArmLabel,
    pub arg_count: ArmLabel,
    pub arg_get: ArmLabel,
    pub env_get: ArmLabel,
    pub read_file: ArmLabel,
    pub write_file: ArmLabel,
    pub append_file: ArmLabel,
    pub file_exists: ArmLabel,
    pub file_size: ArmLabel,
    pub remove_file: ArmLabel,
    pub rename_file: ArmLabel,
    pub is_dir: ArmLabel,
    pub is_file: ArmLabel,
    pub is_symlink: ArmLabel,
    pub mkdir: ArmLabel,
    pub rmdir: ArmLabel,
    pub dir_open: ArmLabel,
    pub dir_next_raw: ArmLabel,
    pub dir_close: ArmLabel,
    pub getcwd_raw: ArmLabel,
    pub chdir: ArmLabel,
    pub run_cmd: ArmLabel,
    pub run_cmd_capture_raw: ArmLabel,
    pub clock_monotonic_ns: ArmLabel,
    pub sleep_ms: ArmLabel,
    pub atomic_add: ArmLabel,
    pub atomic_cas: ArmLabel,
    pub thread_spawn: ArmLabel,
    pub thread_join: ArmLabel,
    pub str_concat_rt: ArmLabel,
    pub cstr_copy: ArmLabel,
    pub str_len: ArmLabel,
}

impl ArmRuntimeLabels {
    pub fn alloc(asm: &mut Arm64Emitter) -> Self {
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
        }
    }
}

/// Emit `_main` entry point and all runtime primitives into `__text`.
pub fn emit_runtime_arm64(
    asm: &mut Arm64Emitter,
    rt: &ArmRuntimeLabels,
    init_globals_label: ArmLabel,
    user_main_label: ArmLabel,
    main_returns_int: bool,
) {
    asm.set_imports(MACOS_IMPORTS);

    let argc_off = asm.alloc_data(8, 8);
    let argv_off = asm.alloc_data(8, 8);
    let envp_off = asm.alloc_data(8, 8);

    // -----------------------------------------------------------------------
    // Process entry point (`LC_MAIN`): dyld calls _main(argc, argv, envp)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.entry_start);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);

    // Save argc (w0 -> sxtw x0), argv (x1), envp (x2) into __data.
    asm.sxtw(AReg::X0, AReg::X0);
    asm.load_addr(AReg::X9, ArmRelocTarget::Data(argc_off));
    asm.str_64(AReg::X9, 0, AReg::X0);
    asm.load_addr(AReg::X9, ArmRelocTarget::Data(argv_off));
    asm.str_64(AReg::X9, 0, AReg::X1);
    asm.load_addr(AReg::X9, ArmRelocTarget::Data(envp_off));
    asm.str_64(AReg::X9, 0, AReg::X2);

    asm.bl(init_globals_label);
    asm.bl(user_main_label);
    if !main_returns_int {
        asm.mov_ri64(AReg::X0, 0);
    }
    asm.call_got(IMP_EXIT);

    // -----------------------------------------------------------------------
    // Core I/O & Memory Primitives
    // -----------------------------------------------------------------------
    emit_write_fd(asm, rt.print, 1);
    emit_write_fd(asm, rt.eprint, 2);

    // read_byte() -> u8
    asm.bind_label(rt.read_byte);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_rb = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_rb, 16);
    asm.mov_ri64(AReg::X0, 0); // stdin
    asm.mov_rr(AReg::X1, AReg::Sp);
    asm.mov_ri64(AReg::X2, 1);
    asm.call_got(IMP_READ);
    let rb_ok = asm.new_label();
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Gt, rb_ok);
    asm.mov_ri64(AReg::X0, -1);
    let rb_done = asm.new_label();
    asm.b(rb_done);
    asm.bind_label(rb_ok);
    asm.ldrb(AReg::X0, AReg::Sp, 0);
    asm.bind_label(rb_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // alloc(n: int) -> *u8
    asm.bind_label(rt.alloc);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    let alloc_ok = asm.new_label();
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Gt, alloc_ok);
    asm.mov_ri64(AReg::X0, 1);
    asm.bind_label(alloc_ok);
    asm.call_got(IMP_MALLOC);
    asm.ldp_fp_lr_post();
    asm.ret();

    // free(ptr: *u8)
    asm.bind_label(rt.free);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    let free_done = asm.new_label();
    asm.cbz(AReg::X0, free_done);
    asm.call_got(IMP_FREE);
    asm.bind_label(free_done);
    asm.ldp_fp_lr_post();
    asm.ret();

    // str_free(str s): the pointer is the first argument slot, so tail-call free.
    asm.bind_label(rt.str_free);
    asm.b(rt.free);

    // realloc_bytes(ptr: *u8, new_size: int) -> *u8
    asm.bind_label(rt.realloc_bytes);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    asm.ldr_64(AReg::X1, AReg::X29, 24);
    let ra_ok = asm.new_label();
    asm.cmp_ri(AReg::X1, 0);
    asm.b_cond(ArmCond::Gt, ra_ok);
    asm.mov_ri64(AReg::X1, 1);
    asm.bind_label(ra_ok);
    asm.call_got(IMP_REALLOC);
    asm.ldp_fp_lr_post();
    asm.ret();

    // exit_proc(code: int)
    asm.bind_label(rt.exit_proc);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    asm.call_got(IMP_EXIT);

    // os_id() -> int (macOS = 3)
    asm.bind_label(rt.os_id);
    asm.mov_ri64(AReg::X0, 3);
    asm.ret();

    // arch_id() -> int (AArch64 = 2)
    asm.bind_label(rt.arch_id);
    asm.mov_ri64(AReg::X0, 2);
    asm.ret();

    // copy_bytes(dst: *u8, src: *u8, n: int)
    asm.bind_label(rt.copy_bytes);
    asm.ldr_64(AReg::X9, AReg::Sp, 0); // dst
    asm.ldr_64(AReg::X10, AReg::Sp, 8); // src
    asm.ldr_64(AReg::X11, AReg::Sp, 16); // n
    let cb_loop = asm.new_label();
    let cb_done = asm.new_label();
    asm.bind_label(cb_loop);
    asm.cmp_ri(AReg::X11, 0);
    asm.b_cond(ArmCond::Le, cb_done);
    asm.ldrb(AReg::X12, AReg::X10, 0);
    asm.strb(AReg::X9, 0, AReg::X12);
    asm.add_ri64(AReg::X9, AReg::X9, 1);
    asm.add_ri64(AReg::X10, AReg::X10, 1);
    asm.add_ri64(AReg::X11, AReg::X11, -1);
    asm.b(cb_loop);
    asm.bind_label(cb_done);
    asm.ret();

    // slice_dup(src: *u8, elem_size: int, len: int) -> *u8
    // [x29+16]=src, [x29+24]=elem_size, [x29+32]=len
    asm.bind_label(rt.slice_dup);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_sd = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_sd, 64);
    let sd_null = asm.new_label();
    asm.ldr_64(AReg::X9, AReg::X29, 24); // elem_size
    asm.ldr_64(AReg::X10, AReg::X29, 32); // len
    asm.mul_rr(AReg::X0, AReg::X9, AReg::X10);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Le, sd_null);
    asm.str_64(AReg::X29, -8, AReg::X0); // total_bytes
    asm.call_got(IMP_MALLOC);
    asm.str_64(AReg::X29, -16, AReg::X0); // dst
    asm.ldr_64(AReg::X9, AReg::X29, 16); // src
    asm.ldr_64(AReg::X11, AReg::X29, -8); // total_bytes
    asm.str_64(AReg::Sp, 0, AReg::X0);
    asm.str_64(AReg::Sp, 8, AReg::X9);
    asm.str_64(AReg::Sp, 16, AReg::X11);
    asm.bl(rt.copy_bytes);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
    asm.bind_label(sd_null);
    asm.mov_ri64(AReg::X0, 0);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // str_eq(a: str, b: str) -> bool
    asm.bind_label(rt.str_eq);
    asm.ldr_64(AReg::X9, AReg::Sp, 8); // a.len
    asm.ldr_64(AReg::X10, AReg::Sp, 24); // b.len
    let seq_false = asm.new_label();
    let seq_true = asm.new_label();
    asm.cmp_rr(AReg::X9, AReg::X10);
    asm.b_cond(ArmCond::Ne, seq_false);
    asm.ldr_64(AReg::X11, AReg::Sp, 0); // a.ptr
    asm.ldr_64(AReg::X12, AReg::Sp, 16); // b.ptr
    let seq_loop = asm.new_label();
    asm.bind_label(seq_loop);
    asm.cmp_ri(AReg::X9, 0);
    asm.b_cond(ArmCond::Le, seq_true);
    asm.ldrb(AReg::X13, AReg::X11, 0);
    asm.ldrb(AReg::X14, AReg::X12, 0);
    asm.cmp_rr(AReg::X13, AReg::X14);
    asm.b_cond(ArmCond::Ne, seq_false);
    asm.add_ri64(AReg::X11, AReg::X11, 1);
    asm.add_ri64(AReg::X12, AReg::X12, 1);
    asm.add_ri64(AReg::X9, AReg::X9, -1);
    asm.b(seq_loop);
    asm.bind_label(seq_true);
    asm.mov_ri64(AReg::X0, 1);
    asm.ret();
    asm.bind_label(seq_false);
    asm.mov_ri64(AReg::X0, 0);
    asm.ret();

    // str_len(cstr: *u8) -> int
    asm.bind_label(rt.str_len);
    asm.ldr_64(AReg::X9, AReg::Sp, 0);
    asm.mov_ri64(AReg::X0, 0);
    let sl_done = asm.new_label();
    let sl_loop = asm.new_label();
    asm.cbz(AReg::X9, sl_done);
    asm.bind_label(sl_loop);
    asm.ldrb(AReg::X10, AReg::X9, 0);
    asm.cbz(AReg::X10, sl_done);
    asm.add_ri64(AReg::X9, AReg::X9, 1);
    asm.add_ri64(AReg::X0, AReg::X0, 1);
    asm.b(sl_loop);
    asm.bind_label(sl_done);
    asm.ret();

    // cstr_copy(ptr: *u8, len: int) -> *u8
    asm.bind_label(rt.cstr_copy);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_cc = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_cc, 64);
    asm.ldr_64(AReg::X9, AReg::X29, 24); // len
    let cc_nonneg = asm.new_label();
    asm.cmp_ri(AReg::X9, 0);
    asm.b_cond(ArmCond::Ge, cc_nonneg);
    asm.mov_ri64(AReg::X9, 0);
    asm.bind_label(cc_nonneg);
    asm.str_64(AReg::X29, -8, AReg::X9); // save clamped len
    asm.add_ri64(AReg::X0, AReg::X9, 1);
    asm.call_got(IMP_MALLOC);
    asm.str_64(AReg::X29, -16, AReg::X0); // buf
    asm.ldr_64(AReg::X10, AReg::X29, 16); // src
    asm.ldr_64(AReg::X11, AReg::X29, -8); // len
    asm.str_64(AReg::Sp, 0, AReg::X0);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.str_64(AReg::Sp, 16, AReg::X11);
    asm.bl(rt.copy_bytes);
    asm.ldr_64(AReg::X0, AReg::X29, -16); // buf
    asm.ldr_64(AReg::X11, AReg::X29, -8); // len
    asm.add_rr(AReg::X9, AReg::X0, AReg::X11);
    asm.mov_ri64(AReg::X12, 0);
    asm.strb(AReg::X9, 0, AReg::X12);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // str_from_parts(ptr: *u8, len: int) -> str  ([x29+16]=sret, +24=ptr, +32=len)
    asm.bind_label(rt.str_from_parts);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X9, AReg::X29, 16); // sret
    asm.ldr_64(AReg::X10, AReg::X29, 24); // ptr
    asm.ldr_64(AReg::X11, AReg::X29, 32); // len
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X11);
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // CLI args & env
    // -----------------------------------------------------------------------
    // arg_count() -> int
    asm.bind_label(rt.arg_count);
    asm.load_addr(AReg::X9, ArmRelocTarget::Data(argc_off));
    asm.ldr_64(AReg::X0, AReg::X9, 0);
    asm.ret();

    // arg_get(idx: int) -> str  ([x29+16]=sret, +24=idx)
    asm.bind_label(rt.arg_get);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_ag = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_ag, 48);
    asm.ldr_64(AReg::X9, AReg::X29, 24); // idx
    let ag_bad = asm.new_label();
    let ag_done = asm.new_label();
    asm.cmp_ri(AReg::X9, 0);
    asm.b_cond(ArmCond::Lt, ag_bad);
    asm.load_addr(AReg::X10, ArmRelocTarget::Data(argc_off));
    asm.ldr_64(AReg::X10, AReg::X10, 0);
    asm.cmp_rr(AReg::X9, AReg::X10);
    asm.b_cond(ArmCond::Ge, ag_bad);
    asm.load_addr(AReg::X11, ArmRelocTarget::Data(argv_off));
    asm.ldr_64(AReg::X11, AReg::X11, 0); // argv
    asm.mov_ri64(AReg::X12, 8);
    asm.mul_rr(AReg::X12, AReg::X9, AReg::X12);
    asm.add_rr(AReg::X11, AReg::X11, AReg::X12);
    asm.ldr_64(AReg::X13, AReg::X11, 0); // cstr = argv[idx]
    asm.cbz(AReg::X13, ag_bad);
    asm.str_64(AReg::X29, -8, AReg::X13);
    asm.str_64(AReg::Sp, 0, AReg::X13);
    asm.bl(rt.str_len);
    asm.ldr_64(AReg::X9, AReg::X29, 16); // sret
    asm.ldr_64(AReg::X13, AReg::X29, -8); // cstr
    asm.str_64(AReg::X9, 0, AReg::X13);
    asm.str_64(AReg::X9, 8, AReg::X0);
    asm.b(ag_done);
    asm.bind_label(ag_bad);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.mov_ri64(AReg::X10, 0);
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X10);
    asm.bind_label(ag_done);
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // env_get(name: str) -> str  ([x29+16]=sret, +24=name.ptr, +32=name.len)
    asm.bind_label(rt.env_get);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_eg = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_eg, 48);
    asm.ldr_64(AReg::X9, AReg::X29, 24);
    asm.ldr_64(AReg::X10, AReg::X29, 32);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0); // name_c
    asm.call_got(IMP_GETENV);
    asm.str_64(AReg::X29, -16, AReg::X0); // val_c
    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X13, AReg::X29, -16);
    let eg_missing = asm.new_label();
    let eg_done = asm.new_label();
    asm.cbz(AReg::X13, eg_missing);
    asm.str_64(AReg::Sp, 0, AReg::X13);
    asm.bl(rt.str_len);
    asm.ldr_64(AReg::X9, AReg::X29, 16); // sret
    asm.ldr_64(AReg::X13, AReg::X29, -16);
    asm.str_64(AReg::X9, 0, AReg::X13);
    asm.str_64(AReg::X9, 8, AReg::X0);
    asm.b(eg_done);
    asm.bind_label(eg_missing);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.mov_ri64(AReg::X10, 0);
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X10);
    asm.bind_label(eg_done);
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // File & Process Runtime
    // -----------------------------------------------------------------------
    emit_file_runtime_arm64(asm, rt, envp_off);
}

fn emit_write_fd(asm: &mut Arm64Emitter, label: ArmLabel, fd: i64) {
    // [x29+16] = ptr, [x29+24] = len
    asm.bind_label(label);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub, 32);
    asm.ldr_64(AReg::X9, AReg::X29, 16); // ptr
    asm.ldr_64(AReg::X10, AReg::X29, 24); // remaining
    asm.str_64(AReg::X29, -8, AReg::X9);
    asm.str_64(AReg::X29, -16, AReg::X10);

    let w_loop = asm.new_label();
    let w_done = asm.new_label();
    asm.bind_label(w_loop);
    asm.ldr_64(AReg::X2, AReg::X29, -16);
    asm.cmp_ri(AReg::X2, 0);
    asm.b_cond(ArmCond::Le, w_done);
    asm.mov_ri64(AReg::X0, fd);
    asm.ldr_64(AReg::X1, AReg::X29, -8);
    asm.call_got(IMP_WRITE);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Le, w_done);
    asm.ldr_64(AReg::X9, AReg::X29, -8);
    asm.add_rr(AReg::X9, AReg::X9, AReg::X0);
    asm.str_64(AReg::X29, -8, AReg::X9);
    asm.ldr_64(AReg::X10, AReg::X29, -16);
    asm.sub_rr(AReg::X10, AReg::X10, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X10);
    asm.b(w_loop);

    asm.bind_label(w_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
}

fn emit_file_runtime_arm64(asm: &mut Arm64Emitter, rt: &ArmRuntimeLabels, envp_off: usize) {
    // -----------------------------------------------------------------------
    // read_file(path: str) -> str  ([x29+16]=sret, +24=path.ptr, +32=path.len)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.read_file);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_rf = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_rf, 80);

    let rf_fail = asm.new_label();
    let rf_close_fail = asm.new_label();
    let rf_done = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, 24);
    asm.ldr_64(AReg::X10, AReg::X29, 32);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0); // cpath

    // open(cpath, O_RDONLY=0, 0)
    asm.mov_ri64(AReg::X1, 0);
    asm.mov_ri64(AReg::X9, 0);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.call_got(IMP_OPEN);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0); // fd

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);

    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Lt, rf_fail);

    // size = lseek(fd, 0, SEEK_END=2); lseek(fd, 0, SEEK_SET=0)
    asm.mov_ri64(AReg::X1, 0);
    asm.mov_ri64(AReg::X2, 2);
    asm.call_got(IMP_LSEEK);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Lt, rf_close_fail);
    asm.str_64(AReg::X29, -24, AReg::X0); // size

    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.mov_ri64(AReg::X1, 0);
    asm.mov_ri64(AReg::X2, 0);
    asm.call_got(IMP_LSEEK);

    // buf = malloc(max(size, 1))
    asm.ldr_64(AReg::X0, AReg::X29, -24);
    let rf_nz = asm.new_label();
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Gt, rf_nz);
    asm.mov_ri64(AReg::X0, 1);
    asm.bind_label(rf_nz);
    asm.call_got(IMP_MALLOC);
    asm.str_64(AReg::X29, -32, AReg::X0); // buf
    asm.cbz(AReg::X0, rf_close_fail);

    // Read loop in case POSIX read returns fewer bytes than file size.
    asm.mov_ri64(AReg::X9, 0);
    asm.str_64(AReg::X29, -40, AReg::X9); // total_read
    let rf_loop = asm.new_label();
    let rf_read_done = asm.new_label();
    asm.bind_label(rf_loop);
    asm.ldr_64(AReg::X9, AReg::X29, -40);
    asm.ldr_64(AReg::X10, AReg::X29, -24);
    asm.sub_rr(AReg::X2, AReg::X10, AReg::X9);
    asm.cmp_ri(AReg::X2, 0);
    asm.b_cond(ArmCond::Le, rf_read_done);
    asm.ldr_64(AReg::X0, AReg::X29, -16); // fd
    asm.ldr_64(AReg::X1, AReg::X29, -32);
    asm.add_rr(AReg::X1, AReg::X1, AReg::X9);
    asm.call_got(IMP_READ);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Le, rf_read_done);
    asm.ldr_64(AReg::X9, AReg::X29, -40);
    asm.add_rr(AReg::X9, AReg::X9, AReg::X0);
    asm.str_64(AReg::X29, -40, AReg::X9);
    asm.b(rf_loop);

    asm.bind_label(rf_read_done);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.call_got(IMP_CLOSE);
    asm.ldr_64(AReg::X9, AReg::X29, 16); // sret
    asm.ldr_64(AReg::X10, AReg::X29, -32); // buf
    asm.ldr_64(AReg::X11, AReg::X29, -40); // total_read
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X11);
    asm.b(rf_done);

    asm.bind_label(rf_close_fail);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.call_got(IMP_CLOSE);
    asm.bind_label(rf_fail);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.mov_ri64(AReg::X10, 0);
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X10);
    asm.bind_label(rf_done);
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // write_file & append_file
    // -----------------------------------------------------------------------
    emit_write_or_append_arm64(asm, rt, rt.write_file, O_WRONLY_CREAT_TRUNC, true);
    emit_write_or_append_arm64(asm, rt, rt.append_file, O_WRONLY_CREAT_APPEND, false);

    // -----------------------------------------------------------------------
    // file_exists(path: str) -> bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.file_exists);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_fe = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_fe, 48);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);
    asm.mov_ri64(AReg::X1, 0); // F_OK
    asm.call_got(IMP_ACCESS);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0);
    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X9, AReg::X29, -16);
    asm.cmp_ri(AReg::X9, 0);
    asm.cset(AReg::X0, ArmCond::Eq);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // file_size(path: str) -> int (-1 on error)
    // -----------------------------------------------------------------------
    asm.bind_label(rt.file_size);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_fs = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_fs, 64);
    let fs_bad = asm.new_label();
    let fs_done = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);
    asm.mov_ri64(AReg::X1, 0);
    asm.mov_ri64(AReg::X9, 0);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.call_got(IMP_OPEN);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0);
    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Lt, fs_bad);
    asm.mov_ri64(AReg::X1, 0);
    asm.mov_ri64(AReg::X2, 2); // SEEK_END
    asm.call_got(IMP_LSEEK);
    asm.str_64(AReg::X29, -24, AReg::X0);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.call_got(IMP_CLOSE);
    asm.ldr_64(AReg::X0, AReg::X29, -24);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Lt, fs_bad);
    asm.b(fs_done);
    asm.bind_label(fs_bad);
    asm.mov_ri64(AReg::X0, -1);
    asm.bind_label(fs_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // remove_file(path: str) -> bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.remove_file);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_rm = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_rm, 48);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);
    asm.call_got(IMP_UNLINK);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0);
    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X9, AReg::X29, -16);
    asm.cmp_ri(AReg::X9, 0);
    asm.cset(AReg::X0, ArmCond::Eq);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // rename_file(old: str, new: str) -> bool
    // -----------------------------------------------------------------------
    asm.bind_label(rt.rename_file);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_rn = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_rn, 64);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0); // old_c

    asm.ldr_64(AReg::X9, AReg::X29, 32);
    asm.ldr_64(AReg::X10, AReg::X29, 40);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -16, AReg::X0); // new_c

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.ldr_64(AReg::X1, AReg::X29, -16);
    asm.call_got(IMP_RENAME);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -24, AReg::X0);

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.call_got(IMP_FREE);

    asm.ldr_64(AReg::X9, AReg::X29, -24);
    asm.cmp_ri(AReg::X9, 0);
    asm.cset(AReg::X0, ArmCond::Eq);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // run_cmd(cmd: str) -> int  (spawns /bin/sh -c <cmd> via _posix_spawn)
    // -----------------------------------------------------------------------
    let sh_off = asm.add_rodata_cstr(b"/bin/sh");
    let dashc_off = asm.add_rodata_cstr(b"-c");
    asm.bind_label(rt.run_cmd);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_rc = asm.emit_sub_sp_patchable();
    // [x29-8]=cmd_c, [x29-16]=pid(i32)|status(i32), [x29-64..-32]=argv[4]
    asm.patch_sub_sp(sub_rc, 96);

    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0); // cmd_c

    asm.load_addr(AReg::X9, ArmRelocTarget::Rodata(sh_off));
    asm.load_addr(AReg::X10, ArmRelocTarget::Rodata(dashc_off));
    asm.str_64(AReg::X29, -64, AReg::X9); // argv[0] = "/bin/sh"
    asm.str_64(AReg::X29, -56, AReg::X10); // argv[1] = "-c"
    asm.str_64(AReg::X29, -48, AReg::X0); // argv[2] = cmd_c
    asm.mov_ri64(AReg::X11, 0);
    asm.str_64(AReg::X29, -40, AReg::X11); // argv[3] = NULL

    // posix_spawn(&pid, "/bin/sh", NULL, NULL, argv, saved_envp)
    asm.add_ri64(AReg::X0, AReg::X29, -16); // &pid (at -16, 4 bytes)
    asm.mov_rr(AReg::X1, AReg::X9); // "/bin/sh"
    asm.mov_ri64(AReg::X2, 0);
    asm.mov_ri64(AReg::X3, 0);
    asm.add_ri64(AReg::X4, AReg::X29, -64); // argv
    asm.load_addr(AReg::X5, ArmRelocTarget::Data(envp_off));
    asm.ldr_64(AReg::X5, AReg::X5, 0);
    asm.call_got(IMP_POSIX_SPAWN);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -24, AReg::X0); // spawn_rc

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);

    let rc_fail = asm.new_label();
    let rc_done = asm.new_label();
    asm.ldr_64(AReg::X9, AReg::X29, -24);
    asm.cmp_ri(AReg::X9, 0);
    asm.b_cond(ArmCond::Ne, rc_fail);

    // waitpid(pid, &status, 0)
    asm.ldrs_32(AReg::X0, AReg::X29, -16);
    asm.add_ri64(AReg::X1, AReg::X29, -12);
    asm.mov_ri64(AReg::X2, 0);
    asm.call_got(IMP_WAITPID);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Lt, rc_fail);

    // WIFEXITED(st) => (st & 0x7f) == 0 -> (st >> 8) & 0xff, else 128 + (st & 0x7f)
    asm.ldrs_32(AReg::X9, AReg::X29, -12);
    asm.mov_ri64(AReg::X10, 0x7F);
    asm.and_rr(AReg::X11, AReg::X9, AReg::X10);
    let rc_signaled = asm.new_label();
    asm.cbnz(AReg::X11, rc_signaled);
    asm.mov_ri64(AReg::X12, 8);
    asm.asrv_rr(AReg::X0, AReg::X9, AReg::X12);
    asm.uxtb(AReg::X0, AReg::X0);
    asm.b(rc_done);
    asm.bind_label(rc_signaled);
    asm.add_ri64(AReg::X0, AReg::X11, 128);
    asm.b(rc_done);

    asm.bind_label(rc_fail);
    asm.mov_ri64(AReg::X0, -1);
    asm.bind_label(rc_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    emit_dir_runtime_arm64(asm, rt);
    emit_process_runtime_arm64(asm, rt, envp_off);
}

fn emit_lstat_kind_arm64(
    asm: &mut Arm64Emitter,
    rt: &ArmRuntimeLabels,
    label: ArmLabel,
    want_ifmt: i64,
) {
    asm.bind_label(label);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub = asm.emit_sub_sp_patchable();
    // [x29-8]=cpath, [x29-16]=lstat_rc, [x29-176..-32]=struct stat (144 bytes)
    asm.patch_sub_sp(sub, 192);
    let false_lbl = asm.new_label();
    let done_lbl = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);

    asm.add_ri64(AReg::X1, AReg::X29, -176); // &st
    asm.call_got(IMP_LSTAT);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0);

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);

    asm.ldr_64(AReg::X9, AReg::X29, -16);
    asm.cbnz(AReg::X9, false_lbl);

    // st_mode is u16 at struct stat + 4 -> [x29 - 172]
    asm.ldrb(AReg::X9, AReg::X29, -172);
    asm.ldrb(AReg::X10, AReg::X29, -171);
    asm.mov_ri64(AReg::X11, 8);
    asm.lslv_rr(AReg::X10, AReg::X10, AReg::X11);
    asm.add_rr(AReg::X9, AReg::X9, AReg::X10);
    asm.mov_ri64(AReg::X10, 0xF000);
    asm.and_rr(AReg::X9, AReg::X9, AReg::X10);
    asm.mov_ri64(AReg::X10, want_ifmt);
    asm.cmp_rr(AReg::X9, AReg::X10);
    asm.cset(AReg::X0, ArmCond::Eq);
    asm.b(done_lbl);

    asm.bind_label(false_lbl);
    asm.mov_ri64(AReg::X0, 0);
    asm.bind_label(done_lbl);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
}

fn emit_path_bool_arm64(
    asm: &mut Arm64Emitter,
    rt: &ArmRuntimeLabels,
    label: ArmLabel,
    imp_idx: usize,
    mode_arg: Option<i64>,
) {
    asm.bind_label(label);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub, 48);

    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);
    if let Some(mode) = mode_arg {
        asm.mov_ri64(AReg::X1, mode);
    }
    asm.call_got(imp_idx);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0);

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);

    asm.ldr_64(AReg::X9, AReg::X29, -16);
    asm.cmp_ri(AReg::X9, 0);
    asm.cset(AReg::X0, ArmCond::Eq);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
}

fn emit_dir_runtime_arm64(asm: &mut Arm64Emitter, rt: &ArmRuntimeLabels) {
    emit_lstat_kind_arm64(asm, rt, rt.is_dir, 0x4000);
    emit_lstat_kind_arm64(asm, rt, rt.is_file, 0x8000);
    emit_lstat_kind_arm64(asm, rt, rt.is_symlink, 0xA000);

    emit_path_bool_arm64(asm, rt, rt.mkdir, IMP_MKDIR, Some(0o755));
    emit_path_bool_arm64(asm, rt, rt.rmdir, IMP_RMDIR, None);
    emit_path_bool_arm64(asm, rt, rt.chdir, IMP_CHDIR, None);

    // dir_open(path: str) -> int (-1 on failure, DIR* on success)
    asm.bind_label(rt.dir_open);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_do = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_do, 48);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);
    asm.call_got(IMP_OPENDIR);
    asm.str_64(AReg::X29, -16, AReg::X0);
    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    let do_ok = asm.new_label();
    asm.cbnz(AReg::X0, do_ok);
    asm.mov_ri64(AReg::X0, -1);
    asm.bind_label(do_ok);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // dir_next_raw(handle: int, status_out: *int) -> str
    // ([x29+16]=sret, +24=handle, +32=status_out)
    asm.bind_label(rt.dir_next_raw);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_dn = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_dn, 80);
    let dn_loop = asm.new_label();
    let dn_have = asm.new_label();
    let dn_emit = asm.new_label();
    let dn_eof = asm.new_label();
    let dn_err = asm.new_label();
    let dn_done = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, 24);
    asm.cmp_ri(AReg::X9, 0);
    asm.b_cond(ArmCond::Le, dn_err);

    asm.bind_label(dn_loop);
    asm.call_got(IMP_ERROR);
    asm.str_32(AReg::X0, 0, AReg::Xzr);
    asm.ldr_64(AReg::X0, AReg::X29, 24);
    asm.call_got(IMP_READDIR);
    asm.cbnz(AReg::X0, dn_have);
    asm.call_got(IMP_ERROR);
    asm.ldrs_32(AReg::X9, AReg::X0, 0);
    asm.cbnz(AReg::X9, dn_err);
    asm.b(dn_eof);

    asm.bind_label(dn_have);
    asm.str_64(AReg::X29, -8, AReg::X0); // dirent*
    asm.ldrb(AReg::X9, AReg::X0, 18);
    asm.ldrb(AReg::X10, AReg::X0, 19);
    asm.mov_ri64(AReg::X11, 8);
    asm.lslv_rr(AReg::X10, AReg::X10, AReg::X11);
    asm.add_rr(AReg::X9, AReg::X9, AReg::X10); // namlen
    asm.str_64(AReg::X29, -16, AReg::X9);
    asm.add_ri64(AReg::X10, AReg::X0, 21); // d_name
    asm.str_64(AReg::X29, -24, AReg::X10);

    // Skip "." and ".."
    asm.cmp_ri(AReg::X9, 1);
    let dn_chk2 = asm.new_label();
    asm.b_cond(ArmCond::Ne, dn_chk2);
    asm.ldrb(AReg::X11, AReg::X10, 0);
    asm.cmp_ri(AReg::X11, 46);
    asm.b_cond(ArmCond::Eq, dn_loop);
    asm.b(dn_emit);

    asm.bind_label(dn_chk2);
    asm.cmp_ri(AReg::X9, 2);
    asm.b_cond(ArmCond::Ne, dn_emit);
    asm.ldrb(AReg::X11, AReg::X10, 0);
    asm.cmp_ri(AReg::X11, 46);
    asm.b_cond(ArmCond::Ne, dn_emit);
    asm.ldrb(AReg::X11, AReg::X10, 1);
    asm.cmp_ri(AReg::X11, 46);
    asm.b_cond(ArmCond::Eq, dn_loop);

    asm.bind_label(dn_emit);
    asm.ldr_64(AReg::X9, AReg::X29, -16);
    asm.add_ri64(AReg::X0, AReg::X9, 1);
    asm.call_got(IMP_MALLOC);
    asm.cbz(AReg::X0, dn_err);
    asm.str_64(AReg::X29, -32, AReg::X0);
    asm.ldr_64(AReg::X10, AReg::X29, -24);
    asm.ldr_64(AReg::X11, AReg::X29, -16);
    asm.str_64(AReg::Sp, 0, AReg::X0);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.str_64(AReg::Sp, 16, AReg::X11);
    asm.bl(rt.copy_bytes);

    asm.ldr_64(AReg::X0, AReg::X29, -32);
    asm.ldr_64(AReg::X1, AReg::X29, -16);
    asm.add_rr(AReg::X9, AReg::X0, AReg::X1);
    asm.strb(AReg::X9, 0, AReg::Xzr);

    asm.ldr_64(AReg::X10, AReg::X29, 32); // status_out
    let dn_skip_st1 = asm.new_label();
    asm.cbz(AReg::X10, dn_skip_st1);
    asm.mov_ri64(AReg::X11, 1);
    asm.str_64(AReg::X10, 0, AReg::X11);
    asm.bind_label(dn_skip_st1);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.str_64(AReg::X9, 0, AReg::X0);
    asm.str_64(AReg::X9, 8, AReg::X1);
    asm.b(dn_done);

    asm.bind_label(dn_eof);
    asm.ldr_64(AReg::X10, AReg::X29, 32);
    let dn_skip_st2 = asm.new_label();
    asm.cbz(AReg::X10, dn_skip_st2);
    asm.str_64(AReg::X10, 0, AReg::Xzr);
    asm.bind_label(dn_skip_st2);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.str_64(AReg::X9, 0, AReg::Xzr);
    asm.str_64(AReg::X9, 8, AReg::Xzr);
    asm.b(dn_done);

    asm.bind_label(dn_err);
    asm.ldr_64(AReg::X10, AReg::X29, 32);
    let dn_skip_st3 = asm.new_label();
    asm.cbz(AReg::X10, dn_skip_st3);
    asm.mov_ri64(AReg::X11, -1);
    asm.str_64(AReg::X10, 0, AReg::X11);
    asm.bind_label(dn_skip_st3);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.str_64(AReg::X9, 0, AReg::Xzr);
    asm.str_64(AReg::X9, 8, AReg::Xzr);

    asm.bind_label(dn_done);
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // dir_close(handle: int) -> void
    asm.bind_label(rt.dir_close);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let dc_done = asm.new_label();
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Le, dc_done);
    asm.call_got(IMP_CLOSEDIR);
    asm.bind_label(dc_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // getcwd_raw(ok_out: *bool) -> str  ([x29+16]=sret, +24=ok_out)
    asm.bind_label(rt.getcwd_raw);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_gw = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_gw, 32);
    let gw_bad = asm.new_label();
    let gw_done = asm.new_label();
    asm.mov_ri64(AReg::X0, 0);
    asm.mov_ri64(AReg::X1, 0);
    asm.call_got(IMP_GETCWD);
    asm.cbz(AReg::X0, gw_bad);
    asm.str_64(AReg::X29, -8, AReg::X0);
    asm.str_64(AReg::Sp, 0, AReg::X0);
    asm.bl(rt.str_len);
    asm.ldr_64(AReg::X10, AReg::X29, 24); // ok_out
    let gw_skip_ok1 = asm.new_label();
    asm.cbz(AReg::X10, gw_skip_ok1);
    asm.mov_ri64(AReg::X11, 1);
    asm.strb(AReg::X10, 0, AReg::X11);
    asm.bind_label(gw_skip_ok1);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, -8);
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X0);
    asm.b(gw_done);

    asm.bind_label(gw_bad);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    let gw_skip_ok2 = asm.new_label();
    asm.cbz(AReg::X10, gw_skip_ok2);
    asm.strb(AReg::X10, 0, AReg::Xzr);
    asm.bind_label(gw_skip_ok2);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.str_64(AReg::X9, 0, AReg::Xzr);
    asm.str_64(AReg::X9, 8, AReg::Xzr);
    asm.bind_label(gw_done);
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
}

fn emit_write_or_append_arm64(
    asm: &mut Arm64Emitter,
    rt: &ArmRuntimeLabels,
    label: ArmLabel,
    oflag: i64,
    chmod_exec: bool,
) {
    // [x29+16]=path.ptr, +24=path.len, +32=data.ptr, +40=data.len
    asm.bind_label(label);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub, 80);

    let wf_bad = asm.new_label();
    let wf_good = asm.new_label();
    let wf_done = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0); // cpath

    // open(cpath, oflag, 0o644) -> vararg mode on [sp, #0] on Darwin ARM64
    asm.mov_ri64(AReg::X1, oflag);
    asm.mov_ri64(AReg::X9, 0o644);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.call_got(IMP_OPEN);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -16, AReg::X0); // fd

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);

    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Lt, wf_bad);

    // Loop until all bytes written
    asm.ldr_64(AReg::X9, AReg::X29, 32); // cur_ptr
    asm.ldr_64(AReg::X10, AReg::X29, 40); // remaining
    asm.str_64(AReg::X29, -24, AReg::X9);
    asm.str_64(AReg::X29, -32, AReg::X10);

    let w_loop = asm.new_label();
    let w_after = asm.new_label();
    let w_write_err = asm.new_label();
    asm.bind_label(w_loop);
    asm.ldr_64(AReg::X2, AReg::X29, -32);
    asm.cmp_ri(AReg::X2, 0);
    asm.b_cond(ArmCond::Le, w_after);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.ldr_64(AReg::X1, AReg::X29, -24);
    asm.call_got(IMP_WRITE);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Le, w_write_err);
    asm.ldr_64(AReg::X9, AReg::X29, -24);
    asm.add_rr(AReg::X9, AReg::X9, AReg::X0);
    asm.str_64(AReg::X29, -24, AReg::X9);
    asm.ldr_64(AReg::X10, AReg::X29, -32);
    asm.sub_rr(AReg::X10, AReg::X10, AReg::X0);
    asm.str_64(AReg::X29, -32, AReg::X10);
    asm.b(w_loop);

    asm.bind_label(w_write_err);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.call_got(IMP_CLOSE);
    asm.b(wf_bad);

    asm.bind_label(w_after);
    if !chmod_exec {
        asm.ldr_64(AReg::X0, AReg::X29, -16);
        asm.call_got(IMP_CLOSE);
        asm.b(wf_good);
    } else {
        let chk_macho = asm.new_label();
        let do_chmod = asm.new_label();
        let no_chmod = asm.new_label();

        asm.ldr_64(AReg::X9, AReg::X29, 40);
        asm.cmp_ri(AReg::X9, 4);
        asm.b_cond(ArmCond::Lt, no_chmod);
        asm.ldr_64(AReg::X10, AReg::X29, 32);
        asm.ldrb(AReg::X11, AReg::X10, 0);
        asm.cmp_ri(AReg::X11, 0x7F);
        asm.b_cond(ArmCond::Ne, chk_macho);
        asm.ldrb(AReg::X11, AReg::X10, 1);
        asm.cmp_ri(AReg::X11, 0x45); // 'E'
        asm.b_cond(ArmCond::Eq, do_chmod);

        asm.bind_label(chk_macho);
        asm.ldrb(AReg::X11, AReg::X10, 0);
        asm.cmp_ri(AReg::X11, 0xCF);
        asm.b_cond(ArmCond::Ne, no_chmod);
        asm.ldrb(AReg::X11, AReg::X10, 1);
        asm.cmp_ri(AReg::X11, 0xFA);
        asm.b_cond(ArmCond::Eq, do_chmod);
        asm.b(no_chmod);

        asm.bind_label(do_chmod);
        asm.ldr_64(AReg::X0, AReg::X29, -16);
        asm.mov_ri64(AReg::X1, 0o755);
        asm.call_got(IMP_FCHMOD);

        asm.bind_label(no_chmod);
        asm.ldr_64(AReg::X0, AReg::X29, -16);
        asm.call_got(IMP_CLOSE);
        asm.b(wf_good);
    }

    asm.bind_label(wf_bad);
    asm.mov_ri64(AReg::X0, 0);
    asm.b(wf_done);
    asm.bind_label(wf_good);
    asm.mov_ri64(AReg::X0, 1);
    asm.bind_label(wf_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
}

struct ArmDrainSlots {
    fd_off: i32,
    open_off: i32,
    revents_off: i32,
    buf_off: i32,
    len_off: i32,
    cap_off: i32,
}

fn emit_drain_stream_arm64(asm: &mut Arm64Emitter, cap_append: ArmLabel, slots: ArmDrainSlots) {
    let skip_stream = asm.new_label();
    let try_read = asm.new_label();
    let do_close = asm.new_label();
    let after_stream = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, slots.open_off);
    asm.cbz(AReg::X9, skip_stream);
    asm.ldrb(AReg::X9, AReg::X29, slots.revents_off);
    asm.mov_ri64(AReg::X10, 0x11); // POLLIN (0x1) | POLLHUP (0x10)
    asm.and_rr(AReg::X11, AReg::X9, AReg::X10);
    asm.cbnz(AReg::X11, try_read);
    asm.mov_ri64(AReg::X10, 0x28); // POLLERR (0x8) | POLLNVAL (0x20)
    asm.and_rr(AReg::X11, AReg::X9, AReg::X10);
    asm.cbnz(AReg::X11, do_close);
    asm.b(after_stream);

    asm.bind_label(try_read);
    asm.ldrs_32(AReg::X0, AReg::X29, slots.fd_off);
    asm.add_ri64(AReg::X1, AReg::Sp, 64); // chunk[1024]
    asm.mov_ri64(AReg::X2, 1024);
    asm.call_got(IMP_READ);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Eq, do_close);
    let read_ok = asm.new_label();
    asm.b_cond(ArmCond::Gt, read_ok);
    // Negative return: check EINTR (4)
    asm.call_got(IMP_ERROR);
    asm.ldrs_32(AReg::X9, AReg::X0, 0);
    asm.cmp_ri(AReg::X9, 4);
    asm.b_cond(ArmCond::Eq, after_stream);
    asm.b(do_close);

    asm.bind_label(read_ok);
    asm.add_ri64(AReg::X9, AReg::X29, i64::from(slots.buf_off));
    asm.add_ri64(AReg::X10, AReg::X29, i64::from(slots.len_off));
    asm.add_ri64(AReg::X11, AReg::X29, i64::from(slots.cap_off));
    asm.add_ri64(AReg::X12, AReg::Sp, 64);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.str_64(AReg::Sp, 16, AReg::X11);
    asm.str_64(AReg::Sp, 24, AReg::X12);
    asm.str_64(AReg::Sp, 32, AReg::X0);
    asm.bl(cap_append);
    asm.b(after_stream);

    asm.bind_label(do_close);
    asm.ldrs_32(AReg::X0, AReg::X29, slots.fd_off);
    asm.call_got(IMP_CLOSE);
    asm.mov_ri64(AReg::X9, 0);
    asm.str_64(AReg::X29, slots.open_off, AReg::X9);

    asm.bind_label(skip_stream);
    asm.bind_label(after_stream);
}

fn emit_process_runtime_arm64(asm: &mut Arm64Emitter, rt: &ArmRuntimeLabels, envp_off: usize) {
    let sh_off = asm.add_rodata_cstr(b"/bin/sh");
    let dashc_off = asm.add_rodata_cstr(b"-c");
    let empty_path_off = asm.add_rodata_cstr(b"PATH=");

    // Internal helper: cap_append(buf_slot, len_slot, cap_slot, chunk, n)
    let cap_append = asm.new_label();
    asm.bind_label(cap_append);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_ca = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_ca, 48);
    let ca_done = asm.new_label();
    let ca_copy = asm.new_label();
    let ca_grow_loop = asm.new_label();
    let ca_do_realloc = asm.new_label();

    asm.ldr_64(AReg::X9, AReg::X29, 48); // n
    asm.cmp_ri(AReg::X9, 0);
    asm.b_cond(ArmCond::Le, ca_done);
    asm.ldr_64(AReg::X10, AReg::X29, 24); // len_slot
    asm.ldr_64(AReg::X10, AReg::X10, 0); // old_len
    asm.add_rr(AReg::X11, AReg::X10, AReg::X9); // new_len
    asm.add_ri64(AReg::X12, AReg::X11, 1); // need = new_len + 1
    asm.ldr_64(AReg::X13, AReg::X29, 32); // cap_slot
    asm.ldr_64(AReg::X13, AReg::X13, 0); // cur_cap
    asm.cmp_rr(AReg::X12, AReg::X13);
    asm.b_cond(ArmCond::Le, ca_copy);

    let ca_cap_nonzero = asm.new_label();
    asm.cmp_ri(AReg::X13, 0);
    asm.b_cond(ArmCond::Gt, ca_cap_nonzero);
    asm.mov_ri64(AReg::X13, 1024);
    asm.bind_label(ca_cap_nonzero);
    asm.bind_label(ca_grow_loop);
    asm.cmp_rr(AReg::X13, AReg::X12);
    asm.b_cond(ArmCond::Ge, ca_do_realloc);
    asm.add_rr(AReg::X13, AReg::X13, AReg::X13);
    asm.b(ca_grow_loop);

    asm.bind_label(ca_do_realloc);
    asm.str_64(AReg::X29, -8, AReg::X13); // new_cap
    asm.ldr_64(AReg::X9, AReg::X29, 16); // buf_slot
    asm.ldr_64(AReg::X9, AReg::X9, 0); // old_buf
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X13);
    asm.bl(rt.realloc_bytes);
    asm.cbz(AReg::X0, ca_done);
    asm.ldr_64(AReg::X9, AReg::X29, 16); // buf_slot
    asm.str_64(AReg::X9, 0, AReg::X0);
    asm.ldr_64(AReg::X10, AReg::X29, 32); // cap_slot
    asm.ldr_64(AReg::X13, AReg::X29, -8);
    asm.str_64(AReg::X10, 0, AReg::X13);

    asm.bind_label(ca_copy);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X9, AReg::X9, 0); // buf
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.ldr_64(AReg::X10, AReg::X10, 0); // old_len
    asm.add_rr(AReg::X9, AReg::X9, AReg::X10); // dst = buf + old_len
    asm.ldr_64(AReg::X11, AReg::X29, 40); // chunk
    asm.ldr_64(AReg::X12, AReg::X29, 48); // n
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X11);
    asm.str_64(AReg::Sp, 16, AReg::X12);
    asm.bl(rt.copy_bytes);

    asm.ldr_64(AReg::X10, AReg::X29, 24); // len_slot
    asm.ldr_64(AReg::X11, AReg::X10, 0);
    asm.ldr_64(AReg::X12, AReg::X29, 48);
    asm.add_rr(AReg::X11, AReg::X11, AReg::X12); // new_len
    asm.str_64(AReg::X10, 0, AReg::X11);
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X9, AReg::X9, 0); // buf
    asm.add_rr(AReg::X9, AReg::X9, AReg::X11);
    asm.strb(AReg::X9, 0, AReg::Xzr);

    asm.bind_label(ca_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // -----------------------------------------------------------------------
    // run_cmd_capture_raw(cmd: str, clear_path: bool, stdout_out: *str, stderr_out: *str) -> int
    //   [x29+16]=cmd.ptr, +24=cmd.len, +32=clear_path, +40=stdout_out, +48=stderr_out
    // -----------------------------------------------------------------------
    asm.bind_label(rt.run_cmd_capture_raw);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    let sub_cap = asm.emit_sub_sp_patchable();
    asm.patch_sub_sp(sub_cap, 1280);

    let fail_early = asm.new_label();
    let fail_after_spawn = asm.new_label();
    let cap_done = asm.new_label();

    // Initialize outputs and capture accumulators to zero.
    asm.mov_ri64(AReg::X9, 0);
    asm.str_64(AReg::X29, -8, AReg::X9); // cmd_c
    asm.str_64(AReg::X29, -48, AReg::X9); // env_alloc
    asm.str_64(AReg::X29, -56, AReg::X9); // out_buf
    asm.str_64(AReg::X29, -64, AReg::X9); // out_len
    asm.str_64(AReg::X29, -72, AReg::X9); // out_cap
    asm.str_64(AReg::X29, -80, AReg::X9); // err_buf
    asm.str_64(AReg::X29, -88, AReg::X9); // err_len
    asm.str_64(AReg::X29, -96, AReg::X9); // err_cap
    asm.str_64(AReg::X29, -104, AReg::X9); // out_open
    asm.str_64(AReg::X29, -112, AReg::X9); // err_open
    asm.str_64(AReg::X29, -168, AReg::X9); // fa_inited
    asm.ldr_64(AReg::X10, AReg::X29, 40);
    asm.str_64(AReg::X10, 0, AReg::X9);
    asm.str_64(AReg::X10, 8, AReg::X9);
    asm.ldr_64(AReg::X10, AReg::X29, 48);
    asm.str_64(AReg::X10, 0, AReg::X9);
    asm.str_64(AReg::X10, 8, AReg::X9);

    // cstr_copy(cmd)
    asm.ldr_64(AReg::X9, AReg::X29, 16);
    asm.ldr_64(AReg::X10, AReg::X29, 24);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.str_64(AReg::Sp, 8, AReg::X10);
    asm.bl(rt.cstr_copy);
    asm.str_64(AReg::X29, -8, AReg::X0);

    // pipe(out_fds) & pipe(err_fds)
    asm.add_ri64(AReg::X0, AReg::X29, -24);
    asm.call_got(IMP_PIPE);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Ne, fail_early);

    asm.add_ri64(AReg::X0, AReg::X29, -32);
    asm.call_got(IMP_PIPE);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.cmp_ri(AReg::X0, 0);
    let close_out_fail = asm.new_label();
    asm.b_cond(ArmCond::Ne, close_out_fail);

    // posix_spawn_file_actions_init(&fa)
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.call_got(IMP_POSIX_SPAWN_FA_INIT);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Ne, fail_after_spawn);
    asm.mov_ri64(AReg::X9, 1);
    asm.str_64(AReg::X29, -168, AReg::X9);

    // Child closes read ends, dup2 write ends to 1 and 2, closes original write ends.
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.ldrs_32(AReg::X1, AReg::X29, -24);
    asm.call_got(IMP_POSIX_SPAWN_FA_ADDCLOSE);
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.ldrs_32(AReg::X1, AReg::X29, -32);
    asm.call_got(IMP_POSIX_SPAWN_FA_ADDCLOSE);
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.ldrs_32(AReg::X1, AReg::X29, -20);
    asm.mov_ri64(AReg::X2, 1);
    asm.call_got(IMP_POSIX_SPAWN_FA_ADDDUP2);
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.ldrs_32(AReg::X1, AReg::X29, -28);
    asm.mov_ri64(AReg::X2, 2);
    asm.call_got(IMP_POSIX_SPAWN_FA_ADDDUP2);
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.ldrs_32(AReg::X1, AReg::X29, -20);
    asm.call_got(IMP_POSIX_SPAWN_FA_ADDCLOSE);
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.ldrs_32(AReg::X1, AReg::X29, -28);
    asm.call_got(IMP_POSIX_SPAWN_FA_ADDCLOSE);

    // Optional clear_path envp construction.
    let use_saved_env = asm.new_label();
    let do_spawn = asm.new_label();
    asm.ldr_64(AReg::X9, AReg::X29, 32);
    asm.cbz(AReg::X9, use_saved_env);

    asm.load_addr(AReg::X9, ArmRelocTarget::Data(envp_off));
    asm.ldr_64(AReg::X9, AReg::X9, 0); // envp
    asm.mov_ri64(AReg::X10, 0); // count
    let env_cnt_loop = asm.new_label();
    let env_cnt_done = asm.new_label();
    asm.bind_label(env_cnt_loop);
    asm.mov_ri64(AReg::X11, 8);
    asm.mul_rr(AReg::X12, AReg::X10, AReg::X11);
    asm.add_rr(AReg::X12, AReg::X9, AReg::X12);
    asm.ldr_64(AReg::X13, AReg::X12, 0);
    asm.cbz(AReg::X13, env_cnt_done);
    asm.add_ri64(AReg::X10, AReg::X10, 1);
    asm.b(env_cnt_loop);
    asm.bind_label(env_cnt_done);
    asm.add_ri64(AReg::X0, AReg::X10, 2);
    asm.mov_ri64(AReg::X11, 8);
    asm.mul_rr(AReg::X0, AReg::X0, AReg::X11);
    asm.call_got(IMP_MALLOC);
    asm.cbz(AReg::X0, use_saved_env);
    asm.str_64(AReg::X29, -48, AReg::X0); // env_alloc
    asm.load_addr(AReg::X9, ArmRelocTarget::Data(envp_off));
    asm.ldr_64(AReg::X9, AReg::X9, 0);
    asm.mov_ri64(AReg::X10, 0); // src idx
    asm.mov_ri64(AReg::X11, 0); // dst idx
    let env_cp_loop = asm.new_label();
    let env_cp_keep = asm.new_label();
    let env_cp_next = asm.new_label();
    let env_cp_done = asm.new_label();
    asm.bind_label(env_cp_loop);
    asm.mov_ri64(AReg::X12, 8);
    asm.mul_rr(AReg::X13, AReg::X10, AReg::X12);
    asm.add_rr(AReg::X13, AReg::X9, AReg::X13);
    asm.ldr_64(AReg::X14, AReg::X13, 0);
    asm.cbz(AReg::X14, env_cp_done);
    asm.ldrb(AReg::X15, AReg::X14, 0);
    asm.cmp_ri(AReg::X15, 80); // 'P'
    asm.b_cond(ArmCond::Ne, env_cp_keep);
    asm.ldrb(AReg::X15, AReg::X14, 1);
    asm.cmp_ri(AReg::X15, 65); // 'A'
    asm.b_cond(ArmCond::Ne, env_cp_keep);
    asm.ldrb(AReg::X15, AReg::X14, 2);
    asm.cmp_ri(AReg::X15, 84); // 'T'
    asm.b_cond(ArmCond::Ne, env_cp_keep);
    asm.ldrb(AReg::X15, AReg::X14, 3);
    asm.cmp_ri(AReg::X15, 72); // 'H'
    asm.b_cond(ArmCond::Ne, env_cp_keep);
    asm.ldrb(AReg::X15, AReg::X14, 4);
    asm.cmp_ri(AReg::X15, 61); // '='
    asm.b_cond(ArmCond::Eq, env_cp_next);
    asm.bind_label(env_cp_keep);
    asm.mul_rr(AReg::X13, AReg::X11, AReg::X12);
    asm.add_rr(AReg::X13, AReg::X0, AReg::X13);
    asm.str_64(AReg::X13, 0, AReg::X14);
    asm.add_ri64(AReg::X11, AReg::X11, 1);
    asm.bind_label(env_cp_next);
    asm.add_ri64(AReg::X10, AReg::X10, 1);
    asm.b(env_cp_loop);
    asm.bind_label(env_cp_done);
    asm.mul_rr(AReg::X13, AReg::X11, AReg::X12);
    asm.add_rr(AReg::X13, AReg::X0, AReg::X13);
    asm.load_addr(AReg::X14, ArmRelocTarget::Rodata(empty_path_off));
    asm.str_64(AReg::X13, 0, AReg::X14); // "PATH="
    asm.str_64(AReg::X13, 8, AReg::Xzr); // NULL
    asm.mov_rr(AReg::X5, AReg::X0);
    asm.b(do_spawn);

    asm.bind_label(use_saved_env);
    asm.load_addr(AReg::X5, ArmRelocTarget::Data(envp_off));
    asm.ldr_64(AReg::X5, AReg::X5, 0);

    asm.bind_label(do_spawn);
    asm.load_addr(AReg::X9, ArmRelocTarget::Rodata(sh_off));
    asm.load_addr(AReg::X10, ArmRelocTarget::Rodata(dashc_off));
    asm.ldr_64(AReg::X11, AReg::X29, -8); // cmd_c
    asm.str_64(AReg::X29, -160, AReg::X9);
    asm.str_64(AReg::X29, -152, AReg::X10);
    asm.str_64(AReg::X29, -144, AReg::X11);
    asm.str_64(AReg::X29, -136, AReg::Xzr);

    asm.add_ri64(AReg::X0, AReg::X29, -16); // &pid
    asm.mov_rr(AReg::X1, AReg::X9); // "/bin/sh"
    asm.add_ri64(AReg::X2, AReg::X29, -40); // &fa
    asm.mov_ri64(AReg::X3, 0);
    asm.add_ri64(AReg::X4, AReg::X29, -160); // argv
                                             // X5 already holds envp
    asm.call_got(IMP_POSIX_SPAWN);
    asm.sxtw(AReg::X0, AReg::X0);
    asm.str_64(AReg::X29, -176, AReg::X0); // spawn_rc

    // Cleanup temporary allocations, file_actions, and parent write pipe ends.
    asm.add_ri64(AReg::X0, AReg::X29, -40);
    asm.call_got(IMP_POSIX_SPAWN_FA_DESTROY);
    asm.str_64(AReg::X29, -168, AReg::Xzr);

    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.call_got(IMP_FREE);
    asm.str_64(AReg::X29, -8, AReg::Xzr);

    let no_free_env = asm.new_label();
    asm.ldr_64(AReg::X0, AReg::X29, -48);
    asm.cbz(AReg::X0, no_free_env);
    asm.call_got(IMP_FREE);
    asm.str_64(AReg::X29, -48, AReg::Xzr);
    asm.bind_label(no_free_env);

    asm.ldrs_32(AReg::X0, AReg::X29, -20);
    asm.call_got(IMP_CLOSE);
    asm.ldrs_32(AReg::X0, AReg::X29, -28);
    asm.call_got(IMP_CLOSE);

    asm.ldr_64(AReg::X9, AReg::X29, -176);
    let close_reads_fail = asm.new_label();
    asm.cbnz(AReg::X9, close_reads_fail);

    // Both read ends remain open.
    asm.mov_ri64(AReg::X9, 1);
    asm.str_64(AReg::X29, -104, AReg::X9); // out_open = 1
    asm.str_64(AReg::X29, -112, AReg::X9); // err_open = 1

    let poll_loop = asm.new_label();
    let poll_done = asm.new_label();
    asm.bind_label(poll_loop);
    asm.ldr_64(AReg::X9, AReg::X29, -104);
    asm.ldr_64(AReg::X10, AReg::X29, -112);
    asm.orr_rr(AReg::X11, AReg::X9, AReg::X10);
    asm.cbz(AReg::X11, poll_done);

    // Populate pollfd[0] (-128) and pollfd[1] (-120).
    let out_fd_neg = asm.new_label();
    let set_out_fd = asm.new_label();
    asm.cbz(AReg::X9, out_fd_neg);
    asm.ldrs_32(AReg::X12, AReg::X29, -24);
    asm.b(set_out_fd);
    asm.bind_label(out_fd_neg);
    asm.mov_ri64(AReg::X12, -1);
    asm.bind_label(set_out_fd);
    asm.str_32(AReg::X29, -128, AReg::X12);
    asm.mov_ri64(AReg::X13, 1); // events=POLLIN(1), revents=0
    asm.str_32(AReg::X29, -124, AReg::X13);

    let err_fd_neg = asm.new_label();
    let set_err_fd = asm.new_label();
    asm.cbz(AReg::X10, err_fd_neg);
    asm.ldrs_32(AReg::X12, AReg::X29, -32);
    asm.b(set_err_fd);
    asm.bind_label(err_fd_neg);
    asm.mov_ri64(AReg::X12, -1);
    asm.bind_label(set_err_fd);
    asm.str_32(AReg::X29, -120, AReg::X12);
    asm.str_32(AReg::X29, -116, AReg::X13);

    asm.add_ri64(AReg::X0, AReg::X29, -128);
    asm.mov_ri64(AReg::X1, 2);
    asm.mov_ri64(AReg::X2, -1);
    asm.call_got(IMP_POLL);
    asm.sxtw(AReg::X0, AReg::X0);
    let poll_check_fds = asm.new_label();
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Ge, poll_check_fds);
    asm.call_got(IMP_ERROR);
    asm.ldrs_32(AReg::X9, AReg::X0, 0);
    asm.cmp_ri(AReg::X9, 4); // EINTR
    asm.b_cond(ArmCond::Eq, poll_loop);
    asm.b(poll_done);

    asm.bind_label(poll_check_fds);
    emit_drain_stream_arm64(
        asm,
        cap_append,
        ArmDrainSlots {
            fd_off: -24,
            open_off: -104,
            revents_off: -122,
            buf_off: -56,
            len_off: -64,
            cap_off: -72,
        },
    );
    emit_drain_stream_arm64(
        asm,
        cap_append,
        ArmDrainSlots {
            fd_off: -32,
            open_off: -112,
            revents_off: -114,
            buf_off: -80,
            len_off: -88,
            cap_off: -96,
        },
    );
    asm.b(poll_loop);

    asm.bind_label(poll_done);
    // Close any still-open read fds on abnormal poll exit.
    let skip_close_out = asm.new_label();
    asm.ldr_64(AReg::X9, AReg::X29, -104);
    asm.cbz(AReg::X9, skip_close_out);
    asm.ldrs_32(AReg::X0, AReg::X29, -24);
    asm.call_got(IMP_CLOSE);
    asm.bind_label(skip_close_out);

    let skip_close_err = asm.new_label();
    asm.ldr_64(AReg::X9, AReg::X29, -112);
    asm.cbz(AReg::X9, skip_close_err);
    asm.ldrs_32(AReg::X0, AReg::X29, -32);
    asm.call_got(IMP_CLOSE);
    asm.bind_label(skip_close_err);

    // waitpid(pid, &status, 0) retrying on EINTR
    let wait_retry = asm.new_label();
    asm.bind_label(wait_retry);
    asm.ldrs_32(AReg::X0, AReg::X29, -16);
    asm.add_ri64(AReg::X1, AReg::X29, -12);
    asm.mov_ri64(AReg::X2, 0);
    asm.call_got(IMP_WAITPID);
    asm.sxtw(AReg::X0, AReg::X0);
    let wait_ok = asm.new_label();
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Ge, wait_ok);
    asm.call_got(IMP_ERROR);
    asm.ldrs_32(AReg::X9, AReg::X0, 0);
    asm.cmp_ri(AReg::X9, 4);
    asm.b_cond(ArmCond::Eq, wait_retry);
    asm.mov_ri64(AReg::X0, -1);
    asm.b(cap_done);

    asm.bind_label(wait_ok);
    // Store captured strings into *stdout_out and *stderr_out.
    asm.ldr_64(AReg::X9, AReg::X29, 40);
    asm.ldr_64(AReg::X10, AReg::X29, -56);
    asm.ldr_64(AReg::X11, AReg::X29, -64);
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X11);
    asm.ldr_64(AReg::X9, AReg::X29, 48);
    asm.ldr_64(AReg::X10, AReg::X29, -80);
    asm.ldr_64(AReg::X11, AReg::X29, -88);
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X11);

    asm.ldrs_32(AReg::X9, AReg::X29, -12);
    asm.mov_ri64(AReg::X10, 0x7F);
    asm.and_rr(AReg::X11, AReg::X9, AReg::X10);
    let cap_sig = asm.new_label();
    asm.cbnz(AReg::X11, cap_sig);
    asm.mov_ri64(AReg::X12, 8);
    asm.asrv_rr(AReg::X0, AReg::X9, AReg::X12);
    asm.uxtb(AReg::X0, AReg::X0);
    asm.b(cap_done);
    asm.bind_label(cap_sig);
    asm.add_ri64(AReg::X0, AReg::X11, 128);
    asm.b(cap_done);

    asm.bind_label(fail_after_spawn);
    asm.ldrs_32(AReg::X0, AReg::X29, -28);
    asm.call_got(IMP_CLOSE);
    asm.ldrs_32(AReg::X0, AReg::X29, -20);
    asm.call_got(IMP_CLOSE);
    asm.bind_label(close_reads_fail);
    asm.ldrs_32(AReg::X0, AReg::X29, -32);
    asm.call_got(IMP_CLOSE);
    asm.bind_label(close_out_fail);
    asm.ldrs_32(AReg::X0, AReg::X29, -24);
    asm.call_got(IMP_CLOSE);
    asm.bind_label(fail_early);
    let fe_ret = asm.new_label();
    asm.ldr_64(AReg::X0, AReg::X29, -8);
    asm.cbz(AReg::X0, fe_ret);
    asm.call_got(IMP_FREE);
    asm.bind_label(fe_ret);
    asm.mov_ri64(AReg::X0, -1);

    asm.bind_label(cap_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // clock_monotonic_ns() -> int  (CLOCK_MONOTONIC_RAW = 4)
    asm.bind_label(rt.clock_monotonic_ns);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.mov_ri64(AReg::X0, 4);
    asm.call_got(IMP_CLOCK_GETTIME_NSEC_NP);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // sleep_ms(int ms) -> void
    asm.bind_label(rt.sleep_ms);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    let slp_done = asm.new_label();
    asm.cmp_ri(AReg::X0, 0);
    asm.b_cond(ArmCond::Le, slp_done);
    asm.mov_ri64(AReg::X9, 1000);
    asm.mul_rr(AReg::X0, AReg::X0, AReg::X9);
    asm.call_got(IMP_USLEEP);
    asm.bind_label(slp_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // atomic_add(*int ptr, int delta) -> int (returns previous value)
    asm.bind_label(rt.atomic_add);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    asm.ldr_64(AReg::X1, AReg::X29, 24);
    let aa_loop = asm.new_label();
    asm.bind_label(aa_loop);
    asm.emit_raw_u32(0xC85F_FC09); // ldaxr x9, [x0]
    asm.add_rr(AReg::X10, AReg::X9, AReg::X1);
    asm.emit_raw_u32(0xC80B_FC0A); // stlxr w11, x10, [x0]
    asm.cbnz(AReg::X11, aa_loop);
    asm.emit_raw_u32(0xD503_3BBF); // dmb ish
    asm.mov_rr(AReg::X0, AReg::X9);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // atomic_cas(*int ptr, int expected, int desired) -> bool
    asm.bind_label(rt.atomic_cas);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    asm.ldr_64(AReg::X1, AReg::X29, 24);
    asm.ldr_64(AReg::X2, AReg::X29, 32);
    let cas_loop = asm.new_label();
    let cas_fail = asm.new_label();
    let cas_done = asm.new_label();
    asm.bind_label(cas_loop);
    asm.emit_raw_u32(0xC85F_FC09); // ldaxr x9, [x0]
    asm.cmp_rr(AReg::X9, AReg::X1);
    asm.b_cond(ArmCond::Ne, cas_fail);
    asm.emit_raw_u32(0xC80B_FC02); // stlxr w11, x2, [x0]
    asm.cbnz(AReg::X11, cas_loop);
    asm.emit_raw_u32(0xD503_3BBF); // dmb ish
    asm.mov_ri64(AReg::X0, 1);
    asm.b(cas_done);
    asm.bind_label(cas_fail);
    asm.emit_raw_u32(0xD503_3F5F); // clrex
    asm.mov_ri64(AReg::X0, 0);
    asm.bind_label(cas_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // Internal C-ABI trampoline for pthread_create: void* tramp(void* pair)
    let thread_tramp = asm.new_label();
    asm.bind_label(thread_tramp);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.add_ri64(AReg::Sp, AReg::Sp, -32);
    asm.ldr_64(AReg::X9, AReg::X0, 0); // entry fn ptr
    asm.ldr_64(AReg::X10, AReg::X0, 8); // arg ptr
    asm.str_64(AReg::X29, -8, AReg::X9);
    asm.str_64(AReg::X29, -16, AReg::X10);
    asm.call_got(IMP_FREE);
    asm.ldr_64(AReg::X10, AReg::X29, -16);
    asm.str_64(AReg::Sp, 0, AReg::X10); // arg0 for Zynx stack ABI
    asm.ldr_64(AReg::X9, AReg::X29, -8);
    asm.blr(AReg::X9);
    asm.mov_ri64(AReg::X0, 0);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // thread_spawn(fn(*u8) => void entry, *u8 arg) -> int (pthread_t handle, 0 on fail)
    asm.bind_label(rt.thread_spawn);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.add_ri64(AReg::Sp, AReg::Sp, -32);
    asm.mov_ri64(AReg::X0, 16);
    asm.call_got(IMP_MALLOC);
    let ts_fail = asm.new_label();
    let ts_done = asm.new_label();
    asm.cbz(AReg::X0, ts_fail);
    asm.str_64(AReg::X29, -8, AReg::X0); // pair
    asm.ldr_64(AReg::X9, AReg::X29, 16); // entry
    asm.ldr_64(AReg::X10, AReg::X29, 24); // arg
    asm.str_64(AReg::X0, 0, AReg::X9);
    asm.str_64(AReg::X0, 8, AReg::X10);
    asm.mov_ri64(AReg::X9, 0);
    asm.str_64(AReg::X29, -16, AReg::X9); // tid_slot
    asm.add_ri64(AReg::X0, AReg::X29, -16);
    asm.mov_ri64(AReg::X1, 0);
    asm.adr_label(AReg::X2, thread_tramp);
    asm.ldr_64(AReg::X3, AReg::X29, -8);
    asm.call_got(IMP_PTHREAD_CREATE);
    asm.cbnz(AReg::X0, ts_fail);
    asm.ldr_64(AReg::X0, AReg::X29, -16);
    asm.b(ts_done);
    asm.bind_label(ts_fail);
    asm.mov_ri64(AReg::X0, 0);
    asm.bind_label(ts_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // thread_join(int handle) -> bool
    asm.bind_label(rt.thread_join);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.ldr_64(AReg::X0, AReg::X29, 16);
    let tj_fail = asm.new_label();
    let tj_done = asm.new_label();
    asm.cbz(AReg::X0, tj_fail);
    asm.mov_ri64(AReg::X1, 0);
    asm.call_got(IMP_PTHREAD_JOIN);
    asm.cbnz(AReg::X0, tj_fail);
    asm.mov_ri64(AReg::X0, 1);
    asm.b(tj_done);
    asm.bind_label(tj_fail);
    asm.mov_ri64(AReg::X0, 0);
    asm.bind_label(tj_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();

    // Internal helper: str_concat_rt(X0=dst_str_ptr, X1=a_ptr, X2=a_len, X3=b_ptr, X4=b_len)
    asm.bind_label(rt.str_concat_rt);
    asm.stp_fp_lr_pre();
    asm.mov_rr(AReg::X29, AReg::Sp);
    asm.add_ri64(AReg::Sp, AReg::Sp, -96);
    asm.str_64(AReg::X29, -8, AReg::X0); // dst
    asm.str_64(AReg::X29, -16, AReg::X1); // a_ptr
    asm.str_64(AReg::X29, -24, AReg::X2); // a_len
    asm.str_64(AReg::X29, -32, AReg::X3); // b_ptr
    asm.str_64(AReg::X29, -40, AReg::X4); // b_len
    asm.add_rr(AReg::X9, AReg::X2, AReg::X4); // total
    asm.str_64(AReg::X29, -48, AReg::X9);
    let sc_nonempty = asm.new_label();
    let sc_done = asm.new_label();
    asm.cbnz(AReg::X9, sc_nonempty);
    asm.mov_ri64(AReg::X10, 0);
    asm.str_64(AReg::X0, 0, AReg::X10);
    asm.str_64(AReg::X0, 8, AReg::X10);
    asm.b(sc_done);
    asm.bind_label(sc_nonempty);
    asm.str_64(AReg::Sp, 0, AReg::X9);
    asm.bl(rt.alloc);
    asm.str_64(AReg::X29, -56, AReg::X0); // buf
    let sc_skip_a = asm.new_label();
    asm.ldr_64(AReg::X11, AReg::X29, -24); // a_len
    asm.cbz(AReg::X11, sc_skip_a);
    asm.str_64(AReg::Sp, 0, AReg::X0);
    asm.ldr_64(AReg::X12, AReg::X29, -16); // a_ptr
    asm.str_64(AReg::Sp, 8, AReg::X12);
    asm.str_64(AReg::Sp, 16, AReg::X11);
    asm.bl(rt.copy_bytes);
    asm.bind_label(sc_skip_a);
    let sc_skip_b = asm.new_label();
    asm.ldr_64(AReg::X11, AReg::X29, -40); // b_len
    asm.cbz(AReg::X11, sc_skip_b);
    asm.ldr_64(AReg::X10, AReg::X29, -56); // buf
    asm.ldr_64(AReg::X12, AReg::X29, -24); // a_len
    asm.add_rr(AReg::X10, AReg::X10, AReg::X12);
    asm.str_64(AReg::Sp, 0, AReg::X10);
    asm.ldr_64(AReg::X13, AReg::X29, -32); // b_ptr
    asm.str_64(AReg::Sp, 8, AReg::X13);
    asm.str_64(AReg::Sp, 16, AReg::X11);
    asm.bl(rt.copy_bytes);
    asm.bind_label(sc_skip_b);
    asm.ldr_64(AReg::X9, AReg::X29, -8); // dst
    asm.ldr_64(AReg::X10, AReg::X29, -56); // buf
    asm.ldr_64(AReg::X11, AReg::X29, -48); // total
    asm.str_64(AReg::X9, 0, AReg::X10);
    asm.str_64(AReg::X9, 8, AReg::X11);
    asm.bind_label(sc_done);
    asm.mov_rr(AReg::Sp, AReg::X29);
    asm.ldp_fp_lr_post();
    asm.ret();
}
