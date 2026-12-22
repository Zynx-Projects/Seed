#ifndef ZYNX_RT_H
#define ZYNX_RT_H

/*
 * Zynx v0.1 core C99 runtime header (header-only, static inline).
 *
 * Intentionally avoids platform headers such as <windows.h> or <winsock2.h>
 * so generated C99 code compiles cleanly across Windows (MinGW/MSVC/Clang)
 * and POSIX toolchains without macro pollution.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct znx_str {
    const char* ptr;
    int64_t len;
} znx_str;

static int znx_saved_argc = 0;
static char** znx_saved_argv = NULL;

static inline void znx_set_args(int argc, char** argv) {
    znx_saved_argc = argc;
    znx_saved_argv = argv;
}

static inline znx_str znx_str_make(const char* ptr, int64_t len) {
    znx_str s;
    s.ptr = ptr;
    s.len = len;
    return s;
}

static inline int64_t znx_arg_count(void) {
    return (int64_t)znx_saved_argc;
}

static inline znx_str znx_arg_get(int64_t index) {
    if (index < 0 || index >= (int64_t)znx_saved_argc || znx_saved_argv == NULL) {
        return znx_str_make("", 0);
    }
    const char* arg = znx_saved_argv[index];
    if (arg == NULL) {
        return znx_str_make("", 0);
    }
    return znx_str_make(arg, (int64_t)strlen(arg));
}

static inline uint8_t* znx_alloc(int64_t bytes) {
    size_t size = bytes > 0 ? (size_t)bytes : 1u;
    return (uint8_t*)calloc(1u, size);
}

static inline uint8_t* znx_realloc_bytes(uint8_t* ptr, int64_t bytes) {
    size_t size = bytes > 0 ? (size_t)bytes : 1u;
    return (uint8_t*)realloc(ptr, size);
}

static inline void znx_copy_bytes(uint8_t* dst, const uint8_t* src, int64_t len) {
    if (dst != NULL && src != NULL && len > 0) {
        memcpy(dst, src, (size_t)len);
    }
}

static inline znx_str znx_str_from_parts(const uint8_t* ptr, int64_t len) {
    if (ptr == NULL || len <= 0) {
        return znx_str_make("", 0);
    }
    return znx_str_make((const char*)ptr, len);
}

static inline void znx_free(void* ptr) {
    free(ptr);
}

static inline void* znx_slice_dup(const void* src, int64_t elem_size, int64_t len) {
    if (len <= 0 || elem_size <= 0) {
        return NULL;
    }
    size_t total = (size_t)elem_size * (size_t)len;
    void* buf = malloc(total);
    if (buf == NULL) {
        fprintf(stderr, "panic: out of memory allocating slice\n");
        exit(1);
    }
    memcpy(buf, src, total);
    return buf;
}

static inline void znx_print(znx_str msg) {
    if (msg.ptr != NULL && msg.len > 0) {
        (void)fwrite(msg.ptr, 1u, (size_t)msg.len, stdout);
    }
}

static inline void znx_println(znx_str msg) {
    znx_print(msg);
    (void)fputc('\n', stdout);
}

static inline void znx_print_int(int64_t value) {
    (void)printf("%" PRId64, value);
}

static inline void znx_print_float(double value) {
    (void)printf("%g", value);
}

static inline void znx_print_bool(bool value) {
    (void)fputs(value ? "true" : "false", stdout);
}

static inline int32_t znx_str_eq(znx_str a, znx_str b) {
    if (a.len != b.len) {
        return 0;
    }
    if (a.len <= 0 || a.ptr == b.ptr) {
        return 1;
    }
    if (a.ptr == NULL || b.ptr == NULL) {
        return 0;
    }
    return memcmp(a.ptr, b.ptr, (size_t)a.len) == 0 ? 1 : 0;
}

static inline char* znx_str_to_cstr(znx_str s) {
    size_t n = s.len > 0 ? (size_t)s.len : 0u;
    char* buf = (char*)malloc(n + 1u);
    if (buf == NULL) {
        return NULL;
    }
    if (n > 0u && s.ptr != NULL) {
        memcpy(buf, s.ptr, n);
    }
    buf[n] = '\0';
    return buf;
}

static inline znx_str znx_read_file(znx_str path) {
    char* cpath = znx_str_to_cstr(path);
    if (cpath == NULL) {
        return znx_str_make("", 0);
    }
    FILE* fp = fopen(cpath, "rb");
    free(cpath);
    if (fp == NULL) {
        return znx_str_make("", 0);
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        (void)fclose(fp);
        return znx_str_make("", 0);
    }
    long raw_size = ftell(fp);
    if (raw_size < 0) {
        (void)fclose(fp);
        return znx_str_make("", 0);
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        (void)fclose(fp);
        return znx_str_make("", 0);
    }
    size_t size = (size_t)raw_size;
    char* buf = (char*)malloc(size + 1u);
    if (buf == NULL) {
        (void)fclose(fp);
        return znx_str_make("", 0);
    }
    size_t read_n = size > 0u ? fread(buf, 1u, size, fp) : 0u;
    (void)fclose(fp);
    buf[read_n] = '\0';
    return znx_str_make(buf, (int64_t)read_n);
}

static inline bool znx_write_file(znx_str path, znx_str content) {
    char* cpath = znx_str_to_cstr(path);
    if (cpath == NULL) {
        return false;
    }
    FILE* fp = fopen(cpath, "wb");
    free(cpath);
    if (fp == NULL) {
        return false;
    }
    size_t want = content.len > 0 ? (size_t)content.len : 0u;
    size_t written = (want > 0u && content.ptr != NULL)
        ? fwrite(content.ptr, 1u, want, fp)
        : 0u;
    int close_rc = fclose(fp);
    return written == want && close_rc == 0;
}

static inline void znx_panic(znx_str msg) {
    (void)fputs("panic: ", stderr);
    if (msg.ptr != NULL && msg.len > 0) {
        (void)fwrite(msg.ptr, 1u, (size_t)msg.len, stderr);
    }
    (void)fputc('\n', stderr);
    (void)fflush(stderr);
    exit(1);
}

static inline void znx_eprint(znx_str msg) {
    if (msg.ptr != NULL && msg.len > 0) {
        (void)fwrite(msg.ptr, 1u, (size_t)msg.len, stderr);
    }
}

static inline bool znx_file_exists(znx_str path) {
    char* cpath = znx_str_to_cstr(path);
    if (cpath == NULL) {
        return false;
    }
    FILE* fp = fopen(cpath, "rb");
    free(cpath);
    if (fp == NULL) {
        return false;
    }
    (void)fclose(fp);
    return true;
}

static inline bool znx_remove_file(znx_str path) {
    char* cpath = znx_str_to_cstr(path);
    if (cpath == NULL) {
        return false;
    }
    int rc = remove(cpath);
    free(cpath);
    return rc == 0;
}

static inline int64_t znx_os_id(void) {
#if defined(__linux__)
    return 1; /* Linux */
#elif defined(_WIN32)
    return 2; /* Windows */
#elif defined(__APPLE__)
    return 3; /* macOS */
#else
    return 0; /* Other POSIX */
#endif
}

static inline int64_t znx_run_cmd(znx_str cmd) {
    char* ccmd = znx_str_to_cstr(cmd);
    if (ccmd == NULL) {
        return 1;
    }
    int rc = system(ccmd);
    free(ccmd);
#if defined(_WIN32)
    return (int64_t)rc;
#else
    if (rc < 0) {
        return 1;
    }
    if ((rc & 0x7F) == 0) {
        return (int64_t)((rc >> 8) & 0xFF);
    }
    return 1;
#endif
}

#endif /* ZYNX_RT_H */
