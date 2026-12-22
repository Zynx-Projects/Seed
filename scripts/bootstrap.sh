#!/usr/bin/env bash
set -euo pipefail

SKIP_CARGO_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --skip-cargo-build) SKIP_CARGO_BUILD=1 ;;
        *)
            echo "error: unknown option '$arg'" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "error: neither sha256sum nor shasum found" >&2
        exit 1
    fi
}

OUT_ROOT="$REPO_ROOT/target/bootstrap"
STAGE1_DIR="$OUT_ROOT/stage1"
STAGE2_DIR="$OUT_ROOT/stage2"
STAGE3_DIR="$OUT_ROOT/stage3"
VERIFY_DIR="$OUT_ROOT/verify"

mkdir -p "$STAGE1_DIR" "$STAGE2_DIR" "$STAGE3_DIR" "$VERIFY_DIR"

if [ "$SKIP_CARGO_BUILD" -eq 0 ]; then
    echo "[0/5] Building Rust seed compiler (zynxc-seed)..."
    cargo build --release -p zynxc-seed
fi

ZYNXC0="$REPO_ROOT/target/release/zynxc-seed"
if [ ! -x "$ZYNXC0" ]; then
    echo "error: seed compiler not found at $ZYNXC0" >&2
    exit 1
fi

COMPILER_SRC="compiler_zx/main.zx"
ZYNXC1="$STAGE1_DIR/zynxc"
STAGE1_C="$STAGE1_DIR/main.c"
ZYNXC2="$STAGE2_DIR/zynxc"
STAGE2_C="$STAGE2_DIR/main.c"
ZYNXC3="$STAGE3_DIR/zynxc"
STAGE3_C="$STAGE3_DIR/main.c"

echo "[1/5] Stage 1: zynxc-seed -> zynxc_1..."
"$ZYNXC0" build --backend c "$COMPILER_SRC" -o "$ZYNXC1" --emit-c "$STAGE1_C"

echo "[2/5] Stage 2: zynxc_1 -> zynxc_2..."
"$ZYNXC1" build --backend c "$COMPILER_SRC" -o "$ZYNXC2" --emit-c "$STAGE2_C"

echo "[3/5] Stage 3: zynxc_2 -> zynxc_3..."
"$ZYNXC2" build --backend c "$COMPILER_SRC" -o "$ZYNXC3" --emit-c "$STAGE3_C"

echo "[4/5] Verifying SHA-256 fixed point (stage2 == stage3)..."
HASH_C2="$(sha256_of "$STAGE2_C")"
HASH_C3="$(sha256_of "$STAGE3_C")"
HASH_BIN2="$(sha256_of "$ZYNXC2")"
HASH_BIN3="$(sha256_of "$ZYNXC3")"

echo "  stage2/main.c : $HASH_C2"
echo "  stage3/main.c : $HASH_C3"
echo "  stage2/zynxc  : $HASH_BIN2"
echo "  stage3/zynxc  : $HASH_BIN3"

if [ "$HASH_C2" != "$HASH_C3" ]; then
    echo "error: fixed-point C mismatch: $HASH_C2 != $HASH_C3" >&2
    exit 1
fi

OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Darwin" ]; then
    if [ "$HASH_BIN2" = "$HASH_BIN3" ]; then
        echo "  FIXED POINT VERIFIED (C + Mach-O binary): sha256(zynxc_2) == sha256(zynxc_3)"
    else
        echo "  FIXED POINT VERIFIED (C source identical; macOS Mach-O binaries carry linker UUIDs)"
    fi
else
    if [ "$HASH_BIN2" != "$HASH_BIN3" ]; then
        echo "error: fixed-point binary mismatch: $HASH_BIN2 != $HASH_BIN3" >&2
        exit 1
    fi
    echo "  FIXED POINT VERIFIED: sha256(zynxc_2) == sha256(zynxc_3)"
fi

echo "[5/5] Behavioral verification with self-hosted zynxc_2..."

for case_file in $(LC_ALL=C ls "$REPO_ROOT"/tests/cases/*.zx | sort); do
    base="$(basename "$case_file" .zx)"
    exe="$VERIFY_DIR/$base"
    "$ZYNXC2" build --backend c "$case_file" -o "$exe"

    set +e
    actual_out="$("$exe")"
    actual_exit=$?
    set -e

    expected_exit=0
    exit_file="${case_file%.zx}.exit"
    if [ -f "$exit_file" ]; then
        expected_exit="$(tr -d ' \t\r\n' < "$exit_file")"
    fi
    if [ "$actual_exit" -ne "$expected_exit" ]; then
        echo "error: exit code mismatch for $base: expected $expected_exit, got $actual_exit" >&2
        exit 1
    fi

    out_file="${case_file%.zx}.out"
    expected_out="$(tr -d '\r' < "$out_file")"
    actual_norm="$(printf '%s' "$actual_out" | tr -d '\r')"
    if [ "$actual_norm" != "$expected_out" ]; then
        echo "error: stdout mismatch for $base: expected '$expected_out', got '$actual_norm'" >&2
        exit 1
    fi
    echo "  [PASS] cases/$base.zx"
done

showcase_exe="$VERIFY_DIR/parser_showcase"
"$ZYNXC2" build --backend c "tests/parser_showcase.zx" -o "$showcase_exe"
set +e
showcase_out="$("$showcase_exe")"
showcase_exit=$?
set -e
if [ "$showcase_exit" -ne 9 ]; then
    echo "error: expected showcase exit 9, got $showcase_exit" >&2
    exit 1
fi
case "$showcase_out" in
    "7Zynx parser showcase"*) ;;
    *)
        echo "error: unexpected showcase output: $showcase_out" >&2
        exit 1
        ;;
esac
echo "  [PASS] tests/parser_showcase.zx (exit 9)"

for inv_file in $(LC_ALL=C ls "$REPO_ROOT"/tests/invalid/*.zx | sort); do
    base="$(basename "$inv_file" .zx)"
    exe="$VERIFY_DIR/bad_$base"
    expected_code="$(tr -d ' \t\r\n' < "${inv_file%.zx}.err")"

    set +e
    err_out="$("$ZYNXC2" build --backend c "$inv_file" -o "$exe" 2>&1)"
    rc=$?
    set -e
    if [ "$rc" -ne 1 ]; then
        echo "error: expected exit code 1 for invalid/$base.zx, got $rc" >&2
        exit 1
    fi
    case "$err_out" in
        *"$expected_code"*) ;;
        *)
            echo "error: expected diagnostic $expected_code for invalid/$base.zx, got: $err_out" >&2
            exit 1
            ;;
    esac
    echo "  [PASS] invalid/$base.zx -> $expected_code"
done

echo ""
echo "ALL BOOTSTRAP & FIXED-POINT CHECKS PASSED!"
