#!/usr/bin/env bash
# Zero-C-compiler native bootstrap entry point.
#
# Default (Rust-free):
#   Delegates to `scripts/bootstrap_selfhosted.sh`:
#     bootstrap/stage0/zynxc-<target> -> zynxc_1 -> zynxc_2 == zynxc_3
#
# Seed regeneration mode (`--with-rust-seed` or `WITH_RUST_SEED=1`):
#   zynxc-seed (Rust seed) -> zynxc_1 -> zynxc_2 == zynxc_3
#
# `PATH` is cleared for every self-hosted compiler stage so no `cc`/`gcc`/`clang` is used.
set -euo pipefail
shopt -s nullglob

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

WITH_RUST_SEED="${WITH_RUST_SEED:-0}"
PUBLISH_STAGE0=0
FORWARD_ARGS=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --with-rust-seed)
            WITH_RUST_SEED=1
            shift
            ;;
        --publish-stage0)
            PUBLISH_STAGE0=1
            FORWARD_ARGS+=("--publish-stage0")
            shift
            ;;
        --stage0)
            if [ "$#" -lt 2 ]; then
                echo "error: --stage0 requires a path argument" >&2
                exit 2
            fi
            FORWARD_ARGS+=("--stage0" "$2")
            shift 2
            ;;
        --skip-stage0-hash)
            FORWARD_ARGS+=("--skip-stage0-hash")
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/bootstrap_native.sh [options]

Default mode uses the pinned stage0 compiler (no Rust toolchain required):
  bash scripts/bootstrap_native.sh

Options:
  --with-rust-seed      Regenerate from Rust seed (bootstrap_rs/zynxc-seed)
  --publish-stage0      Install verified stage2 as bootstrap/stage0/zynxc-<target>
  --stage0 <path>       Pass explicit stage0 binary to bootstrap_selfhosted.sh
  --skip-stage0-hash    Skip stage0 hash check in self-hosted mode
  -h, --help            Show this help
EOF
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

if [ "$WITH_RUST_SEED" != "1" ]; then
    exec bash "$REPO_ROOT/scripts/bootstrap_selfhosted.sh" ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}
fi

OUT_ROOT="$REPO_ROOT/target/bootstrap-native"
STAGE1_DIR="$OUT_ROOT/stage1"
STAGE2_DIR="$OUT_ROOT/stage2"
STAGE3_DIR="$OUT_ROOT/stage3"
VERIFY_DIR="$OUT_ROOT/verify"
SOURCE="$REPO_ROOT/compiler_zx/zynx.zm"
STD_DIR="$REPO_ROOT/std"

mkdir -p "$STAGE1_DIR" "$STAGE2_DIR" "$STAGE3_DIR" "$VERIFY_DIR"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
case "$HOST_OS-$HOST_ARCH" in
    Linux-x86_64|Linux-amd64) TARGET="linux-x64" ;;
    Darwin-arm64|Darwin-aarch64) TARGET="macos-arm64" ;;
    *)
        echo "error: unsupported host '$HOST_OS-$HOST_ARCH'" >&2
        echo "supported hosts: Linux x86_64, macOS ARM64 (Windows: scripts/bootstrap_native.ps1)" >&2
        exit 1
        ;;
esac

if [ "${SKIP_CARGO_BUILD:-0}" != "1" ]; then
    echo "[0/5] Building Rust seed compiler (zynxc-seed)..."
    cargo build --release -p zynxc-seed
fi

HOST_EXE="$REPO_ROOT/target/release/zynxc-seed"
if [ ! -x "$HOST_EXE" ]; then
    echo "seed compiler not found: $HOST_EXE" >&2
    exit 1
fi

stage() {
    local compiler="$1"
    local output="$2"
    local label="$3"
    echo "[$label] $compiler -> $output"
    PATH="" "$compiler" build --std-dir "$STD_DIR" --target "$TARGET" "$SOURCE" -o "$output"
    if [ ! -f "$output" ]; then
        echo "$label produced no output binary" >&2
        exit 1
    fi
}

STAGE1_EXE="$STAGE1_DIR/zynxc_1"
STAGE2_EXE="$STAGE2_DIR/zynxc_2"
STAGE3_EXE="$STAGE3_DIR/zynxc_3"
FINAL_EXE="$OUT_ROOT/zynxc"

stage "$HOST_EXE" "$STAGE1_EXE" "1/5 zynxc-seed -> zynxc_1"
stage "$STAGE1_EXE" "$STAGE2_EXE" "2/5 zynxc_1 -> zynxc_2"
stage "$STAGE2_EXE" "$STAGE3_EXE" "3/5 zynxc_2 -> zynxc_3"

echo "[4/5] Verifying SHA-256 fixed point (stage2 == stage3)..."
hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}
HASH2=$(hash_file "$STAGE2_EXE")
HASH3=$(hash_file "$STAGE3_EXE")
echo "  stage2/zynxc_2 : $HASH2"
echo "  stage3/zynxc_3 : $HASH3"
if [ "$HASH2" != "$HASH3" ]; then
    echo "native fixed point violated: sha256(zynxc_2) != sha256(zynxc_3)" >&2
    exit 1
fi
echo "  FIXED POINT VERIFIED: sha256(zynxc_2) == sha256(zynxc_3)"

echo "[5/5] Behavioral verification with self-hosted native zynxc..."
FAILURES=0
for case_file in "$REPO_ROOT"/tests/cases/*.zx; do
    name="$(basename "$case_file" .zx)"
    out_exe="$VERIFY_DIR/$name"
    if ! PATH="" "$STAGE2_EXE" build --std-dir "$STD_DIR" --target "$TARGET" "$case_file" -o "$out_exe"; then
        echo "  [FAIL] $name (native build failed)"
        FAILURES=$((FAILURES + 1))
        continue
    fi
    actual="$("$out_exe" 2>&1)" && actual_exit=0 || actual_exit=$?
    expected="$(cat "${case_file%.zx}.out")"
    expected_exit=0
    if [ -f "${case_file%.zx}.exit" ]; then
        expected_exit="$(cat "${case_file%.zx}.exit")"
    fi
    if [ "$actual" = "$expected" ] && [ "$actual_exit" -eq "$expected_exit" ]; then
        echo "  [PASS] $name"
    else
        echo "  [FAIL] $name"
        FAILURES=$((FAILURES + 1))
    fi
done

SHOWCASE_EXE="$VERIFY_DIR/parser_showcase"
if ! PATH="" "$STAGE2_EXE" build --target "$TARGET" "$REPO_ROOT/tests/parser_showcase.zx" -o "$SHOWCASE_EXE"; then
    echo "  [FAIL] parser_showcase.zx (native build failed)"
    FAILURES=$((FAILURES + 1))
else
    showcase_out="$("$SHOWCASE_EXE" 2>&1)" && showcase_exit=0 || showcase_exit=$?
    if [ "$showcase_exit" -eq 9 ] && printf '%s' "$showcase_out" | grep -q "Zynx parser showcase"; then
        echo "  [PASS] parser_showcase.zx (exit 9)"
    else
        echo "  [FAIL] parser_showcase.zx (exit $showcase_exit)"
        FAILURES=$((FAILURES + 1))
    fi
fi

run_out="$(PATH="" "$STAGE2_EXE" run --target "$TARGET" "$REPO_ROOT/tests/hello.zx" 2>&1)" && run_exit=0 || run_exit=$?
if [ "$run_exit" -eq 0 ] && [ "$run_out" = "Hello, Zynx!" ]; then
    echo "  [PASS] zynxc run tests/hello.zx"
else
    echo "  [FAIL] zynxc run tests/hello.zx (exit $run_exit)"
    FAILURES=$((FAILURES + 1))
fi

for case_file in "$REPO_ROOT"/tests/invalid/*.zx; do
    name="$(basename "$case_file" .zx)"
    out_exe="$VERIFY_DIR/invalid_$name"
    output="$(PATH="" "$STAGE2_EXE" build --std-dir "$STD_DIR" --target "$TARGET" "$case_file" -o "$out_exe" 2>&1)" && exit_code=0 || exit_code=$?
    expected_code="$(cat "${case_file%.zx}.err")"
    if [ "$exit_code" -ne 0 ] && printf '%s' "$output" | grep -q "$expected_code"; then
        echo "  [PASS] $name -> $expected_code"
    else
        echo "  [FAIL] $name"
        FAILURES=$((FAILURES + 1))
    fi
done

for case_file in "$REPO_ROOT"/tests/differential/positive/*.zx; do
    name="$(basename "$case_file" .zx)"
    out_exe="$VERIFY_DIR/diff_$name"
    if ! PATH="" "$STAGE2_EXE" build --std-dir "$STD_DIR" --target "$TARGET" "$case_file" -o "$out_exe"; then
        echo "  [FAIL] differential/$name (native build failed)"
        FAILURES=$((FAILURES + 1))
        continue
    fi
    actual="$("$out_exe" 2>&1)" && actual_exit=0 || actual_exit=$?
    expected="$(cat "${case_file%.zx}.out")"
    expected_exit=0
    if [ -f "${case_file%.zx}.exit" ]; then
        expected_exit="$(cat "${case_file%.zx}.exit")"
    fi
    if [ "$actual" = "$expected" ] && [ "$actual_exit" -eq "$expected_exit" ]; then
        echo "  [PASS] differential/$name"
    else
        echo "  [FAIL] differential/$name"
        FAILURES=$((FAILURES + 1))
    fi
done

for case_file in "$REPO_ROOT"/tests/differential/invalid/*.zx; do
    name="$(basename "$case_file" .zx)"
    out_exe="$VERIFY_DIR/invalid_diff_$name"
    output="$(PATH="" "$STAGE2_EXE" build --std-dir "$STD_DIR" --target "$TARGET" "$case_file" -o "$out_exe" 2>&1)" && exit_code=0 || exit_code=$?
    expected_code="$(cat "${case_file%.zx}.err")"
    if [ "$exit_code" -ne 0 ] && printf '%s' "$output" | grep -q "$expected_code"; then
        echo "  [PASS] differential/$name -> $expected_code"
    else
        echo "  [FAIL] differential/$name"
        FAILURES=$((FAILURES + 1))
    fi
done

if [ "$FAILURES" -ne 0 ]; then
    echo "$FAILURES behavioral check(s) failed" >&2
    exit 1
fi

# Publish only after every behavioral and differential check has passed.
echo "Publishing verified canonical compiler..."
PUBLISH_DIR="$OUT_ROOT/.publish"
rm -rf "$PUBLISH_DIR" "$OUT_ROOT/.std-old"
mkdir -p "$PUBLISH_DIR/std"
cp -f "$STAGE2_EXE" "$PUBLISH_DIR/zynxc"
chmod +x "$PUBLISH_DIR/zynxc"
cp -f "$STD_DIR"/*.zx "$STD_DIR"/std.zm "$PUBLISH_DIR/std/"
if [ -d "$OUT_ROOT/std" ]; then
    mv "$OUT_ROOT/std" "$OUT_ROOT/.std-old"
fi
mv "$PUBLISH_DIR/std" "$OUT_ROOT/std"
mv -f "$PUBLISH_DIR/zynxc" "$FINAL_EXE"
rm -rf "$PUBLISH_DIR" "$OUT_ROOT/.std-old"
if ! cmp -s "$FINAL_EXE" "$STAGE2_EXE"; then
    echo "canonical compiler differs from verified stage2" >&2
    exit 1
fi
echo "  Canonical native compiler: $FINAL_EXE"

if [ "$PUBLISH_STAGE0" -eq 1 ]; then
    STAGE0_OUT="$REPO_ROOT/bootstrap/stage0/zynxc-$TARGET"
    mkdir -p "$REPO_ROOT/bootstrap/stage0"
    cp -f "$STAGE2_EXE" "$STAGE0_OUT"
    chmod +x "$STAGE0_OUT"
    echo "  Published stage0 binary: $STAGE0_OUT (sha256=$HASH2)"
fi

echo ""
echo "ALL ZERO-CC NATIVE BOOTSTRAP CHECKS PASSED!"
