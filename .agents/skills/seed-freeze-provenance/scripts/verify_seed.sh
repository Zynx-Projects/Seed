#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
EXPECTED_COMMIT="77e879d6ebcd53347ad10c2ceb7338aed5ed1623"

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT="$(cd "${2:-}" && pwd)"; shift 2 ;;
        -h|--help)
            echo "Usage: verify_seed.sh [--root <dir>]"
            exit 0
            ;;
        *)
            echo "[FAIL] unknown option: $1" >&2
            exit 2
            ;;
    esac
done

FAILURES=0
pass() { echo "[PASS] $1"; }
fail() { FAILURES=$((FAILURES + 1)); echo "[FAIL] $1"; }

# 1. Root Cargo.toml workspace
if [ -f "$ROOT/Cargo.toml" ] && grep -qE 'members[[:space:]]*=[[:space:]]*\[[[:space:]]*"bootstrap_rs"[[:space:]]*\]' "$ROOT/Cargo.toml"; then
    pass "Cargo.toml scopes workspace to bootstrap_rs"
else
    fail "Cargo.toml missing or workspace members changed unexpectedly"
fi

# 2. bootstrap_rs/Cargo.toml publish=false & empty [dependencies]
if [ -f "$ROOT/bootstrap_rs/Cargo.toml" ]; then
    if grep -qE '^publish[[:space:]]*=[[:space:]]*false[[:space:]]*$' "$ROOT/bootstrap_rs/Cargo.toml"; then
        pass "bootstrap_rs/Cargo.toml sets publish = false"
    else
        fail "bootstrap_rs/Cargo.toml missing 'publish = false'"
    fi
    deps_after="$(awk '/^\[dependencies\][[:space:]]*$/{flag=1; next} flag && NF{print}' "$ROOT/bootstrap_rs/Cargo.toml")"
    if grep -qE '^\[dependencies\][[:space:]]*$' "$ROOT/bootstrap_rs/Cargo.toml" && [ -z "$deps_after" ]; then
        pass "bootstrap_rs/Cargo.toml has zero dependencies"
    else
        fail "bootstrap_rs/Cargo.toml [dependencies] is missing or non-empty"
    fi
else
    fail "missing required file: bootstrap_rs/Cargo.toml"
fi

# 3. #![forbid(unsafe_code)]
for rel in bootstrap_rs/src/lib.rs bootstrap_rs/src/main.rs; do
    if [ -f "$ROOT/$rel" ] && grep -qE '^#!\[forbid\(unsafe_code\)\][[:space:]]*$' "$ROOT/$rel"; then
        pass "$rel enforces #![forbid(unsafe_code)]"
    else
        fail "$rel missing or lacks #![forbid(unsafe_code)]"
    fi
done

# 4. SEED_PROVENANCE.txt
if [ -f "$ROOT/SEED_PROVENANCE.txt" ] && \
   grep -qE '^upstream_repo[[:space:]]*=[[:space:]]*[^[:space:]]+' "$ROOT/SEED_PROVENANCE.txt" && \
   grep -qE '^seed_remote[[:space:]]*=[[:space:]]*[^[:space:]]+' "$ROOT/SEED_PROVENANCE.txt" && \
   grep -qE "^source_commit[[:space:]]*=[[:space:]]*${EXPECTED_COMMIT}[[:space:]]*$" "$ROOT/SEED_PROVENANCE.txt"; then
    pass "SEED_PROVENANCE.txt retains frozen commit $EXPECTED_COMMIT"
else
    fail "SEED_PROVENANCE.txt missing expected fields or frozen commit $EXPECTED_COMMIT"
fi

# 5. std/std.zm pinned version
if [ -f "$ROOT/std/std.zm" ] && \
   grep -qE '^module[[:space:]]+std;[[:space:]]*$' "$ROOT/std/std.zm" && \
   grep -qE '^version[[:space:]]+"1\.0\.0";[[:space:]]*$' "$ROOT/std/std.zm"; then
    pass "std/std.zm remains pinned at version 1.0.0"
else
    fail "std/std.zm modified from pinned module std / version 1.0.0"
fi

# 6. runtime/zynx_rt.h present
if [ -f "$ROOT/runtime/zynx_rt.h" ]; then
    pass "runtime/zynx_rt.h is present"
else
    fail "missing required file: runtime/zynx_rt.h"
fi

# 7. No stray compiler_zx/ directory
if [ -d "$ROOT/compiler_zx" ]; then
    fail "unexpected compiler_zx/ directory found inside Zynx-Seed archive"
else
    pass "no stray compiler_zx/ directory"
fi

# 8. No HashMap/HashSet in bootstrap_rs/src/
if [ -d "$ROOT/bootstrap_rs/src" ]; then
    hm_hits="$(grep -rnE '\b(HashMap|HashSet)\b' --include='*.rs' "$ROOT/bootstrap_rs/src" | grep -vE ':[0-9]+:[[:space:]]*//' || true)"
    if [ -n "$hm_hits" ]; then
        while IFS= read -r line; do
            fail "non-deterministic collection: ${line#"$ROOT/"}"
        done <<< "$hm_hits"
    else
        pass "bootstrap_rs/src/ contains no HashMap/HashSet"
    fi
else
    fail "missing directory: bootstrap_rs/src"
fi

echo "=== Seed freeze verification: FAILURES=$FAILURES ==="
[ "$FAILURES" -eq 0 ]
