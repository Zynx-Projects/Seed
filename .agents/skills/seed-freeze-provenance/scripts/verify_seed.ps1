param(
    [string]$Root = ""
)

$ErrorActionPreference = "Stop"
if (-not $Root) {
    $Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path
} else {
    $Root = (Resolve-Path $Root).Path
}

$ExpectedCommit = "77e879d6ebcd53347ad10c2ceb7338aed5ed1623"
$failures = 0

function Pass([string]$Msg) { Write-Host "[PASS] $Msg" }
function Fail([string]$Msg) { $script:failures++; Write-Host "[FAIL] $Msg" }

function Check-File([string]$Rel) {
    $p = Join-Path $Root $Rel
    if (Test-Path -LiteralPath $p) { return $p }
    Fail "missing required file: $Rel"
    return $null
}

# 1. Root Cargo.toml workspace
$rootCargo = Check-File "Cargo.toml"
if ($rootCargo) {
    $txt = Get-Content -LiteralPath $rootCargo -Raw
    if ($txt -match 'members\s*=\s*\[\s*"bootstrap_rs"\s*\]') {
        Pass "Cargo.toml scopes workspace to bootstrap_rs"
    } else {
        Fail "Cargo.toml workspace members changed unexpectedly"
    }
}

# 2. bootstrap_rs/Cargo.toml publish=false & empty [dependencies]
$seedCargo = Check-File "bootstrap_rs/Cargo.toml"
if ($seedCargo) {
    $txt = Get-Content -LiteralPath $seedCargo -Raw
    if ($txt -match '(?m)^publish\s*=\s*false\s*$') {
        Pass "bootstrap_rs/Cargo.toml sets publish = false"
    } else {
        Fail "bootstrap_rs/Cargo.toml missing 'publish = false'"
    }
    if ($txt -match '(?ms)^\[dependencies\]\s*\z') {
        Pass "bootstrap_rs/Cargo.toml has zero dependencies"
    } else {
        Fail "bootstrap_rs/Cargo.toml [dependencies] is missing or non-empty"
    }
}

# 3. #![forbid(unsafe_code)]
foreach ($rel in @("bootstrap_rs/src/lib.rs", "bootstrap_rs/src/main.rs")) {
    $p = Check-File $rel
    if ($p) {
        $txt = Get-Content -LiteralPath $p -Raw
        if ($txt -match '(?m)^#!\[forbid\(unsafe_code\)\]\s*$') {
            Pass "$rel enforces #![forbid(unsafe_code)]"
        } else {
            Fail "$rel missing #![forbid(unsafe_code)]"
        }
    }
}

# 4. SEED_PROVENANCE.txt
$prov = Check-File "SEED_PROVENANCE.txt"
if ($prov) {
    $txt = Get-Content -LiteralPath $prov -Raw
    if ($txt -match '(?m)^upstream_repo\s*=\s*\S+' -and
        $txt -match '(?m)^seed_remote\s*=\s*\S+' -and
        $txt -match "(?m)^source_commit\s*=\s*$ExpectedCommit\s*$") {
        Pass "SEED_PROVENANCE.txt retains frozen commit $ExpectedCommit"
    } else {
        Fail "SEED_PROVENANCE.txt missing expected fields or frozen commit $ExpectedCommit"
    }
}

# 5. std/std.zm pinned version
$stdZm = Check-File "std/std.zm"
if ($stdZm) {
    $txt = Get-Content -LiteralPath $stdZm -Raw
    if ($txt -match '(?m)^module\s+std;\s*$' -and $txt -match '(?m)^version\s+"1\.0\.0";\s*$') {
        Pass "std/std.zm remains pinned at version 1.0.0"
    } else {
        Fail "std/std.zm modified from pinned module std / version 1.0.0"
    }
}

# 6. runtime/zynx_rt.h present
if (Check-File "runtime/zynx_rt.h") {
    Pass "runtime/zynx_rt.h is present"
}

# 7. No stray compiler_zx/ directory
if (Test-Path -LiteralPath (Join-Path $Root "compiler_zx")) {
    Fail "unexpected compiler_zx/ directory found inside Zynx-Seed archive"
} else {
    Pass "no stray compiler_zx/ directory"
}

# 8. No HashMap/HashSet in bootstrap_rs/src/
$srcDir = Join-Path $Root "bootstrap_rs/src"
if (Test-Path -LiteralPath $srcDir) {
    $hits = Get-ChildItem -LiteralPath $srcDir -Recurse -File -Filter "*.rs" |
        Select-String -Pattern '\b(HashMap|HashSet)\b' |
        Where-Object { $_.Line -notmatch '^\s*//' }
    if ($hits) {
        foreach ($h in $hits) {
            $rel = $h.Path.Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
            Fail "non-deterministic collection in ${rel}:$($h.LineNumber): $($h.Line.Trim())"
        }
    } else {
        Pass "bootstrap_rs/src/ contains no HashMap/HashSet"
    }
} else {
    Fail "missing directory: bootstrap_rs/src"
}

Write-Host "=== Seed freeze verification: FAILURES=$failures ==="
if ($failures -gt 0) { exit 1 }
exit 0
