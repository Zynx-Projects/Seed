param(
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $OutRoot = Join-Path $RepoRoot "target/bootstrap"
    $Stage1Dir = Join-Path $OutRoot "stage1"
    $Stage2Dir = Join-Path $OutRoot "stage2"
    $Stage3Dir = Join-Path $OutRoot "stage3"
    $VerifyDir = Join-Path $OutRoot "verify"

    foreach ($dir in @($Stage1Dir, $Stage2Dir, $Stage3Dir, $VerifyDir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }

    if (-not $SkipCargoBuild) {
        Write-Host "[0/5] Building Rust seed compiler (zynxc-seed)..."
        cargo build --release -p zynxc-seed
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release -p zynxc-seed failed with exit code $LASTEXITCODE"
        }
    }

    $Zynxc0 = Join-Path $RepoRoot "target/release/zynxc-seed.exe"
    if (-not (Test-Path $Zynxc0)) {
        throw "Seed compiler not found at $Zynxc0"
    }

    $CompilerSrc = "compiler_zx/main.zx"
    $Zynxc1 = Join-Path $Stage1Dir "zynxc.exe"
    $Stage1C = Join-Path $Stage1Dir "main.c"
    $Zynxc2 = Join-Path $Stage2Dir "zynxc.exe"
    $Stage2C = Join-Path $Stage2Dir "main.c"
    $Zynxc3 = Join-Path $Stage3Dir "zynxc.exe"
    $Stage3C = Join-Path $Stage3Dir "main.c"

    Write-Host "[1/5] Stage 1: zynxc-seed -> zynxc_1..."
    & $Zynxc0 build --backend c $CompilerSrc -o $Zynxc1 --emit-c $Stage1C
    if ($LASTEXITCODE -ne 0) {
        throw "Stage 1 build failed with exit code $LASTEXITCODE"
    }

    Write-Host "[2/5] Stage 2: zynxc_1 -> zynxc_2..."
    & $Zynxc1 build --backend c $CompilerSrc -o $Zynxc2 --emit-c $Stage2C
    if ($LASTEXITCODE -ne 0) {
        throw "Stage 2 build failed with exit code $LASTEXITCODE"
    }

    Write-Host "[3/5] Stage 3: zynxc_2 -> zynxc_3..."
    & $Zynxc2 build --backend c $CompilerSrc -o $Zynxc3 --emit-c $Stage3C
    if ($LASTEXITCODE -ne 0) {
        throw "Stage 3 build failed with exit code $LASTEXITCODE"
    }

    Write-Host "[4/5] Verifying SHA-256 fixed point (stage2 == stage3)..."
    $HashC2 = (Get-FileHash -Algorithm SHA256 $Stage2C).Hash
    $HashC3 = (Get-FileHash -Algorithm SHA256 $Stage3C).Hash
    $HashBin2 = (Get-FileHash -Algorithm SHA256 $Zynxc2).Hash
    $HashBin3 = (Get-FileHash -Algorithm SHA256 $Zynxc3).Hash

    Write-Host "  stage2/main.c    : $HashC2"
    Write-Host "  stage3/main.c    : $HashC3"
    Write-Host "  stage2/zynxc.exe : $HashBin2"
    Write-Host "  stage3/zynxc.exe : $HashBin3"

    if ($HashC2 -ne $HashC3) {
        throw "Fixed-point C mismatch: stage2/main.c ($HashC2) != stage3/main.c ($HashC3)"
    }
    if ($HashBin2 -ne $HashBin3) {
        throw "Fixed-point binary mismatch: stage2/zynxc.exe ($HashBin2) != stage3/zynxc.exe ($HashBin3)"
    }
    Write-Host "  FIXED POINT VERIFIED: sha256(zynxc_2) == sha256(zynxc_3)"

    Write-Host "[5/5] Behavioral verification with self-hosted zynxc_2..."

    # Positive E2E cases
    $Cases = Get-ChildItem -Path (Join-Path $RepoRoot "tests/cases") -Filter "*.zx" | Sort-Object Name
    foreach ($case in $Cases) {
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($case.Name)
        $exe = Join-Path $VerifyDir "$stem.exe"
        & $Zynxc2 build --backend c $case.FullName -o $exe
        if ($LASTEXITCODE -ne 0) {
            throw "zynxc_2 failed to build $($case.Name) (exit $LASTEXITCODE)"
        }
        $actualOut = (& $exe | Out-String).Replace("`r`n", "`n")
        $actualExit = $LASTEXITCODE
        $expectedExit = 0
        $exitFile = [System.IO.Path]::ChangeExtension($case.FullName, ".exit")
        if (Test-Path $exitFile) {
            $expectedExit = [int](Get-Content $exitFile -Raw).Trim()
        }
        if ($actualExit -ne $expectedExit) {
            throw "Exit code mismatch for $($case.Name): expected $expectedExit, got $actualExit"
        }
        $outFile = [System.IO.Path]::ChangeExtension($case.FullName, ".out")
        $expectedOut = (Get-Content $outFile -Raw).Replace("`r`n", "`n")
        if ($actualOut -ne $expectedOut) {
            throw "Stdout mismatch for $($case.Name): expected '$expectedOut', got '$actualOut'"
        }
        Write-Host "  [PASS] cases/$($case.Name)"
    }

    # Showcase fixture
    $showcaseExe = Join-Path $VerifyDir "parser_showcase.exe"
    & $Zynxc2 build --backend c "tests/parser_showcase.zx" -o $showcaseExe
    if ($LASTEXITCODE -ne 0) {
        throw "zynxc_2 failed to build tests/parser_showcase.zx"
    }
    $showcaseOut = (& $showcaseExe | Out-String).Replace("`r`n", "`n")
    $showcaseExit = $LASTEXITCODE
    if ($showcaseExit -ne 9 -or -not $showcaseOut.StartsWith("7Zynx parser showcase`n")) {
        throw "Unexpected showcase result: exit=$showcaseExit out='$showcaseOut'"
    }
    Write-Host "  [PASS] tests/parser_showcase.zx (exit 9)"

    # Negative invalid cases
    $Invalids = Get-ChildItem -Path (Join-Path $RepoRoot "tests/invalid") -Filter "*.zx" | Sort-Object Name
    foreach ($inv in $Invalids) {
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($inv.Name)
        $exe = Join-Path $VerifyDir "bad_$stem.exe"
        $errFile = [System.IO.Path]::ChangeExtension($inv.FullName, ".err")
        $expectedCode = (Get-Content $errFile -Raw).Trim()

        $oldEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $output = & $Zynxc2 build --backend c $inv.FullName -o $exe 2>&1 | Out-String
        $code = $LASTEXITCODE
        $ErrorActionPreference = $oldEap

        if ($code -ne 1) {
            throw "Expected exit code 1 for invalid/$($inv.Name), got $code"
        }
        if (-not $output.Contains($expectedCode)) {
            throw "Expected diagnostic $expectedCode for invalid/$($inv.Name), got: $output"
        }
        Write-Host "  [PASS] invalid/$($inv.Name) -> $expectedCode"
    }

    Write-Host ""
    Write-Host "ALL BOOTSTRAP & FIXED-POINT CHECKS PASSED!"
}
finally {
    Pop-Location
}
