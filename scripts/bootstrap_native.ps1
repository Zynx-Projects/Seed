param(
    [switch]$WithRustSeed,
    [switch]$SkipCargoBuild,
    [switch]$PublishStage0,
    [string]$Stage0 = $env:ZYNX_STAGE0,
    [switch]$SkipStage0Hash
)

# Zero-C-compiler native bootstrap entry point.
#
# Default (Rust-free):
#   Delegates to `scripts/bootstrap_selfhosted.ps1` using `bootstrap/stage0/zynxc-<target>(.exe)`.
#
# Seed regeneration mode (`-WithRustSeed`):
#   zynxc-seed (Rust seed, native default)
#     -> zynxc_1  (self-hosted native compiler, built without any C toolchain)
#     -> zynxc_2  (self-hosted native compiler compiling itself)
#     -> zynxc_3  (must be byte-for-byte identical to zynxc_2)
#     -> target/bootstrap-native/zynxc(.exe) (published only after all checks pass)
#
# `PATH` is cleared for every stage so no `cc`/`gcc`/`clang` can be reached.

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot

if (-not $WithRustSeed) {
    $SelfHosted = Join-Path $PSScriptRoot "bootstrap_selfhosted.ps1"
    $ForwardParams = @{}
    if ($Stage0) { $ForwardParams["Stage0"] = $Stage0 }
    if ($SkipStage0Hash) { $ForwardParams["SkipStage0Hash"] = $true }
    if ($PublishStage0) { $ForwardParams["PublishStage0"] = $true }
    & $SelfHosted @ForwardParams
    exit $LASTEXITCODE
}

Push-Location $RepoRoot

try {
    $OutRoot = Join-Path $RepoRoot "target/bootstrap-native"
    $Stage1Dir = Join-Path $OutRoot "stage1"
    $Stage2Dir = Join-Path $OutRoot "stage2"
    $Stage3Dir = Join-Path $OutRoot "stage3"
    $VerifyDir = Join-Path $OutRoot "verify"

    foreach ($dir in @($Stage1Dir, $Stage2Dir, $Stage3Dir, $VerifyDir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }

    $IsWin = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [System.Runtime.InteropServices.OSPlatform]::Windows)
    $IsMac = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [System.Runtime.InteropServices.OSPlatform]::OSX)
    $IsLinux = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [System.Runtime.InteropServices.OSPlatform]::Linux)
    $HostArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture

    if ($IsWin -and $HostArch -eq [System.Runtime.InteropServices.Architecture]::X64) {
        $Target = "windows-x64"
    } elseif ($IsMac -and $HostArch -eq [System.Runtime.InteropServices.Architecture]::Arm64) {
        $Target = "macos-arm64"
    } elseif ($IsLinux -and $HostArch -eq [System.Runtime.InteropServices.Architecture]::X64) {
        $Target = "linux-x64"
    } else {
        throw "unsupported host: OS=$($PSVersionTable.OS), arch=$HostArch; supported: Windows x64, Linux x64, macOS ARM64"
    }

    $ExeSuffix = if ($IsWin) { ".exe" } else { "" }
    $HostExe = Join-Path $RepoRoot "target/release/zynxc-seed$ExeSuffix"
    $Source = Join-Path $RepoRoot "compiler_zx/zynx.zm"
    $StdDir = Join-Path $RepoRoot "std"

    if (-not $SkipCargoBuild) {
        Write-Host "[0/5] Building Rust seed compiler (zynxc-seed)..."
        cargo build --release -p zynxc-seed
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release -p zynxc-seed failed with exit code $LASTEXITCODE"
        }
    }

    if (-not (Test-Path $HostExe)) {
        throw "seed compiler not found: $HostExe"
    }

    # Clear PATH so the self-hosted stages cannot invoke a C toolchain.
    $SavedPath = $env:PATH
    $env:PATH = ""

    function Invoke-NativeStage {
        param(
            [string]$Compiler,
            [string]$Output,
            [string]$Label
        )
        Write-Host "[$Label] $Compiler -> $Output"
        & $Compiler build --std-dir $StdDir --target $Target $Source -o $Output
        if ($LASTEXITCODE -ne 0) {
            throw "$Label failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path $Output)) {
            throw "$Label produced no output binary"
        }
    }

    try {
        $Stage1Exe = Join-Path $Stage1Dir "zynxc_1$ExeSuffix"
        $Stage2Exe = Join-Path $Stage2Dir "zynxc_2$ExeSuffix"
        $Stage3Exe = Join-Path $Stage3Dir "zynxc_3$ExeSuffix"
        $FinalExe = Join-Path $OutRoot "zynxc$ExeSuffix"

        Invoke-NativeStage -Compiler $HostExe -Output $Stage1Exe -Label "1/5 zynxc-seed -> zynxc_1"
        Invoke-NativeStage -Compiler $Stage1Exe -Output $Stage2Exe -Label "2/5 zynxc_1 -> zynxc_2"
        Invoke-NativeStage -Compiler $Stage2Exe -Output $Stage3Exe -Label "3/5 zynxc_2 -> zynxc_3"

        Write-Host "[4/5] Verifying SHA-256 fixed point (stage2 == stage3)..."
        $Hash2 = (Get-FileHash -Algorithm SHA256 -Path $Stage2Exe).Hash.ToLowerInvariant()
        $Hash3 = (Get-FileHash -Algorithm SHA256 -Path $Stage3Exe).Hash.ToLowerInvariant()
        Write-Host "  stage2/zynxc_2 : $Hash2"
        Write-Host "  stage3/zynxc_3 : $Hash3"
        if ($Hash2 -ne $Hash3) {
            throw "native fixed point violated: sha256(zynxc_2) != sha256(zynxc_3)"
        }
        Write-Host "  FIXED POINT VERIFIED: sha256(zynxc_2) == sha256(zynxc_3)"

        Write-Host "[5/5] Behavioral verification with self-hosted native zynxc..."
        $CasesDir = Join-Path $RepoRoot "tests/cases"
        $Failures = 0
        foreach ($Case in (Get-ChildItem -Path $CasesDir -Filter "*.zx" | Sort-Object Name)) {
            $Name = [System.IO.Path]::GetFileNameWithoutExtension($Case.Name)
            $OutExe = Join-Path $VerifyDir "$Name$ExeSuffix"
            & $Stage2Exe build --std-dir $StdDir --target $Target $Case.FullName -o $OutExe
            if ($LASTEXITCODE -ne 0) {
                Write-Host "  [FAIL] $($Case.Name) (native build failed)"
                $Failures += 1
                continue
            }
            $Actual = (& $OutExe 2>&1 | Out-String).TrimEnd()
            $ActualExit = $LASTEXITCODE
            $Expected = (Get-Content -Raw ([System.IO.Path]::ChangeExtension($Case.FullName, ".out"))).TrimEnd()
            $ExitFile = [System.IO.Path]::ChangeExtension($Case.FullName, ".exit")
            $ExpectedExit = if (Test-Path $ExitFile) { [int]((Get-Content -Raw $ExitFile).Trim()) } else { 0 }
            if ($Actual -eq $Expected -and $ActualExit -eq $ExpectedExit) {
                Write-Host "  [PASS] $($Case.Name)"
            } else {
                Write-Host "  [FAIL] $($Case.Name)"
                $Failures += 1
            }
        }

        $ShowcaseSrc = Join-Path $RepoRoot "tests/parser_showcase.zx"
        $ShowcaseExe = Join-Path $VerifyDir "parser_showcase$ExeSuffix"
        & $Stage2Exe build --std-dir $StdDir --target $Target $ShowcaseSrc -o $ShowcaseExe
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  [FAIL] parser_showcase.zx (native build failed)"
            $Failures += 1
        } else {
            $ShowcaseOut = (& $ShowcaseExe 2>&1 | Out-String)
            $ShowcaseExit = $LASTEXITCODE
            if ($ShowcaseExit -eq 9 -and $ShowcaseOut.Contains("Zynx parser showcase")) {
                Write-Host "  [PASS] parser_showcase.zx (exit 9)"
            } else {
                Write-Host "  [FAIL] parser_showcase.zx (exit $ShowcaseExit)"
                $Failures += 1
            }
        }

        $HelloSrc = Join-Path $RepoRoot "tests/hello.zx"
        $RunOut = (& $Stage2Exe run --std-dir $StdDir --target $Target $HelloSrc 2>&1 | Out-String).TrimEnd()
        $RunExit = $LASTEXITCODE
        if ($RunExit -eq 0 -and $RunOut -eq "Hello, Zynx!") {
            Write-Host "  [PASS] zynxc run tests/hello.zx"
        } else {
            Write-Host "  [FAIL] zynxc run tests/hello.zx (exit $RunExit, out=$RunOut)"
            $Failures += 1
        }

        $InvalidDir = Join-Path $RepoRoot "tests/invalid"
        foreach ($Case in (Get-ChildItem -Path $InvalidDir -Filter "*.zx" | Sort-Object Name)) {
            $OutExe = Join-Path $VerifyDir ("invalid_" + [System.IO.Path]::GetFileNameWithoutExtension($Case.Name) + $ExeSuffix)
            $Output = (& $Stage2Exe build --std-dir $StdDir --target $Target $Case.FullName -o $OutExe 2>&1 | Out-String)
            $ExitCode = $LASTEXITCODE
            $ExpectedCode = (Get-Content -Raw ([System.IO.Path]::ChangeExtension($Case.FullName, ".err"))).Trim()
            if ($ExitCode -ne 0 -and $Output.Contains($ExpectedCode)) {
                Write-Host "  [PASS] $($Case.Name) -> $ExpectedCode"
            } else {
                Write-Host "  [FAIL] $($Case.Name)"
                $Failures += 1
            }
        }

        $DiffPositiveDir = Join-Path $RepoRoot "tests/differential/positive"
        if (Test-Path $DiffPositiveDir) {
            foreach ($Case in (Get-ChildItem -Path $DiffPositiveDir -Filter "*.zx" | Sort-Object Name)) {
                $Name = [System.IO.Path]::GetFileNameWithoutExtension($Case.Name)
                $OutExe = Join-Path $VerifyDir "diff_$Name$ExeSuffix"
                & $Stage2Exe build --std-dir $StdDir --target $Target $Case.FullName -o $OutExe
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "  [FAIL] differential/$($Case.Name) (native build failed)"
                    $Failures += 1
                    continue
                }
                $Actual = (& $OutExe 2>&1 | Out-String).TrimEnd()
                $ActualExit = $LASTEXITCODE
                $Expected = (Get-Content -Raw ([System.IO.Path]::ChangeExtension($Case.FullName, ".out"))).TrimEnd()
                $ExitFile = [System.IO.Path]::ChangeExtension($Case.FullName, ".exit")
                $ExpectedExit = if (Test-Path $ExitFile) { [int]((Get-Content -Raw $ExitFile).Trim()) } else { 0 }
                if ($Actual -eq $Expected -and $ActualExit -eq $ExpectedExit) {
                    Write-Host "  [PASS] differential/$($Case.Name)"
                } else {
                    Write-Host "  [FAIL] differential/$($Case.Name)"
                    $Failures += 1
                }
            }
        }

        $DiffInvalidDir = Join-Path $RepoRoot "tests/differential/invalid"
        if (Test-Path $DiffInvalidDir) {
            foreach ($Case in (Get-ChildItem -Path $DiffInvalidDir -Filter "*.zx" | Sort-Object Name)) {
                $Name = [System.IO.Path]::GetFileNameWithoutExtension($Case.Name)
                $OutExe = Join-Path $VerifyDir "invalid_diff_$Name$ExeSuffix"
                $Output = (& $Stage2Exe build --std-dir $StdDir --target $Target $Case.FullName -o $OutExe 2>&1 | Out-String)
                $ExitCode = $LASTEXITCODE
                $ExpectedCode = (Get-Content -Raw ([System.IO.Path]::ChangeExtension($Case.FullName, ".err"))).Trim()
                if ($ExitCode -ne 0 -and $Output.Contains($ExpectedCode)) {
                    Write-Host "  [PASS] differential/$($Case.Name) -> $ExpectedCode"
                } else {
                    Write-Host "  [FAIL] differential/$($Case.Name)"
                    $Failures += 1
                }
            }
        }

        if ($Failures -ne 0) {
            throw "$Failures behavioral check(s) failed"
        }

        # Publish only after every behavioral and differential check has passed.
        Write-Host "Publishing verified canonical compiler..."
        $PublishDir = Join-Path $OutRoot ".publish"
        $OldStdDir = Join-Path $OutRoot ".std-old"
        $OutStdDir = Join-Path $OutRoot "std"
        Remove-Item -Recurse -Force $PublishDir, $OldStdDir -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path (Join-Path $PublishDir "std") | Out-Null
        Copy-Item -Force $Stage2Exe (Join-Path $PublishDir "zynxc$ExeSuffix")
        Copy-Item -Force (Join-Path $StdDir "*.zx") (Join-Path $PublishDir "std")
        Copy-Item -Force (Join-Path $StdDir "std.zm") (Join-Path $PublishDir "std")
        if (Test-Path $OutStdDir) {
            Move-Item -Force $OutStdDir $OldStdDir
        }
        Move-Item -Force (Join-Path $PublishDir "std") $OutStdDir
        Copy-Item -Force (Join-Path $PublishDir "zynxc$ExeSuffix") $FinalExe
        Remove-Item -Recurse -Force $PublishDir, $OldStdDir -ErrorAction SilentlyContinue
        $FinalHash = (Get-FileHash -Algorithm SHA256 -Path $FinalExe).Hash.ToLowerInvariant()
        if ($FinalHash -ne $Hash2) {
            throw "canonical compiler differs from verified stage2"
        }
        Write-Host "  Canonical native compiler: $FinalExe"

        if ($PublishStage0) {
            $Stage0Out = Join-Path $RepoRoot "bootstrap/stage0/zynxc-$Target$ExeSuffix"
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Stage0Out) | Out-Null
            Copy-Item -Force $Stage2Exe $Stage0Out
            Write-Host "  Published stage0 binary: $Stage0Out (sha256=$Hash2)"
        }

        Write-Host ""
        Write-Host "ALL ZERO-CC NATIVE BOOTSTRAP CHECKS PASSED!"
    }
    finally {
        $env:PATH = $SavedPath
    }
}
finally {
    Pop-Location
}
