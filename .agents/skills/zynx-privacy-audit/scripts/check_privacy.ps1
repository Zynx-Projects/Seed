param(
    [switch]$Strict,
    [string]$Root = "",
    [string]$BlockDomains = ""
)

$ErrorActionPreference = "Stop"
if (-not $Root) {
    $Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path
} else {
    $Root = (Resolve-Path $Root).Path
}

if (-not $BlockDomains -and $env:ZYNX_PRIVACY_BLOCK_DOMAINS) {
    $BlockDomains = $env:ZYNX_PRIVACY_BLOCK_DOMAINS
}

$extraDomains = @()
if ($BlockDomains) {
    $extraDomains = $BlockDomains.Split(',') |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ } |
        ForEach-Object { [regex]::Escape($_) }
}

$InternalDomainRe = '(?i)((?:https?|ssh)://[^/\s"''>)]+\.(?:local|internal|lan|corp|home\.arpa)(?::\d+)?(?:[/\s"''>)]|$)|git@[^:/\s"''>)]+\.(?:local|internal|lan|corp|home\.arpa)(?::|/|\s|$)'
if ($extraDomains.Count -gt 0) {
    $InternalDomainRe += '|' + ($extraDomains -join '|')
}
$InternalDomainRe += ')'

$highCount = 0
$warnCount = 0

function Add-Finding([string]$Severity, [string]$Category, [string]$RelPath, [int]$LineNo, [string]$Detail) {
    if ($Severity -eq "HIGH") { $script:highCount++ } else { $script:warnCount++ }
    $loc = if ($LineNo -gt 0) { "${RelPath}:${LineNo}" } else { $RelPath }
    Write-Host "[$Severity][$Category] $loc :: $Detail"
}

$SelfSkip = @(
    ".agents/skills/zynx-privacy-audit/scripts/check_privacy.ps1",
    ".agents/skills/zynx-privacy-audit/scripts/check_privacy.sh",
    ".agents/skills/zynx-privacy-audit/REFERENCE.md"
)

$SensitiveNameRe = '(?i)(^\.env($|\.(?!example$))|\.(pem|key|pfx|p12|kdbx)$|^id_(rsa|ed25519|ecdsa|dsa)$|^credentials(\..*)?$)'
$PrivateIpRe = '(?<![\d.])(192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])'
$LocalPathRe = '(?i)([a-z]:[\\/]+Users[\\/]+([^\\/\s"''<>|*?\)]+)|/(Users|home)/([a-z0-9._-]+))'
$PlaceholderUsers = @("user", "username", "you", "yourname", "example", "runner", "alice", "bob", "ci", "admin", "build", "name", "owner")
$SecretRe = '(-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})'
$PassAssignRe = '(?i)(password|passwd|密码)\s*[:：=]\s*["'']?([^\s"'',;)]{4,})'
$EmailRe = '(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])'

$files = Get-ChildItem -Recurse -File -Force $Root | Where-Object {
    $r = $_.FullName.Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
    $r -notmatch '(^|/)(\.git|target)(/|$)'
}

foreach ($f in $files) {
    $rel = $f.FullName.Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
    if ($f.Name -match $SensitiveNameRe) {
        Add-Finding "HIGH" "sensitive-file" $rel 0 "potentially sensitive filename '$($f.Name)'"
    }
    if ($SelfSkip -contains $rel) { continue }

    $fs = [System.IO.File]::OpenRead($f.FullName)
    $isBin = $false
    try {
        $buf = New-Object byte[] ([Math]::Min(8192, $fs.Length))
        if ($buf.Length -gt 0) {
            [void]$fs.Read($buf, 0, $buf.Length)
            if ($buf -contains 0) { $isBin = $true }
        }
    } finally {
        $fs.Dispose()
    }
    if ($isBin) { continue }

    $lines = Get-Content -LiteralPath $f.FullName -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($null -eq $lines) { continue }
    $lineNo = 0
    foreach ($line in $lines) {
        $lineNo++
        if ($line -match $InternalDomainRe) {
            Add-Finding "HIGH" "internal-domain" $rel $lineNo "matched '$($Matches[1])'"
        }
        if ($line -match $SecretRe) {
            Add-Finding "HIGH" "secret" $rel $lineNo "matched secret/key pattern"
        }
        if ($line -match $PassAssignRe) {
            $val = $Matches[2]
            if ($val -notmatch '^(<|\$|%|\{|env\(|os\.|""|''''|none|null|true|false|example|placeholder|xxx|changeme|secret$)') {
                Add-Finding "HIGH" "secret" $rel $lineNo "possible hardcoded credential near '$($Matches[1])'"
            }
        }
        foreach ($pm in [regex]::Matches($line, $LocalPathRe)) {
            $u = if ($pm.Groups[2].Value) { $pm.Groups[2].Value } else { $pm.Groups[4].Value }
            if ($u -and ($PlaceholderUsers -notcontains $u.ToLower()) -and ($u -notmatch '^[<{$%]')) {
                Add-Finding "HIGH" "local-path" $rel $lineNo "matched local user path '$($pm.Value)'"
            }
        }
        foreach ($im in [regex]::Matches($line, $PrivateIpRe)) {
            Add-Finding "WARN" "private-ip" $rel $lineNo "matched RFC1918 IP '$($im.Value)'"
        }
        foreach ($em in [regex]::Matches($line, $EmailRe)) {
            $addr = $em.Groups[1].Value.ToLower()
            if ($addr -notmatch '@(users\.noreply\.github\.com|example\.(com|org|net)|localhost)$') {
                Add-Finding "WARN" "email" $rel $lineNo "matched email '$($em.Groups[1].Value)'"
            }
        }
    }
}

if (Test-Path -LiteralPath (Join-Path $Root ".git")) {
    $remotes = & git -C $Root remote -v 2>$null
    if ($remotes) {
        foreach ($r in $remotes) {
            if ($r -match $InternalDomainRe) {
                Add-Finding "HIGH" "git-meta" ".git/config" 0 "remote contains internal domain: $r"
            }
        }
    }
    $gEmail = (& git -C $Root config user.email 2>$null)
    if ($gEmail -and ($gEmail.Trim().ToLower() -notmatch '@users\.noreply\.github\.com$')) {
        Add-Finding "WARN" "git-meta" "git config user.email" 0 "effective commit email '$($gEmail.Trim())' is not a GitHub noreply address"
    }
    $hasHead = & git -C $Root rev-parse --verify HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $hasHead) {
        $histEmails = & git -C $Root log --all --format="%h %ae%n%h %ce" 2>$null
        $seen = @{}
        foreach ($entry in $histEmails) {
            if (-not $entry) { continue }
            $parts = $entry.Trim() -split '\s+', 2
            if ($parts.Count -lt 2) { continue }
            $sha = $parts[0]
            $addr = $parts[1].ToLower()
            if ($addr -notmatch '@users\.noreply\.github\.com$' -and -not $seen.ContainsKey("$sha|$addr")) {
                $seen["$sha|$addr"] = $true
                Add-Finding "WARN" "git-meta" "git log ($sha)" 0 "commit author/committer email '$($parts[1])' is not a GitHub noreply address"
            }
        }
    }
}

Write-Host "=== Privacy audit summary: HIGH=$highCount WARN=$warnCount ==="
if ($highCount -gt 0) { exit 1 }
if ($Strict -and $warnCount -gt 0) { exit 1 }
exit 0
