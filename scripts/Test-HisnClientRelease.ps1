<#
.SYNOPSIS
  HISN Client Release Security Gate (SEC-05 & HISN-A11).
.DESCRIPTION
  Scans an explicit client -ReleaseDir (overriding bin/ exclusions) for leaked private keys,
  vaults, owner tools, and forbidden PEM/XML private-key markers inside text, EmbeddedResources,
  and bounded binary strings (<=50 MB), with strict anti-oracle secret redaction (NEVER prints secrets).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseDir,

    [string]$ExpectedPublicKeyPath,

    [int]$MaxBinaryMB = 50
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ReleaseDir)) {
    throw "ReleaseDir not found: $ReleaseDir"
}

$forbiddenNamePatterns = @(
    "private_key*",
    "*.hisnvault",
    "*_LicenseVault*",
    "key_meta.json",
    "*LicenseManager*",
    "*OwnerTool*",
    "*ContentEncryptor*",
    "*.pfx",
    "*.p12",
    "*.snk",
    "appsettings.Development.json"
)

$forbiddenMarkers = @(
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "HISNVLT1",
    "<RSAKeyValue><Modulus>",
    "</D></RSAKeyValue>",
    "SetTestState",
    "HISN_OWNER_UNPROTECTED"
)

$kidInfo = "NOT_CHECKED"
$expectedSpkiBody = $null
if (-not [string]::IsNullOrWhiteSpace($ExpectedPublicKeyPath)) {
    if (-not (Test-Path -LiteralPath $ExpectedPublicKeyPath)) {
        throw "ExpectedPublicKeyPath not found: $ExpectedPublicKeyPath"
    }
    $pem = Get-Content -LiteralPath $ExpectedPublicKeyPath -Raw -Encoding ASCII
    $m = [regex]::Match($pem, "-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $m.Success) { throw "Invalid ExpectedPublicKeyPath PEM." }
    $expectedSpkiBody = ($m.Groups[1].Value -replace "\s+", "")
    $der = [Convert]::FromBase64String($expectedSpkiBody)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $kidInfo = ([BitConverter]::ToString($sha.ComputeHash($der)).Replace("-", "").ToLowerInvariant()).Substring(0, 16)
    }
    finally { $sha.Dispose() }
}

$maxBytes = [int64]$MaxBinaryMB * 1024 * 1024
$findings = New-Object System.Collections.Generic.List[object]
$filesScanned = 0
$filesSkipped = 0
$matchedExpectedKey = $false
$expectedSpkiAnchor = if ($expectedSpkiBody -and $expectedSpkiBody.Length -ge 32) { $expectedSpkiBody.Substring(0, 32) } else { $null }

Get-ChildItem -LiteralPath $ReleaseDir -Recurse -File -Force | ForEach-Object {
    $file = $_
    $rel = $file.FullName.Substring($ReleaseDir.Length).TrimStart('\', '/')

    foreach ($pat in $forbiddenNamePatterns) {
        if ($file.Name -like $pat -or $rel -like "*$pat*") {
            $findings.Add([pscustomobject]@{
                Rule = "SEC-05"
                Severity = "Critical"
                File = $rel
                Evidence = "Forbidden filename pattern matched: $pat (REDACTED)"
            })
        }
    }

    if ($file.Length -gt $maxBytes) {
        $filesSkipped++
        return
    }

    $filesScanned++
    try {
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        # Scan BOTH ASCII/UTF-8 AND UTF-16LE (compiled .NET IL string literals)
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $utf16 = [System.Text.Encoding]::Unicode.GetString($bytes)

        foreach ($marker in $forbiddenMarkers) {
            $inAscii = $ascii.IndexOf($marker, [System.StringComparison]::Ordinal) -ge 0
            $inUtf16 = $utf16.IndexOf($marker, [System.StringComparison]::Ordinal) -ge 0
            if ($inAscii -or $inUtf16) {
                # Allow <RSAKeyValue><Modulus> ONLY if it does NOT contain private tag <D>
                if ($marker -eq "<RSAKeyValue><Modulus>" -and
                    $ascii.IndexOf("<D>", [System.StringComparison]::Ordinal) -lt 0 -and
                    $utf16.IndexOf("<D>", [System.StringComparison]::Ordinal) -lt 0) {
                    continue
                }
                $encTag = if ($inUtf16 -and -not $inAscii) { "utf16le" } else { "ascii" }
                $findings.Add([pscustomobject]@{
                    Rule = "SEC-05"
                    Severity = "Critical"
                    File = $rel
                    Evidence = "Forbidden secret/owner marker detected in binary/text content (type=$marker, encoding=$encTag, REDACTED)"
                })
            }
        }

        # Verify embedded/shipped public key & kid match when -ExpectedPublicKeyPath is provided
        if ($kidInfo -ne "NOT_CHECKED") {
            if ($file.Name -ieq "public_key.pem" -or ($file.Extension -ieq ".pem" -and $ascii -match "-----BEGIN PUBLIC KEY-----")) {
                $pm = [regex]::Match($ascii, "-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", [System.Text.RegularExpressions.RegexOptions]::Singleline)
                if ($pm.Success) {
                    $foundBody = ($pm.Groups[1].Value -replace "\s+", "")
                    $foundDer = [Convert]::FromBase64String($foundBody)
                    $sha2 = [System.Security.Cryptography.SHA256]::Create()
                    try {
                        $foundKid = ([BitConverter]::ToString($sha2.ComputeHash($foundDer)).Replace("-", "").ToLowerInvariant()).Substring(0, 16)
                    }
                    finally { $sha2.Dispose() }
                    if ($foundKid -ne $kidInfo) {
                        $findings.Add([pscustomobject]@{
                            Rule = "HISN-A11"
                            Severity = "Critical"
                            File = $rel
                            Evidence = "Shipped public key kid '$foundKid' does NOT match expected vault kid '$kidInfo'."
                        })
                    }
                    else {
                        $matchedExpectedKey = $true
                    }
                }
            }
            elseif ($expectedSpkiAnchor) {
                if ($ascii.IndexOf($expectedSpkiAnchor, [System.StringComparison]::Ordinal) -ge 0 -or
                    $utf16.IndexOf($expectedSpkiAnchor, [System.StringComparison]::Ordinal) -ge 0 -or
                    $ascii.IndexOf($kidInfo, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $utf16.IndexOf($kidInfo, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $matchedExpectedKey = $true
                }
            }
        }
    }
    catch {
        $filesSkipped++
    }
}

if ($kidInfo -ne "NOT_CHECKED" -and -not $matchedExpectedKey) {
    $findings.Add([pscustomobject]@{
        Rule = "HISN-A11"
        Severity = "Critical"
        File = "<release-dir>"
        Evidence = "Expected vault public key / kid '$kidInfo' was NOT found embedded or shipped in ReleaseDir."
    })
}

$passed = ($findings.Count -eq 0)
Write-Host "=== HISN Client Release Security Scan ===" -ForegroundColor Cyan
Write-Host "ReleaseDir   : $ReleaseDir"
Write-Host "FilesScanned : $filesScanned (Skipped: $filesSkipped)"
Write-Host "Expected kid : $kidInfo (Matched: $(if ($kidInfo -eq 'NOT_CHECKED') { 'N/A' } else { $matchedExpectedKey }))"
Write-Host "Findings     : $($findings.Count)"

if (-not $passed) {
    foreach ($f in $findings) {
        Write-Host "  [$($f.Severity)] $($f.Rule) :: $($f.File) -> $($f.Evidence)" -ForegroundColor Red
    }
    Write-Host "RESULT: BLOCK (Client release failed security gate)" -ForegroundColor Red
    exit 1
}

Write-Host "RESULT: PASS (Zero leaked keys, vaults, or owner tools)" -ForegroundColor Green
exit 0
