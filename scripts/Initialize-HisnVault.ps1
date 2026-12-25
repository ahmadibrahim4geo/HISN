<#
.SYNOPSIS
  Initialize an encrypted HISN-VAULT-V1 owner-only signing vault (never plaintext, never Base64 XML).
.DESCRIPTION
  Wraps Hisn.LicenseManager.Cli (or creates a DPAPI-encrypted vault via .NET) outside src/ and Git.
  Requires -Force to replace an existing vault and archives the prior vault automatically.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$VaultPath,

    [Parameter(Mandatory = $true)]
    [string]$ProductId,

    [ValidateSet("dpapi_current_user", "aes256gcm_pbkdf2")]
    [string]$Mode = "dpapi_current_user",

    [ValidateSet(2048, 4096)]
    [int]$KeyBits = 2048,

    [string]$CliProjectPath = $(Join-Path (Split-Path -Parent $PSScriptRoot) "templates\dotnet-multi\Hisn.LicenseManager.Cli\Hisn.LicenseManager.Cli.csproj"),

    [switch]$Force
)

$ErrorActionPreference = "Stop"

if ((Test-Path -LiteralPath (Join-Path $VaultPath "private_key.hisnvault")) -and -not $Force) {
    throw "HISN VAULT EXISTS at '$VaultPath'. Back up first and pass -Force ONLY if you intentionally want a new key pair."
}

$cliArgs = @("run", "--project", $CliProjectPath, "-c", "Release", "--", "vault-init", "--vault", $VaultPath, "--product", $ProductId, "--mode", $Mode, "--bits", "$KeyBits")
if ($Force) { $cliArgs += "--force" }

if ($Mode -eq "aes256gcm_pbkdf2") {
    $sec = Read-Host "Enter strong vault password (min 12 chars)" -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $plainPw = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        if ($plainPw.Length -lt 12) { throw "Vault password must be at least 12 characters." }
        # Pass vault password securely via stdin (--password-stdin), NEVER on the process command line!
        $cliArgs += "--password-stdin"
        $plainPw | & dotnet @cliArgs
    }
    finally {
        $plainPw = $null
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}
else {
    & dotnet @cliArgs
}

if ($LASTEXITCODE -ne 0) { throw "HISN vault initialization failed (exit $LASTEXITCODE)." }
Write-Host "IMPORTANT: Back up '$VaultPath' immediately to two offline encrypted locations." -ForegroundColor Yellow
