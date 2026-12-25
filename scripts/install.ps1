<#
.SYNOPSIS
  Universal multi-agent installer for حِصْن | HISN (Windows PowerShell).
.DESCRIPTION
  Installs the model- and agent-agnostic HISN skill from this repository to ANY AI coding agent
  (Claude Code, OpenAI Codex, Universal ~/.agents/skills, Antigravity/Gemini, Gemini CLI,
  OpenCode, Cursor, GitHub Copilot, Windsurf, or any custom directory via -CustomPath).
  Excludes transient build/test directories (bin, obj, __pycache__).
.EXAMPLE
  .\scripts\install.ps1 -Targets auto -DryRun
  .\scripts\install.ps1 -Targets claude,codex,agents,gemini,opencode,cursor -Mode Copy
  .\scripts\install.ps1 -Targets all -Mode Copy
  .\scripts\install.ps1 -CustomPath "C:\path\to\any-agent\skills\hisn" -Mode Copy
#>
[CmdletBinding()]
param(
    [string[]]$Targets = @("auto"),

    [string]$CustomPath,

    [ValidateSet("Copy", "Junction")]
    [string]$Mode = "Copy",

    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$sourceRoot = Split-Path -Parent $PSScriptRoot
$skillSlug = "hisn"

$targetMap = [ordered]@{
    "agents"     = Join-Path $env:USERPROFILE ".agents\skills\$skillSlug"
    "claude"     = Join-Path $env:USERPROFILE ".claude\skills\$skillSlug"
    "codex"      = Join-Path $env:USERPROFILE ".codex\skills\$skillSlug"
    "gemini"     = Join-Path $env:USERPROFILE ".gemini\config\skills\$skillSlug"
    "gemini-cli" = Join-Path $env:USERPROFILE ".gemini\skills\$skillSlug"
    "opencode"   = Join-Path $env:USERPROFILE ".config\opencode\skills\$skillSlug"
    "cursor"     = Join-Path $env:USERPROFILE ".cursor\skills\$skillSlug"
    "copilot"    = Join-Path $env:USERPROFILE ".copilot\skills\$skillSlug"
    "windsurf"   = Join-Path $env:USERPROFILE ".codeium\windsurf\skills\$skillSlug"
}

$detectRoots = @{
    "agents"     = Join-Path $env:USERPROFILE ".agents"
    "claude"     = Join-Path $env:USERPROFILE ".claude"
    "codex"      = Join-Path $env:USERPROFILE ".codex"
    "gemini"     = Join-Path $env:USERPROFILE ".gemini\config"
    "gemini-cli" = Join-Path $env:USERPROFILE ".gemini"
    "opencode"   = Join-Path $env:USERPROFILE ".config\opencode"
    "cursor"     = Join-Path $env:USERPROFILE ".cursor"
    "copilot"    = Join-Path $env:USERPROFILE ".copilot"
    "windsurf"   = Join-Path $env:USERPROFILE ".codeium\windsurf"
}

$destinations = New-Object System.Collections.Generic.List[object]

if (-not [string]::IsNullOrWhiteSpace($CustomPath)) {
    $destinations.Add([pscustomobject]@{ Name = "custom"; Path = $CustomPath })
}
else {
    $requested = @()
    foreach ($entry in $Targets) {
        foreach ($part in ($entry -split ",")) {
            $clean = $part.Trim().ToLowerInvariant()
            if (-not [string]::IsNullOrEmpty($clean)) { $requested += $clean }
        }
    }
    if ($requested.Count -eq 0) { throw "Specify -Targets (auto, all, or comma-separated list) or -CustomPath." }

    $resolvedNames = New-Object System.Collections.Generic.List[string]
    foreach ($req in $requested) {
        if ($req -eq "all") {
            foreach ($k in $targetMap.Keys) {
                if (-not $resolvedNames.Contains($k)) { $resolvedNames.Add($k) }
            }
        }
        elseif ($req -eq "auto") {
            foreach ($k in $targetMap.Keys) {
                if (Test-Path -LiteralPath $detectRoots[$k]) {
                    if (-not $resolvedNames.Contains($k)) { $resolvedNames.Add($k) }
                }
            }
            # Always include universal ~/.agents/skills standard when auto finds nothing else
            if ($resolvedNames.Count -eq 0) { $resolvedNames.Add("agents") }
        }
        elseif ($targetMap.Contains($req)) {
            if (-not $resolvedNames.Contains($req)) { $resolvedNames.Add($req) }
        }
        else {
            throw "Invalid target '$req'. Allowed: auto, all, $($targetMap.Keys -join ', ') — or use -CustomPath <dir>."
        }
    }

    foreach ($n in $resolvedNames) {
        $destinations.Add([pscustomobject]@{ Name = $n; Path = $targetMap[$n] })
    }
}

$includeItems = @(
    "SKILL.md",
    "AGENTS.md",
    "CLAUDE.md",
    "README.md",
    "THREAT_MODEL.md",
    "SECURITY.md",
    "VERSION",
    "LICENSE",
    "CHANGELOG.md",
    "references",
    "schemas",
    "rules",
    "scripts",
    "templates",
    "test-vectors",
    "evals",
    "docs"
)

foreach ($d in $destinations) {
    $dest = $d.Path
    Write-Host "=== Target: $($d.Name) -> $dest ($Mode) ===" -ForegroundColor Cyan

    if ($DryRun) {
        Write-Host "  [DRY-RUN] Would install HISN ($Mode) from '$sourceRoot' to '$dest'" -ForegroundColor Yellow
        continue
    }

    $parent = Split-Path -Parent $dest
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    if (Test-Path -LiteralPath $dest) {
        $item = Get-Item -LiteralPath $dest -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            cmd /c rmdir "$dest" | Out-Null
        }
        else {
            Remove-Item -LiteralPath $dest -Recurse -Force
        }
    }

    if ($Mode -eq "Junction") {
        New-Item -ItemType Junction -Path $dest -Target $sourceRoot | Out-Null
        Write-Host "  [OK] Created directory junction -> $sourceRoot" -ForegroundColor Green
    }
    else {
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        foreach ($rel in $includeItems) {
            $src = Join-Path $sourceRoot $rel
            if (-not (Test-Path -LiteralPath $src)) { continue }
            $dst = Join-Path $dest $rel
            if ((Get-Item -LiteralPath $src).PSIsContainer) {
                Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
                Get-ChildItem -LiteralPath $dst -Directory -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -in @("bin", "obj", "__pycache__") } |
                    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }
            else {
                Copy-Item -LiteralPath $src -Destination $dst -Force
            }
        }
        Write-Host "  [OK] Copied clean HISN skill package to $dest" -ForegroundColor Green
    }
}
