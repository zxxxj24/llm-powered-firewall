<#
.SYNOPSIS
  Run the real-model closure in the WSL lab. Prompts for the API key once,
  stores it inside WSL at /root/.llm_key (mode 600), never again.

.DESCRIPTION
  The key is read with Read-Host -AsSecureString, so it does not appear in the
  command line, in PowerShell history, or in this repo. It is piped to WSL via
  stdin, so it never shows up in a process list either.

.EXAMPLE
  .\scripts\real-closure.ps1
#>
[CmdletBinding()]
param(
    [string]$Provider = "deepseek",
    [string]$Model = "deepseek-chat",
    [string]$PromptVersion = "policy-v1",
    [switch]$ResetKey
)

$ErrorActionPreference = "Stop"

$repoWindows = Split-Path -Parent $PSScriptRoot
$repoWsl = "/mnt/" + ($repoWindows.Substring(0, 1).ToLower()) + ($repoWindows.Substring(2) -replace '\\', '/')
$labScript = "$repoWsl/gateway/lab/test-llm-real-closure.sh"

if (-not (Test-Path (Join-Path $repoWindows "gateway/lab/test-llm-real-closure.sh"))) {
    throw "Cannot find gateway/lab/test-llm-real-closure.sh under $repoWindows"
}

function Test-KeyPresent {
    $out = & wsl.exe -u root -- bash -c '[ -s /root/.llm_key ] && echo present || echo missing' 2>$null
    return (($out | Select-Object -Last 1) -eq "present")
}

function Set-Key {
    Write-Host "DeepSeek API key (input is hidden, stored only inside WSL):" -ForegroundColor Cyan
    $secure = Read-Host -AsSecureString
    if (-not $secure -or $secure.Length -eq 0) { throw "No key entered." }

    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }

    $plain | & wsl.exe -u root -- bash -c 'cat > /root/.llm_key && chmod 600 /root/.llm_key'
    if ($LASTEXITCODE -ne 0) { throw "Failed to write /root/.llm_key" }
    $plain = $null

    if (-not (Test-KeyPresent)) { throw "Key file still missing after write." }
    Write-Host "Key saved to /root/.llm_key (mode 600). It will not be asked again." -ForegroundColor Green
}

if ($ResetKey -or -not (Test-KeyPresent)) {
    Set-Key
}

Write-Host "Running real-model closure (lab must already be up)..." -ForegroundColor Cyan
$env:LLM_PROVIDER = $Provider
$env:LLM_MODEL = $Model
$env:LLM_PROMPT_VERSION = $PromptVersion

& wsl.exe -u root -- env `
    "LLM_PROVIDER=$Provider" `
    "LLM_MODEL=$Model" `
    "LLM_PROMPT_VERSION=$PromptVersion" `
    bash $labScript
$code = $LASTEXITCODE

Write-Host ""
if ($code -eq 0) {
    Write-Host "PASS - evidence written to docs/evidence/step4/" -ForegroundColor Green
} elseif ($code -eq 2) {
    Write-Host "SKIPPED - nothing was called" -ForegroundColor Yellow
} else {
    Write-Host "FAIL - see the output above; evidence was still recorded" -ForegroundColor Red
}
exit $code
