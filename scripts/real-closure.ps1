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
    [string]$Model = "deepseek-flash",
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
    # wsl.exe writes its "localhost proxy" notice to stderr; with
    # $ErrorActionPreference = 'Stop' that notice would abort the script, so the
    # native call runs under 'SilentlyContinue' and we judge by stdout only.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    try {
        $out = & wsl.exe -u root -- bash -c '[ -s /root/.llm_key ] && echo present || echo missing' 2>&1
    } finally {
        $ErrorActionPreference = $prev
    }
    $marker = $out | Where-Object { "$_" -match '^\s*(present|missing)\s*$' } | Select-Object -Last 1
    return ("$marker".Trim() -eq "present")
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

    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    # PowerShell 5.1 pipes strings as UTF-8 *with BOM*; a BOM inside the key
    # breaks the Authorization header downstream. Force BOM-less output.
    $prevEncoding = $OutputEncoding
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    try {
        $plain | & wsl.exe -u root -- bash -c 'cat > /root/.llm_key && chmod 600 /root/.llm_key' 2>&1 | Out-Null
        $code = $LASTEXITCODE
    } finally {
        $OutputEncoding = $prevEncoding
        $ErrorActionPreference = $prev
    }
    $plain = $null
    if ($code -ne 0) { throw "Failed to write /root/.llm_key (exit $code)" }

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

# wsl.exe always emits its proxy notice on stderr; keep that from aborting a
# long-running step and judge the outcome by the exit code instead.
$ErrorActionPreference = 'Continue'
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
