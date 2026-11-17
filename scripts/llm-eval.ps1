<#
.SYNOPSIS
  Run the labelled-request evaluation against the review model.

.DESCRIPTION
  Reuses the key already stored in WSL (/root/.llm_key) so it is never typed or
  exported by hand. The key is read once into this process, stripped of BOM and
  newlines, and never written to disk or echoed.

  Cost note: the full set is 200 requests. Use -Limit for a cheap first look.

.EXAMPLE
  .\scripts\llm-eval.ps1 -Limit 20
  .\scripts\llm-eval.ps1
#>
[CmdletBinding()]
param(
    [int]$Limit = 0,
    [string]$Provider = "deepseek",
    [string]$Model = "deepseek-flash",
    [string]$PromptVersion = "policy-v1",
    [string]$Labels = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$py = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "venv python not found at $py" }

if (-not $DryRun) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    $raw = & wsl.exe -u root -- bash -c 'cat /root/.llm_key 2>/dev/null' 2>$null
    $ErrorActionPreference = $prev

    $key = ($raw -join "").Trim().Trim([char]0xFEFF)
    if ([string]::IsNullOrWhiteSpace($key)) {
        throw "No key found in WSL at /root/.llm_key. Run .\scripts\real-closure.ps1 once, or write the key there first."
    }
    $env:LLM_ENABLED = "true"
    $env:LLM_PROVIDER = $Provider
    $env:LLM_MODEL = $Model
    $env:LLM_PROMPT_VERSION = $PromptVersion
    $env:LLM_API_KEY = $key
    $key = $null
}

$args = @("tools/llm_eval.py")
if ($DryRun) { $args += "--dry-run" }
if ($Limit -gt 0) { $args += @("--limit", "$Limit") }
if ($Labels) { $args += @("--labels", $Labels) }

Push-Location $repo
try {
    & $py @args
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
