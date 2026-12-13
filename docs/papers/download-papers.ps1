#Requires -Version 5.1
<#
.SYNOPSIS
  Download open-access (arXiv) papers related to the LLM firewall project.

.DESCRIPTION
  Run this on a machine that can reach arXiv. Default proxy is the local browser
  proxy 127.0.0.1:7897. Only open-access arXiv PDFs are downloaded; IEEE /
  Springer papers are paywalled and are not handled here.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\docs\papers\download-papers.ps1
  powershell -ExecutionPolicy Bypass -File .\docs\papers\download-papers.ps1 -Proxy http://127.0.0.1:1080
  powershell -ExecutionPolicy Bypass -File .\docs\papers\download-papers.ps1 -NoProxy
#>
[CmdletBinding()]
param(
    [string]$Proxy = 'http://127.0.0.1:7897',
    [switch]$NoProxy,
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 defaults to TLS 1.0; arXiv needs 1.2+.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}
catch {
    Write-Host 'warn: could not force TLS 1.2, continuing' -ForegroundColor DarkYellow
}

if (-not $OutDir) {
    $OutDir = Join-Path $PSScriptRoot 'pdf'
}
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$papers = @(
    @{ Id = '2510.00311'; File = '2025-CORTEX-alert-triage.pdf';                 Title = 'CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage' }
    @{ Id = '2503.18813'; File = '2025-CaMeL-prompt-injection-by-design.pdf';     Title = 'Defeating Prompt Injections by Design (CaMeL)' }
    @{ Id = '2406.13352'; File = '2024-AgentDojo-prompt-injection-benchmark.pdf'; Title = 'AgentDojo: prompt injection benchmark for LLM agents' }
    @{ Id = '2404.13161'; File = '2024-CyberSecEval2.pdf';                        Title = 'CyberSecEval 2: cybersecurity evaluation suite for LLMs' }
    @{ Id = '2405.04760'; File = '2024-LLM4Security-systematic-review.pdf';       Title = 'Large Language Models for Cyber Security: A Systematic Literature Review' }
    @{ Id = '2507.04752'; File = '2025-LLM-for-NIDS.pdf';                         Title = 'Large Language Models for Network Intrusion Detection Systems' }
)

function Test-Pdf {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $false }
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $buf = New-Object byte[] 5
        $n = $fs.Read($buf, 0, 5)
        if ($n -lt 5) { return $false }
        return [System.Text.Encoding]::ASCII.GetString($buf) -eq '%PDF-'
    }
    finally {
        $fs.Dispose()
    }
}

$results = @()
foreach ($p in $papers) {
    $out = Join-Path $OutDir $p.File
    $ok = $false
    $lastUrl = ''
    $lastErr = ''

    foreach ($base in @('https://arxiv.org/pdf/', 'https://export.arxiv.org/pdf/')) {
        $lastUrl = "$base$($p.Id)"
        $req = @{
            Uri             = $lastUrl
            OutFile         = $out
            UseBasicParsing = $true
            TimeoutSec      = 120
        }
        if (-not $NoProxy -and $Proxy) {
            $req['Proxy'] = $Proxy
        }

        try {
            Invoke-WebRequest @req
            if (Test-Pdf -Path $out) {
                $ok = $true
                break
            }
            $lastErr = 'downloaded file is not a PDF (proxy block page?)'
        }
        catch {
            $lastErr = $_.Exception.Message
        }
    }

    $kb = 0
    if (Test-Path $out) { $kb = [math]::Round((Get-Item $out).Length / 1KB) }
    if (-not $ok) {
        Remove-Item $out -ErrorAction SilentlyContinue
        $kb = 0
    }

    if ($ok) {
        $status = 'OK'
    }
    else {
        $status = 'FAIL'
    }

    $results += [pscustomobject]@{
        Status = $status
        KB     = $kb
        Id     = $p.Id
        File   = $p.File
    }

    if ($ok) {
        Write-Host ("[OK]   {0} ({1} KB)" -f $p.File, $kb) -ForegroundColor Green
    }
    else {
        Write-Host ("[FAIL] {0} -> {1}" -f $p.Id, $lastUrl) -ForegroundColor Red
        Write-Host ("       {0}" -f $lastErr) -ForegroundColor DarkYellow
    }
}

$results | Format-Table -AutoSize

$okCount = 0
foreach ($r in $results) { if ($r.Status -eq 'OK') { $okCount++ } }
Write-Host ("Done: {0}/{1} downloaded into {2}" -f $okCount, $results.Count, $OutDir)

Write-Host ''
Write-Host 'Paywalled (IEEE / Springer) - not downloaded, use a library subscription:' -ForegroundColor Cyan
Write-Host '  PACE               https://ieeexplore.ieee.org/document/11401967   policy verification'
Write-Host '  Neural Synthesis   https://ieeexplore.ieee.org/document/11620116   LM-generated countermeasures'
Write-Host '  FireAI             https://ieeexplore.ieee.org/document/11399441   dynamic firewall policies'
Write-Host '  CAGE-2 LLM         https://ieeexplore.ieee.org/document/10991969   autonomous cyber defense'
Write-Host '  Let the Alerts Speak  https://dl.acm.org/doi/10.1007/978-3-032-35579-9_19'
