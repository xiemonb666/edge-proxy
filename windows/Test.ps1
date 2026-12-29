# Pure offline checks. No CMD files, real profiles or user credentials are required.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'Build.ps1')

function Invoke-EdgePreviewTest {
    param([string]$Arguments, [int]$Expected = 0)
    $test = New-Object System.Diagnostics.Process
    $test.StartInfo.FileName = Join-Path $PSScriptRoot 'EdgeConsole.exe'
    $test.StartInfo.WorkingDirectory = $PSScriptRoot
    $test.StartInfo.UseShellExecute = $false
    $test.StartInfo.CreateNoWindow = $true
    $test.StartInfo.Arguments = $Arguments
    $test.StartInfo.RedirectStandardInput = $true
    $test.StartInfo.RedirectStandardOutput = $true
    $test.StartInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
    try {
        if (-not $test.Start()) { throw 'Failed to start preview test' }
        $test.StandardInput.Close()
        $read = $test.StandardOutput.ReadToEndAsync()
        if (-not $test.WaitForExit(10000)) {
            $test.Kill()
            throw 'Noninteractive preview timed out'
        }
        if ($test.ExitCode -ne $Expected) { throw "Unexpected exit code $($test.ExitCode)" }
        $text = $read.GetAwaiter().GetResult()
        if ($text -match '[\x00-\x09\x0B\x0C\x0E-\x1F\uFFFD]') { throw 'Unexpected terminal escape or damaged text' }
        return $text
    }
    finally { $test.Dispose() }
}

if ((Invoke-EdgePreviewTest '--self-test') -notmatch '^PASS 8 tools') { throw 'Self-test failed' }
$preview = Invoke-EdgePreviewTest '--preview'
if ($preview -cne (Invoke-EdgePreviewTest '')) { throw 'Redirected default output must only preview the menu' }
foreach ($columns in 20,24,32,40,54,63,80,120,240) {
    $menu = Invoke-EdgePreviewTest "--preview $columns"
    if ($menu -notmatch '[\u4E00-\u9FFF]' -or $menu -notmatch 'Edge Proxy' -or $menu -notmatch 'Enter') {
        throw 'Missing menu text'
    }
    if ([regex]::Matches($menu, '(?m)^[> ] [1-8]  ').Count -ne 8) { throw 'Missing menu entries' }
    foreach ($line in ($menu -split '\r?\n')) {
        if (($line -replace '[^\x00-\x7F]', '..').Length -ge $columns) { throw 'Line too wide' }
    }
}
foreach ($invalid in '--preview 19','--preview 241','--preview 80 extra','--self-test 1','1','--unknown') {
    $null = Invoke-EdgePreviewTest $invalid 2
}
Write-Output 'PASS offline build, navigation, command construction, redirects, 9 widths and invalid arguments'
