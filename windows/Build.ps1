# Windows PowerShell 5.1+ or PowerShell 7, .NET Framework 4.5+.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$compiler = Join-Path ([Environment]::GetFolderPath('Windows')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'The Windows .NET Framework C# compiler was not found.'
}
$source = Join-Path $PSScriptRoot 'EdgeConsole.cs'
$output = Join-Path $PSScriptRoot 'EdgeConsole.exe'
$previousTemp = $env:TEMP
$previousTmp = $env:TMP
try {
    $env:TEMP = $PSScriptRoot
    $env:TMP = $PSScriptRoot
    & $compiler /nologo /noconfig /r:System.dll /target:exe /platform:anycpu /optimize+ /warnaserror+ /langversion:5 /codepage:65001 "/out:$output" $source
    if ($LASTEXITCODE -ne 0) { throw "Compiler exit code $LASTEXITCODE" }
}
finally {
    $env:TEMP = $previousTemp
    $env:TMP = $previousTmp
}
