param([Parameter(Mandatory=$true)][string]$Executable)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executable).Path
$mt = Get-ChildItem (Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Windows Kits/10/bin/*/x64/mt.exe') | Sort-Object FullName -Descending | Select-Object -First 1
if (!$mt) { throw 'Manifest tool missing' }
$manifest = Join-Path $env:RUNNER_TEMP ('swcompat-policy-' + [Guid]::NewGuid().ToString('N') + '.manifest')
try {
    & $mt.FullName "-inputresource:$exe;#1" "-out:$manifest" -nologo
    if ($LASTEXITCODE -ne 0) { throw 'Manifest extraction failed' }
    [xml]$xml = Get-Content -LiteralPath $manifest
    $level = $xml.SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
    if (!$level -or $level.GetAttribute('level') -ne 'highestAvailable' -or $level.GetAttribute('uiAccess') -ne 'false') { throw 'Unexpected policy host manifest' }
    Write-Output 'SWCOMPAT_POLICY_HOST_MANIFEST=VERIFIED'
} finally {
    if (Test-Path -LiteralPath $manifest) { Remove-Item -LiteralPath $manifest -Force }
}
