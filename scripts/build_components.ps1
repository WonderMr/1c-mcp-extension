# Build the toolkit's native components for Windows and copy them to <Out>\<Component>\<platform file>,
# the layout generator/gen_extension.py --components expects.
# Usage: scripts/build_components.ps1 -Out components -Arch x64|Win32
param(
    [Parameter(Mandatory = $true)] [string] $Out,
    [Parameter(Mandatory = $true)] [ValidateSet('x64', 'Win32')] [string] $Arch
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$platformFile = if ($Arch -eq 'x64') { 'windows-x86_64.dll' } else { 'windows-i386.dll' }
$components = 'MCPHttpTransport', 'ToonConverter', 'QueryLineageAnalyzer', 'RegexHelper', 'SyntaxHelpReader', 'ScreenCapture'
New-Item -ItemType Directory -Force $Out | Out-Null
foreach ($component in $components) {
    $src = Join-Path $root "toolkit/native_components/$component"
    $build = Join-Path ([IO.Path]::GetTempPath()) "build-$component-$Arch"
    if (Test-Path $build) { Remove-Item -Recurse -Force $build }
    Write-Host "=== $component -> $platformFile"
    cmake -S $src -B $build -A $Arch
    if ($LASTEXITCODE) { throw "cmake configure failed: $component" }
    cmake --build $build --config Release
    if ($LASTEXITCODE) { throw "cmake build failed: $component" }
    $dll = Get-ChildItem $build -Recurse -Filter "$component.dll" | Where-Object { $_.FullName -match '\\Release\\' } | Select-Object -First 1
    if (-not $dll) { throw "no $component.dll in $build" }
    $target = Join-Path $Out $component
    New-Item -ItemType Directory -Force $target | Out-Null
    Copy-Item $dll.FullName (Join-Path $target $platformFile)
}
Get-ChildItem -Recurse $Out | Select-Object FullName, Length
