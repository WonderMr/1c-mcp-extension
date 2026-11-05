# Build MCPToolkit.cfe for a target configuration with 1C Designer, in a temporary file infobase.
#
# Usage:
#   scripts/build_cfe.ps1 -Designer "C:\Program Files\1cv8\8.3.27.1719\bin\1cv8.exe" `
#       -Components <dir from the CI artifact components-all> -BaseConfig <XML dump of the configuration> `
#       -Out dist\MCPToolkit.cfe
#
# A .cfe saved by a newer platform may not load into an older one: build with the oldest platform you support.
# Without -BaseConfig the extension gets a placeholder language; Designer offers to fix it when you load the .cfe.
param(
    [Parameter(Mandatory = $true)] [string] $Designer,
    [Parameter(Mandatory = $true)] [string] $Out,
    [string] $Components,
    [string] $BaseConfig,
    [string] $Version
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) ("mcp-cfe-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
try {
    $genArgs = @("$root\generator\gen_extension.py", '--out', "$work\src")
    if ($Components) { $genArgs += @('--components', $Components, '--require-platforms', '6') }
    if ($BaseConfig) { $genArgs += @('--base-config', $BaseConfig) }
    if ($Version) { $genArgs += @('--version', $Version) }
    python @genArgs
    if ($LASTEXITCODE) { throw 'generator failed' }

    function Invoke-Designer([string[]] $Arguments) {
        $log = "$work\designer.log"
        $p = Start-Process -FilePath $Designer -ArgumentList $Arguments -Wait -PassThru -NoNewWindow
        $text = if (Test-Path $log) { Get-Content $log -Encoding UTF8 -Raw } else { '' }
        if ($p.ExitCode) { throw "Designer exit $($p.ExitCode): $text" }
        if ($text) { Write-Host $text }
    }
    $common = @('/DisableStartupDialogs', '/DisableStartupMessages', '/Out', "`"$work\designer.log`"")
    Invoke-Designer (@('CREATEINFOBASE', "File=`"$work\ib`"") + @('/Out', "`"$work\designer.log`""))
    Invoke-Designer (@('DESIGNER', '/F', "`"$work\ib`"") + $common + @('/LoadConfigFromFiles', "`"$work\src`"", '-Extension', 'MCPToolkit'))
    # Relative to the current PowerShell location: [IO.Path]::GetFullPath uses the process directory instead
    $target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
    New-Item -ItemType Directory -Force (Split-Path -Parent $target) | Out-Null
    Invoke-Designer (@('DESIGNER', '/F', "`"$work\ib`"") + $common + @('/DumpCfg', "`"$target`"", '-Extension', 'MCPToolkit'))
    Get-Item $target | Select-Object FullName, Length
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
