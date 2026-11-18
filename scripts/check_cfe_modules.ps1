# Load the extension (a built .cfe or a generated source directory) into a file infobase of the target configuration
# and compile its modules: /LoadCfg or /LoadConfigFromFiles, /UpdateDBCfg, /CheckModules for the thin client, the
# server and the external connection. build_cfe.ps1 only loads the source into an empty infobase, so modules that
# call the configuration (BSP access groups, form hooks) compile only here.
#
# Usage:
#   scripts/check_cfe_modules.ps1 -Extension dist\MCPToolkit_BUH.cfe -Infobase <file infobase dir> `
#       [-User <infobase user>] [-Designer "C:\Program Files\1cv8\8.3.27.1719\bin\1cv8.exe"]
#
# The infobase is changed: the extension MCPToolkit in it is replaced. Use a copy made for testing.
param(
    [Parameter(Mandatory = $true)] [string] $Extension,
    [Parameter(Mandatory = $true)] [string] $Infobase,
    [string] $User,
    [string] $Designer = 'C:\Program Files\1cv8\8.3.27.1719\bin\1cv8.exe'
)
$ErrorActionPreference = 'Stop'
$log = Join-Path ([IO.Path]::GetTempPath()) ("mcp-check-" + [Guid]::NewGuid().ToString('N') + '.log')

function Invoke-Designer([string] $Step, [string[]] $Arguments) {
    if (Test-Path $log) { Remove-Item $log }
    $all = @('DESIGNER', '/F', "`"$Infobase`"")
    if ($User) { $all += @('/N', "`"$User`"") }
    $all += @('/DisableStartupDialogs', '/DisableStartupMessages', '/Out', "`"$log`"") + $Arguments
    $p = Start-Process -FilePath $Designer -ArgumentList $all -Wait -PassThru -NoNewWindow
    $text = if (Test-Path $log) { Get-Content $log -Encoding UTF8 -Raw } else { '' }
    Write-Output "== $Step exit $($p.ExitCode)"
    if ($text) { Write-Output $text.Trim() }
    if ($p.ExitCode) { throw "$Step failed" }
}

try {
    if ($Extension.EndsWith('.cfe')) {
        Invoke-Designer 'LoadCfg' @('/LoadCfg', "`"$Extension`"", '-Extension', 'MCPToolkit')
    } else {
        Invoke-Designer 'LoadConfigFromFiles' @('/LoadConfigFromFiles', "`"$Extension`"", '-Extension', 'MCPToolkit')
    }
    Invoke-Designer 'UpdateDBCfg' @('/UpdateDBCfg', '-Extension', 'MCPToolkit')
    Invoke-Designer 'CheckModules' @('/CheckModules', '-ThinClient', '-Server', '-ExternalConnection', '-Extension',
                                     'MCPToolkit')
}
finally {
    Remove-Item $log -ErrorAction SilentlyContinue
}
