# Prepares a unique endpoint credential without displaying the token.
# Run as the local Windows account which will operate the Commander agent.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Server,
    [Parameter(Mandatory)] [string] $Identity,
    [string] $Name = $env:COMPUTERNAME,
    [string] $ConfigPath = (Join-Path $env:LOCALAPPDATA 'ConnectionCommander\private\agent.json'),
    [string] $Python = 'python.exe',
    [string] $Executable,
    [string[]] $Services = @()
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$ConfigPath = [IO.Path]::GetFullPath($ConfigPath)
$private = Split-Path -Parent $ConfigPath
if (-not (Test-Path -LiteralPath $private)) {
    New-Item -ItemType Directory -Path $private | Out-Null
}
if ((Get-Item -LiteralPath $private).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'A private configuration folder cannot be a reparse point.'
}
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
function Protect-CommanderPath([string] $Path, [bool] $Directory) {
    if ($Directory) {
        $acl = [System.Security.AccessControl.DirectorySecurity]::new()
        $inherit = 'ContainerInherit,ObjectInherit'
    } else {
        $acl = [System.Security.AccessControl.FileSecurity]::new()
        $inherit = 'None'
    }
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($id in @($owner,$system)) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $id,'FullControl',$inherit,'None','Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
# Never replace credentials in an existing config. Secure only the dedicated
# directory and exact named configuration file, not unrelated user folders.
Protect-CommanderPath $private $true
if (Test-Path -LiteralPath $ConfigPath) {
    if ((Get-Item -LiteralPath $ConfigPath).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Configuration cannot be a reparse point.'
    }
    Protect-CommanderPath $ConfigPath $false
}
$arguments = @('prepare','--config',$ConfigPath,'--server',$Server,'--identity',$Identity,'--name',$Name)
foreach ($svc in $Services) { $arguments += @('--service',$svc) }
if ($Executable) {
    & $Executable @arguments
} else {
    Push-Location $repo
    try { & $Python -m commander.direct_cli @arguments } finally { Pop-Location }
}
if ($LASTEXITCODE -ne 0) { throw 'Endpoint preparation failed.' }
