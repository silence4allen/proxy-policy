param(
    [Parameter(Mandatory=$true)][string]$Vault,
    [Parameter(Mandatory=$true)][string]$Identity,
    [Parameter(Mandatory=$true)][string]$Runtime,
    [Parameter(Mandatory=$true)][string]$Core,
    [string]$Age = 'age',
    [string]$CoreData,
    [switch]$Refresh
)
$ErrorActionPreference = 'Stop'
$taskArgs = @((Join-Path $PSScriptRoot '../proxy_policy.py'), 'build', '--input-age', $Vault,
    '--identity', $Identity, '--runtime', $Runtime, '--core', $Core, '--age', $Age, '--channel', 'test')
if ($CoreData) { $taskArgs += @('--core-data', $CoreData) }
if ($Refresh) { $taskArgs += '--refresh' }
& python @taskArgs
if ($LASTEXITCODE -ne 0) { throw 'Generation failed; previous release retained.' }
