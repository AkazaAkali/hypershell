# Sample a controller with the specified number of already-running proxy jobs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][int]$ControllerId,
    [Parameter(Mandatory)][ValidateSet(1, 4, 16)][int]$Jobs
)
$ErrorActionPreference = 'Stop'
$controller = Get-Process -Id $ControllerId
$gateways = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $ControllerId AND Name = 'gateway.exe'" |
    ForEach-Object { Get-Process -Id $_.ProcessId })
$all = @($controller) + $gateways
[pscustomobject]@{
    Jobs = $Jobs
    ControllerId = $ControllerId
    GatewayCount = $gateways.Count
    ControllerPrivateBytes = $controller.PrivateMemorySize64
    ControllerWorkingSet = $controller.WorkingSet64
    TotalPrivateBytes = ($all | Measure-Object PrivateMemorySize64 -Sum).Sum
    TotalWorkingSet = ($all | Measure-Object WorkingSet64 -Sum).Sum
}
