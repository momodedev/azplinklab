[CmdletBinding()]
param(
    [Parameter(Mandatory)][pscredential]$Credential,
    [Parameter(Mandatory)][scriptblock]$GuestScript
)

$ErrorActionPreference = 'Stop'
$subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
$group = 'rg-infra-winmig-apac-v-chengzhiz-poc'
$resource = "/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/m2"
$url = "https://management.azure.com$resource/runCommands/ex1ReplicationGuest?api-version=2024-11-01"
$token = az account get-access-token --subscription $subscription --query accessToken -o tsv
if ($LASTEXITCODE -ne 0 -or !$token) { throw 'Azure CLI authentication failed.' }
$headers = @{ Authorization = "Bearer $token" }
$script = @'
param([string]$GuestSecret, [string]$InvocationId)
$ErrorActionPreference = 'Stop'
$credential = [pscredential]::new('Administrator',(ConvertTo-SecureString $GuestSecret -AsPlainText -Force))
Invoke-Command -VMName LAB-REPLICATION -Credential $credential -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'LAB-REPLICATION') { throw 'Unexpected guest.' }
    __GUEST_SCRIPT__
} | Out-String -Width 200 | Write-Output
'@
$body = @{
    location = 'southeastasia'
    properties = @{
        source = @{ script = $script.Replace('__GUEST_SCRIPT__',$GuestScript.ToString()) }
        protectedParameters = @(@{ name = 'GuestSecret'; value = $Credential.GetNetworkCredential().Password })
        timeoutInSeconds = 3600
        asyncExecution = $false
        # Force execution on subsequent requests with the same script.
        parameters = @(@{ name = 'InvocationId'; value = [guid]::NewGuid().ToString() })
    }
} | ConvertTo-Json -Depth 6 -Compress
$null = Invoke-RestMethod -Uri $url -Method Put -Headers $headers -ContentType 'application/json' -Body $body
$deadline = (Get-Date).AddMinutes(62)
do {
    Start-Sleep 10
    $result = Invoke-RestMethod -Uri ($url + '&$expand=instanceView') -Headers $headers
    $view = $result.properties.instanceView
    if ((Get-Date) -gt $deadline) { throw 'Timed out waiting for managed Run Command.' }
} until ($result.properties.provisioningState -in 'Succeeded','Failed','Canceled')
$view.output
if ($view.error) { Write-Warning $view.error }
if ($view.executionState -ne 'Succeeded' -or $view.exitCode -ne 0) {
    throw "Guest command failed: $($view.executionState) $($view.exitCode) $($view.executionMessage)"
}
