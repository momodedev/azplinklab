#Requires -Version 5.1
<#
.SYNOPSIS
    Skip m2's 19:00 shutdown for one migration night, then restore daily recurrence.
.DESCRIPTION
    ComputeVmShutdownTask requires daily recurrence. Temporarily use an already
    elapsed time so shutdown stays enabled even if the workstation goes offline.
    Arrange Restore for 19:05 China time on SkipDate before applying Skip.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Skip','Restore')]
    [string]$Action,
    [Parameter(Mandatory)]
    [string]$SkipDate
)

$ErrorActionPreference = 'Stop'
$date = [datetime]::ParseExact($SkipDate, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
$now = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([datetime]::UtcNow, 'China Standard Time')
if ($Action -eq 'Skip' -and ($now -lt $date.AddHours(17.25) -or $now -ge $date.AddHours(18.5))) {
    throw 'Skip only between 17:15 and the 18:30 shutdown notification (China time).'
}
if ($Action -eq 'Restore' -and $now -lt $date.AddHours(19).AddMinutes(5)) {
    throw 'Restore no earlier than 19:05 China time on the skipped day.'
}

$subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
$base = "/subscriptions/$subscription/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc/providers"
$uri = "https://management.azure.com$base/Microsoft.DevTestLab/schedules/shutdown-computevm-m2?api-version=2018-09-15"
$token = az account get-access-token --subscription $subscription --query accessToken -o tsv
if ($LASTEXITCODE -or !$token) { throw 'Azure CLI sign-in failed.' }
$headers = @{ Authorization = "Bearer $token" }

function Get-ShutdownTime($Schedule) {
    $p = $Schedule.properties
    if ($p.targetResourceId -ne "$base/Microsoft.Compute/virtualMachines/m2" -or
        $p.taskType -ne 'ComputeVmShutdownTask' -or $p.timeZoneId -ne 'China Standard Time' -or
        $p.status -ne 'Enabled' -or $p.provisioningState -ne 'Succeeded' -or $p.hourlyRecurrence -or
        $p.weeklyRecurrence -or $p.dailyRecurrence.time -notin '1900','1700' -or
        $p.notificationSettings.hasWebhook) { throw 'Unexpected m2 schedule. Check it manually.' }
    return $p.dailyRecurrence.time
}

$schedule = Invoke-RestMethod -Uri $uri -Headers $headers
$desired = if ($Action -eq 'Skip') { '1700' } else { '1900' }
if ((Get-ShutdownTime $schedule) -eq $desired) {
    Write-Output "m2 already has daily shutdown at $desired China time."
    return
}
if (!$PSCmdlet.ShouldProcess('m2 19:00 China time', "$Action shutdown for $SkipDate ($desired)")) { return }
$p = $schedule.properties
$settings = @{
    targetResourceId = $p.targetResourceId; taskType = $p.taskType
    timeZoneId = $p.timeZoneId; status = $p.status; notificationSettings = $p.notificationSettings
    dailyRecurrence = @{ time = $desired }
}
$body = @{ location = $schedule.location; tags = $schedule.tags; properties = $settings } | ConvertTo-Json -Depth 6
$null = Invoke-RestMethod -Uri $uri -Headers $headers -Method Put -ContentType 'application/json' -Body $body
$updated = Invoke-RestMethod -Uri $uri -Headers $headers
if ((Get-ShutdownTime $updated) -ne $desired -or
    $updated.properties.notificationSettings.emailRecipient -ne $p.notificationSettings.emailRecipient -or
    $updated.properties.notificationSettings.status -ne $p.notificationSettings.status -or
    $updated.properties.notificationSettings.timeInMinutes -ne $p.notificationSettings.timeInMinutes) {
    throw 'The m2 shutdown schedule or its notification settings did not verify.'
}
Write-Output "Verified m2: daily at $desired China time. Action: $Action ($SkipDate)."
