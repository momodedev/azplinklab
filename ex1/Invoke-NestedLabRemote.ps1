#Requires -Version 5.1
<#
.SYNOPSIS
    Runs a lab step on the Hyper-V host (Azure VM m2) from a workstation through Azure Run Command.
.DESCRIPTION
    Packs this toolkit (step scripts, module, configuration and templates) into the Run Command payload,
    extracts it to <RemoteRoot>\scripts on m2 and runs the selected step there as SYSTEM, so no inbound
    management port (WinRM/SSH) has to be opened. Secrets are passed as Run Command parameters read from
    temporary files that are deleted right after the call; they are never embedded in the payload.
    Run Command returns only the last 4 KB of output and allows one command at a time per VM. Full logs
    stay in <RemoteRoot>\logs on m2; use -Step Status to list the lab VMs and tail the newest log.
    Requires Azure CLI signed in to the subscription that contains m2.
.EXAMPLE
    .\Invoke-NestedLabRemote.ps1 -Step Prereq
.EXAMPLE
    $pw = Read-Host -AsSecureString 'Guest password'
    .\Invoke-NestedLabRemote.ps1 -Step Windows -GuestPassword $pw
.EXAMPLE
    .\Invoke-NestedLabRemote.ps1 -Step Status -LogFilter '03-*' -Tail 40
.EXAMPLE
    .\Invoke-NestedLabRemote.ps1 -Step Status -Console -TargetVM LAB-RHEL10   # read a VM console as text (OCR)
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Push', 'Status', 'Prereq', 'Media', 'Windows', 'Linux', 'Validate', 'Evidence', 'Checkpoint', 'Deploy', 'Remove')]
    [string]$Step,
    [string]$ResourceGroup = 'rg-infra-winmig-apac-v-chengzhiz-poc',
    [string]$VMName = 'm2',
    [string]$Subscription,
    # Lab VMs to act on (passed as -VMName to steps that support it).
    [string[]]$TargetVM,
    [string[]]$Media,
    [string]$Label,
    [string]$CheckpointName,
    [switch]$Rebuild,
    [switch]$SkipWindows,
    [switch]$SkipLinux,
    [Security.SecureString]$GuestPassword,
    [Security.SecureString]$RedHatOfflineToken,
    [string]$RemoteRoot = 'D:\NestedLab',
    [string]$LogFilter = '*',
    [ValidateRange(5, 200)][int]$Tail = 30,
    # With -Step Status: also print the OCR'd console text of the running lab VMs (or -TargetVM).
    [switch]$Console,
    # Start the step as an independent process on m2 and return at once (no 90-minute Run Command limit);
    # follow it with -Step Status.
    [switch]$Detach,
    [int]$TimeoutMinutes = 95
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking

$stepScripts = @{
    Push = ''; Status = '#status'; Prereq = '00-Test-HostPrerequisites.ps1'; Media = '01-Get-LabMedia.ps1'
    Windows = '02-New-LabWindowsVM.ps1'; Linux = '03-New-LabLinuxVM.ps1'; Validate = '04-Test-LabConnectivity.ps1'
    Evidence = '05-Get-LinuxIdentityEvidence.ps1'; Checkpoint = '06-New-LabCheckpoint.ps1'
    Deploy = 'Deploy-NestedLab.ps1'; Remove = 'Remove-NestedLab.ps1'
}

# Non-secret step arguments; the remote side drops the ones a step does not declare.
$stepArguments = [ordered]@{}
if ($TargetVM) { $stepArguments.VMName = $TargetVM }
if ($Media) { $stepArguments.Media = $Media }
if ($Label) { $stepArguments.Label = $Label }
if ($CheckpointName) { $stepArguments.CheckpointName = $CheckpointName }
if ($Rebuild) { $stepArguments.Rebuild = $true }
if ($SkipWindows) { $stepArguments.SkipWindows = $true }
if ($SkipLinux) { $stepArguments.SkipLinux = $true }
if ($Step -eq 'Remove') {
    # Deleting VMs on m2 is confirmed locally; -WhatIf is forwarded so m2 lists what would be deleted.
    if ($WhatIfPreference) { $stepArguments.WhatIf = $true }
    else {
        $scope = if ($TargetVM) { $TargetVM -join ', ' } else { 'ALL lab VMs' }
        if (-not $PSCmdlet.ShouldProcess("$scope on $VMName", 'Delete VMs, checkpoints and virtual disks')) { return }
    }
}
$argumentsJson = ''
if ($stepArguments.Count -gt 0) { $argumentsJson = ($stepArguments | ConvertTo-Json -Compress) -replace "'", "''" }

# Toolkit payload (zip, base64).
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$files = @(Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object { '.ps1', '.psm1', '.psd1' -contains $_.Extension }) +
@(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'templates') -File)
$buffer = New-Object IO.MemoryStream
$archive = New-Object IO.Compression.ZipArchive($buffer, [IO.Compression.ZipArchiveMode]::Create, $true)
foreach ($file in $files) {
    $entryName = $file.FullName.Substring($PSScriptRoot.TrimEnd('\').Length + 1) -replace '\\', '/'
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entryName, [IO.Compression.CompressionLevel]::Optimal)
}
$archive.Dispose()
$payload = [Convert]::ToBase64String($buffer.ToArray())

$bootstrap = @'
param([string]$GuestPassword, [string]$RedHatOfflineToken)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = '__ROOT__'
$stepFile = '__STEP__'
$argumentsJson = '__ARGS__'
$payload = '__PAYLOAD__'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $scripts = Join-Path $root 'scripts'
    # Re-extract only when the toolkit changed, and never under a running detached step.
    $payloadHash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($payload))).Replace('-', '')
    $marker = Join-Path $scripts '.payload-sha256'
    $detached = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*nestedlab-detached-*' })
    if (-not (Test-Path -LiteralPath $marker) -or [IO.File]::ReadAllText($marker).Trim() -ne $payloadHash) {
        if ($detached.Count -gt 0 -and (Test-Path -LiteralPath $scripts)) {
            if ($stepFile -ne '#status') { throw 'A detached NestedLab step is still running; wait for it to finish (-Step Status) before running another step.' }
            'Toolkit on m2 is older than this copy; it is refreshed after the detached step finishes.'
        }
        else {
            if (Test-Path -LiteralPath $scripts) { Remove-Item -LiteralPath $scripts -Recurse -Force }
            New-Item -ItemType Directory -Path $scripts -Force | Out-Null
            $zip = Join-Path $env:TEMP ('nestedlab-{0}.zip' -f [guid]::NewGuid())
            [IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String($payload))
            [IO.Compression.ZipFile]::ExtractToDirectory($zip, $scripts)
            Remove-Item -LiteralPath $zip -Force
            [IO.File]::WriteAllText($marker, $payloadHash)
        }
    }
    if ($stepFile -eq '') { "NESTEDLAB-RESULT exit=0 (toolkit extracted to $scripts)"; exit 0 }
    if ($stepFile -eq '#status') {
        foreach ($process in $detached) {
            'Detached step running: PID {0}, {1}, started {2:u}' -f $process.ProcessId, ([regex]::Match($process.CommandLine, 'nestedlab-detached-(.+?)-\d{14}\.ps1').Groups[1].Value), $process.CreationDate.ToUniversalTime()
        }
        if ($detached.Count -eq 0) { 'No detached NestedLab step is running.' }
        $vms = @(Get-VM | Where-Object { $_.Notes -like '*NestedLab.*' })
        foreach ($vm in $vms) {
            $stage = if ($vm.Notes -match 'NestedLab\.Stage=(\S+)') { $Matches[1] } else { '' }
            $ips = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { $_.IPAddresses } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) -join ','
            '{0,-16} {1,-8} up {2,6:N0} min  {3,-13} stage={4}' -f $vm.Name, $vm.State, $vm.Uptime.TotalMinutes, $ips, $stage
        }
        if ($vms.Count -eq 0) { 'No NestedLab VMs on this host.' }
        if ('__CONSOLE__' -eq 'True') {
            Import-Module (Join-Path $scripts 'NestedLab.psm1') -DisableNameChecking
            $targets = @('__TARGETS__'.Split(',') | Where-Object { $_ })
            foreach ($vm in @($vms | Where-Object { $_.State -eq 'Running' })) {
                if ($targets.Count -gt 0 -and $targets -notcontains $vm.Name) { continue }
                "---- console of $($vm.Name) (OCR, last 15 lines)"
                $text = Get-LabVMConsoleText -VMName $vm.Name
                if ($null -eq $text) { '(OCR unavailable)' }
                elseif (-not $text.Trim()) { '(no text recognized; the console is blank or asleep)' }
                else { @($text -split "`n") | Select-Object -Last 15 }
            }
        }
        $logs = @(Get-ChildItem -LiteralPath (Join-Path $root 'logs') -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '__FILTER__' } | Sort-Object LastWriteTime -Descending)
        if ($logs.Count -gt 0) {
            'Recent logs: ' + (($logs | Select-Object -First 4 | ForEach-Object { $_.Name }) -join ', ')
            "---- tail of $($logs[0].Name)"
            Get-Content -LiteralPath $logs[0].FullName -Tail __TAIL__ | ForEach-Object { if ($_.Length -gt 160) { $_.Substring(0, 160) } else { $_ } }
        }
        'NESTEDLAB-RESULT exit=0'
        exit 0
    }
    $target = Join-Path $scripts $stepFile
    $declared = @((Get-Command -Name $target).Parameters.Keys)
    $splat = @{}
    if ($argumentsJson) {
        foreach ($property in ($argumentsJson | ConvertFrom-Json).PSObject.Properties) {
            if ($declared -notcontains $property.Name) { continue }
            $value = $property.Value
            if ($value -is [object[]]) { $value = [string[]]$value }
            $splat[$property.Name] = $value
        }
    }
    if ($GuestPassword -and $declared -contains 'GuestPassword') { $splat.GuestPassword = ConvertTo-SecureString -String $GuestPassword -AsPlainText -Force }
    if ($RedHatOfflineToken -and $declared -contains 'RedHatOfflineToken') { $splat.RedHatOfflineToken = ConvertTo-SecureString -String $RedHatOfflineToken -AsPlainText -Force }
    if ($declared -contains 'Confirm') { $splat.Confirm = $false }
    if ('__DETACH__' -eq 'True') {
        # Independent SYSTEM process (WMI), so it outlives Run Command and its 90-minute limit. Secrets are
        # handed over only through the new process's environment block; the launcher file holds none.
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($key in $splat.Keys) {
            $value = $splat[$key]
            if ($value -is [Security.SecureString]) { continue }
            if ($value -is [bool]) { $parts.Add(('-{0}:${1}' -f $key, $value.ToString().ToLowerInvariant())); continue }
            $parts.Add(('-{0} {1}' -f $key, ((@($value) | ForEach-Object { "'" + ([string]$_ -replace "'", "''") + "'" }) -join ',')))
        }
        $work = Join-Path $root 'work'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $launcher = Join-Path $work ('nestedlab-detached-{0}-{1}.ps1' -f [IO.Path]::GetFileNameWithoutExtension($stepFile), (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss'))
        [IO.File]::WriteAllText($launcher, ("& '{0}' {1}`r`nexit `$LASTEXITCODE`r`n" -f ($target -replace "'", "''"), ($parts -join ' ')))
        $environment = New-Object System.Collections.Generic.List[string]
        foreach ($entry in [Environment]::GetEnvironmentVariables().GetEnumerator()) { $environment.Add(('{0}={1}' -f $entry.Key, $entry.Value)) }
        if ($GuestPassword) { $environment.Add("NESTEDLAB_GUEST_PASSWORD=$GuestPassword") }
        if ($RedHatOfflineToken) { $environment.Add("NESTEDLAB_REDHAT_OFFLINE_TOKEN=$RedHatOfflineToken") }
        $startup = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0; EnvironmentVariables = $environment.ToArray() }
        $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine               = ('powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $launcher)
            CurrentDirectory          = $scripts
            ProcessStartupInformation = $startup
        }
        if ($created.ReturnValue -ne 0) { throw "Win32_Process.Create returned $($created.ReturnValue)." }
        "Detached: $stepFile is running as PID $($created.ProcessId). Follow it with -Step Status."
        'NESTEDLAB-RESULT exit=0'
        exit 0
    }
    & $target @splat
    $code = [int]$LASTEXITCODE
    "NESTEDLAB-RESULT exit=$code"
    exit $code
}
catch {
    "NESTEDLAB-RESULT exit=1 error=$($_.Exception.Message)"
    exit 1
}
'@
$bootstrap = $bootstrap.Replace('__ROOT__', ($RemoteRoot -replace "'", "''")).Replace('__STEP__', $stepScripts[$Step])
$bootstrap = $bootstrap.Replace('__ARGS__', $argumentsJson).Replace('__FILTER__', ($LogFilter -replace "'", "''")).Replace('__TAIL__', [string]$Tail)
$bootstrap = $bootstrap.Replace('__CONSOLE__', [string][bool]$Console).Replace('__TARGETS__', ((@($TargetVM) -join ',') -replace "'", "''"))
$bootstrap = $bootstrap.Replace('__DETACH__', [string][bool]$Detach)
$bootstrap = $bootstrap.Replace('__PAYLOAD__', $payload)

$az = (Get-Command az.cmd -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $az) { throw 'Azure CLI (az) was not found. Install it and run az login.' }
$temporaryFiles = New-Object System.Collections.Generic.List[string]
$utf8 = New-Object Text.UTF8Encoding($false)
$scriptFile = Join-Path $env:TEMP ('nestedlab-run-{0}.ps1' -f [guid]::NewGuid())
[IO.File]::WriteAllText($scriptFile, $bootstrap, $utf8)
$temporaryFiles.Add($scriptFile)

$arguments = @('vm', 'run-command', 'invoke', '--resource-group', $ResourceGroup, '--name', $VMName,
    '--command-id', 'RunPowerShellScript', '--scripts', "@$scriptFile", '--output', 'json', '--only-show-errors')
if ($Subscription) { $arguments += @('--subscription', $Subscription) }
$parameterFiles = @()
foreach ($secret in @(@{ Name = 'GuestPassword'; Value = $GuestPassword }, @{ Name = 'RedHatOfflineToken'; Value = $RedHatOfflineToken })) {
    if (-not $secret.Value) { continue }
    # "@file" makes Azure CLI read the value from the file, keeping secrets off command lines.
    $secretFile = Join-Path $env:TEMP ('nestedlab-param-{0}.txt' -f [guid]::NewGuid())
    [IO.File]::WriteAllText($secretFile, ('{0}={1}' -f $secret.Name, (ConvertFrom-LabSecureString $secret.Value)), $utf8)
    $temporaryFiles.Add($secretFile)
    $parameterFiles += "@$secretFile"
}
if ($parameterFiles.Count -gt 0) { $arguments += '--parameters'; $arguments += $parameterFiles }

Write-Host ("[{0}] Running step '{1}' on {2} via Run Command (payload {3:N0} KB)..." -f (Get-Date -Format 'HH:mm:ss'), $Step, $VMName, ($bootstrap.Length / 1KB))
try {
    $result = Invoke-LabNative -FilePath $az -ArgumentList $arguments -TimeoutSec ($TimeoutMinutes * 60) -IgnoreExitCode -DisplayCommand "az vm run-command invoke ($Step)"
}
finally {
    # -WhatIf must never keep the temporary secret files.
    foreach ($file in $temporaryFiles) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue -WhatIf:$false }
}
if ($result.ExitCode -ne 0) { throw "Azure CLI failed (exit $($result.ExitCode)): $($result.StdErr.Trim())" }

$response = $result.StdOut | ConvertFrom-Json
$stdout = (@($response.value) | Where-Object { $_.code -like '*StdOut*' } | ForEach-Object { $_.message }) -join "`n"
$stderr = (@($response.value) | Where-Object { $_.code -like '*StdErr*' } | ForEach-Object { $_.message }) -join "`n"
Write-Host $stdout
if ($stderr.Trim()) { Write-Host "---- stderr ----`n$stderr" -ForegroundColor Yellow }
$match = [regex]::Match($stdout, 'NESTEDLAB-RESULT exit=(\d+)')
$exitCode = 1
if ($match.Success) { $exitCode = [int]$match.Groups[1].Value }
Write-Host ("[{0}] Step '{1}' finished with exit code {2}" -f (Get-Date -Format 'HH:mm:ss'), $Step, $exitCode)
exit $exitCode
