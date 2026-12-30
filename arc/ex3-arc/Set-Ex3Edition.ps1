# Invoked through Invoke-Ex3ArcHost.ps1 on m2.
# Converts LAB-W16-02 from Windows Server 2016 Datacenter Evaluation to Datacenter (SKU 8) for ESU eligibility.
# Does not activate Windows or link any paid ESU license.

$probe = {
    param($payload, $keySuffix)
    $ErrorActionPreference = 'Stop'
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance Win32_OperatingSystem
    $targets = @()
    if ($cv.EditionID -eq 'ServerDatacenterEval') {
        $lines = & dism.exe /English /Online /Get-TargetEditions
        if ($LASTEXITCODE) { throw "DISM Get-TargetEditions failed ($LASTEXITCODE): $lines" }
        $targets = @($lines | ForEach-Object { if ($_ -match 'Target Edition : (\S+)') { $Matches[1] } })
    }
    $products = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL AND LicenseIsAddon=FALSE")
    if ($products.Count -ne 1) { throw "Expected one Windows base license; found $($products.Count)." }
    $license = $products[0]
    $lang = $payload.Split('_')[4]
    $vol = Get-ChildItem "$env:SystemRoot\WinSxS" -Directory -Filter 'amd64_microsoft-windows-l..me-serverdatacenter_31bf3856ad364e35_*' -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath "$($_.FullName)\license.rtf" } | Select-Object -Last 1
    $volResource = $false
    if ($vol) {
        $volHash = (Get-FileHash -LiteralPath "$($vol.FullName)\license.rtf").Hash
        $volResource = [bool](Get-ChildItem "$env:SystemRoot\WinSxS" -Directory -Filter "amd64_microsoft-windows-l..atacenter.resources_31bf3856ad364e35_*_$($lang)_*" -ErrorAction SilentlyContinue |
            Where-Object { (Test-Path -LiteralPath "$($_.FullName)\license.rtf") -and (Get-FileHash -LiteralPath "$($_.FullName)\license.rtf").Hash -eq $volHash } |
            Select-Object -Last 1)
    }
    $wuKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $wu = Get-ItemProperty $wuKey
    $au = Get-ItemProperty "$wuKey\AU"
    $policy = @{
        WUServer = $wu.WUServer
        WUStatusServer = $wu.WUStatusServer
        UseWUServer = $au.UseWUServer
        AUOptions = $au.AUOptions
        NoAutoUpdate = $au.NoAutoUpdate
        NoAutoRebootWithLoggedOnUsers = $au.NoAutoRebootWithLoggedOnUsers
    }
    @{
        Edition = $cv.EditionID
        Product = $cv.ProductName
        Build = $cv.CurrentBuild
        UBR = $cv.UBR
        SKU = $os.OperatingSystemSKU
        DomainRole = (Get-CimInstance Win32_ComputerSystem).DomainRole
        Targets = $targets
        EditionLicensePresent = Test-Path -LiteralPath "$env:SystemRoot\WinSxS\$payload\license.rtf" -PathType Leaf
        VolumeLicenseStaged = $volResource
        RebootPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        Channel = $license.ProductKeyChannel
        LicenseStatus = $license.LicenseStatus
        GraceMinutes = $license.GracePeriodRemaining
        KeyMatches = $license.PartialProductKey -eq $keySuffix
        WLMS = [bool](Get-Service WLMS -ErrorAction SilentlyContinue)
        SecureChannel = Test-ComputerSecureChannel
        Policy = $policy
    }
}

$stageEula = {
    param($payload)
    $ErrorActionPreference = 'Stop'
    $target = "$env:SystemRoot\WinSxS\$payload"
    if (Test-Path -LiteralPath "$target\license.rtf") { return $null }
    $volume = Get-ChildItem "$env:SystemRoot\WinSxS" -Directory -Filter 'amd64_microsoft-windows-l..me-serverdatacenter_31bf3856ad364e35_*' |
        Where-Object { Test-Path -LiteralPath "$($_.FullName)\license.rtf" } | Select-Object -Last 1
    if (-not $volume) { throw 'No staged Microsoft-Windows-License-Volume-ServerDatacenter component in WinSxS.' }
    $hash = (Get-FileHash -LiteralPath "$($volume.FullName)\license.rtf").Hash
    $lang = $payload.Split('_')[4]
    $source = Get-ChildItem "$env:SystemRoot\WinSxS" -Directory -Filter "amd64_microsoft-windows-l..atacenter.resources_31bf3856ad364e35_*_$($lang)_*" |
        Where-Object { (Test-Path -LiteralPath "$($_.FullName)\license.rtf") -and (Get-FileHash -LiteralPath "$($_.FullName)\license.rtf").Hash -eq $hash } |
        Select-Object -Last 1
    if (-not $source) { throw "No staged $lang volume Datacenter license text in WinSxS." }
    # TrustedInstaller owns WinSxS; backup mode copies the authentic staged license.rtf for DISM Set-Edition.
    $copy = & robocopy.exe $source.FullName $target license.rtf /B /R:0 /W:0 /NP /NJH /NJS
    if ($LASTEXITCODE -ge 8 -or -not (Test-Path -LiteralPath "$target\license.rtf")) {
        throw "robocopy exit $LASTEXITCODE staging license.rtf to ${target}: $copy"
    }
    $source.Name
}

$removeEula = {
    param($payload)
    $ErrorActionPreference = 'Stop'
    $target = "$env:SystemRoot\WinSxS\$payload"
    if (-not (Test-Path -LiteralPath $target)) { return }
    $null = & takeown.exe /F $target /R /A /D Y
    $null = & icacls.exe $target /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q
    Remove-Item -LiteralPath $target -Recurse -Force
}

$esuStatusProbe = {
    $ErrorActionPreference = 'Stop'
    $lines = & "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe" show
    if ($LASTEXITCODE) { throw "azcmagent show failed ($LASTEXITCODE)." }
    if (($lines -join "`n") -notmatch 'Extended Security Updates\s+Status\s*:\s*(\S+)') {
        throw 'No Extended Security Updates status returned by azcmagent show.'
    }
    $Matches[1]
}

function Restart-Ex3EditionGuest {
    $boot = Invoke-Ex3Guest $guestName {
        & shutdown.exe /r /t 15 /d p:2:4 | Out-Null
        if ($LASTEXITCODE) { throw 'Could not schedule guest restart.' }
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    }
    Start-Sleep -Seconds 25
    Wait-Ex3Guest $guestName -After $boot
}

function Get-Ex3EditionState {
    $until = [datetime]::UtcNow.AddMinutes(15)
    $keySuffix = $config.EditionKey.Split('-')[-1]
    do {
        try { return Invoke-Ex3Guest $guestName $probe -Arguments @($config.EulaPayload, $keySuffix) }
        catch { $reason = $_.Exception.Message }
        Start-Sleep -Seconds 20
        Wait-Ex3Guest $guestName
    } until ([datetime]::UtcNow -gt $until)
    throw "$guestName did not return a stable edition state: $reason"
}

function Select-Ex3EditionSummary {
    param($State)
    $out = [ordered]@{}
    foreach ($k in 'Edition','Product','Build','UBR','SKU','Channel','KeyMatches','LicenseStatus','GraceMinutes','WLMS','SecureChannel') {
        $out[$k] = $State[$k]
    }
    $out
}

Invoke-Ex3Check $evidence $guestName 'Edition' {
    $before = Get-Ex3EditionState
    if (-not $before.SecureChannel) { throw "Domain secure channel failed on $guestName before edition check." }
    $baselineFile = "$labRoot\before-$guestName.json"
    $baseline = if (Test-Path -LiteralPath $baselineFile) { Get-Content -LiteralPath $baselineFile -Raw | ConvertFrom-Json } else { $null }
    Assert-Ex3WsusPolicy $before.Policy $config.WsusUrl $baseline
    if (-not $baseline) {
        $before.Policy | ConvertTo-Json | Set-Content -LiteralPath $baselineFile -Encoding UTF8
        $baseline = $before.Policy | ConvertTo-Json | ConvertFrom-Json
    }

    $action = Get-Ex3EditionAction $before
    $after = $before
    $checkpoint = $null
    $eulaSource = $null
    $dism = $null

    if ($action -eq 'Convert') {
        if ($freeDiskGB -lt 40) { throw "Only $freeDiskGB GB free on D:; require at least 40 GB before taking conversion checkpoint." }
        $checkpoint = (Get-VMSnapshot -VMName $guestName | Where-Object Name -like 'CSC pre-edition*' | Select-Object -First 1).Name
        if (-not $checkpoint) {
            $checkpoint = "CSC pre-edition $([datetime]::UtcNow.ToString('yyyy-MM-dd HHmmss')) UTC"
            Checkpoint-VM -Name $guestName -SnapshotName $checkpoint
        }
        Write-Host "$guestName rollback checkpoint: $checkpoint"

        $payload = $config.EulaPayload
        $eulaSource = Invoke-Ex3Guest $guestName $stageEula -Arguments @($payload)
        if ($eulaSource) { Write-Host "$guestName staged temporary Datacenter EULA text from $eulaSource." }
        $boot = Invoke-Ex3Guest $guestName { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }
        try {
            $dism = Invoke-Ex3Guest $guestName {
                param($key)
                $lines = & dism.exe /English /Online /Set-Edition:ServerDatacenter "/ProductKey:$key" /AcceptEula /NoRestart 2>&1
                @{
                    Exit = $LASTEXITCODE
                    Output = @($lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and $_ -notmatch '^\[[= ]*[\d.]*%?[= ]*\]$' }) -join "`n"
                }
            } -Arguments @($config.EditionKey)
        }
        catch [Management.Automation.Remoting.PSRemotingTransportException] {
            $dism = @{ Exit = 'restarted'; Output = $_.Exception.Message }
        }
        catch {
            if ($_.Exception.Message -notmatch 'A remote session might have ended') { throw }
            $dism = @{ Exit = 'restarted'; Output = $_.Exception.Message }
        }

        if ($dism.Exit -eq 'restarted') {
            Start-Sleep -Seconds 25
            Wait-Ex3Guest $guestName -After $boot
        }
        if ($eulaSource) { Invoke-Ex3Guest $guestName $removeEula -Arguments @($payload) }
        if ($dism.Exit -ne 'restarted') {
            if ($dism.Exit -notin 0,3010) {
                throw "DISM Set-Edition failed with exit $($dism.Exit). Do not reboot normally; restore checkpoint '$checkpoint'. Output: $($dism.Output)"
            }
            Restart-Ex3EditionGuest
        }
        $after = Get-Ex3EditionState
        if ($after.RebootPending) {
            Restart-Ex3EditionGuest
            $after = Get-Ex3EditionState
        }
        if ($after.Channel -ne 'Volume:GVLK' -or -not $after.KeyMatches) {
            throw "Expected Volume:GVLK with Datacenter KMS client setup key suffix after conversion; found '$($after.Channel)'."
        }
    }

    if ($after.Edition -ne 'ServerDatacenter' -or $after.SKU -ne 8 -or $after.RebootPending -or $after.WLMS) {
        throw "Edition verification failed: Edition='$($after.Edition)', SKU='$($after.SKU)', RebootPending=$($after.RebootPending), WLMS=$($after.WLMS)."
    }
    if ($eulaSource -and $after.EditionLicensePresent) {
        throw 'Temporary WinSxS license folder was not cleaned up.'
    }
    if (-not $after.SecureChannel) { throw "Domain secure channel failed on $guestName after edition verification." }
    Assert-Ex3WsusPolicy $after.Policy $config.WsusUrl $baseline

    $scanHealth = (Invoke-Ex3Guest $guestName {
        $lines = & dism.exe /English /Online /Cleanup-Image /ScanHealth 2>&1
        if ($LASTEXITCODE -ne 0) { throw "DISM ScanHealth exit ${LASTEXITCODE}: $($lines -join ' ')" }
        ($lines | Where-Object { $_ -match 'corruption|repairable' } | ForEach-Object { "$_".Trim() }) -join ' '
    }).ToString()
    if ($scanHealth -notmatch 'No component store corruption detected') {
        throw "Unexpected DISM ScanHealth output: $scanHealth"
    }

    Write-Host "$guestName $($before.Edition) -> $($after.Product) ($($after.Edition), SKU $($after.SKU)); $($after.Channel), LicenseStatus=$($after.LicenseStatus); ScanHealth='$scanHealth'"
    if ($after.LicenseStatus -ne 1) {
        Write-Warning "$guestName Windows is converted to Datacenter (ESU-eligible SKU 8) and currently unactivated ($($after.Channel), status $($after.LicenseStatus))."
    }

    $arc = $null
    $esu = $null
    $pending = $false
    if (Invoke-Ex3Guest $guestName { [bool](Get-Service himds -ErrorAction SilentlyContinue) }) {
        $agent = Get-Ex3GuestArcStatus $guestName
        $arc = @{ Status = $agent.status; Version = $agent.version; Heartbeat = $agent.lastHeartbeat }
        $until = [datetime]::UtcNow.AddMinutes(20)
        do {
            $esu = (Invoke-Ex3Guest $guestName $esuStatusProbe).ToString()
            if ($esu -in 'Inactive','Active') { break }
            Start-Sleep -Seconds 45
        } until ([datetime]::UtcNow -gt $until)
        $pending = $esu -notin 'Inactive','Active'
        Write-Host "$guestName Arc $($arc.Status) $($arc.Version); ESU: $esu"
    }

    @{
        Action = $action
        Checkpoint = $checkpoint
        EulaSource = $eulaSource
        DismExit = if ($dism) { $dism.Exit } else { $null }
        ScanHealth = $scanHealth
        Before = Select-Ex3EditionSummary $before
        After = Select-Ex3EditionSummary $after
        Arc = $arc
        ESU = $esu
        Pending = $pending
    }
}
