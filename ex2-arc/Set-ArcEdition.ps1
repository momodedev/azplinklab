# Run through Invoke-ArcLab.ps1 on m2. Converts one Server 2016 evaluation guest to Datacenter with
# the public KMS client key. It neither activates Windows nor assigns an ESU license.
$guest = $plan.Guests | Where-Object Name -eq $GuestName
if ($guest.OS -ne 'WS2016') { throw 'Edition applies only to the Server 2016 guests.' }
$probe = {
    param($payload,$keySuffix)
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
    @{ Edition = $cv.EditionID; Product = $cv.ProductName; Build = $cv.CurrentBuild; UBR = $cv.UBR; SKU = $os.OperatingSystemSKU
        DomainRole = (Get-CimInstance Win32_ComputerSystem).DomainRole; Targets = $targets
        EditionLicensePresent = Test-Path -LiteralPath "$env:SystemRoot\WinSxS\$payload\license.rtf" -PathType Leaf
        RebootPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        Channel = $license.ProductKeyChannel; LicenseStatus = $license.LicenseStatus; GraceMinutes = $license.GracePeriodRemaining
        KeyMatches = $license.PartialProductKey -eq $keySuffix
        SecureChannel = Test-ComputerSecureChannel }
}
$esuProbe = {
    $ErrorActionPreference = 'Stop'
    $lines = & "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe" show
    if ($LASTEXITCODE) { throw "azcmagent show failed ($LASTEXITCODE)." }
    if (($lines -join "`n") -notmatch 'Extended Security Updates\s+Status\s*:\s*(\S+)') {
        throw 'No ESU status returned by azcmagent show.'
    }
    $Matches[1]
}

function Restart-EditionGuest {
    $boot = Invoke-Guest $GuestName {
        & shutdown.exe /r /t 15 /d p:2:4 | Out-Null
        if ($LASTEXITCODE) { throw 'Could not schedule the guest restart.' }
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    }
    Start-Sleep 25
    Wait-Guest $GuestName -After $boot
}

function Get-EditionState {
    Invoke-Guest $GuestName $probe -Arguments @($config.Media.WS2016.EulaPayload,$config.EditionKey.Split('-')[-1])
}

function Select-EditionEvidence {
    param($State)
    $out = @{}
    foreach ($key in 'Edition','Product','Build','UBR','SKU','Channel','KeyMatches','LicenseStatus','GraceMinutes','SecureChannel') { $out[$key] = $State[$key] }
    $out
}

Invoke-ArcCheck $evidence $GuestName 'Edition' {
    $before = Get-EditionState
    $action = Get-ArcEditionAction $before
    $after = $before
    $checkpoint = $null
    $dism = $null
    if ($action -eq 'Convert') {
        if ($free -lt 40) { throw "Only $free GB free on D:; keep at least 40 GB for the checkpoint." }
        if (-not $before.SecureChannel) { throw 'Check domain trust before converting.' }
        $checkpoint = "CSC pre-edition $([datetime]::UtcNow.ToString('yyyy-MM-dd HHmmss')) UTC"
        Checkpoint-VM -Name $GuestName -SnapshotName $checkpoint
        Write-Host "$GuestName rollback checkpoint: $checkpoint"
        $dism = Invoke-Guest $GuestName {
            param($key)
            $lines = & dism.exe /English /Online /Set-Edition:ServerDatacenter "/ProductKey:$key" /AcceptEula /NoRestart 2>&1
            @{ Exit = $LASTEXITCODE; Output = @($lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and $_ -notmatch '^\[[= ]*[\d.]*%?[= ]*\]$' }) -join "`n" }
        } -Arguments @($config.EditionKey)
        if ($dism.Exit -notin 0,3010) {
            throw "DISM Set-Edition exit $($dism.Exit). Inspect before rebooting; checkpoint '$checkpoint'. $($dism.Output)"
        }
        Restart-EditionGuest
        $after = Get-EditionState
        if ($after.Channel -ne 'Volume:GVLK' -or -not $after.KeyMatches) { throw 'Expected Datacenter KMS client key not installed.' }
    }
    if ($after.Edition -ne 'ServerDatacenter' -or $after.SKU -ne 8 -or $after.RebootPending) {
        throw "Conversion incomplete: $($after.Edition), SKU $($after.SKU), restart pending $($after.RebootPending)."
    }
    if (-not $after.SecureChannel) { throw 'Domain secure channel failed after the conversion.' }
    Write-Host "$GuestName $($before.Edition) -> $($after.Product) ($($after.Edition), SKU $($after.SKU)); $($after.Channel), license status $($after.LicenseStatus), grace $($after.GraceMinutes) min"
    if ($after.LicenseStatus -ne 1) { Write-Warning "$GuestName Windows is not activated. Edition verifies conversion only." }
    $agent = Get-GuestArcStatus $GuestName
    $arc = @{ Status = $agent.status; Version = $agent.version; Heartbeat = $agent.lastHeartbeat }
    $esu = (Invoke-Guest $GuestName $esuProbe).ToString()
    Write-Host "$GuestName Arc $($arc.Status) $($arc.Version); ESU: $esu"
    @{ Action = $action; Checkpoint = $checkpoint; DismExit = $dism.Exit; DismOutput = $dism.Output
        Before = Select-EditionEvidence $before; After = Select-EditionEvidence $after; Arc = $arc; ESU = $esu
        Pending = $esu -notin 'Active','Inactive' }
}
