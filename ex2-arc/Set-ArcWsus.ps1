# Run through Invoke-ArcLab.ps1 on m2.
if ($Step -eq 'Scan') {
    foreach ($guest in $plan.Guests | Where-Object OS -eq WS2016) {
        Invoke-ArcCheck $evidence $guest.Name 'Scan' {
            $scan = Invoke-Guest $guest.Name {
                param($url)
                $ErrorActionPreference = 'Stop'
                $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
                if ((Get-ItemProperty $key).WUServer -ne $url -or (Get-ItemProperty "$key\AU").UseWUServer -ne 1) {
                    throw 'Not using the lab WSUS server.'
                }
                $session = New-Object -ComObject Microsoft.Update.Session
                $search = $session.CreateUpdateSearcher()
                $search.ServerSelection = 1
                $found = $search.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
                if ($found.ResultCode -ne 2) { throw "Managed update search failed: $($found.ResultCode)" }
                (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow()
                & wuauclt.exe /reportnow
                @{ Source = $url; Applicable = $found.Updates.Count; Titles = @($found.Updates | ForEach-Object Title) }
            } -Arguments @($config.WsusUrl)
            Write-Host "$($guest.Name): $($scan.Applicable) applicable updates via $($scan.Source)"
            $scan.Titles | Select-Object -First 5 | Out-Host
            $scan
        }
    }
    return
}
if ($Step -eq 'Install') {
    Invoke-ArcCheck $evidence $pilot 'ManagedUpdate' {
        Invoke-Guest $pilot {
            param($kb,$url)
            $ErrorActionPreference = 'Stop'
            $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            if ((Get-ItemProperty $key).WUServer -ne $url -or (Get-ItemProperty "$key\AU").UseWUServer -ne 1) {
                throw 'Not using the lab WSUS server.'
            }
            # WUA installation requires a local process, not a remoting session.
            $job = {
                param([string]$KB)
                $ErrorActionPreference = 'Stop'
                $result = @{ KB = $KB; Success = $false }
                try {
                    $session = New-Object -ComObject Microsoft.Update.Session
                    $search = $session.CreateUpdateSearcher()
                    $search.ServerSelection = 1
                    $scan = $search.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and IsAssigned=1")
                    if ($scan.ResultCode -ne 2) { throw "WSUS search result: $($scan.ResultCode)" }
                    $matchesKB = @($scan.Updates | Where-Object { $_.KBArticleIDs -contains $KB.Substring(2) })
                    if ($matchesKB.Count -ne 1) { throw "Expected one applicable assigned update for $KB; found $($matchesKB.Count)." }
                    $update = $matchesKB[0]
                    if (-not $update.EulaAccepted -or $update.InstallationBehavior.CanRequestUserInput) { throw 'Requires administrator interaction or EULA review.' }
                    $result.Id = $update.Identity.UpdateID
                    $result.Title = $update.Title
                    $updates = New-Object -ComObject Microsoft.Update.UpdateColl
                    [void]$updates.Add($update)
                    $download = $session.CreateUpdateDownloader()
                    $download.Updates = $updates
                    $result.Download = [int]$download.Download().ResultCode
                    if ($result.Download -ne 2) { throw "Download failed: $($result.Download)" }
                    $installer = $session.CreateUpdateInstaller()
                    $installer.Updates = $updates
                    $installation = $installer.Install()
                    $result.Install = [int]$installation.GetUpdateResult(0).ResultCode
                    $result.RebootRequired = $installation.RebootRequired
                    $result.Success = $result.Install -eq 2 -and $installation.ResultCode -eq 2
                }
                catch { $result.Error = $_.Exception.Message }
                $result | ConvertTo-Json | Set-Content -LiteralPath "$PSScriptRoot\result.tmp"
                Move-Item -LiteralPath "$PSScriptRoot\result.tmp" -Destination "$PSScriptRoot\result.json"
            }
            $id = 'CSC-WSUS-' + [guid]::NewGuid()
            $dir = "C:\Windows\$id"
            New-Item -Path $dir -ItemType Directory | Out-Null
            Set-Content -LiteralPath "$dir\install.ps1" -Value $job.ToString() -Encoding UTF8
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -File $dir\install.ps1 -KB $kb"
            Register-ScheduledTask -TaskName $id -Action $action -User SYSTEM -RunLevel Highest | Out-Null
            Start-ScheduledTask -TaskName $id
            $until = (Get-Date).AddMinutes(70)
            while (-not (Test-Path -LiteralPath "$dir\result.json")) {
                Start-Sleep 15
                if ((Get-Date) -gt $until -or ((Get-ScheduledTask -TaskName $id).State -ne 'Running' -and
                    -not (Test-Path -LiteralPath "$dir\result.json"))) { throw "No update result; inspect $id in the pilot, do not retry blindly." }
            }
            $result = Get-Content -LiteralPath "$dir\result.json" -Raw | ConvertFrom-Json
            Unregister-ScheduledTask -TaskName $id -Confirm:$false
            Remove-Item -LiteralPath "$dir\install.ps1"
            if (-not $result.Success) { throw ($result | ConvertTo-Json -Compress) }
            $result
        } -Arguments @($ApprovedKB,$config.WsusUrl)
    }
    return
}
if ($Step -eq 'Sync') {
    $status = Invoke-Guest $wsus {
        $ErrorActionPreference = 'Stop'
        $server = Get-WsusServer
        $sub = $server.GetSubscription()
        $state = $sub.GetSynchronizationStatus().ToString()
        $last = $sub.GetLastSynchronizationInfo()
        $progress = $server.GetContentDownloadProgress()
        $updates = $server.GetUpdateCount((New-Object Microsoft.UpdateServices.Administration.UpdateScope))
        $clients = @(foreach ($client in $server.GetComputerTargets() | Where-Object FullDomainName -like 'LAB-W16-*.csc-lab.test') {
            @{ Name = $client.FullDomainName; LastReport = $client.LastReportedStatusTime.ToUniversalTime().ToString('o')
                LastSyncResult = $client.LastSyncResult.ToString() }
        })
        @{ State = $state; LastResult = [string]$last.Result; Updates = $updates; EndTime = $last.EndTime
            DownloadedBytes = $progress.DownloadedBytes; TotalBytes = $progress.TotalBytesToDownload
            Clients = $clients; Products = $sub.GetUpdateCategories().Title; Classes = $sub.GetUpdateClassifications().Title }
    }
    $status | ConvertTo-Json
    Invoke-ArcCheck $evidence $wsus 'Sync' {
        if ($status.State -ne 'NotProcessing') { $status.Pending = $true }
        elseif ($status.LastResult -ne 'Succeeded' -or $status.Updates -lt 1 -or $status.Products -notcontains 'Windows Server 2016') {
            throw "WSUS sync failed or no Server 2016 metadata: $($status | ConvertTo-Json -Compress)"
        }
        $status
    }
    return
}
Invoke-ArcCheck $evidence $wsus 'WsusSetup' {
    Invoke-Guest $wsus {
        $ErrorActionPreference = 'Stop'
        if (-not (Test-ComputerSecureChannel)) { throw 'WSUS server domain trust missing.' }
        if (-not (Test-Path 'D:\')) {
            $raw = @(Get-Disk | Where-Object { $_.PartitionStyle -eq 'RAW' -and $_.Size -eq 120GB -and -not $_.IsBoot })
            if ($raw.Count -ne 1) { throw 'Missing unique WSUS data disk.' }
            $raw[0] | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -DriveLetter D |
                Format-Volume -FileSystem NTFS -NewFileSystemLabel CSC-WSUS -Confirm:$false | Out-Null
        }
        if ((Get-Volume -DriveLetter D).FileSystemLabel -ne 'CSC-WSUS') { throw 'Unexpected D: volume on WSUS.' }
        $features = Install-WindowsFeature UpdateServices-Services,UpdateServices-WidDB -IncludeManagementTools
        if (-not $features.Success -or $features.RestartNeeded -eq 'Yes') { throw 'Check WSUS installation or reboot guest before rerunning.' }
        if (-not (Test-Path 'D:\WSUS\.initialized')) {
            $log = & "$env:ProgramFiles\Update Services\Tools\WsusUtil.exe" postinstall CONTENT_DIR=D:\WSUS
            if ($LASTEXITCODE) { throw "WSUS postinstall failed: $log" }
            New-Item -ItemType File -Path 'D:\WSUS\.initialized' | Out-Null
        }
        $server = Get-WsusServer
        $sub = $server.GetSubscription()
        if ($sub.GetSynchronizationStatus().ToString() -ne 'NotProcessing') { throw 'WSUS already synchronizing; use Sync.' }
        $settings = $server.GetConfiguration()
        $settings.SyncFromMicrosoftUpdate = $true
        $settings.AllUpdateLanguagesEnabled = $false
        $settings.SetEnabledUpdateLanguages([string[]]@('en'))
        $settings.DownloadUpdateBinariesAsNeeded = $true
        $settings.HostBinariesOnMicrosoftUpdate = $false
        $settings.Save()
        if (-not (Get-WsusProduct -UpdateServer $server | Where-Object { $_.Product.Title -eq 'Windows Server 2016' })) {
            $sub.StartSynchronizationForCategoryOnly()
            $timeout = (Get-Date).AddMinutes(45)
            do {
                Start-Sleep 10
                if ((Get-Date) -gt $timeout) { throw 'Category synchronization timed out. Inspect WSUS before retrying.' }
            } while ($sub.GetSynchronizationStatus().ToString() -ne 'NotProcessing')
            if ($sub.GetLastSynchronizationInfo().Result.ToString() -ne 'Succeeded') { throw 'Microsoft Update category synchronization failed.' }
        }
        $products = New-Object Microsoft.UpdateServices.Administration.UpdateCategoryCollection
        $classes = New-Object Microsoft.UpdateServices.Administration.UpdateClassificationCollection
        # The catalog contains two identically titled products. Only select the Windows family child.
        $families = Get-WsusProduct -UpdateServer $server | Where-Object { $_.Product.Title -eq 'Windows' }
        foreach ($family in $families) {
            foreach ($p in $family.Product.GetSubcategories() | Where-Object Title -eq 'Windows Server 2016') { [void]$products.Add($p) }
        }
        foreach ($c in $server.GetUpdateClassifications() | Where-Object { $_.Title -in 'Security Updates','Critical Updates' }) { [void]$classes.Add($c) }
        if ($products.Count -ne 1 -or $classes.Count -ne 2) { throw "Expected 1 Server 2016 product and 2 classifications; found $($products.Count) and $($classes.Count)." }
        $sub.SetUpdateCategories($products)
        $sub.SetUpdateClassifications($classes)
        $sub.Save()
        $sub.StartSynchronization()
        @{ Upstream = 'Microsoft Update'; Product = $products.Title; Classifications = $classes.Title; Pending = $true }
    }
}
Invoke-ArcCheck $evidence $dc 'WsusGpo' {
    Invoke-Guest $dc {
        param($url)
        $ErrorActionPreference = 'Stop'
        $name = 'CSC-ArcLab WSUS clients'
        $base = "OU=CSC-LAB,$((Get-ADDomain).DistinguishedName)"
        $gpo = Get-GPO -All | Where-Object DisplayName -eq $name
        if (-not $gpo) { $gpo = New-GPO -Name $name }
        $key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        foreach ($field in 'WUServer','WUStatusServer') {
            Set-GPRegistryValue -Guid $gpo.Id -Key $key -ValueName $field -Type String -Value $url | Out-Null
        }
        $au = @{ UseWUServer = 1; NoAutoUpdate = 0; AUOptions = 2; NoAutoRebootWithLoggedOnUsers = 1 }
        foreach ($field in $au.Keys) {
            Set-GPRegistryValue -Guid $gpo.Id -Key "$key\AU" -ValueName $field -Type DWord -Value $au[$field] | Out-Null
        }
        foreach ($ou in 'Arc-Pilot','Arc-Excluded','Arc-Wave1') {
            $dn = "OU=$ou,$base"
            if ((Get-GPInheritance -Target $dn).GpoLinks.DisplayName -notcontains $name) {
                New-GPLink -Guid $gpo.Id -Target $dn -LinkEnabled Yes | Out-Null
            }
        }
        @{ Gpo = $gpo.DisplayName; WUServer = $url; AU = $au }
    } -Arguments @($config.WsusUrl)
}
