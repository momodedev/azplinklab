#Requires -Version 5.1
Import-Module "$PSScriptRoot\Ext6Wsus.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\Ext6Wsus.psd1"

$t0 = [datetime]::new(2026, 12, 30, 1, 0, 0, [DateTimeKind]::Utc)
$updates = $config.TestUpdates
$wsus = 'http://LAB-WSUS01.csc-lab.test:8530'

function New-TestStatus {
    param([string[]]$Installed = @(), [bool]$RebootPending = $false, [string]$TaskState = 'Ready', [hashtable]$Results = @{}, [datetime]$Boot = $t0)
    @{ Reachable = $true; LastBootUtc = $Boot.ToString('o'); Installed = $Installed; RebootPending = $RebootPending; TaskState = $TaskState; Results = $Results }
}

function New-TestResult {
    param([string]$KB, [string]$RunId, [bool]$Success = $true, [bool]$Reboot = $false, [datetime]$Completed = $t0.AddMinutes(30))
    @{ KB = $KB; RunId = $RunId; Success = $Success; RebootRequired = $Reboot; CompletedUtc = $Completed.ToString('o'); FailedPhase = 'Install'; Error = 'Install failed: result 4 0x80240022.' }
}

Describe 'Ext6 configuration' {
    It 'tests the servicing stack, the checkpoint baseline LCU and the latest CU in order, and blocks both Update Manager extensions' {
        @($updates | ForEach-Object KB) -join ',' | Should Be 'KB5134638,KB5123099,KB5143581'
        $updates[1].SupersededBy | Should Be $updates[2].KB
        $config.Blocklist -contains 'Microsoft.CPlat.Core/WindowsPatchExtension' | Should Be $true
        $config.Blocklist -contains 'Microsoft.SoftwareUpdateManagement/WindowsOsUpdateExtension' | Should Be $true
        @($config.Gpo.Harden | ForEach-Object ValueName) -join ',' | Should Be 'DoNotConnectToWindowsUpdateInternetLocations,DisableDualScan'
    }

    It 'excludes the semi-annual Server releases that share the product title' {
        'Cumulative Update for Windows Server 2016 (1709) for x64-based Systems (KB4103727)' -match $config.ExcludeTitlePattern | Should Be $true
        '2026-12 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5143581)' -match $config.ExcludeTitlePattern | Should Be $false
    }
}

Describe 'Ext6 agent blocklist helpers' {
    It 'parses azcmagent JSON-array, comma and empty values' {
        $empty = ConvertFrom-Ext6AgentList '[]'
        $empty.Count | Should Be 0
        $empty = ConvertFrom-Ext6AgentList ''
        $empty.Count | Should Be 0
        $empty = ConvertFrom-Ext6AgentList $null
        $empty.Count | Should Be 0
        (ConvertFrom-Ext6AgentList '[Microsoft.CPlat.Core/WindowsPatchExtension,Microsoft.SoftwareUpdateManagement/WindowsOsUpdateExtension]') -join '|' |
            Should Be 'Microsoft.CPlat.Core/WindowsPatchExtension|Microsoft.SoftwareUpdateManagement/WindowsOsUpdateExtension'
        $one = ConvertFrom-Ext6AgentList '[Microsoft.CPlat.Core/WindowsPatchExtension]'
        $one.Count | Should Be 1
        (ConvertFrom-Ext6AgentList '["Microsoft.CPlat.Core/WindowsPatchExtension","A/B"]') -join '|' | Should Be 'Microsoft.CPlat.Core/WindowsPatchExtension|A/B'
        (ConvertFrom-Ext6AgentList ' A/B , C/D ,') -join '|' | Should Be 'A/B|C/D'
    }

    It 'merges idempotently and keeps pre-existing entries' {
        $c = Get-Ext6ListChange -Current @('Contoso/Keep') -Add $config.Blocklist
        $c.Changed | Should Be $true
        $c.Result -join '|' | Should Be "Contoso/Keep|$($config.Blocklist -join '|')"
        $c.Added.Count | Should Be 2
        $again = Get-Ext6ListChange -Current $c.Result -Add @('microsoft.cplat.core/windowspatchextension')
        $again.Changed | Should Be $false
        $again.Result.Count | Should Be 3
    }

    It 'removes only the entries the toolkit added' {
        $c = Get-Ext6ListChange -Current @('Contoso/Keep', 'Microsoft.CPlat.Core/WindowsPatchExtension') -Remove @('Microsoft.CPlat.Core/WindowsPatchExtension', 'Not/There')
        $c.Result -join '|' | Should Be 'Contoso/Keep'
        $c.Removed -join '|' | Should Be 'Microsoft.CPlat.Core/WindowsPatchExtension'
        $c.Changed | Should Be $true
        (Get-Ext6ListChange -Current @('Contoso/Keep') -Remove @('Not/There')).Changed | Should Be $false
    }
}

Describe 'Ext6 client policy' {
    $base = @{ WUServer = $wsus; WUStatusServer = "$wsus/"; UseWUServer = '1'; AUOptions = '2'; NoAutoUpdate = '0' }

    It 'accepts the ex2 WSUS baseline before hardening' {
        @(Test-Ext6ClientPolicy $base $wsus).Count | Should Be 0
    }

    It 'requires the WSUS-only values once hardened' {
        $f = @(Test-Ext6ClientPolicy $base $wsus $config.Gpo.Harden -Hardened)
        $f.Count | Should Be 2
        $f[0] | Should Match 'DoNotConnectToWindowsUpdateInternetLocations'
        $h = $base.Clone()
        $h.DoNotConnectToWindowsUpdateInternetLocations = '1'
        $h.DisableDualScan = '1'
        @(Test-Ext6ClientPolicy $h $wsus $config.Gpo.Harden -Hardened).Count | Should Be 0
    }

    It 'flags a client that is not pointed at the internal WSUS' {
        $p = $base.Clone()
        $p.WUServer = 'http://other:8530'
        $p.UseWUServer = '0'
        $p.NoAutoUpdate = '1'
        @(Test-Ext6ClientPolicy $p $wsus).Count | Should Be 3
    }
}

Describe 'Ext6 WSUS download source' {
    $allowed = @('LAB-WSUS01.csc-lab.test', 'LAB-WSUS01', '192.168.0.172')

    It 'accepts WSUS /Content URLs only' {
        @(Test-Ext6DownloadUrl @("$wsus/Content/9B/0A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C9B.cab", 'http://192.168.0.172:8530/Content/00/x.cab') $allowed 8530).Count | Should Be 0
    }

    It 'rejects Microsoft Update, other hosts, ports and paths' {
        $bad = @(Test-Ext6DownloadUrl @(
                'http://download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64.cab',
                'http://LAB-WSUS01.csc-lab.test:80/Content/00/x.cab',
                "$wsus/selfupdate/wuident.cab",
                'not a url') $allowed 8530)
        $bad.Count | Should Be 4
        $bad[0] | Should Match 'non-WSUS download source'
    }

    It 'derives the WSUS content path from the file SHA1' {
        Get-Ext6WsusContentUri -HashHex '0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c9b' -FileName 'Windows10.0-KB5143581-x64.CAB' |
            Should Be '/Content/9B/0A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C9B.cab'
        { Get-Ext6WsusContentUri -HashHex 'abc' -FileName 'x.cab' } | Should Throw 'Invalid SHA1'
        Get-Ext6KbNumber 'KB5143581' | Should Be '5143581'
        { Get-Ext6KbNumber '5143581' } | Should Throw
    }
}

Describe 'Ext6 IIS W3C evidence' {
    $log = @(
        '#Software: Microsoft Internet Information Services 10.0'
        '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken'
        '2026-12-30 00:55:00 192.168.0.172 GET /Content/9B/AAA.cab - 8530 - 192.168.0.181 Windows-Update-Agent/10.0 - 200 0 0 10'
        '2026-12-30 01:05:00 192.168.0.172 POST /ClientWebService/client.asmx - 8530 - 192.168.0.181 Windows-Update-Agent/10.0 - 200 0 0 10'
        '2026-12-30 01:06:00 192.168.0.172 HEAD /Content/9B/AAA.cab - 8530 - 192.168.0.181 Windows-Update-Agent/10.0 - 200 0 0 1'
        '2026-12-30 01:06:01 192.168.0.172 GET /Content/9B/AAA.cab - 8530 - 192.168.0.181 Windows-Update-Agent/10.0 - 206 0 0 900'
        '2026-12-30 01:07:00 192.168.0.172 GET /Content/C1/BBB.cab - 8530 - 192.168.0.181 Windows-Update-Agent/10.0 - 200 0 0 900'
        '2026-12-30 01:07:30 192.168.0.172 GET /Content/C1/BBB.cab - 8530 - 192.168.0.182 Windows-Update-Agent/10.0 - 404 0 2 1'
        '2026-12-30 01:08:00 192.168.0.172 POST /ReportingWebService/ReportingWebService.asmx - 8530 - 192.168.0.181 Windows-Update-Agent/10.0 - 200 0 0 5'
        'truncated line'
    )
    $entries = @(ConvertFrom-Ext6W3CLog $log)
    $expected = @{ KB5134638 = @('/Content/9B/AAA.cab'); KB5143581 = @('/content/c1/bbb.cab') }

    It 'parses W3C entries with UTC timestamps and skips malformed lines' {
        $entries.Count | Should Be 7
        $entries[0].'c-ip' | Should Be '192.168.0.181'
        $entries[0].Utc | Should Be ([datetime]::new(2026, 12, 30, 0, 55, 0, [DateTimeKind]::Utc))
        $entries[0].Utc.Kind | Should Be 'Utc'
    }

    It 'counts successful content GETs per KB since the install window only' {
        $s = Get-Ext6IisSummary -Entry $entries -ClientIP '192.168.0.181' -SinceUtc $t0 -ExpectedUri $expected
        $s.ContentGets | Should Be 2
        @($s.Matched.KB5134638).Count | Should Be 1
        @($s.Matched.KB5143581).Count | Should Be 1
        $s.ClientWebService | Should Be 1
        $s.Reporting | Should Be 1
        $s.Requests | Should Be 5
    }

    It 'does not count failed downloads or other clients' {
        $s = Get-Ext6IisSummary -Entry $entries -ClientIP '192.168.0.182' -SinceUtc $t0 -ExpectedUri $expected
        $s.ContentGets | Should Be 0
        @($s.Matched.KB5143581).Count | Should Be 0
        $s.Errors -join '|' | Should Be '404 /Content/C1/BBB.cab'
        (Get-Ext6IisSummary -Entry $entries -ClientIP '192.168.0.183' -SinceUtc $t0 -ExpectedUri $expected).Requests | Should Be 0
    }
}

Describe 'Ext6 WUA history audit' {
    $h = @(
        @{ DateUtc = $t0.AddHours(-2).ToString('o'); Operation = 1; ResultCode = 2; ServerSelection = 2; ServiceID = '9482f4b4-e343-43b6-b170-9a65bc822c77'; ClientApplicationID = 'wusa'; Title = 'Old install before hardening' }
        @{ DateUtc = $t0.AddHours(1).ToString('o'); Operation = 1; ResultCode = 2; ServerSelection = 1; ServiceID = '3da21691-e39d-4da6-8a4b-b43877bcb1b7'; ClientApplicationID = 'CSC-Ext6Wsus'; Title = '2026-12 Cumulative Update (KB5143581)' }
        @{ DateUtc = $t0.AddHours(2).ToString('o'); Operation = 1; ResultCode = 2; ServerSelection = 2; ServiceID = '9482f4b4-e343-43b6-b170-9a65bc822c77'; ClientApplicationID = 'Windows Defender (77BDAF73-B396-481F-9042-AD358843EC24)'; Title = 'Security Intelligence Update for Windows Defender Antivirus - KB2267602 (Version 1.443.1.0)' }
        @{ DateUtc = $t0.AddHours(3).ToString('o'); Operation = 1; ResultCode = 2; ServerSelection = 3; ServiceID = '7971f918-a847-4430-9279-4a52d1efe18d'; ClientApplicationID = 'UpdateOrchestrator'; Title = 'Rogue update from Microsoft Update' }
        @{ DateUtc = $t0.AddHours(4).ToString('o'); Operation = 1; ResultCode = 4; ServerSelection = 2; ServiceID = ''; ClientApplicationID = 'x'; Title = 'Failed attempt' }
    )

    It 'fails on non-WSUS installs after hardening and only warns for Defender definitions' {
        $r = Test-Ext6WuaHistory -Entry $h -SinceUtc $t0
        $r.Fail.Count | Should Be 1
        $r.Fail[0] | Should Match 'Rogue update'
        $r.Warn.Count | Should Be 1
        $r.Warn[0] | Should Match 'KB2267602'
        Get-Ext6WuaResultName 3 | Should Be 'SucceededWithErrors'
    }
}

Describe 'Ext6 install state machine' {
    $vm = @{ Attempts = @{}; Reboots = 0 }

    It 'starts the servicing stack first, then the baseline LCU, then the cumulative update' {
        $a = Get-Ext6InstallAction -Update $updates -Status (New-TestStatus) -VmState $vm
        $a.Action | Should Be 'Start'
        $a.KB | Should Be 'KB5134638'
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Installed 'KB5134638') -VmState $vm).KB | Should Be 'KB5123099'
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Installed 'KB5134638', 'KB5123099') -VmState $vm).KB | Should Be 'KB5143581'
    }

    It 'skips the baseline LCU once the superseding CU is installed' {
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Installed 'KB5134638', 'KB5143581') -VmState $vm).Action | Should Be 'Done'
    }

    It 'waits while the task runs or the guest is rebooting' {
        $run = @{ Attempts = @{ KB5143581 = 1 }; RunId = 'r1'; RunKb = 'KB5143581'; Reboots = 0 }
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -TaskState 'Running') -VmState $run).Action | Should Be 'Wait'
        (Get-Ext6InstallAction -Update $updates -Status @{ Reachable = $false } -VmState $run).Action | Should Be 'Wait'
        $rb = @{ Attempts = @{}; Reboots = 1; RebootIssuedUtc = $t0.AddMinutes(5).ToString('o') }
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -RebootPending $true) -VmState $rb).Reason | Should Match 'not restarted'
    }

    It 'reboots after the cumulative update and finishes once it is installed' {
        $run = @{ Attempts = @{ KB5134638 = 1; KB5143581 = 1 }; RunId = 'r2'; RunKb = 'KB5143581'; Reboots = 0 }
        $res = @{ KB5143581 = (New-TestResult 'KB5143581' 'r2' -Reboot $true) }
        $a = Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Installed 'KB5134638' -Results $res) -VmState $run
        $a.Action | Should Be 'Reboot'
        $a.Reason | Should Match 'KB5143581'
        $after = New-TestStatus -Installed 'KB5134638', 'KB5143581' -Results $res -Boot $t0.AddMinutes(45)
        (Get-Ext6InstallAction -Update $updates -Status $after -VmState $run).Action | Should Be 'Done'
    }

    It 'accepts a successful no-reboot install that Get-HotFix does not list' {
        $run = @{ Attempts = @{ KB5134638 = 1 }; RunId = 'r1'; RunKb = 'KB5134638'; Reboots = 0 }
        $res = @{ KB5134638 = (New-TestResult 'KB5134638' 'r1') }
        $a = Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Results $res) -VmState $run
        $a.Action | Should Be 'Start'
        $a.KB | Should Be 'KB5123099'
    }

    It 'fails on a failed run, a missing result, exhausted attempts or endless reboots' {
        $run = @{ Attempts = @{ KB5134638 = 1 }; RunId = 'r1'; RunKb = 'KB5134638'; Reboots = 0 }
        $a = Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Results @{ KB5134638 = (New-TestResult 'KB5134638' 'r1' -Success $false) }) -VmState $run
        $a.Action | Should Be 'Fail'
        $a.Reason | Should Match '0x80240022'
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -Results @{ KB5134638 = (New-TestResult 'KB5134638' 'old') }) -VmState $run).Reason | Should Match 'without a result'
        $spent = @{ Attempts = @{ KB5134638 = 2 }; Reboots = 0 }
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus) -VmState $spent).Reason | Should Match 'after 2 attempt'
        $loop = @{ Attempts = @{}; Reboots = 3 }
        (Get-Ext6InstallAction -Update $updates -Status (New-TestStatus -RebootPending $true) -VmState $loop -MaxReboots 3).Action | Should Be 'Fail'
    }
}

Describe 'Ext6 superseded baseline in Verify' {
    It 'accepts the baseline LCU missing from Get-HotFix only when the superseding CU is listed' {
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5123099' -Installed 'KB5134638', 'KB5143581' | Should Be $true
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5123099' -Installed 'KB5134638' | Should Be $false
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5134638' -Installed 'KB5143581' | Should Be $false
    }

    It 'accepts WSUS NotApplicable for the baseline only when WSUS reports the CU Installed' {
        $view = @{ Updates = @(
                @{ KB = 'KB5123099'; PerComputer = @(@{ Computer = 'a'; State = 'NotApplicable' }, @{ Computer = 'b'; State = 'NotApplicable' }) }
                @{ KB = 'KB5143581'; PerComputer = @(@{ Computer = 'a'; State = 'Installed' }, @{ Computer = 'b'; State = 'NotInstalled' }) }
                @{ KB = 'KB5134638'; PerComputer = @(@{ Computer = 'a'; State = 'NotApplicable' }) }
            )
        }
        $a = Get-Ext6WsusStateMap $view 'a'
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5123099' -WsusState $a | Should Be $true
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5134638' -WsusState $a | Should Be $false
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5123099' -WsusState (Get-Ext6WsusStateMap $view 'b') | Should Be $false
        Test-Ext6UpdateInstalled -Update $updates -KB 'KB5143581' -WsusState (Get-Ext6WsusStateMap $view 'c') | Should Be $false
    }
}

Describe 'Ext6 Azure Update Manager state' {
    $good = [pscustomobject]@{
        properties = [pscustomobject]@{
            status = 'Connected'
            agentConfiguration = [pscustomobject]@{ extensionsBlockList = @(
                    [pscustomobject]@{ publisher = 'Microsoft.CPlat.Core'; type = 'WindowsPatchExtension' }
                    [pscustomobject]@{ publisher = 'Microsoft.SoftwareUpdateManagement'; type = 'WindowsOsUpdateExtension' }) }
            osProfile = [pscustomobject]@{ windowsConfiguration = [pscustomobject]@{ patchSettings = [pscustomobject]@{ assessmentMode = 'ImageDefault'; patchMode = 'Manual' } } }
        }
    }
    $mde = [pscustomobject]@{ properties = [pscustomobject]@{ publisher = 'Microsoft.Azure.AzureDefenderForServers'; type = 'MDE.Windows'; provisioningState = 'Failed' } }

    It 'passes a WSUS-only Arc machine with unrelated extensions' {
        @(Test-Ext6ArmUpdateState -Machine $good -Extension @($mde) -Blocklist $config.Blocklist).Count | Should Be 0
    }

    It 'reports every Azure Update Manager path that is still enabled' {
        $bad = [pscustomobject]@{
            properties = [pscustomobject]@{
                status = 'Connected'
                agentConfiguration = [pscustomobject]@{ extensionsBlockList = @() }
                osProfile = [pscustomobject]@{ windowsConfiguration = [pscustomobject]@{ patchSettings = [pscustomobject]@{ assessmentMode = 'AutomaticByPlatform'; patchMode = 'AutomaticByPlatform' } } }
            }
        }
        $ext = [pscustomobject]@{ properties = [pscustomobject]@{ publisher = 'Microsoft.CPlat.Core'; type = 'WindowsPatchExtension'; provisioningState = 'Succeeded' } }
        $asg = [pscustomobject]@{ properties = [pscustomobject]@{ maintenanceConfigurationId = '/subscriptions/x/mc1' } }
        $run = [pscustomobject]@{ properties = [pscustomobject]@{ installationActivityId = 'a1'; status = 'Succeeded'; startDateTime = '2026-12-30T00:00:00Z' } }
        $pol = [pscustomobject]@{ displayName = 'Configure periodic checking for missing system updates'; scope = '/subscriptions/x' }
        $f = @(Test-Ext6ArmUpdateState -Machine $bad -Extension @($ext, $mde) -Assignment @($asg) -InstallResult @($run) -PolicyAssignment @($pol) -Blocklist $config.Blocklist)
        $f.Count | Should Be 8
        ($f -join '|') | Should Match 'WindowsPatchExtension'
        ($f -join '|') | Should Match 'periodic checking'
    }

    It 'matches the update policy names seen in the portal export' {
        'Configure periodic checking for missing system updates on azure Arc-enabled servers' -match $config.UpdatePolicyPattern | Should Be $true
        'Configure Azure Arc-enabled Windows machines to install AMA' -match $config.UpdatePolicyPattern | Should Be $false
    }
}
