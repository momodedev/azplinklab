#Requires -Version 5.1
# Runs inside a WS2016 guest as SYSTEM (scheduled task). Installs one WSUS-approved update through the Windows Update Agent
# using the managed server only, and refuses to download from anything other than the internal WSUS content directory.
param(
    [Parameter(Mandatory)][ValidatePattern('^KB\d{6,8}$')][string]$KB,
    [Parameter(Mandatory)][string]$RunId,
    [Parameter(Mandatory)][string]$WsusUrl,
    [Parameter(Mandatory)][string]$AllowedHosts,
    [int]$Port = 8530
)
$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$result = [ordered]@{
    KB = $KB; RunId = $RunId; Success = $false; Phase = 'Start'; StartedUtc = [datetime]::UtcNow.ToString('o')
    Source = $WsusUrl; ClientApplicationID = 'CSC-Ext6Wsus'
}

function Save-Ext6Json {
    param([string]$Name, $Object)
    $tmp = Join-Path $dir "$Name.tmp"
    [IO.File]::WriteAllText($tmp, ($Object | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination (Join-Path $dir $Name) -Force
}

function Set-Ext6Phase {
    param([string]$Phase)
    $result.Phase = $Phase
    $result["${Phase}Utc"] = [datetime]::UtcNow.ToString('o')
    Save-Ext6Json 'progress.json' $result
}

try {
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $wu = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    $au = Get-ItemProperty -LiteralPath "$key\AU" -ErrorAction SilentlyContinue
    if ("$($wu.WUServer)".TrimEnd('/') -ne $WsusUrl.TrimEnd('/') -or "$($au.UseWUServer)" -ne '1') { throw "Client is not pointed at $WsusUrl." }

    # The WSUS authorization cookie carries the computer's target groups; without a refresh, a client moved into the
    # approval group (server-side targeting) keeps syncing as its old group and sees no approvals until the cookie expires.
    Set-Ext6Phase 'ResetAuthorization'
    & "$env:SystemRoot\System32\wuauclt.exe" /resetauthorization
    Start-Sleep -Seconds 10

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'CSC-Ext6Wsus'
    $searcher = $session.CreateUpdateSearcher()
    $searcher.ServerSelection = 1
    Set-Ext6Phase 'Search'
    $scan = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and IsAssigned=1")
    $result.SearchResult = [int]$scan.ResultCode
    if ($scan.ResultCode -ne 2) { throw "WSUS search result $($scan.ResultCode)." }
    $number = $KB.Substring(2)
    $all = @($scan.Updates)
    $hits = @($all | Where-Object { @($_.KBArticleIDs) -contains $number })
    if ($hits.Count -ne 1) {
        throw "Expected one approved applicable update for $KB from WSUS, found $($hits.Count). Applicable: $((@($all | ForEach-Object Title)) -join ' | ')"
    }
    $u = $hits[0]
    $result.Title = $u.Title
    $result.UpdateId = $u.Identity.UpdateID
    $result.Revision = $u.Identity.RevisionNumber
    $result.MaxDownloadSize = [int64]$u.MaxDownloadSize
    $result.RebootBehavior = [int]$u.InstallationBehavior.RebootBehavior
    if ($u.InstallationBehavior.CanRequestUserInput) { throw "$KB can request user input." }
    if (-not $u.EulaAccepted) { $u.AcceptEula() }

    $allowed = $AllowedHosts.Split(',')
    function Get-Ext6Url($Update) {
        $list = @()
        foreach ($c in $Update.DownloadContents) { $list += "$($c.DownloadUrl)" }
        foreach ($b in $Update.BundledUpdates) { foreach ($c in $b.DownloadContents) { $list += "$($c.DownloadUrl)" } }
        @($list | Where-Object { $_ } | Sort-Object -Unique)
    }
    function Assert-Ext6WsusUrl([string[]]$List, [string]$When) {
        $bad = @(foreach ($s in $List) {
                $x = $null
                if (-not [uri]::TryCreate($s, [UriKind]::Absolute, [ref]$x) -or -not ($allowed -contains $x.Host) -or $x.Port -ne $Port -or $x.AbsolutePath -notlike '/Content/*') { $s }
            })
        if ($bad.Count) { throw "Refusing non-WSUS download source(s) $When`: $($bad -join ', ')" }
    }
    # WUA usually resolves WSUS file locations only while downloading, so URLs are checked whenever WUA exposes them;
    # the authoritative source proof is the WSUS IIS log (Verify) plus the ext5 block on Microsoft Update endpoints.
    $pre = @(Get-Ext6Url $u)
    $result.DownloadUrlsBeforeDownload = $pre
    Assert-Ext6WsusUrl $pre 'before download'

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$coll.Add($u)
    Set-Ext6Phase 'Download'
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    $downloader.Priority = 3
    $d = $downloader.Download()
    $result.DownloadResult = [int]$d.ResultCode
    $result.DownloadHResult = '0x{0:X8}' -f $d.HResult
    if ($d.ResultCode -notin 2, 3) { throw "Download failed: result $($d.ResultCode) $($result.DownloadHResult)." }
    $urls = @(@($pre) + @(Get-Ext6Url $u) | Where-Object { $_ } | Sort-Object -Unique)
    $result.DownloadUrls = $urls
    $result.UrlEvidence = if ($pre.Count) { 'WUA before download' } elseif ($urls.Count) { 'WUA after download' } else { 'not exposed by WUA; proven by WSUS IIS log' }
    Assert-Ext6WsusUrl $urls 'after download'

    Set-Ext6Phase 'Install'
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $coll
    $installer.ForceQuiet = $true
    $r = $installer.Install()
    $ur = $r.GetUpdateResult(0)
    $result.InstallResult = [int]$ur.ResultCode
    $result.InstallHResult = '0x{0:X8}' -f $ur.HResult
    $result.RebootRequired = [bool]($r.RebootRequired -or $ur.RebootRequired)
    if ($ur.ResultCode -notin 2, 3) { throw "Install failed: result $($ur.ResultCode) $($result.InstallHResult)." }
    $result.Success = $true
}
catch {
    $result.FailedPhase = $result.Phase
    $result.Error = $_.Exception.Message
    $result.ErrorHResult = '0x{0:X8}' -f $_.Exception.GetBaseException().HResult
}
finally {
    try { (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow() } catch { $result.DetectError = $_.Exception.Message }
    try { & "$env:SystemRoot\System32\wuauclt.exe" /reportnow } catch { $result.ReportError = $_.Exception.Message }
    $result.Phase = 'Completed'
    $result.CompletedUtc = [datetime]::UtcNow.ToString('o')
    Save-Ext6Json "result-$KB.json" $result
    Save-Ext6Json 'progress.json' $result
}
