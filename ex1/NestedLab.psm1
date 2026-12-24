#Requires -Version 5.1
<#
.SYNOPSIS
    Shared helpers for the nested Hyper-V Azure Migrate lab (ex1).
.DESCRIPTION
    Imported by the numbered step scripts, which run on the Hyper-V host (Azure VM m2) in an elevated
    Windows PowerShell 5.1 session. Invoke-NestedLabRemote.ps1 also uses the process helpers on a workstation.
#>

$script:LabLogFile = $null
$script:LabLogStack = New-Object System.Collections.Stack
$script:LabNoteHeader = 'Managed by NestedLab (ex1 scripts). Keep the NestedLab.* lines intact.'

#region Configuration

function Import-LabConfig {
    [CmdletBinding()]
    param([string]$Path)

    if (-not $Path) { $Path = Join-Path $PSScriptRoot 'NestedLab.config.psd1' }
    if (-not (Test-Path -LiteralPath $Path)) { throw "Lab configuration file not found: $Path" }
    $config = Import-PowerShellDataFile -LiteralPath $Path
    $config.ConfigPath = (Resolve-Path -LiteralPath $Path).Path
    $config.ScriptRoot = $PSScriptRoot
    $config
}

function Get-LabVMDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [string[]]$Name,
        [ValidateSet('Linux', 'Windows')][string]$OsFamily
    )

    $all = @($Config.VirtualMachines)
    if ($Name) {
        $known = @($all | ForEach-Object { $_.Name })
        $unknown = @($Name | Where-Object { $known -notcontains $_ })
        if ($unknown.Count -gt 0) { throw "Unknown lab VM name(s): $($unknown -join ', '). Known: $($known -join ', ')" }
    }
    foreach ($definition in $all) {
        if ($OsFamily -and $definition.OsFamily -ne $OsFamily) { continue }
        if ($Name -and $Name -notcontains $definition.Name) { continue }
        $definition
    }
}

function Get-LabMediaPath {
    param([Parameter(Mandatory)][hashtable]$Config, [Parameter(Mandatory)][string]$MediaKey)

    if (-not $Config.Media.ContainsKey($MediaKey)) { throw "Unknown media key '$MediaKey' in configuration." }
    Join-Path $Config.IsoRoot $Config.Media[$MediaKey].FileName
}

function Get-LabTemplatePath {
    param([Parameter(Mandatory)][string]$Name)
    Join-Path (Join-Path $PSScriptRoot 'templates') $Name
}

#endregion

#region Logging and secrets

function Start-LabLog {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$StepName, [Parameter(Mandatory)][hashtable]$Config)

    $logDirectory = Join-Path $Config.LabRoot 'logs'
    if (-not (Test-Path -LiteralPath $logDirectory)) { New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null }
    $script:LabLogStack.Push($script:LabLogFile)
    $script:LabLogFile = Join-Path $logDirectory ('{0}-{1}.log' -f $StepName, (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
    Write-LabLog ('==== {0} started on {1} as {2} (PowerShell {3})' -f $StepName, $env:COMPUTERNAME,
        [Security.Principal.WindowsIdentity]::GetCurrent().Name, $PSVersionTable.PSVersion)
}

function Stop-LabLog {
    param([string]$Status = 'finished')

    Write-LabLog "==== step $Status. Log: $script:LabLogFile"
    if ($script:LabLogStack.Count -gt 0) { $script:LabLogFile = $script:LabLogStack.Pop() } else { $script:LabLogFile = $null }
}

function Get-LabLogFile { $script:LabLogFile }

function Format-LabError {
    # Error message plus the script position, so step logs show where a failure happened.
    param([Parameter(Mandatory)][Management.Automation.ErrorRecord]$ErrorRecord)

    $position = ''
    $invocation = $ErrorRecord.InvocationInfo
    if ($invocation -and $invocation.ScriptName) { $position = ' [at {0}:{1}]' -f (Split-Path $invocation.ScriptName -Leaf), $invocation.ScriptLineNumber }
    $ErrorRecord.Exception.Message + $position
}

function Write-LabLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'PASS', 'FAIL', 'DEBUG')][string]$Level = 'INFO'
    )

    $line = '{0} [{1}] {2}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Level, $Message
    if ($script:LabLogFile) {
        try { [IO.File]::AppendAllText($script:LabLogFile, $line + [Environment]::NewLine, [Text.Encoding]::UTF8) } catch { }
    }
    if ($Level -ne 'DEBUG') { Write-Host $line }
}

function Assert-LabElevated {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated (Run as Administrator) PowerShell session on the Hyper-V host.'
    }
}

function ConvertFrom-LabSecureString {
    param([Parameter(Mandatory)][Security.SecureString]$SecureString)

    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Resolve-LabSecret {
    # Order: explicit parameter, environment variable, interactive prompt (console sessions only).
    [CmdletBinding()]
    param(
        [Security.SecureString]$Value,
        [Parameter(Mandatory)][string]$EnvironmentVariable,
        [Parameter(Mandatory)][string]$Prompt,
        [switch]$Optional
    )

    if ($Value -and $Value.Length -gt 0) { return $Value }
    $fromEnvironment = [Environment]::GetEnvironmentVariable($EnvironmentVariable)
    if ($fromEnvironment) { return (ConvertTo-SecureString -String $fromEnvironment -AsPlainText -Force) }
    if (-not $Optional -and [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost') {
        $entered = Read-Host -Prompt $Prompt -AsSecureString
        if ($entered.Length -gt 0) { return $entered }
    }
    if ($Optional) { return $null }
    throw "$Prompt was not supplied. Pass it as a parameter or set the $EnvironmentVariable environment variable."
}

#endregion

#region Processes, SSH and network probes

function ConvertTo-LabArgument {
    # Quotes one argument using the CommandLineToArgvW rules.
    param([AllowEmptyString()][string]$Argument)

    if ($Argument.Length -eq 0) { return '""' }
    if ($Argument -notmatch '[\s"]') { return $Argument }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq [char]'\') { $slashes++; continue }
        if ($character -eq [char]'"') {
            [void]$builder.Append('\' * (2 * $slashes + 1)).Append('"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) { [void]$builder.Append('\' * $slashes); $slashes = 0 }
        [void]$builder.Append($character)
    }
    if ($slashes -gt 0) { [void]$builder.Append('\' * (2 * $slashes)) }
    [void]$builder.Append('"')
    $builder.ToString()
}

function Invoke-LabNative {
    # Runs a native executable with captured output, a timeout, and a closed stdin.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [int]$TimeoutSec = 600,
        [switch]$IgnoreExitCode,
        [string]$DisplayCommand
    )

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = (@($ArgumentList | ForEach-Object { ConvertTo-LabArgument $_ }) -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [Text.Encoding]::UTF8
    if (-not $DisplayCommand) { $DisplayCommand = '{0} {1}' -f (Split-Path $FilePath -Leaf), $startInfo.Arguments }

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    [void]$process.Start()
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.StandardInput.Close()
    if (-not $process.WaitForExit($TimeoutSec * 1000)) {
        try { $process.Kill() } catch { }
        throw "Timed out after $TimeoutSec s: $DisplayCommand"
    }
    $process.WaitForExit()
    $result = [pscustomobject]@{ ExitCode = $process.ExitCode; StdOut = $stdoutTask.Result; StdErr = $stderrTask.Result }
    $process.Dispose()
    if (-not $IgnoreExitCode -and $result.ExitCode -ne 0) {
        throw ('{0} failed with exit code {1}: {2}' -f $DisplayCommand, $result.ExitCode, ($result.StdErr + ' ' + $result.StdOut).Trim())
    }
    $result
}

function Get-LabToolPath {
    param([Parameter(Mandatory)][string]$Name)

    $command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }
    foreach ($candidate in @((Join-Path $env:SystemRoot "System32\OpenSSH\$Name"), (Join-Path $env:SystemRoot "Sysnative\OpenSSH\$Name"))) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    throw "Required tool $Name was not found. Install the OpenSSH client Windows capability."
}

function Protect-LabDirectory {
    # Restricts a folder to SYSTEM and Administrators (used for SSH keys and transient kickstart media).
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    Invoke-LabNative -FilePath 'icacls.exe' -ArgumentList @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F') | Out-Null
}

function Initialize-LabSshKey {
    # Creates (once) the ed25519 key pair the host uses for root SSH access to the Linux guests.
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config)

    $directory = Join-Path $Config.LabRoot 'ssh'
    $privateKey = Join-Path $directory 'id_ed25519'
    # OpenSSH rejects private keys that non-administrators can read.
    Protect-LabDirectory -Path $directory
    if (-not (Test-Path -LiteralPath $privateKey)) {
        Invoke-LabNative -FilePath (Get-LabToolPath 'ssh-keygen.exe') -ArgumentList @('-q', '-t', 'ed25519', '-N', '', '-C', 'nestedlab-host', '-f', $privateKey) | Out-Null
        Write-LabLog "Created SSH key pair $privateKey"
    }
    foreach ($file in @($privateKey, "$privateKey.pub")) {
        Invoke-LabNative -FilePath 'icacls.exe' -ArgumentList @($file, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F') | Out-Null
    }
    [pscustomobject]@{
        PrivateKey     = $privateKey
        PublicKey      = (Get-Content -LiteralPath "$privateKey.pub" -Raw).Trim()
        KnownHostsFile = Join-Path $directory 'known_hosts'
    }
}

function Invoke-LabSsh {
    # Runs a bash script on a Linux guest as root. The script travels base64-encoded inside the remote
    # command, so no quoting or stdin encoding issues occur.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][string]$IPAddress,
        [Parameter(Mandatory)][string]$Script,
        [string]$User = 'root',
        [int]$TimeoutSec = 180,
        [int]$ConnectTimeoutSec = 10,
        [switch]$IgnoreExitCode
    )

    $key = Initialize-LabSshKey -Config $Config
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($Script -replace "`r`n", "`n")))
    $arguments = @(
        '-i', ($key.PrivateKey -replace '\\', '/'),
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=no',
        '-o', ('UserKnownHostsFile=' + ($key.KnownHostsFile -replace '\\', '/')),
        '-o', "ConnectTimeout=$ConnectTimeoutSec",
        '-o', 'ServerAliveInterval=15',
        '-o', 'LogLevel=ERROR',
        "$User@$IPAddress",
        "echo $encoded | base64 -d | bash"
    )
    Invoke-LabNative -FilePath (Get-LabToolPath 'ssh.exe') -ArgumentList $arguments -TimeoutSec $TimeoutSec `
        -IgnoreExitCode:$IgnoreExitCode -DisplayCommand "ssh $User@$IPAddress <script>"
}

function Test-LabTcpPort {
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][int]$Port, [int]$TimeoutMs = 3000)

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($async)
        return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

function Test-LabPing {
    param([Parameter(Mandatory)][string]$Address, [int]$Count = 2, [int]$TimeoutMs = 1500)

    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($attempt = 0; $attempt -lt $Count; $attempt++) {
            try { if ($ping.Send($Address, $TimeoutMs).Status -eq 'Success') { return $true } } catch { }
        }
        return $false
    }
    finally { $ping.Dispose() }
}

function Wait-LabCondition {
    # Polls a script block until it returns a truthy value; exceptions count as "not yet".
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$Condition,
        [Parameter(Mandatory)][string]$Activity,
        [int]$TimeoutSec = 600,
        [int]$IntervalSec = 10
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $lastReport = Get-Date
    $lastError = $null
    while ($true) {
        $result = $null
        try { $result = & $Condition } catch { $lastError = $_.Exception.Message }
        if ($result) { return $result }
        if ((Get-Date) -ge $deadline) {
            $suffix = ''
            if ($lastError) { $suffix = " Last error: $lastError" }
            throw "Timed out after $TimeoutSec s waiting for $Activity.$suffix"
        }
        if (((Get-Date) - $lastReport).TotalSeconds -ge 120) {
            Write-LabLog "  still waiting for $Activity ..."
            $lastReport = Get-Date
        }
        Start-Sleep -Seconds $IntervalSec
    }
}

#endregion

#region Media

function Invoke-LabDownload {
    # Streams a large file to disk with resume support (Range requests) and periodic progress logging.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Destination, [string]$DisplayName)

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not $DisplayName) { $DisplayName = Split-Path $Destination -Leaf }
    $directory = Split-Path $Destination -Parent
    if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    $partial = "$Destination.partial"
    $offset = [long]0
    if (Test-Path -LiteralPath $partial) { $offset = (Get-Item -LiteralPath $partial).Length }

    $request = [Net.HttpWebRequest]::Create($Uri)
    $request.UserAgent = 'NestedLab/1.0 (Windows PowerShell)'
    $request.Timeout = 120000
    $request.ReadWriteTimeout = 600000
    $request.AllowAutoRedirect = $true
    if ($offset -gt 0) { $request.AddRange($offset) }
    $response = $request.GetResponse()
    try {
        if ($offset -gt 0 -and [int]$response.StatusCode -ne 206) {
            Write-LabLog "Server ignored the resume request for $DisplayName; restarting from zero." -Level WARN
            $offset = [long]0
        }
        $total = [long]-1
        if ($response.ContentLength -ge 0) { $total = $offset + $response.ContentLength }
        $mode = [IO.FileMode]::Create
        if ($offset -gt 0) { $mode = [IO.FileMode]::Append }
        Write-LabLog ('Downloading {0} ({1:N2} GB) from {2}, starting at {3:N2} GB' -f $DisplayName, ($total / 1GB), $response.ResponseUri.Host, ($offset / 1GB))
        $source = $response.GetResponseStream()
        $target = New-Object IO.FileStream($partial, $mode, [IO.FileAccess]::Write, [IO.FileShare]::None, 4MB)
        try {
            $buffer = New-Object byte[] (4MB)
            $written = $offset
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $lastReport = 0
            while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $target.Write($buffer, 0, $read)
                $written += $read
                if ($clock.Elapsed.TotalSeconds - $lastReport -ge 30) {
                    $lastReport = $clock.Elapsed.TotalSeconds
                    $rate = ($written - $offset) / 1MB / [Math]::Max($clock.Elapsed.TotalSeconds, 1)
                    Write-LabLog ('  {0}: {1:N2} of {2:N2} GB ({3:N0} MB/s)' -f $DisplayName, ($written / 1GB), ($total / 1GB), $rate)
                }
            }
        }
        finally { $target.Dispose(); $source.Dispose() }
    }
    finally { $response.Close() }

    $actual = (Get-Item -LiteralPath $partial).Length
    if ($total -gt 0 -and $actual -ne $total) { throw "Download of $DisplayName is incomplete ($actual of $total bytes); rerun to resume." }
    Move-Item -LiteralPath $partial -Destination $Destination -Force
    Write-LabLog ('Downloaded {0} ({1:N2} GB)' -f $DisplayName, ($actual / 1GB))
}

function Get-LabFileSha256 {
    # SHA-256 with a sidecar cache (<file>.sha256) keyed on size and modification time.
    param([Parameter(Mandatory)][string]$Path)

    $item = Get-Item -LiteralPath $Path
    $sidecar = "$Path.sha256"
    $stamp = '{0}|{1}' -f $item.Length, $item.LastWriteTimeUtc.Ticks
    if (Test-Path -LiteralPath $sidecar) {
        try {
            $cached = Get-Content -LiteralPath $sidecar -Raw | ConvertFrom-Json
            if ($cached.Stamp -eq $stamp -and $cached.Sha256) { return $cached.Sha256 }
        }
        catch { }
    }
    Write-LabLog "Computing SHA-256 of $($item.Name) ..."
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    [pscustomobject]@{ File = $item.Name; Sha256 = $hash; Stamp = $stamp; ComputedUtc = (Get-Date).ToUniversalTime().ToString('o') } |
        ConvertTo-Json | Set-Content -LiteralPath $sidecar -Encoding UTF8
    $hash
}

function Get-LabRedHatAccessToken {
    param([Parameter(Mandatory)][Security.SecureString]$OfflineToken)

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $body = 'grant_type=refresh_token&client_id=rhsm-api&refresh_token=' + [Uri]::EscapeDataString((ConvertFrom-LabSecureString $OfflineToken))
    $response = Invoke-RestMethod -Method Post -UseBasicParsing -ContentType 'application/x-www-form-urlencoded' -Body $body `
        -Uri 'https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token'
    if (-not $response.access_token) { throw 'Red Hat SSO did not return an access token. Check that the offline token is valid.' }
    $response.access_token
}

function Get-LabRedHatImage {
    # RHEL 8+ images are listed per version/arch; RHEL 7 images only through their ISO content set.
    param(
        [Parameter(Mandatory)][string]$AccessToken,
        [Parameter(Mandatory)][string]$FileName,
        [string]$Version,
        [string]$Arch,
        [string]$ContentSet
    )

    $headers = @{ Authorization = "Bearer $AccessToken" }
    $images = @()
    if ($ContentSet) {
        $offset = 0
        do {
            $page = Invoke-RestMethod -UseBasicParsing -Headers $headers -Uri "https://api.access.redhat.com/management/v1/images/cset/$ContentSet`?limit=100&offset=$offset"
            $batch = @($page.body | Where-Object { $_ })
            $images += $batch
            $offset += $batch.Count
        } while ($batch.Count -eq 100)
        $scope = "content set $ContentSet"
    }
    else {
        $images = @((Invoke-RestMethod -UseBasicParsing -Headers $headers -Uri "https://api.access.redhat.com/management/v1/images/rhel/$Version/$Arch").body)
        $scope = "RHEL $Version $Arch"
    }
    $match = $images | Where-Object { $_.filename -eq $FileName } | Select-Object -First 1
    if (-not $match) {
        throw ('Red Hat API lists no image named {0} in {1}. Available: {2}' -f $FileName, $scope, (($images | ForEach-Object { $_.filename }) -join ', '))
    }
    $match
}

function Get-LabRedHatDownloadUrl {
    # The download endpoint answers 307 with a JSON body that holds a short-lived CDN link.
    param([Parameter(Mandatory)][string]$AccessToken, [Parameter(Mandatory)][string]$Checksum)

    $request = [Net.HttpWebRequest]::Create("https://api.access.redhat.com/management/v1/images/$Checksum/download")
    $request.AllowAutoRedirect = $false
    $request.Accept = 'application/json'
    $request.Headers.Add('Authorization', "Bearer $AccessToken")
    try { $response = $request.GetResponse() }
    catch {
        $exception = $_.Exception
        while ($exception -and -not ($exception -is [Net.WebException])) { $exception = $exception.InnerException }
        if ($exception -and $exception.Response) { $response = $exception.Response } else { throw }
    }
    try {
        $status = [int]$response.StatusCode
        $reader = New-Object IO.StreamReader($response.GetResponseStream())
        $text = $reader.ReadToEnd()
        $reader.Close()
        $href = $null
        if ($text) { try { $href = ($text | ConvertFrom-Json).body.href } catch { } }
        if (-not $href) { $href = $response.Headers['Location'] }
        if ($status -eq 403) {
            throw ('Red Hat refused the download (HTTP 403). The account behind the offline token has no subscription that entitles ' +
                'this image; activate one (for example the no-cost Red Hat Developer Subscription for Individuals at ' +
                'https://developers.redhat.com) and check https://access.redhat.com/management/subscriptions, then rerun.')
        }
        if (-not $href) { throw "Red Hat download API returned HTTP $status without a download link: $text" }
        $href
    }
    finally { $response.Close() }
}

function New-LabIsoImage {
    # Builds an ISO9660+Joliet image with IMAPI2 (used for the OEMDRV kickstart volume).
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SourceDirectory, [Parameter(Mandatory)][string]$IsoPath, [Parameter(Mandatory)][string]$VolumeName)

    if (-not ('NestedLab.IsoWriter' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
namespace NestedLab {
    public static class IsoWriter {
        public static void Write(string path, object comStream) {
            IStream stream = (IStream)comStream;
            byte[] buffer = new byte[1048576];
            IntPtr bytesRead = Marshal.AllocHGlobal(sizeof(int));
            try {
                using (FileStream file = new FileStream(path, FileMode.Create, FileAccess.Write)) {
                    while (true) {
                        Marshal.WriteInt32(bytesRead, 0);
                        stream.Read(buffer, buffer.Length, bytesRead);
                        int count = Marshal.ReadInt32(bytesRead);
                        if (count <= 0) { break; }
                        file.Write(buffer, 0, count);
                    }
                }
            } finally { Marshal.FreeHGlobal(bytesRead); }
        }
    }
}
'@
    }
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    try {
        $image.FileSystemsToCreate = 3
        $image.VolumeName = $VolumeName
        $image.Root.AddTree($SourceDirectory, $false)
        $result = $image.CreateResultImage()
        [NestedLab.IsoWriter]::Write($IsoPath, $result.ImageStream)
    }
    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($image) }
}

#endregion

#region Templates and formatting

function Expand-LabTemplate {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][hashtable]$Values)

    $text = [IO.File]::ReadAllText($Path)
    foreach ($key in $Values.Keys) { $text = $text.Replace("{{$key}}", [string]$Values[$key]) }
    $unresolved = [regex]::Match($text, '\{\{[A-Z0-9_]+\}\}')
    if ($unresolved.Success) { throw "Template $Path still contains $($unresolved.Value)." }
    $text
}

function ConvertTo-LabKickstartQuoted {
    param([Parameter(Mandatory)][string]$Value)
    '"' + ($Value -replace '\\', '\\' -replace '"', '\"') + '"'
}

function ConvertTo-LabNetmask {
    param([Parameter(Mandatory)][ValidateRange(0, 32)][int]$PrefixLength)

    $bits = ('1' * $PrefixLength).PadRight(32, '0')
    (0..3 | ForEach-Object { [Convert]::ToInt32($bits.Substring($_ * 8, 8), 2) }) -join '.'
}

function Write-LabTable {
    # Writes objects as a table to the console and the step log.
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$InputObject, [string[]]$Property, [int]$Width = 220)

    if ($InputObject.Count -eq 0) { return }
    # Splatting instead of "$x = if {...} else {...}": that form hits a PowerShell 5.1 compiler bug
    # ("Argument types do not match") for a single row with a [double] property.
    $formatArguments = @{ AutoSize = $true; Wrap = $true }
    if ($Property) { $formatArguments.Property = $Property }
    $text = ($InputObject | Format-Table @formatArguments | Out-String -Width $Width).TrimEnd()
    Write-Host $text
    if ($script:LabLogFile) { try { [IO.File]::AppendAllText($script:LabLogFile, $text + [Environment]::NewLine, [Text.Encoding]::UTF8) } catch { } }
}

#endregion

#region Hyper-V helpers

function Get-LabVMState {
    # Lab state is kept as NestedLab.<Key>=<Value> lines in the VM notes so reruns can resume.
    param([Parameter(Mandatory)][string]$VMName)

    $state = @{}
    $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
    if (-not $vm) { return $state }
    foreach ($line in ([string]$vm.Notes -split "`r?`n")) {
        if ($line -match '^NestedLab\.(\w+)=(.*)$') { $state[$Matches[1]] = $Matches[2] }
    }
    $state
}

function Set-LabVMState {
    param([Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][hashtable]$Values)

    $state = Get-LabVMState -VMName $VMName
    foreach ($key in $Values.Keys) { $state[$key] = [string]$Values[$key] }
    $state['UpdatedUtc'] = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $lines = @($script:LabNoteHeader) + @($state.Keys | Sort-Object | ForEach-Object { "NestedLab.$_=$($state[$_])" })
    Set-VM -Name $VMName -Notes ($lines -join "`r`n")
}

function Set-LabVMBaseline {
    # Settings shared by every lab VM (design sections 6.2, 7.2, 9.1 and 10.1).
    param([Parameter(Mandatory)][hashtable]$Definition)

    $name = $Definition.Name
    $processor = @{ VMName = $name; Count = $Definition.ProcessorCount }
    # One thread per core so the guest reports ProcessorCount cores; the ASR appliance check counts cores.
    if ((Get-Command Set-VMProcessor).Parameters.ContainsKey('HwThreadCountPerCore')) { $processor.HwThreadCountPerCore = 1 }
    Set-VMProcessor @processor
    Set-VMMemory -VMName $name -DynamicMemoryEnabled $false -StartupBytes ([int64]$Definition.MemoryGB * 1GB)
    Set-VM -Name $name -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown -AutomaticStartAction StartIfRunning -CheckpointType Production
    Enable-VMIntegrationService -VMName $name -Name 'Guest Service Interface'
}

function Remove-LabVirtualMachine {
    # Turns off and deletes a lab VM plus its folders (VM folder and data-disk folders) under the configured storage paths.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][hashtable]$Definition, [switch]$Force)

    $name = $Definition.Name
    $folders = @(Join-Path $Definition.StoragePath $name)
    foreach ($disk in @($Definition.DataDisks)) { if ($disk) { $folders += (Join-Path $disk.StoragePath $name) } }
    $folders = @($folders | Select-Object -Unique)

    $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
    if ($vm) {
        $state = Get-LabVMState -VMName $name
        if (-not $state.ContainsKey('Role') -and -not $Force) {
            throw "VM $name exists but is not tagged as a NestedLab VM. Use -Force to remove it anyway."
        }
        if (-not $PSCmdlet.ShouldProcess($name, 'Turn off and delete the VM, its checkpoints and virtual disks')) { return }
        $diskPaths = @(Get-VMHardDiskDrive -VMName $name | ForEach-Object { $_.Path })
        if ($vm.State -ne 'Off') { Stop-VM -Name $name -TurnOff -Force }
        Remove-VM -Name $name -Force
        Write-LabLog "Removed VM $name"
        foreach ($path in $diskPaths) {
            $insideLab = @($folders | Where-Object { $path -like "$_\*" }).Count -gt 0
            if (-not $insideLab) { Write-LabLog "Kept disk outside the lab folders: $path" -Level WARN }
        }
    }
    elseif (-not $PSCmdlet.ShouldProcess($name, 'Delete leftover lab folders')) { return }

    foreach ($folder in $folders) {
        if (Test-Path -LiteralPath $folder) {
            Remove-Item -LiteralPath $folder -Recurse -Force
            Write-LabLog "Deleted folder $folder"
        }
    }
}

function Save-LabVMScreenshot {
    # Saves the VM console as PNG (useful to diagnose unattended installations).
    param([Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][string]$Path, [int]$Width = 800, [int]$Height = 600)

    $namespace = 'root\virtualization\v2'
    $service = Get-WmiObject -Namespace $namespace -Class Msvm_VirtualSystemManagementService
    $vm = Get-WmiObject -Namespace $namespace -Class Msvm_ComputerSystem -Filter "ElementName='$VMName'"
    if (-not $vm) { throw "VM $VMName not found." }
    $settings = Get-WmiObject -Namespace $namespace -Query "Associators of {$($vm.__PATH)} Where ResultClass=Msvm_VirtualSystemSettingData AssocClass=Msvm_SettingsDefineState"
    $raw = $service.GetVirtualSystemThumbnailImage($settings, $Width, $Height)
    if (-not $raw.ImageData) { throw "No console image returned for $VMName (ReturnValue $($raw.ReturnValue))." }

    Add-Type -AssemblyName System.Drawing
    $bitmap = New-Object System.Drawing.Bitmap($Width, $Height, [System.Drawing.Imaging.PixelFormat]::Format16bppRgb565)
    try {
        $rectangle = New-Object System.Drawing.Rectangle(0, 0, $Width, $Height)
        $data = $bitmap.LockBits($rectangle, [System.Drawing.Imaging.ImageLockMode]::WriteOnly, [System.Drawing.Imaging.PixelFormat]::Format16bppRgb565)
        # Hyper-V appends 4 bytes after the RGB565 pixels; copying them would overrun the bitmap buffer.
        $pixels = [byte[]]$raw.ImageData
        [Runtime.InteropServices.Marshal]::Copy($pixels, 0, $data.Scan0, [Math]::Min($pixels.Length, $data.Stride * $Height))
        $bitmap.UnlockBits($data)
        $directory = Split-Path $Path -Parent
        if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
        $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally { $bitmap.Dispose() }
    $Path
}

function Get-LabVMConsoleText {
    # Best-effort OCR (Windows.Media.Ocr) of the VM console, so a stalled installer can be read from a
    # text-only channel such as Azure Run Command. Returns $null when OCR is not available.
    param([Parameter(Mandatory)][string]$VMName)

    $png = Join-Path $env:TEMP ('nestedlab-console-{0}.png' -f [guid]::NewGuid())
    try {
        $null = Save-LabVMScreenshot -VMName $VMName -Path $png -Width 1024 -Height 768
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
        $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType = WindowsRuntime]
        $null = [Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime]
        $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
            $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
        $await = {
            param($Operation, [type]$ResultType)
            $task = $asTask.MakeGenericMethod($ResultType).Invoke($null, @($Operation))
            [void]$task.Wait(60000)
            $task.Result
        }
        $file = & $await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($png)) ([Windows.Storage.StorageFile])
        $stream = & $await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
        $decoder = & $await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bitmap = & $await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage((New-Object Windows.Globalization.Language('en-US')))
        if (-not $engine) { return $null }
        $ocr = & $await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        $stream.Dispose()
        (@($ocr.Lines | ForEach-Object { $_.Text }) -join "`n")
    }
    catch { $null }
    finally { Remove-Item -LiteralPath $png -Force -ErrorAction SilentlyContinue }
}

function Get-LabKvpData {
    # Hyper-V KVP items the guest reports to the host (FullyQualifiedDomainName, OSName, NetworkAddressIPv4 ...).
    param([Parameter(Mandatory)][string]$VMName)

    $items = @{}
    $vm = Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_ComputerSystem -Filter "ElementName='$VMName'"
    if (-not $vm) { return $items }
    foreach ($component in @($vm.GetRelated('Msvm_KvpExchangeComponent'))) {
        foreach ($xmlText in @($component.GuestIntrinsicExchangeItems)) {
            if (-not $xmlText) { continue }
            $xml = [xml]$xmlText
            $itemName = ($xml.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq 'Name' }).VALUE
            $itemData = ($xml.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq 'Data' }).VALUE
            if ($itemName) { $items[$itemName] = $itemData }
        }
    }
    $items
}

function Wait-LabWindowsGuest {
    # Waits until PowerShell Direct works and Windows setup/OOBE has finished.
    param([Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][pscredential]$Credential, [int]$TimeoutSec = 2700)

    Wait-LabCondition -Activity "$VMName setup to finish (PowerShell Direct)" -TimeoutSec $TimeoutSec -IntervalSec 20 -Condition {
        $probe = Invoke-Command -VMName $VMName -Credential $Credential -ErrorAction Stop -ScriptBlock {
            $setup = Get-ItemProperty -Path 'HKLM:\SYSTEM\Setup' -ErrorAction SilentlyContinue
            [pscustomobject]@{
                ComputerName    = $env:COMPUTERNAME
                SetupInProgress = [int]$setup.SystemSetupInProgress
                OobeInProgress  = [int]$setup.OOBEInProgress
                UptimeSeconds   = [int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds
            }
        }
        if ($probe -and $probe.SetupInProgress -eq 0 -and $probe.OobeInProgress -eq 0) { $probe } else { $null }
    }
}

#endregion

#region Linux identity evidence

function Get-LabLinuxIdentity {
    # Captures the hostname/identity evidence listed in design sections 6.4, 7.3, 11.2 and 16 from one Linux guest.
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config, [Parameter(Mandatory)][hashtable]$Definition, [Parameter(Mandatory)][string]$Label)

    $script = @'
section() {
  name="$1"; shift
  echo "### BEGIN $name"
  out=$("$@" 2>&1); rc=$?
  printf '%s\n' "$out"
  echo "### END $name rc=$rc"
}
section hostname hostname
section hostname_f hostname -f
section hostnamectl_status hostnamectl status
section hostnamectl_static hostnamectl --static
section hostnamectl_transient hostnamectl --transient
section hostnamectl_pretty hostnamectl --pretty
section kernel_hostname cat /proc/sys/kernel/hostname
section etc_hostname cat /etc/hostname
section etc_hosts cat /etc/hosts
section nmcli_hostname nmcli general hostname
section getent_localhost getent hosts localhost
section getent_self bash -c 'getent hosts "$(cat /proc/sys/kernel/hostname)"'
section os_release cat /etc/os-release
section uname_r uname -r
section product_uuid cat /sys/class/dmi/id/product_uuid
section ip_addr ip -4 addr show
section ip_route ip route
section resolv_conf cat /etc/resolv.conf
section timedatectl timedatectl
section kickstart_post cat /root/nestedlab-ks-post.log
section date_utc date -u +%Y-%m-%dT%H:%M:%SZ
'@
    $result = Invoke-LabSsh -Config $Config -IPAddress $Definition.IPAddress -Script $script -IgnoreExitCode
    if (-not $result.StdOut) { throw "No identity output from $($Definition.Name): $($result.StdErr)" }

    $sections = @{}
    $pattern = [regex]'(?ms)^### BEGIN (?<name>\S+)\r?\n(?<body>.*?)^### END \k<name> rc=(?<rc>\d+)'
    foreach ($match in $pattern.Matches($result.StdOut)) {
        $sections[$match.Groups['name'].Value] = [pscustomobject]@{ Output = $match.Groups['body'].Value.TrimEnd(); ExitCode = [int]$match.Groups['rc'].Value }
    }
    $text = {
        param([string]$Name, [string]$WhenFailed)
        if (-not $sections.ContainsKey($Name)) { return '(not captured)' }
        $section = $sections[$Name]
        if ($section.ExitCode -ne 0) { return ('{0} (rc={1}: {2})' -f $WhenFailed, $section.ExitCode, ($section.Output -split "`n" | Select-Object -First 1)) }
        if ([string]::IsNullOrWhiteSpace($section.Output)) { return '(empty)' }
        $section.Output.Trim()
    }
    $prettyName = ''
    if ($sections.ContainsKey('os_release') -and $sections['os_release'].Output -match '(?m)^PRETTY_NAME="?([^"\r\n]+)"?') { $prettyName = $Matches[1] }
    $kvp = Get-LabKvpData -VMName $Definition.Name

    $summary = [pscustomobject]@{
        VMName            = $Definition.Name
        IPAddress         = $Definition.IPAddress
        Label             = $Label
        CapturedUtc       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        StaticHostname    = (& $text 'hostnamectl_static' 'error')
        TransientHostname = (& $text 'hostnamectl_transient' 'error')
        KernelHostname    = (& $text 'kernel_hostname' 'error')
        HostnameF         = (& $text 'hostname_f' 'error')
        EtcHostname       = (& $text 'etc_hostname' '(no /etc/hostname)')
        PrettyHostname    = (& $text 'hostnamectl_pretty' 'error')
        OsPrettyName      = $prettyName
        Kernel            = (& $text 'uname_r' 'error')
        ProductUuid       = (& $text 'product_uuid' 'error')
        KvpFqdn           = [string]$kvp['FullyQualifiedDomainName']
    }

    $directory = Join-Path (Join-Path $Config.LabRoot 'evidence') $Definition.Name
    if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    $baseName = '{0}-{1}' -f (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'), ($Label -replace '[^\w.-]', '_')
    $header = "# NestedLab Linux identity evidence`n# VM=$($Definition.Name) IP=$($Definition.IPAddress) Label=$Label CapturedUtc=$($summary.CapturedUtc)`n# Hyper-V KVP FullyQualifiedDomainName=$($summary.KvpFqdn)`n"
    [IO.File]::WriteAllText((Join-Path $directory "$baseName.txt"), $header + ($result.StdOut -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
    $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory "$baseName.json") -Encoding UTF8
    Write-LabLog "Saved identity evidence for $($Definition.Name) to $directory\$baseName.txt"
    $summary
}

#endregion

Export-ModuleMember -Function *-Lab*
