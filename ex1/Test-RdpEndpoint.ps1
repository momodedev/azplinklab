#Requires -Version 5.1
<#
.SYNOPSIS
    Checks that a Remote Desktop server answers on host:port: TCP connect, RDP negotiation and TLS handshake.
.DESCRIPTION
    Sends an X.224 Connection Request carrying an RDP Negotiation Request (TLS + CredSSP), expects the
    X.224 Connection Confirm with an RDP Negotiation Response ([MS-RDPBCGR] 2.2.1.1 / 2.2.1.2), then completes
    the TLS handshake the server selected. No credentials are sent. Returns one result object; the exit code is
    0 when the endpoint behaves like a healthy RDP listener and 1 otherwise.
.EXAMPLE
    .\Test-RdpEndpoint.ps1 -ComputerName 104.215.144.212 -Port 6666
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ComputerName,
    [ValidateRange(1, 65535)][int]$Port = 3389,
    [ValidateRange(1, 120)][int]$TimeoutSec = 10
)

$ErrorActionPreference = 'Stop'

function Read-Exact {
    param([IO.Stream]$Stream, [int]$Count)
    $buffer = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -le 0) { throw 'The server closed the connection during RDP negotiation.' }
        $offset += $read
    }
    , $buffer
}

$protocolNames = @{ 0 = 'RDP (standard security)'; 1 = 'TLS'; 2 = 'CredSSP (NLA)'; 4 = 'RDSTLS'; 8 = 'CredSSP with early user authorization' }
$failureNames = @{
    1 = 'SSL_REQUIRED_BY_SERVER'; 2 = 'SSL_NOT_ALLOWED_BY_SERVER'; 3 = 'SSL_CERT_NOT_ON_SERVER'
    4 = 'INCONSISTENT_FLAGS'; 5 = 'HYBRID_REQUIRED_BY_SERVER'; 6 = 'SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER'
}
$result = [ordered]@{
    ComputerName        = $ComputerName
    Port                = $Port
    TcpConnected        = $false
    Negotiation         = 'NotAttempted'
    SelectedProtocol    = ''
    TlsHandshake        = $false
    TlsProtocol         = ''
    CertificateSubject  = ''
    CertificateNotAfter = $null
    ElapsedMs           = 0
    Healthy             = $false
    Error               = ''
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$client = New-Object Net.Sockets.TcpClient
$ssl = $null
try {
    $connect = $client.BeginConnect($ComputerName, $Port, $null, $null)
    if (-not $connect.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) { throw "TCP connection to $($ComputerName):$Port timed out after $TimeoutSec s." }
    $client.EndConnect($connect)
    $result.TcpConnected = $true
    $stream = $client.GetStream()
    $stream.ReadTimeout = $TimeoutSec * 1000
    $stream.WriteTimeout = $TimeoutSec * 1000

    # TPKT (4) + X.224 Connection Request (7) + RDP_NEG_REQ (8) requesting TLS | CredSSP.
    [byte[]]$request = 0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00
    $stream.Write($request, 0, $request.Length)
    $result.Negotiation = 'NoResponse'
    $tpkt = Read-Exact -Stream $stream -Count 4
    if ($tpkt[0] -ne 3) { throw ('The service on port {0} is not an RDP server (unexpected first byte 0x{1:X2}).' -f $Port, $tpkt[0]) }
    $length = $tpkt[2] * 256 + $tpkt[3]
    if ($length -lt 11 -or $length -gt 1024) { throw "Invalid TPKT length $length in the server response." }
    $tpdu = Read-Exact -Stream $stream -Count ($length - 4)
    if ($tpdu[1] -ne 0xD0) { throw ('No X.224 Connection Confirm (TPDU code 0x{0:X2}).' -f $tpdu[1]) }

    $selected = 0
    if ($tpdu.Length -ge 15) {
        $code = [BitConverter]::ToUInt32($tpdu, 11)
        if ($tpdu[7] -eq 3) {
            $result.Negotiation = 'Refused'
            $reason = $failureNames[[int]$code]
            if (-not $reason) { $reason = "code $code" }
            throw "The server refused the requested security protocols ($reason)."
        }
        if ($tpdu[7] -eq 2) { $selected = [int]$code }
    }
    $result.Negotiation = 'Accepted'
    $name = $protocolNames[$selected]
    if (-not $name) { $name = "0x{0:X}" -f $selected }
    $result.SelectedProtocol = $name

    if ($selected -ne 0) {
        $acceptAny = [Net.Security.RemoteCertificateValidationCallback] { param($source, $serverCertificate, $chain, $policyErrors) $true }
        $ssl = New-Object Net.Security.SslStream($stream, $false, $acceptAny)
        $ssl.AuthenticateAsClient($ComputerName, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        $result.TlsHandshake = $true
        $result.TlsProtocol = [string]$ssl.SslProtocol
        $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $result.CertificateSubject = $certificate.Subject
        $result.CertificateNotAfter = $certificate.NotAfter
    }
    $result.Healthy = ($selected -eq 0) -or $result.TlsHandshake
}
catch {
    $message = $_.Exception.Message
    if ($_.Exception.InnerException) { $message = $_.Exception.InnerException.Message }
    $result.Error = $message
}
finally {
    if ($ssl) { $ssl.Dispose() }
    $client.Close()
    $result.ElapsedMs = [int]$clock.ElapsedMilliseconds
}

[pscustomobject]$result
if ($result.Healthy) { exit 0 } else { exit 1 }
