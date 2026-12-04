<#
  LanChat diagnostics for restricted Windows machines (no admin needed).

  Run: double-click diagnostics.cmd  (or: powershell -NoProfile -ExecutionPolicy Bypass -File diagnostics.ps1)
  Optional switches:
    -Listen            also wait 60s for LanChat traffic from another device (run LanChat on the Mac meanwhile)
    -Target <ip>       also try a TCP connection to another device running LanChat (e.g. the Mac's IP)
    -Port <n>          TCP port used by -Target (default 47801)

  Results are printed and saved to lanchat-diagnostics.txt next to this script (or in %TEMP%).
#>
param([switch]$Listen, [string]$Target = '', [int]$Port = 47801)

$ErrorActionPreference = 'Continue'
$results = New-Object Collections.ArrayList
function Report([string]$name, [string]$status, [string]$detail) {
    $line = '[{0,-4}] {1}: {2}' -f $status, $name, $detail
    $null = $results.Add($line)
    $color = 'Gray'
    if ($status -eq 'OK') { $color = 'Green' } elseif ($status -eq 'FAIL') { $color = 'Red' } elseif ($status -eq 'WARN') { $color = 'Yellow' }
    Write-Host $line -ForegroundColor $color
}

Write-Host '=== LanChat diagnostics ===' -ForegroundColor Cyan

# 1. PowerShell environment
Report 'PowerShell' 'INFO' ("{0} ({1})" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
$lm = $ExecutionContext.SessionState.LanguageMode
if ($lm -eq 'FullLanguage') { Report 'Language mode' 'OK' $lm }
else { Report 'Language mode' 'FAIL' "$lm - LanChat needs FullLanguage (AppLocker/WDAC constrained mode is active)" }
try {
    $pol = (Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }) -join ', '
    Report 'Execution policy' 'INFO' $pol
} catch { Report 'Execution policy' 'WARN' $_.Exception.Message }
Report 'Running as' 'INFO' ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
Report 'OS' 'INFO' ([Environment]::OSVersion.VersionString)

# 2. .NET
try {
    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
    if ($rel -ge 461808) { Report '.NET Framework' 'OK' "release $rel (4.7.2 or newer)" }
    else { Report '.NET Framework' 'WARN' "release $rel (older than 4.7.2 - LanChat will use slower key derivation)" }
} catch { Report '.NET Framework' 'INFO' "registry not readable ($($PSVersionTable.CLRVersion))" }

# 3. Crypto (must match the Mac version)
try {
    $pb = [Text.Encoding]::UTF8.GetBytes('test'); $salt = [Text.Encoding]::ASCII.GetBytes('LanChat/v1')
    $k = New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList @($pb, $salt, 100000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $hex = ([BitConverter]::ToString($k.GetBytes(8)) -replace '-', '').ToLower()
    if ($hex -eq 'edb8b04aa72ef326') { Report 'PBKDF2-SHA256' 'OK' 'test vector matches' }
    else { Report 'PBKDF2-SHA256' 'FAIL' "got $hex" }
} catch { Report 'PBKDF2-SHA256' 'WARN' "built-in not available, LanChat will use its slower fallback ($($_.Exception.Message))" }
try {
    $aes = [Security.Cryptography.Aes]::Create(); $aes.GenerateKey(); $null = $aes.CreateEncryptor()
    $null = New-Object Security.Cryptography.HMACSHA256 (, [byte[]](1..32))
    Report 'AES / HMAC' 'OK' 'available'
} catch { Report 'AES / HMAC' 'FAIL' $_.Exception.Message }

# 4. Storage
$dir = Join-Path $env:APPDATA 'LanChat'
try {
    if (-not (Test-Path $dir)) { $null = New-Item -ItemType Directory -Path $dir -ErrorAction Stop }
    $tf = Join-Path $dir 'diag-write-test.tmp'
    [IO.File]::WriteAllText($tf, 'x'); Remove-Item $tf -ErrorAction SilentlyContinue
    Report 'Profile folder' 'OK' "$dir is writable"
} catch { Report 'Profile folder' 'FAIL' "$dir not writable: $($_.Exception.Message) (use chat.ps1 -ProfileDir <folder>)" }

# 5. Console
try {
    $null = [Console]::KeyAvailable
    Report 'Console input' 'OK' 'interactive console available'
} catch { Report 'Console input' 'WARN' 'console input is redirected (use a normal cmd/PowerShell window)' }

# 6. Network interfaces
try {
    $ips = @()
    foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($ni.OperationalStatus -ne 'Up' -or $ni.NetworkInterfaceType -eq 'Loopback') { continue }
        foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
            if ($ua.Address.AddressFamily -eq 'InterNetwork') { $ips += "$($ua.Address) ($($ni.Name))" }
        }
    }
    if ($ips.Count) { Report 'IPv4 addresses' 'OK' ($ips -join '; ') } else { Report 'IPv4 addresses' 'FAIL' 'no active IPv4 network' }
} catch { Report 'IPv4 addresses' 'WARN' $_.Exception.Message }
try {
    $profiles = Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { "$($_.Name)=$($_.NetworkCategory)" }
    $txt = $profiles -join '; '
    if ($txt -match 'Public') { Report 'Network profile' 'WARN' "$txt (Public networks usually block incoming connections; LanChat will dial out instead)" }
    else { Report 'Network profile' 'INFO' $txt }
} catch { Report 'Network profile' 'INFO' 'not readable without admin' }

# 7. Sockets
$udp = $null
try {
    $udp = New-Object Net.Sockets.UdpClient
    $udp.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $udp.Client.Bind((New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 47800))
    $udp.EnableBroadcast = $true
    Report 'UDP 47800 bind' 'OK' 'discovery port can be opened'
} catch { Report 'UDP 47800 bind' 'FAIL' $_.Exception.Message; $udp = $null }
if ($udp) {
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes('LANCHAT-DIAG')
        $null = $udp.Send($bytes, $bytes.Length, (New-Object Net.IPEndPoint ([Net.IPAddress]::Broadcast), 47800))
        Report 'UDP broadcast send' 'OK' 'broadcast sent'
        $sw = [Diagnostics.Stopwatch]::StartNew(); $got = $false
        while ($sw.ElapsedMilliseconds -lt 1500) {
            if ($udp.Available -gt 0) {
                $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0
                $d = $udp.Receive([ref]$ep)
                if ([Text.Encoding]::ASCII.GetString($d) -eq 'LANCHAT-DIAG') { $got = $true; break }
            }
            Start-Sleep -Milliseconds 50
        }
        if ($got) { Report 'UDP broadcast loopback' 'OK' 'own broadcast received' }
        else { Report 'UDP broadcast loopback' 'WARN' 'own broadcast not received (firewall may block incoming UDP; unicast replies may still work)' }
    } catch { Report 'UDP broadcast send' 'FAIL' $_.Exception.Message }
}
$tcp = $null
try {
    $tcp = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Any), 47801
    $tcp.Start()
    Report 'TCP 47801 listen' 'OK' 'chat port can be opened (a firewall prompt may appear - Cancel is fine without admin)'
    $c = New-Object Net.Sockets.TcpClient
    $c.Connect('127.0.0.1', 47801); $s = $tcp.AcceptTcpClient(); $s.Close(); $c.Close()
    Report 'TCP loopback' 'OK' 'local connection works'
} catch { Report 'TCP 47801 listen' 'WARN' "$($_.Exception.Message) (LanChat will try other ports or run outgoing-only)" }

# 8. Optional: outbound test to another device
if ($Target) {
    try {
        $c = New-Object Net.Sockets.TcpClient
        $t = $c.ConnectAsync($Target, $Port)
        if ($t.Wait(4000) -and $c.Connected) { Report "TCP to $Target`:$Port" 'OK' 'outgoing connection works'; $c.Close() }
        else { Report "TCP to $Target`:$Port" 'FAIL' 'timed out (is LanChat running there? same network? client isolation?)' }
    } catch { Report "TCP to $Target`:$Port" 'FAIL' $_.Exception.InnerException.Message }
}

# 9. Optional: listen for LanChat traffic from other devices
if ($Listen) {
    Write-Host 'Listening 60s for LanChat devices (start LanChat on the other device now)...' -ForegroundColor Cyan
    $seenUdp = @{}; $seenTcp = @{}
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt 60000) {
        if ($udp -and $udp.Available -gt 0) {
            try {
                $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0
                $d = $udp.Receive([ref]$ep)
                $txt = [Text.Encoding]::ASCII.GetString($d, 0, [Math]::Min(4, $d.Length))
                if ($txt -eq 'LC1:' -and -not $seenUdp.ContainsKey("$($ep.Address)")) {
                    $seenUdp["$($ep.Address)"] = 1
                    Write-Host "  UDP discovery packet from $($ep.Address)" -ForegroundColor Green
                }
            } catch {}
        }
        if ($tcp -and $tcp.Pending()) {
            $s = $tcp.AcceptTcpClient(); $ra = "$($s.Client.RemoteEndPoint)"; $s.Close()
            if (-not $seenTcp.ContainsKey($ra)) { $seenTcp[$ra] = 1; Write-Host "  incoming TCP connection from $ra" -ForegroundColor Green }
        }
        Start-Sleep -Milliseconds 50
    }
    if ($seenUdp.Count) { Report 'Incoming discovery' 'OK' (($seenUdp.Keys) -join ', ') }
    else { Report 'Incoming discovery' 'WARN' 'no LanChat broadcasts received (firewall or network blocks broadcast; use /connect <ip>)' }
    if ($seenTcp.Count) { Report 'Incoming TCP' 'OK' (($seenTcp.Keys) -join ', ') }
    else { Report 'Incoming TCP' 'INFO' 'none (normal if the firewall blocks inbound; LanChat dials out instead)' }
}

if ($udp) { $udp.Close() }
if ($tcp) { $tcp.Stop() }

$here = $PSScriptRoot
if (-not $here) { $here = (Get-Location).Path }
$out = Join-Path $here 'lanchat-diagnostics.txt'
try { [IO.File]::WriteAllLines($out, [string[]]$results) }
catch { $out = Join-Path $env:TEMP 'lanchat-diagnostics.txt'; [IO.File]::WriteAllLines($out, [string[]]$results) }
Write-Host "`nSaved to $out" -ForegroundColor Cyan
