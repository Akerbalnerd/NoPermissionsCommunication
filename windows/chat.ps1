<#
  LanChat for Windows - private peer-to-peer terminal chat on your local network.
  Works with Windows PowerShell 5.1 (no admin rights needed) and PowerShell 7+.
  Interoperable with the macOS build; the wire format is described in ../protocol.md.

  Usage:  chat.cmd  (terminal)   chat-web.cmd / LanChat.hta  (HTML page UI)
  Options: -Name <n> -ProfileDir <dir> -Port <tcp> -UdpPort <udp> -NoListen -Connect <ip[:port]>
           -ScriptFile <file>  (automated testing: one input line per line, "!sleep <seconds>" pauses)
           -Web [-WebPort <port>] [-NoBrowser]  use a web page (http://127.0.0.1 only) instead of the console
  Env:     LANCHAT_PASS = shared passphrase (skips the prompt)
#>
[CmdletBinding()]
param(
    [string]$Name,
    [string]$ProfileDir,
    [int]$Port = 47801,
    [int]$UdpPort = 47800,
    [switch]$NoListen,
    [string[]]$Connect = @(),
    [string]$ScriptFile,
    [switch]$Web,
    [int]$WebPort = 0,
    [switch]$NoBrowser,
    [switch]$ErrorBox
)

$ErrorActionPreference = 'Continue'
Set-StrictMode -Off

$ONLINE_MS = 12000
$MAX_MSGS = 2000
$MAX_LINE = 8MB
$SYNC_HAVE = 500
$SYNC_CHUNK = 200

$SW = [Diagnostics.Stopwatch]::StartNew()
$RNG = [Security.Cryptography.RandomNumberGenerator]::Create()
$UTF8 = New-Object Text.UTF8Encoding $false
$ASCII = [Text.Encoding]::ASCII
try { Add-Type -AssemblyName System.Numerics -ErrorAction Stop } catch {}

$G = @{
    MyId = ''; MyName = ''; EncKey = $null; Hmac = $null; Profile = ''
    Udp = $null; UdpPort = $UdpPort; TcpPort = 0; Listener = $null
    Peers = @{}; Conns = @{}; ConnSeq = 0; Dialing = @{}
    Statics = (New-Object Collections.ArrayList)
    Seen = @{}; LastPrune = 0
    Chats = @{}; Left = @{}
    Current = $null; PeerList = @(); ChatList = @()
    Dirty = $false; LastSave = 0; Started = 0; Announced = $false
    LastHello = -10000; HelloReplied = @{}; Warned = @{}
    Quit = $false; Tty = $false; Input = ''; Prompt = '> '
    Hist = (New-Object Collections.ArrayList); HistIdx = 0
    RBuf = (New-Object byte[] 65536)
    InStream = $null; InTask = $null; InBuf = (New-Object byte[] 4096)
    InAcc = (New-Object IO.MemoryStream); InEof = $false; InQueue = (New-Object Collections.Queue)
    ScriptLines = @(); ScriptIdx = 0; ScriptWait = 0
    WebOn = $false; Web = $null; WebPort = 0; WebToken = ''; WebConns = (New-Object Collections.ArrayList)
    WebLog = (New-Object Collections.ArrayList); WebSeq = 0; WebSeen = $false; WebLastPoll = 0
    SetupDone = $false; SavedName = ''; HasHistory = $false
}

# ------------------------------------------------------------------ helpers

function Mono { return [long]$SW.ElapsedMilliseconds }
function NowMs { return [long][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

function RandBytes([int]$n) { $b = New-Object byte[] $n; $RNG.GetBytes($b); return , $b }
function RandHex([int]$n) { return ([BitConverter]::ToString((RandBytes $n)) -replace '-', '').ToLowerInvariant() }

function Cat-Bytes([byte[]]$a, [byte[]]$b) {
    $r = New-Object byte[] ($a.Length + $b.Length)
    [Buffer]::BlockCopy($a, 0, $r, 0, $a.Length)
    [Buffer]::BlockCopy($b, 0, $r, $a.Length, $b.Length)
    return , $r
}
function Sub-Bytes([byte[]]$a, [int]$o, [int]$n) {
    $r = New-Object byte[] $n
    [Buffer]::BlockCopy($a, $o, $r, 0, $n)
    return , $r
}

function Expand-UserPath([string]$p) {
    $p = $p.Trim().Trim('"')
    if ($p -eq '~') { $p = $HOME }
    elseif ($p.StartsWith('~/') -or $p.StartsWith('~\')) { $p = Join-Path $HOME $p.Substring(2) }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if (-not [IO.Path]::IsPathRooted($p)) { $p = Join-Path (Get-Location).ProviderPath $p }
    return $p
}

# ------------------------------------------------------------------ crypto

function Pbkdf2-Manual([byte[]]$pb, [byte[]]$salt, [int]$it) {
    # Pure PBKDF2-HMAC-SHA256 fallback for very old .NET (slow but correct).
    $h = New-Object Security.Cryptography.HMACSHA256 (, $pb)
    $out = New-Object byte[] 64
    $tmp = New-Object byte[] 33
    for ($blk = 1; $blk -le 2; $blk++) {
        $u = $h.ComputeHash((Cat-Bytes $salt ([byte[]](0, 0, 0, $blk))))
        [Buffer]::BlockCopy($u, 0, $tmp, 0, 32)
        $acc = New-Object Numerics.BigInteger (, $tmp)
        for ($j = 1; $j -lt $it; $j++) {
            $u = $h.ComputeHash($u)
            [Buffer]::BlockCopy($u, 0, $tmp, 0, 32)
            $acc = [Numerics.BigInteger]::op_ExclusiveOr($acc, (New-Object Numerics.BigInteger (, $tmp)))
        }
        $ab = $acc.ToByteArray()
        [Buffer]::BlockCopy($ab, 0, $out, ($blk - 1) * 32, [Math]::Min(32, $ab.Length))
    }
    return , $out
}

function Derive-Key([string]$pass) {
    $pb = $UTF8.GetBytes($pass)
    $salt = $ASCII.GetBytes('LanChat/v1')
    $it = 100000
    $dk = $null
    $sha = $null
    try {
        $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
        $dk = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($pb, $salt, $it, $sha, 64)
    } catch { $dk = $null }
    if (($null -eq $dk -or $dk.Length -ne 64) -and $null -ne $sha) {
        try {
            $k = New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList @($pb, $salt, $it, $sha)
            $dk = $k.GetBytes(64)
        } catch { $dk = $null }
    }
    if ($null -eq $dk -or $dk.Length -ne 64 -or $env:LANCHAT_SLOW_KDF) {
        Write-Host '(using slow key derivation - this can take a minute...)'
        $dk = Pbkdf2-Manual $pb $salt $it
    }
    return , $dk
}

function Set-Keys([byte[]]$dk) {
    $G.EncKey = Sub-Bytes $dk 0 32
    $G.Hmac = New-Object Security.Cryptography.HMACSHA256 (, (Sub-Bytes $dk 32 32))
}

function Seal([byte[]]$pt) {
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $G.EncKey
    $aes.IV = RandBytes 16
    $enc = $aes.CreateEncryptor()
    $ct = $enc.TransformFinalBlock($pt, 0, $pt.Length)
    $ivct = Cat-Bytes $aes.IV $ct
    $tag = $G.Hmac.ComputeHash($ivct)
    $enc.Dispose(); $aes.Dispose()
    return [Convert]::ToBase64String((Cat-Bytes $ivct $tag))
}

function Open-Sealed([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return $null }
    try { $b = [Convert]::FromBase64String($s.Trim()) } catch { return $null }
    if ($b.Length -lt 64 -or (($b.Length - 48) % 16) -ne 0) { return $null }
    $n = $b.Length - 32
    $tag = $G.Hmac.ComputeHash($b, 0, $n)
    $d = 0
    for ($i = 0; $i -lt 32; $i++) { $d = $d -bor ($tag[$i] -bxor $b[$n + $i]) }
    if ($d -ne 0) { return $null }
    try {
        $aes = [Security.Cryptography.Aes]::Create()
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $G.EncKey
        $aes.IV = Sub-Bytes $b 0 16
        $dec = $aes.CreateDecryptor()
        $pt = $dec.TransformFinalBlock($b, 16, $n - 16)
        $dec.Dispose(); $aes.Dispose()
        return , $pt
    } catch { return $null }
}

# ------------------------------------------------------------------ JSON

$JRe = New-Object Text.RegularExpressions.Regex '[\\"\x00-\x1f\u2028\u2029]'
$JEval = [Text.RegularExpressions.MatchEvaluator] {
    param($m)
    $c = [int][char]$m.Value
    switch ($c) {
        34 { '\"' } 92 { '\\' } 10 { '\n' } 13 { '\r' } 9 { '\t' }
        default { '\u{0:x4}' -f $c }
    }
}
function JStr([string]$s) { return '"' + $JRe.Replace($s, $JEval) + '"' }

function J($v) {
    if ($null -eq $v) { return 'null' }
    if ($v -is [string]) { return JStr $v }
    if ($v -is [bool]) { if ($v) { return 'true' } else { return 'false' } }
    if ($v -is [int] -or $v -is [long] -or $v -is [int16] -or $v -is [byte] -or $v -is [uint32] -or $v -is [uint64] -or $v -is [decimal] -or $v -is [double] -or $v -is [single]) {
        return ([long][Math]::Round([double]$v)).ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    if ($v -is [Collections.IDictionary]) {
        $parts = foreach ($k in $v.Keys) { (JStr ([string]$k)) + ':' + (J $v[$k]) }
        return '{' + ($parts -join ',') + '}'
    }
    if ($v -is [Management.Automation.PSCustomObject]) {
        $parts = foreach ($p in $v.PSObject.Properties) { (JStr $p.Name) + ':' + (J $p.Value) }
        return '{' + ($parts -join ',') + '}'
    }
    if ($v -is [Collections.IEnumerable]) {
        $parts = foreach ($x in $v) { J $x }
        return '[' + ($parts -join ',') + ']'
    }
    return JStr ([string]$v)
}

$UseJss = $false
if ($PSVersionTable.PSEdition -ne 'Core') {
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $JSS = New-Object Web.Script.Serialization.JavaScriptSerializer
        $JSS.MaxJsonLength = [int]::MaxValue
        $JSS.RecursionLimit = 100
        $UseJss = $true
    } catch {}
}
$CfjDateKind = (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')

function Parse-Json([string]$s) {
    try {
        if ($UseJss) { return , $JSS.DeserializeObject($s) }
        if ($CfjDateKind) { return , (ConvertFrom-Json -InputObject $s -DateKind String -ErrorAction Stop) }
        return , (ConvertFrom-Json -InputObject $s -ErrorAction Stop)
    } catch { return $null }
}

# lenient field getters (string / integer / array)
function Fs($o, [string]$k) {
    if ($null -eq $o -or $o -is [string]) { return '' }
    $v = $o.$k
    if ($null -eq $v) { return '' }
    return [string]$v
}
function Fi($o, [string]$k) {
    if ($null -eq $o -or $o -is [string]) { return [long]0 }
    $v = $o.$k
    if ($null -eq $v) { return [long]0 }
    try { return [long]$v } catch { return [long]0 }
}
function Fa($o, [string]$k) {
    if ($null -eq $o -or $o -is [string]) { return , @() }
    $v = $o.$k
    if ($null -eq $v -or $v -is [string] -or $v -is [Collections.IDictionary]) { return , @() }
    return , @($v)
}
function Set-Field($o, [string]$k, $val) {
    if ($o -is [Collections.IDictionary]) { $o[$k] = $val }
    elseif ($o.PSObject.Properties[$k]) { $o.$k = $val }
    else { $o | Add-Member -NotePropertyName $k -NotePropertyValue $val }
}

# ------------------------------------------------------------------ data model

function Msg-From($o) {
    $id = Fs $o 'id'
    if (-not $id) { return $null }
    return [ordered]@{ id = $id; 'from' = (Fs $o 'from'); name = (Fs $o 'name'); ts = (Fi $o 'ts'); text = (Fs $o 'text') }
}

function Meta-From($o) {
    $id = Fs $o 'id'
    if (-not $id) { return $null }
    $mem = New-Object Collections.ArrayList
    $seen = @{}
    foreach ($m in (Fa $o 'members')) {
        $mid = Fs $m 'id'
        if ($mid -and -not $seen.ContainsKey($mid)) { $seen[$mid] = 1; $null = $mem.Add([ordered]@{ id = $mid; name = (Fs $m 'name') }) }
    }
    return @{ id = $id; name = (Fs $o 'name'); members = $mem; mver = (Fi $o 'mver') }
}

function New-Chat($meta) {
    return @{
        id = $meta.id; name = $meta.name; members = $meta.members; mver = [long]$meta.mver
        msgs = (New-Object Collections.ArrayList)
        ids = (New-Object 'Collections.Generic.HashSet[string]')
        unread = 0
    }
}

function Meta-J($c) { return [ordered]@{ id = $c.id; name = $c.name; members = $c.members; mver = [long]$c.mver } }

function Has-Member($c, [string]$id) {
    foreach ($m in $c.members) { if ($m.id -eq $id) { return $true } }
    return $false
}

function Chat-Insert($c, $m) {
    if (-not $c.ids.Add([string]$m.id)) { return $false }
    $n = $c.msgs.Count
    $inorder = $true
    if ($n -gt 0) {
        $l = $c.msgs[$n - 1]
        if ($l.ts -gt $m.ts -or ($l.ts -eq $m.ts -and [string]::CompareOrdinal($l.id, $m.id) -gt 0)) { $inorder = $false }
    }
    $null = $c.msgs.Add($m)
    if (-not $inorder) {
        $sorted = @($c.msgs | Sort-Object -Property @{ Expression = { [long]$_.ts } }, @{ Expression = { $_.id } })
        $c.msgs.Clear()
        $c.msgs.AddRange($sorted)
    }
    if ($c.msgs.Count -gt $MAX_MSGS) {
        $extra = $c.msgs.Count - $MAX_MSGS
        for ($i = 0; $i -lt $extra; $i++) { $null = $c.ids.Remove([string]$c.msgs[$i].id) }
        $c.msgs.RemoveRange(0, $extra)
    }
    return $true
}

function Last-Activity($c) {
    $t = [long]$c.mver
    if ($c.msgs.Count -gt 0) { $t = [Math]::Max($t, [long]$c.msgs[$c.msgs.Count - 1].ts) }
    return $t
}

function Msg-J($m) {
    return '{"id":' + (JStr $m.id) + ',"from":' + (JStr $m.from) + ',"name":' + (JStr $m.name) + ',"ts":' + ([long]$m.ts) + ',"text":' + (JStr $m.text) + '}'
}
function Chat-J($c) {
    $ms = foreach ($m in $c.msgs) { Msg-J $m }
    return '{"id":' + (JStr $c.id) + ',"name":' + (JStr $c.name) + ',"members":' + (J $c.members) + ',"mver":' + ([long]$c.mver) + ',"msgs":[' + ($ms -join ',') + ']}'
}
function Store-J {
    $cs = foreach ($c in $G.Chats.Values) { Chat-J $c }
    $ls = foreach ($k in $G.Left.Keys) { '{"id":' + (JStr $k) + ',"mver":' + ([long]$G.Left[$k]) + '}' }
    return '{"v":1,"chats":[' + ($cs -join ',') + '],"left":[' + ($ls -join ',') + ']}'
}

function Store-Parse($v) {
    $chats = New-Object Collections.ArrayList
    foreach ($co in (Fa $v 'chats')) {
        $meta = Meta-From $co
        if ($null -eq $meta) { continue }
        $c = New-Chat $meta
        foreach ($mo in (Fa $co 'msgs')) {
            $m = Msg-From $mo
            if ($null -ne $m) { $null = Chat-Insert $c $m }
        }
        $null = $chats.Add($c)
    }
    $left = @{}
    foreach ($l in (Fa $v 'left')) { $id = Fs $l 'id'; if ($id) { $left[$id] = Fi $l 'mver' } }
    return @{ chats = $chats; left = $left }
}

function Store-Merge($chats) {
    $nc = 0; $nm = 0
    foreach ($c in $chats) {
        $ex = $G.Chats[$c.id]
        if ($null -ne $ex) {
            if ($c.mver -gt $ex.mver) { $ex.name = $c.name; $ex.members = $c.members; $ex.mver = $c.mver }
            foreach ($m in $c.msgs) { if (Chat-Insert $ex $m) { $nm++ } }
        } else {
            $nc++; $nm += $c.msgs.Count
            $G.Left.Remove($c.id)
            $G.Chats[$c.id] = $c
        }
    }
    return @($nc, $nm)
}

# ------------------------------------------------------------------ console output / line editor

function Win-Width {
    try { $w = [Console]::WindowWidth; if ($w -lt 20) { return 80 }; return $w } catch { return 80 }
}
function Clear-InputLine { [Console]::Write("`r" + (' ' * ((Win-Width) - 1)) + "`r") }
function Draw-Input {
    $p = $G.Prompt
    $buf = $G.Input
    $max = (Win-Width) - 1 - $p.Length
    if ($max -lt 10) { $max = 10 }
    if ($buf.Length -gt $max) { $buf = '<' + $buf.Substring($buf.Length - $max + 1) }
    [Console]::Write($p + $buf)
}
function Out-Line([string]$s) {
    if ($G.WebOn) {
        $G.WebSeq++
        $null = $G.WebLog.Add(@{ seq = $G.WebSeq; text = $s })
        if ($G.WebLog.Count -gt 500) { $G.WebLog.RemoveRange(0, $G.WebLog.Count - 500) }
    }
    if ($G.Tty) {
        Clear-InputLine
        [Console]::Write(($s -replace "`r?`n", "`r`n") + "`r`n")
        Draw-Input
    } else {
        [Console]::Out.WriteLine($s)
        [Console]::Out.Flush()
    }
}
# Chat messages: the web page shows these from the chat itself, so keep them out of its notice log.
function Out-Msg([string]$s) {
    $w = $G.WebOn
    $G.WebOn = $false
    try { Out-Line $s } finally { $G.WebOn = $w }
}
function Set-Prompt {
    $c = $null
    if ($G.Current) { $c = $G.Chats[$G.Current] }
    if ($null -ne $c) {
        $n = $c.name
        if ($n.Length -gt 24) { $n = $n.Substring(0, 24) + '..' }
        $G.Prompt = "[$n] > "
    } else { $G.Prompt = '> ' }
}

# ------------------------------------------------------------------ network helpers

function Local-IPs {
    $r = New-Object Collections.ArrayList
    try {
        foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne 'Up' -or $ni.NetworkInterfaceType -eq 'Loopback') { continue }
            foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
                if ($ua.Address.AddressFamily -ne 'InterNetwork') { continue }
                $s = $ua.Address.ToString()
                if ($s.StartsWith('127.') -or $s.StartsWith('169.254.')) { continue }
                if (-not $r.Contains($s)) { $null = $r.Add($s) }
            }
        }
    } catch {}
    return , $r
}

function Broadcast-Targets {
    $list = New-Object Collections.ArrayList
    $keys = @{}
    $null = $list.Add((New-Object Net.IPEndPoint ([Net.IPAddress]::Broadcast), $G.UdpPort))
    $keys['255.255.255.255'] = 1
    try {
        foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne 'Up' -or $ni.NetworkInterfaceType -eq 'Loopback') { continue }
            foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
                if ($ua.Address.AddressFamily -ne 'InterNetwork') { continue }
                $ip = $ua.Address.GetAddressBytes()
                $mb = $null
                try { if ($null -ne $ua.IPv4Mask) { $mb = $ua.IPv4Mask.GetAddressBytes() } } catch {}
                if ($null -eq $mb -or ($mb[0] -eq 0 -and $mb[1] -eq 0 -and $mb[2] -eq 0 -and $mb[3] -eq 0)) {
                    $pl = 24
                    try { $pl = [int]$ua.PrefixLength } catch {}
                    if ($pl -le 0 -or $pl -gt 32) { $pl = 24 }
                    $mask = [uint32]0
                    if ($pl -gt 0) { $mask = [uint32](([uint64]0xFFFFFFFF -shl (32 - $pl)) -band 0xFFFFFFFF) }
                    $mb = [byte[]]@((($mask -shr 24) -band 255), (($mask -shr 16) -band 255), (($mask -shr 8) -band 255), ($mask -band 255))
                }
                $bc = New-Object byte[] 4
                for ($i = 0; $i -lt 4; $i++) { $bc[$i] = [byte]($ip[$i] -bor (255 -bxor $mb[$i])) }
                $a = New-Object Net.IPAddress (, $bc)
                $s = $a.ToString()
                if (-not $keys.ContainsKey($s)) { $keys[$s] = 1; $null = $list.Add((New-Object Net.IPEndPoint $a, $G.UdpPort)) }
            }
        }
    } catch {}
    return , $list
}

function Parse-Addr([string]$s, [int]$defPort) {
    $s = $s.Trim()
    if (-not $s) { return $null }
    $hostPart = $s; $port = $defPort
    $i = $s.LastIndexOf(':')
    if ($i -gt 0 -and $s.IndexOf(':') -eq $i) {
        $hostPart = $s.Substring(0, $i)
        $pp = 0
        if (-not [int]::TryParse($s.Substring($i + 1), [ref]$pp)) { return $null }
        $port = $pp
    }
    $ip = $null
    $parsed = $null
    if ([Net.IPAddress]::TryParse($hostPart, [ref]$parsed) -and $parsed.AddressFamily -eq 'InterNetwork') { $ip = $parsed.ToString() }
    else {
        try {
            foreach ($a in [Net.Dns]::GetHostAddresses($hostPart)) { if ($a.AddressFamily -eq 'InterNetwork') { $ip = $a.ToString(); break } }
        } catch {}
    }
    if (-not $ip -or $port -le 0 -or $port -gt 65535) { return $null }
    return @{ ip = $ip; port = $port; key = "${ip}:$port" }
}

# ------------------------------------------------------------------ framing / links

function Base([string]$t) {
    return [ordered]@{ v = 1; t = $t; mid = (RandHex 16); 'from' = $G.MyId; fname = $G.MyName; ts = (NowMs) }
}
function Encode($f) { return (Seal ($UTF8.GetBytes((J $f)))) + "`n" }

function Close-Conn($id) {
    $c = $G.Conns[$id]
    if ($null -eq $c) { return }
    $G.Conns.Remove($id)
    try { $c.client.Close() } catch {}
}

function Write-Conn($id, [string]$line) {
    $c = $G.Conns[$id]
    if ($null -eq $c) { return }
    try {
        $b = $ASCII.GetBytes($line)
        $c.stream.Write($b, 0, $b.Length)
    } catch { Close-Conn $id }
}

function Add-Conn($client, $dialKey) {
    $G.ConnSeq = $G.ConnSeq + 1
    $id = [int]$G.ConnSeq
    try {
        $client.NoDelay = $true
        $client.SendTimeout = 3000
        $ep = $client.Client.RemoteEndPoint
        $ip = $ep.Address
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        $now = Mono
        $G.Conns[$id] = @{
            id = $id; client = $client; sock = $client.Client; stream = $client.GetStream()
            ip = $ip.ToString(); port = $ep.Port; peer = $null; dial = $dialKey
            created = $now; lastRx = $now; rx = (New-Object IO.MemoryStream)
        }
    } catch { try { $client.Close() } catch {}; return }
    $f = Base 'LINK'
    $f['port'] = $G.TcpPort
    Write-Conn $id (Encode $f)
}

function Direct-Conn([string]$peer) {
    $best = $null
    foreach ($c in $G.Conns.Values) {
        if ($c.peer -eq $peer -and ($null -eq $best -or $c.id -lt $best)) { $best = $c.id }
    }
    return $best
}

function Route($f, [string]$to, $exclude) {
    $line = Encode $f
    $d = Direct-Conn $to
    if ($null -ne $d) { Write-Conn $d $line; return }
    foreach ($id in @($G.Conns.Keys)) {
        $c = $G.Conns[$id]
        if ($null -ne $c -and $c.peer -and $id -ne $exclude) { Write-Conn $id $line }
    }
}

function Send-To([string]$to, $f) {
    $f['to'] = $to
    $f['ttl'] = 8
    $G.Seen[[string]$f['mid']] = Mono
    Route $f $to $null
}

function Send-Hello($target, [bool]$reply) {
    $f = Base 'HELLO'
    $f['port'] = $G.TcpPort
    $f['reply'] = $reply
    $b = $ASCII.GetBytes('LC1:' + (Seal ($UTF8.GetBytes((J $f)))))
    if ($null -ne $target) { $targets = @($target) } else { $targets = Broadcast-Targets }
    foreach ($t in $targets) { try { $null = $G.Udp.Send($b, $b.Length, $t) } catch {} }
}

function Linked-Set {
    $h = @{}
    foreach ($c in $G.Conns.Values) { if ($c.peer) { $h[$c.peer] = 1 } }
    return $h
}

function Roster-For([string]$exclude) {
    $linked = Linked-Set
    $now = Mono
    $peers = New-Object Collections.ArrayList
    foreach ($p in $G.Peers.Values) {
        if ($p.id -eq $exclude -or -not $p.reachable) { continue }
        if ($linked.ContainsKey($p.id)) { $age = 0 }
        elseif ($null -ne $p.lastRoster) { $age = $now - $p.lastRoster }
        else { continue }
        $null = $peers.Add([ordered]@{ id = $p.id; name = $p.name; ip = $p.ip; port = $p.port; age = $age })
    }
    $f = Base 'ROSTER'
    $f['peers'] = $peers
    return $f
}

function Send-Roster($cid) {
    $c = $G.Conns[$cid]
    if ($null -eq $c -or -not $c.peer) { return }
    Write-Conn $cid (Encode (Roster-For $c.peer))
}

# ------------------------------------------------------------------ peers

function Peer-Get([string]$id, [string]$name) {
    $p = $G.Peers[$id]
    if ($null -eq $p) {
        $now = Mono
        $p = @{ id = $id; name = $name; ip = ''; port = 0; lastUdp = $null; lastRoster = $null; firstSeen = $now; reachable = $false; nextDial = $now; backoff = 5 }
        $G.Peers[$id] = $p
    }
    if ($name) { $p.name = $name }
    return $p
}

function Peer-Name([string]$id) {
    if ($id -eq $G.MyId) { return $G.MyName }
    $p = $G.Peers[$id]
    if ($null -ne $p) { return $p.name }
    foreach ($c in $G.Chats.Values) { foreach ($m in $c.members) { if ($m.id -eq $id) { return $m.name } } }
    if ($id.Length -gt 6) { return $id.Substring(0, 6) }
    return $id
}

function Is-Reachable([string]$id) {
    $p = $G.Peers[$id]
    return ($null -ne $p -and $p.reachable)
}

function Update-Reach {
    $linked = Linked-Set
    $now = Mono
    foreach ($p in @($G.Peers.Values)) {
        $r = $linked.ContainsKey($p.id) -or ($null -ne $p.lastRoster -and ($now - $p.lastRoster) -lt $ONLINE_MS)
        if ($r -ne $p.reachable) {
            $p.reachable = $r
            if ($r) { Out-Line "* $($p.name) is online"; Sync-With $p.id }
            else { Out-Line "* $($p.name) went offline" }
        }
    }
}

function Online-Peers {
    $now = Mono
    $list = @($G.Peers.Values | Where-Object { $_.reachable -or ($null -ne $_.lastUdp -and ($now - $_.lastUdp) -lt $ONLINE_MS) } |
            Sort-Object -Property @{ Expression = { $_.name.ToLowerInvariant() } }, @{ Expression = { $_.id } })
    $ids = New-Object Collections.ArrayList
    foreach ($p in $list) { $null = $ids.Add($p.id) }
    return , $ids.ToArray()
}

function Dial([string]$ip, [int]$port) {
    $key = "${ip}:$port"
    if ($G.Dialing.ContainsKey($key)) { return }
    $cl = New-Object Net.Sockets.TcpClient
    try { $t = $cl.ConnectAsync($ip, $port) } catch { try { $cl.Close() } catch {}; return }
    $G.Dialing[$key] = @{ client = $cl; task = $t; started = (Mono) }
}

function Poll-Dials {
    $did = $false
    foreach ($k in @($G.Dialing.Keys)) {
        $d = $G.Dialing[$k]
        if ($d.task.IsCompleted) {
            $G.Dialing.Remove($k)
            $did = $true
            if ($d.task.Status -eq 'RanToCompletion' -and $d.client.Connected) { Add-Conn $d.client $k }
            else { try { $d.client.Close() } catch {} }
        } elseif ((Mono) - $d.started -gt 3000) {
            $G.Dialing.Remove($k)
            try { $d.client.Close() } catch {}
        }
    }
    return $did
}

function Dial-Peers {
    $linked = Linked-Set
    $now = Mono
    $listening = $G.TcpPort -gt 0
    foreach ($p in @($G.Peers.Values)) {
        if ($linked.ContainsKey($p.id) -or $p.port -eq 0 -or $now -lt $p.nextDial -or -not $p.ip) { continue }
        $fresh = ($null -ne $p.lastUdp -and ($now - $p.lastUdp) -lt $ONLINE_MS) -or ($null -ne $p.lastRoster -and ($now - $p.lastRoster) -lt $ONLINE_MS)
        if (-not $fresh) { continue }
        $should = ([string]::CompareOrdinal($G.MyId, $p.id) -lt 0) -or (-not $listening) -or (($now - $p.firstSeen) -gt 6000)
        if ($should) {
            Dial $p.ip $p.port
            $p.nextDial = $now + [long]$p.backoff * 1000
            $p.backoff = [Math]::Min($p.backoff * 2, 60)
        }
    }
    foreach ($s in @($G.Statics)) {
        $connected = $false
        foreach ($c in $G.Conns.Values) { if ($c.dial -eq $s.key -or ("$($c.ip):$($c.port)" -eq $s.key)) { $connected = $true; break } }
        if (-not $connected -and $now -ge $s.next) {
            $s.next = $now + 10000
            Dial $s.ip $s.port
        }
    }
}

# ------------------------------------------------------------------ incoming

function On-Udp([byte[]]$data, $ep) {
    $s = $ASCII.GetString($data)
    if (-not $s.StartsWith('LC1:')) { return }
    $ip = $ep.Address
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    $ipS = $ip.ToString()
    $pt = Open-Sealed $s.Substring(4)
    if ($null -eq $pt) {
        if (-not $G.Warned.ContainsKey($ipS)) { $G.Warned[$ipS] = 1; Out-Line "! Ignoring LanChat device at $ipS (different passphrase?)" }
        return
    }
    $v = Parse-Json ($UTF8.GetString($pt))
    if ($null -eq $v -or (Fs $v 't') -ne 'HELLO') { return }
    $from = Fs $v 'from'
    if (-not $from -or $from -eq $G.MyId) { return }
    $p = Peer-Get $from (Fs $v 'fname')
    $p.lastUdp = Mono
    $p.ip = $ipS
    $p.port = [int](Fi $v 'port')
    if ($v.reply -eq $true) {
        $key = "${ipS}:$($ep.Port)"
        $last = $G.HelloReplied[$key]
        if ($null -eq $last -or ((Mono) - $last) -gt 1000) {
            $G.HelloReplied[$key] = Mono
            Send-Hello (New-Object Net.IPEndPoint $ip, $ep.Port) $false
        }
    }
    Dial-Peers
}

function On-Line($cid, [string]$line) {
    $c = $G.Conns[$cid]
    if ($null -eq $c -or $line.Length -eq 0) { return }
    $pt = Open-Sealed $line
    if ($null -eq $pt) {
        if (-not $c.peer) {
            if (-not $G.Warned.ContainsKey($c.ip)) { $G.Warned[$c.ip] = 1; Out-Line "! Connection from $($c.ip) rejected (different passphrase?)" }
            Close-Conn $cid
        }
        return
    }
    $v = Parse-Json ($UTF8.GetString($pt))
    if ($null -eq $v) { return }
    $c.lastRx = Mono
    $t = Fs $v 't'
    $from = Fs $v 'from'
    if (-not $from) { return }
    if ($t -eq 'LINK') { On-Link $cid $v; return }
    if (-not $c.peer) { return }
    if ($t -eq 'ROSTER') { On-Roster $cid $v; return }
    $mid = Fs $v 'mid'
    if (-not $mid -or $G.Seen.ContainsKey($mid)) { return }
    $G.Seen[$mid] = Mono
    $to = Fs $v 'to'
    if ($to -and $to -ne $G.MyId) {
        $ttl = (Fi $v 'ttl') - 1
        if ($ttl -gt 0) { Set-Field $v 'ttl' $ttl; Route $v $to $cid }
        return
    }
    if ($from -eq $G.MyId) { return }
    $fname = Fs $v 'fname'
    if ($fname -and $G.Peers.ContainsKey($from)) { $G.Peers[$from].name = $fname }
    switch ($t) {
        'CHAT' { $m = Meta-From $v.chat; if ($null -ne $m) { $null = Merge-Meta $m $fname $true } }
        'MSG' { On-Msg $v $from $fname }
        'SYNC' { On-Sync $v $from $fname }
        'SYNC_DATA' { On-SyncData $v $fname }
    }
}

function On-Link($cid, $v) {
    $from = Fs $v 'from'
    $c = $G.Conns[$cid]
    if ($null -eq $c) { return }
    if ($from -eq $G.MyId) {
        if ($c.dial) { foreach ($s in @($G.Statics)) { if ($s.key -eq $c.dial) { $G.Statics.Remove($s) } } }
        Close-Conn $cid
        return
    }
    $c.peer = $from
    $p = Peer-Get $from (Fs $v 'fname')
    $p.ip = $c.ip
    $p.port = [int](Fi $v 'port')
    $p.backoff = 5
    $p.nextDial = Mono
    Send-Roster $cid
    Update-Reach
}

function On-Roster($cid, $v) {
    $c = $G.Conns[$cid]
    $via = ''
    if ($null -ne $c -and $c.peer) { $via = $c.peer }
    $now = Mono
    foreach ($e in (Fa $v 'peers')) {
        $id = Fs $e 'id'
        if (-not $id -or $id -eq $G.MyId -or $id -eq $via) { continue }
        $age = [Math]::Max([long]0, (Fi $e 'age'))
        $seenAt = $now - $age
        $p = Peer-Get $id (Fs $e 'name')
        if ($null -eq $p.lastRoster -or $p.lastRoster -lt $seenAt) { $p.lastRoster = $seenAt }
        if (-not $p.ip) {
            $ip = Fs $e 'ip'
            $parsed = $null
            if ($ip -and [Net.IPAddress]::TryParse($ip, [ref]$parsed)) { $p.ip = $ip; $p.port = [int](Fi $e 'port') }
        }
    }
    Update-Reach
}

# ------------------------------------------------------------------ chats

function Fmt-Time([long]$ts) {
    try {
        $t = [DateTimeOffset]::FromUnixTimeMilliseconds($ts).LocalDateTime
        if ($t.Date -eq [DateTime]::Now.Date) { return $t.ToString('HH:mm') }
        return $t.ToString('dd MMM HH:mm')
    } catch { return '--:--' }
}
function Fmt-Msg($m) {
    $who = $m.name
    if ($m.from -eq $G.MyId) { $who = "$($m.name) (you)" }
    return "[$(Fmt-Time $m.ts)] ${who}: $($m.text)"
}
function Chat-Label([string]$id) {
    $c = $G.Chats[$id]
    if ($null -eq $c) { return '?' }
    return $c.name
}

function Show-NewMsg([string]$chatId, $m) {
    if ($G.Current -eq $chatId) { Out-Msg (Fmt-Msg $m) }
    else {
        $c = $G.Chats[$chatId]
        if ($null -ne $c) { $c.unread++ }
        Out-Line "($(Chat-Label $chatId)) $(Fmt-Msg $m)"
    }
}

# Returns $true if the chat exists locally afterwards.
function Merge-Meta($meta, [string]$fromName, [bool]$announce) {
    $meIn = Has-Member $meta $G.MyId
    $c = $G.Chats[$meta.id]
    if ($null -ne $c) {
        if ($meta.mver -gt $c.mver) {
            $old = @{}; foreach ($m in $c.members) { $old[$m.id] = 1 }
            $new = @{}; foreach ($m in $meta.members) { $new[$m.id] = 1 }
            $joined = @(foreach ($m in $meta.members) { if (-not $old.ContainsKey($m.id)) { $m.name } })
            $leftN = @(foreach ($m in $c.members) { if (-not $new.ContainsKey($m.id)) { $m.name } })
            $renamed = ($c.name -ne $meta.name) -and ($c.mver -gt 0)
            $placeholder = ($c.mver -eq 0)
            $c.name = $meta.name; $c.members = $meta.members; $c.mver = $meta.mver
            $G.Dirty = $true
            if (-not $meIn) {
                $G.Chats.Remove($c.id)
                if ($G.Current -eq $c.id) { $G.Current = $null; Set-Prompt }
                return $false
            }
            if ($announce -and -not $placeholder) {
                if ($joined.Count -gt 0) { Out-Line "* ($($meta.name)) $($joined -join ', ') joined" }
                if ($leftN.Count -gt 0) { Out-Line "* ($($meta.name)) $($leftN -join ', ') left" }
                if ($renamed) { Out-Line "* chat renamed to '$($meta.name)'" }
            }
            Set-Prompt
        }
        return $true
    }
    if (-not $meIn) { return $false }
    if ($G.Left.ContainsKey($meta.id)) {
        if ($meta.mver -le $G.Left[$meta.id]) { return $false }
        $G.Left.Remove($meta.id)
    }
    $names = @(foreach ($m in $meta.members) { if ($m.id -ne $G.MyId) { $m.name } })
    $G.Chats[$meta.id] = New-Chat $meta
    $G.Dirty = $true
    if ($announce) {
        Refresh-ChatList
        $idx = [Array]::IndexOf($G.ChatList, $meta.id) + 1
        Out-Line "* $fromName added you to chat '$($meta.name)' (with $($names -join ', ')). Type /open $idx to switch to it."
    }
    return $true
}

function On-Msg($v, [string]$from, [string]$fname) {
    $chatId = Fs $v 'chat'
    $m = Msg-From $v.msg
    if ($null -eq $m -or -not $chatId) { return }
    if (-not $G.Chats.ContainsKey($chatId)) {
        if ($G.Left.ContainsKey($chatId)) { return }
        $mem = New-Object Collections.ArrayList
        $null = $mem.Add([ordered]@{ id = $from; name = $fname })
        $null = $mem.Add([ordered]@{ id = $G.MyId; name = $G.MyName })
        $G.Chats[$chatId] = New-Chat @{ id = $chatId; name = $fname; members = $mem; mver = 0 }
        Send-Sync $from $chatId
    }
    if (Chat-Insert $G.Chats[$chatId] $m) {
        $G.Dirty = $true
        Show-NewMsg $chatId $m
    }
}

function Send-Sync([string]$to, [string]$chatId) {
    $c = $G.Chats[$chatId]
    if ($null -eq $c) { return }
    $have = New-Object Collections.ArrayList
    for ($i = $c.msgs.Count - 1; $i -ge 0 -and $have.Count -lt $SYNC_HAVE; $i--) { $null = $have.Add($c.msgs[$i].id) }
    $f = Base 'SYNC'
    $f['chat'] = Meta-J $c
    $f['have'] = $have
    Send-To $to $f
}

function Sync-With([string]$peer) {
    foreach ($c in @($G.Chats.Values)) { if (Has-Member $c $peer) { Send-Sync $peer $c.id } }
}

function Send-SyncData([string]$to, [string]$chatId, $msgs) {
    $c = $G.Chats[$chatId]
    if ($null -eq $c) { return }
    $msgs = @($msgs)
    if ($msgs.Count -eq 0) {
        $f = Base 'SYNC_DATA'
        $f['chat'] = Meta-J $c
        $f['msgs'] = @()
        Send-To $to $f
        return
    }
    for ($i = 0; $i -lt $msgs.Count; $i += $SYNC_CHUNK) {
        $end = [Math]::Min($i + $SYNC_CHUNK, $msgs.Count) - 1
        $f = Base 'SYNC_DATA'
        $f['chat'] = Meta-J $c
        $f['msgs'] = @($msgs[$i..$end])
        Send-To $to $f
    }
}

function On-Sync($v, [string]$from, [string]$fname) {
    $meta = Meta-From $v.chat
    if ($null -eq $meta) { return }
    $theirs = $meta.mver
    $chatId = $meta.id
    if (-not (Merge-Meta $meta $fname $true)) { return }
    $have = New-Object 'Collections.Generic.HashSet[string]'
    foreach ($h in (Fa $v 'have')) { $null = $have.Add([string]$h) }
    $c = $G.Chats[$chatId]
    if ($null -eq $c) { return }
    $missing = New-Object Collections.ArrayList
    for ($i = $c.msgs.Count - 1; $i -ge 0 -and $missing.Count -lt $SYNC_HAVE; $i--) {
        if (-not $have.Contains([string]$c.msgs[$i].id)) { $null = $missing.Add($c.msgs[$i]) }
    }
    $missing.Reverse()
    if ($missing.Count -gt 0 -or $c.mver -gt $theirs) { Send-SyncData $from $chatId $missing }
}

function On-SyncData($v, [string]$fname) {
    $meta = Meta-From $v.chat
    if ($null -eq $meta) { return }
    $chatId = $meta.id
    if (-not (Merge-Meta $meta $fname $true)) { return }
    $c = $G.Chats[$chatId]
    if ($null -eq $c) { return }
    $new = New-Object Collections.ArrayList
    foreach ($mo in (Fa $v 'msgs')) {
        $m = Msg-From $mo
        if ($null -ne $m -and (Chat-Insert $c $m)) { $null = $new.Add($m) }
    }
    if ($new.Count -eq 0) { return }
    $G.Dirty = $true
    if ($G.Current -eq $chatId) {
        Out-Line "* synced $($new.Count) message(s) from ${fname}:"
        foreach ($m in $new) { Out-Msg (Fmt-Msg $m) }
    } else {
        $c.unread += $new.Count
        Out-Line "* $($new.Count) new message(s) in '$($c.name)' (synced from $fname)"
    }
}

# ------------------------------------------------------------------ commands

function On-Input([string]$line) {
    $line = $line.Trim()
    if (-not $line) { return }
    if ($line.StartsWith('/')) {
        $parts = $line.Substring(1).Split([char[]]@(' '), 2)
        $cmd = $parts[0].ToLowerInvariant()
        $rest = ''
        if ($parts.Count -gt 1) { $rest = $parts[1].Trim() }
        switch ($cmd) {
            { $_ -in 'help', '?' } { Cmd-Help; break }
            { $_ -in 'peers', 'list', 'p' } { List-Peers; break }
            { $_ -in 'chat', 'new' } { Cmd-Chat $rest; break }
            'add' { Cmd-Add $rest; break }
            { $_ -in 'chats', 'c' } { List-Chats; break }
            { $_ -in 'open', 'switch', 'o' } { Cmd-Open $rest; break }
            { $_ -in 'history', 'h' } { Cmd-History $rest; break }
            'rename' { Cmd-Rename $rest; break }
            'leave' { Cmd-Leave; break }
            'close' { $G.Current = $null; Set-Prompt; break }
            'connect' { Cmd-Connect $rest; break }
            'export' { Cmd-Export $rest; break }
            'import' { Cmd-Import $rest; break }
            'whoami' { Cmd-Whoami; break }
            { $_ -in 'quit', 'exit', 'q' } { $G.Quit = $true; break }
            default { Out-Line 'Unknown command. Type /help' }
        }
    } else {
        Send-Text $line
    }
}

function Cmd-Help {
    Out-Line @'
Commands:
  /peers                  list devices on the network (numbered)
  /chat <n|name> ...      start a private chat with one or more peers
  /add <n|name> ...       add peers to the current chat
  /chats                  list your chats (saved history)
  /open <n>               switch to chat n (shows recent history)
  /history [n]            show last n messages of current chat
  /rename <name>          rename current chat
  /leave                  leave current chat (deletes it locally)
  /close                  go back to no chat selected
  /connect <ip[:port]>    manually connect if discovery is blocked
  /export <file> [plain]  back up current chat (encrypted, or plain text)
  /import <file>          restore chats from an encrypted backup
  /whoami                 show your name, id and addresses
  /quit                   exit
Anything else you type is sent to the current chat.
'@
}

function List-Peers {
    $G.PeerList = Online-Peers
    if ($G.PeerList.Count -eq 0) {
        Out-Line 'No other devices found yet - still searching. (Tip: /connect <ip> if discovery is blocked.)'
        return
    }
    $linked = Linked-Set
    $lines = New-Object Collections.ArrayList
    $null = $lines.Add("Devices on this network ($($G.PeerList.Count)):")
    for ($i = 0; $i -lt $G.PeerList.Count; $i++) {
        $p = $G.Peers[$G.PeerList[$i]]
        if ($linked.ContainsKey($p.id)) { $st = "connected, $($p.ip)" }
        elseif ($p.reachable) { $st = 'via relay' }
        else { $st = "found at $($p.ip), connecting..." }
        $null = $lines.Add("  $($i + 1). $($p.name) ($st)")
    }
    $null = $lines.Add('Start a chat with: /chat <number or name> [more...]')
    Out-Line ($lines -join "`n")
}

# Returns an array of peer ids, or a string error message.
function Resolve-Peers([string]$argStr) {
    if ($G.PeerList.Count -eq 0) { $G.PeerList = Online-Peers }
    $out = New-Object Collections.ArrayList
    foreach ($tok in ($argStr -split '[,\s]+')) {
        if (-not $tok) { continue }
        $id = $null
        $n = 0
        if ($G.Peers.ContainsKey($tok)) { $id = $tok }
        elseif ([int]::TryParse($tok, [ref]$n)) {
            if ($n -ge 1 -and $n -le $G.PeerList.Count) { $id = $G.PeerList[$n - 1] }
        } else {
            $online = Online-Peers
            $lower = $tok.ToLowerInvariant()
            foreach ($o in $online) { if ($G.Peers[$o].name.ToLowerInvariant() -eq $lower) { $id = $o; break } }
            if (-not $id) { foreach ($o in $online) { if ($G.Peers[$o].name.ToLowerInvariant().StartsWith($lower)) { $id = $o; break } } }
        }
        if (-not $id) { return "No peer '$tok'. Use /peers to see the list." }
        if (-not $out.Contains($id)) { $null = $out.Add($id) }
    }
    if ($out.Count -eq 0) { return 'Usage: give peer numbers or names, e.g. /chat 1 2' }
    return , $out.ToArray()
}

function Cmd-Chat([string]$argStr) {
    $ids = Resolve-Peers $argStr
    if ($ids -is [string]) { Out-Line $ids; return }
    $want = @(@($ids) + $G.MyId | Sort-Object -Unique) -join ','
    foreach ($c in $G.Chats.Values) {
        $have = @($c.members | ForEach-Object { $_.id } | Sort-Object -Unique) -join ','
        if ($have -eq $want) {
            Out-Line 'You already have a chat with exactly these people - opening it.'
            Open-Chat $c.id
            return
        }
    }
    $mem = New-Object Collections.ArrayList
    $null = $mem.Add([ordered]@{ id = $G.MyId; name = $G.MyName })
    foreach ($id in $ids) { $null = $mem.Add([ordered]@{ id = $id; name = (Peer-Name $id) }) }
    $name = @($mem | ForEach-Object { $_.name }) -join ', '
    $meta = @{ id = (RandHex 16); name = $name; members = $mem; mver = (NowMs) }
    $G.Chats[$meta.id] = New-Chat $meta
    $G.Dirty = $true
    Broadcast-Meta $meta.id
    $G.Current = $meta.id
    Set-Prompt
    Refresh-ChatList
    Out-Line "Started private chat '$name'. Type a message and press Enter."
}

function Broadcast-Meta([string]$chatId) {
    $c = $G.Chats[$chatId]
    if ($null -eq $c) { return }
    foreach ($m in @($c.members)) {
        if ($m.id -eq $G.MyId) { continue }
        $f = Base 'CHAT'
        $f['chat'] = Meta-J $c
        Send-To $m.id $f
    }
}

function Need-Current {
    if ($G.Current -and $G.Chats.ContainsKey($G.Current)) { return $G.Current }
    Out-Line 'No chat open. Use /chat to start one, or /chats then /open <n>.'
    return $null
}

function Cmd-Add([string]$argStr) {
    $cur = Need-Current
    if (-not $cur) { return }
    $ids = Resolve-Peers $argStr
    if ($ids -is [string]) { Out-Line $ids; return }
    $c = $G.Chats[$cur]
    $added = New-Object Collections.ArrayList
    foreach ($id in $ids) {
        if (-not (Has-Member $c $id)) {
            $null = $c.members.Add([ordered]@{ id = $id; name = (Peer-Name $id) })
            $null = $added.Add($id)
        }
    }
    if ($added.Count -eq 0) { Out-Line 'They are already in this chat.'; return }
    $c.mver = NowMs
    $G.Dirty = $true
    Broadcast-Meta $cur
    foreach ($id in $added) { Send-SyncData $id $cur $c.msgs.ToArray() }
    $names = @($added | ForEach-Object { Peer-Name $_ }) -join ', '
    Out-Line "Added $names to the chat."
}

function Cmd-Rename([string]$name) {
    $cur = Need-Current
    if (-not $cur) { return }
    if (-not $name) { Out-Line 'Usage: /rename <new name>'; return }
    $c = $G.Chats[$cur]
    $c.name = $name
    $c.mver = NowMs
    $G.Dirty = $true
    Broadcast-Meta $cur
    Set-Prompt
    Out-Line "Chat renamed to '$name'."
}

function Cmd-Leave {
    $cur = Need-Current
    if (-not $cur) { return }
    $c = $G.Chats[$cur]
    $mver = NowMs
    $keep = New-Object Collections.ArrayList
    foreach ($m in $c.members) { if ($m.id -ne $G.MyId) { $null = $keep.Add($m) } }
    $c.members = $keep
    $c.mver = $mver
    Broadcast-Meta $cur
    $label = $c.name
    $G.Chats.Remove($cur)
    $G.Left[$cur] = $mver
    $G.Current = $null
    $G.Dirty = $true
    Set-Prompt
    Out-Line "You left '$label'."
}

function Refresh-ChatList {
    $sorted = @($G.Chats.Values | Sort-Object -Property @{ Expression = { Last-Activity $_ }; Descending = $true }, @{ Expression = { $_.id } })
    $G.ChatList = @($sorted | ForEach-Object { $_.id })
}

function List-Chats {
    Refresh-ChatList
    if ($G.ChatList.Count -eq 0) { Out-Line 'No chats yet. Use /peers then /chat <n>.'; return }
    $lines = New-Object Collections.ArrayList
    $null = $lines.Add('Your chats:')
    for ($i = 0; $i -lt $G.ChatList.Count; $i++) {
        $c = $G.Chats[$G.ChatList[$i]]
        $others = @($c.members | Where-Object { $_.id -ne $G.MyId })
        $online = @($others | Where-Object { Is-Reachable $_.id }).Count
        $cur = ''; if ($G.Current -eq $c.id) { $cur = ' *' }
        $unread = ''; if ($c.unread -gt 0) { $unread = ", $($c.unread) unread" }
        $null = $lines.Add("  $($i + 1). $($c.name)$cur ($($others.Count) others, $online online, $($c.msgs.Count) msgs$unread)")
    }
    $null = $lines.Add('Open one with /open <n>')
    Out-Line ($lines -join "`n")
}

function Cmd-Open([string]$argStr) {
    if ($G.ChatList.Count -eq 0) { Refresh-ChatList }
    $id = $null
    $n = 0
    if ([int]::TryParse($argStr, [ref]$n) -and $n -ge 1 -and $n -le $G.ChatList.Count) {
        $cand = $G.ChatList[$n - 1]
        if ($G.Chats.ContainsKey($cand)) { $id = $cand }
    }
    if (-not $id -and $G.Chats.ContainsKey($argStr)) { $id = $argStr }
    if (-not $id -and $argStr) {
        $lower = $argStr.ToLowerInvariant()
        foreach ($c in $G.Chats.Values) { if ($c.name.ToLowerInvariant().Contains($lower)) { $id = $c.id; break } }
    }
    if (-not $id) { Out-Line 'No such chat. Use /chats to list them.'; return }
    Open-Chat $id
}

function Open-Chat([string]$id) {
    $G.Current = $id
    $c = $G.Chats[$id]
    if ($null -ne $c) { $c.unread = 0 }
    Set-Prompt
    Out-Msg "--- $(Chat-Label $id) ---"
    Show-History 20
}

function Show-History([int]$n) {
    if (-not $G.Current) { return }
    $c = $G.Chats[$G.Current]
    if ($null -eq $c) { return }
    if ($c.msgs.Count -eq 0) { Out-Msg '(no messages yet)'; return }
    $start = [Math]::Max(0, $c.msgs.Count - $n)
    $lines = for ($i = $start; $i -lt $c.msgs.Count; $i++) { Fmt-Msg $c.msgs[$i] }
    Out-Msg (@($lines) -join "`n")
}

function Cmd-History([string]$argStr) {
    if (-not (Need-Current)) { return }
    $n = 50
    $x = 0
    if ([int]::TryParse($argStr, [ref]$x) -and $x -gt 0) { $n = $x }
    Show-History $n
}

function Send-Text([string]$text) {
    $cur = Need-Current
    if (-not $cur) { return }
    $c = $G.Chats[$cur]
    $m = [ordered]@{ id = (RandHex 16); 'from' = $G.MyId; name = $G.MyName; ts = (NowMs); text = $text }
    $null = Chat-Insert $c $m
    $G.Dirty = $true
    Out-Msg (Fmt-Msg $m)
    $others = @($c.members | Where-Object { $_.id -ne $G.MyId } | ForEach-Object { $_.id })
    $anyOnline = $false
    foreach ($o in $others) {
        if (Is-Reachable $o) { $anyOnline = $true }
        $f = Base 'MSG'
        $f['chat'] = $cur
        $f['msg'] = $m
        Send-To $o $f
    }
    if (-not $anyOnline -and $others.Count -gt 0) {
        Out-Line '  (nobody else in this chat is online - saved, will be delivered when they return)'
    }
}

function Cmd-Connect([string]$argStr) {
    $a = Parse-Addr $argStr 47801
    if ($null -eq $a) { Out-Line 'Usage: /connect <ip>[:port]'; return }
    foreach ($s in @($G.Statics)) { if ($s.key -eq $a.key) { $G.Statics.Remove($s) } }
    $a['next'] = Mono
    $null = $G.Statics.Add($a)
    Out-Line "Connecting to $($a.key) (will keep retrying)..."
    Dial-Peers
}

function Cmd-Whoami {
    $tcp = 'not listening'
    if ($G.TcpPort -gt 0) { $tcp = [string]$G.TcpPort }
    Out-Line "You are $($G.MyName) (id $($G.MyId)). IPs: $((Local-IPs) -join ', '). TCP port: $tcp. UDP port: $($G.UdpPort). Profile: $($G.Profile)"
}

function Cmd-Export([string]$argStr) {
    $cur = Need-Current
    if (-not $cur) { return }
    $parts = @($argStr -split '\s+' | Where-Object { $_ })
    $plain = $false
    if ($parts.Count -gt 0 -and $parts[-1] -ieq 'plain') {
        $plain = $true
        if ($parts.Count -gt 1) { $parts = @($parts[0..($parts.Count - 2)]) } else { $parts = @() }
    }
    if ($parts.Count -eq 0) { Out-Line 'Usage: /export <file> [plain]'; return }
    $path = Expand-UserPath ($parts -join ' ')
    $c = $G.Chats[$cur]
    if ($plain) {
        $sb = New-Object Text.StringBuilder
        $null = $sb.Append("LanChat export: $($c.name)`n")
        foreach ($m in $c.msgs) { $null = $sb.Append((Fmt-Msg $m) + "`n") }
        $data = $sb.ToString()
    } else {
        $data = Seal ($UTF8.GetBytes('{"v":1,"chats":[' + (Chat-J $c) + '],"left":[]}'))
    }
    try {
        [IO.File]::WriteAllText($path, $data, $UTF8)
        Out-Line "Exported to $path"
    } catch { Out-Line "Export failed: $($_.Exception.Message)" }
}

function Cmd-Import([string]$argStr) {
    if (-not $argStr) { Out-Line 'Usage: /import <file>'; return }
    $path = Expand-UserPath $argStr
    try { $text = [IO.File]::ReadAllText($path) } catch { Out-Line "Can't read ${path}: $($_.Exception.Message)"; return }
    $pt = Open-Sealed $text
    $v = $null
    if ($null -ne $pt) { $v = Parse-Json ($UTF8.GetString($pt)) }
    if ($null -eq $v) { Out-Line "Can't decrypt that file (different passphrase or not a LanChat backup)."; return }
    $parsed = Store-Parse $v
    $r = Store-Merge $parsed.chats
    $G.Dirty = $true
    Refresh-ChatList
    Out-Line "Imported $($r[0]) new chat(s), $($r[1]) new message(s)."
}

# ------------------------------------------------------------------ persistence

function Save-Store {
    $data = Seal ($UTF8.GetBytes((Store-J)))
    $dest = Join-Path $G.Profile 'history.dat'
    $tmp = "$dest.tmp"
    try {
        [IO.File]::WriteAllText($tmp, $data, $UTF8)
        if ([IO.File]::Exists($dest)) { [IO.File]::Delete($dest) }
        [IO.File]::Move($tmp, $dest)
    } catch {
        try { [IO.File]::WriteAllText($dest, $data, $UTF8) } catch { Out-Line "! Could not save history: $($_.Exception.Message)" }
    }
    $G.Dirty = $false
    $G.LastSave = Mono
}

# ------------------------------------------------------------------ polling

function Poll-Udp {
    $did = $false
    for ($k = 0; $k -lt 200; $k++) {
        try { if ($G.Udp.Available -le 0) { break } } catch { break }
        $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0
        try { $data = $G.Udp.Receive([ref]$ep) } catch { continue }
        $did = $true
        On-Udp $data $ep
    }
    return $did
}

function Poll-Accept {
    $did = $false
    if ($null -eq $G.Listener) { return $false }
    try {
        while ($G.Listener.Pending()) {
            $cl = $G.Listener.AcceptTcpClient()
            Add-Conn $cl $null
            $did = $true
        }
    } catch {}
    return $did
}

function Take-Lines([IO.MemoryStream]$ms, $enc) {
    $out = New-Object Collections.ArrayList
    $buf = $ms.GetBuffer()
    $len = [int]$ms.Length
    $start = 0
    while ($start -lt $len) {
        $i = [Array]::IndexOf($buf, [byte]10, $start, $len - $start)
        if ($i -lt 0) { break }
        $null = $out.Add($enc.GetString($buf, $start, $i - $start).Trim())
        $start = $i + 1
    }
    if ($start -gt 0) {
        $rem = $len - $start
        if ($rem -gt 0) { [Array]::Copy($buf, $start, $buf, 0, $rem) }
        $ms.SetLength($rem)
        $ms.Position = $rem
    }
    return , $out
}

function Poll-Conns {
    $did = $false
    $closed = $false
    foreach ($id in @($G.Conns.Keys)) {
        $c = $G.Conns[$id]
        if ($null -eq $c) { continue }
        try {
            $avail = $c.sock.Available
            if ($avail -gt 0) {
                $did = $true
                $n = $c.stream.Read($G.RBuf, 0, [Math]::Min($G.RBuf.Length, $avail))
                if ($n -le 0) { Close-Conn $id; $closed = $true; continue }
                $c.rx.Write($G.RBuf, 0, $n)
                foreach ($line in (Take-Lines $c.rx $ASCII)) {
                    if (-not $G.Conns.ContainsKey($id)) { break }
                    if ($line) { On-Line $id $line }
                }
                if ($G.Conns.ContainsKey($id) -and $c.rx.Length -gt $MAX_LINE) { Close-Conn $id; $closed = $true }
            } elseif ($c.sock.Poll(0, [Net.Sockets.SelectMode]::SelectRead) -and $c.sock.Available -eq 0) {
                Close-Conn $id
                $closed = $true
            }
        } catch {
            Close-Conn $id
            $closed = $true
        }
    }
    if ($closed) { Update-Reach }
    return $did
}

function Pump-Stdin([bool]$block) {
    while (-not $G.InEof) {
        if ($null -eq $G.InTask) { $G.InTask = $G.InStream.ReadAsync($G.InBuf, 0, $G.InBuf.Length) }
        if (-not $G.InTask.IsCompleted) {
            if (-not $block) { return }
            try { $null = $G.InTask.Wait(100) } catch {}
            continue
        }
        $n = 0
        try { $n = $G.InTask.Result } catch {}
        $G.InTask = $null
        if ($n -le 0) {
            $G.InEof = $true
            if ($G.InAcc.Length -gt 0) {
                $G.InQueue.Enqueue($UTF8.GetString($G.InAcc.ToArray()).Trim())
                $G.InAcc.SetLength(0)
            }
            return
        }
        $G.InAcc.Write($G.InBuf, 0, $n)
        foreach ($l in (Take-Lines $G.InAcc $UTF8)) { $G.InQueue.Enqueue($l) }
        if ($block -and $G.InQueue.Count -gt 0) { return }
    }
}

function Read-InputLine([string]$prompt) {
    if ($G.InStream) {
        [Console]::Out.Write($prompt)
        while ($G.InQueue.Count -eq 0 -and -not $G.InEof) { Pump-Stdin $true }
        if ($G.InQueue.Count -gt 0) { return [string]$G.InQueue.Dequeue() }
        return ''
    }
    return [string](Read-Host -Prompt $prompt.TrimEnd(' ', ':'))
}

function Poll-Keys {
    $did = $false
    while ([Console]::KeyAvailable) {
        $k = [Console]::ReadKey($true)
        $did = $true
        if ((($k.Modifiers -band [ConsoleModifiers]::Control) -ne 0) -and ($k.Key -eq [ConsoleKey]::C -or $k.Key -eq [ConsoleKey]::D)) {
            $G.Quit = $true
            return $true
        }
        switch ($k.Key) {
            'Enter' {
                $line = $G.Input
                $G.Input = ''
                $G.HistIdx = $G.Hist.Count
                Clear-InputLine
                Draw-Input
                if ($line.Trim()) {
                    $null = $G.Hist.Add($line)
                    $G.HistIdx = $G.Hist.Count
                    On-Input $line
                }
                if ($G.Quit) { return $true }
            }
            'Backspace' { if ($G.Input.Length -gt 0) { $G.Input = $G.Input.Substring(0, $G.Input.Length - 1) } }
            'Escape' { $G.Input = '' }
            'UpArrow' { if ($G.HistIdx -gt 0) { $G.HistIdx--; $G.Input = [string]$G.Hist[$G.HistIdx] } }
            'DownArrow' {
                if ($G.HistIdx -lt $G.Hist.Count - 1) { $G.HistIdx++; $G.Input = [string]$G.Hist[$G.HistIdx] }
                else { $G.HistIdx = $G.Hist.Count; $G.Input = '' }
            }
            default { if ([int]$k.KeyChar -ge 32) { $G.Input += $k.KeyChar } }
        }
    }
    if ($did) { Clear-InputLine; Draw-Input }
    return $did
}

function Poll-Script {
    $did = $false
    while ($G.ScriptIdx -lt $G.ScriptLines.Count -and (Mono) -ge $G.ScriptWait -and -not $G.Quit) {
        $line = [string]$G.ScriptLines[$G.ScriptIdx]
        $G.ScriptIdx++
        $did = $true
        if ($line -match '^\s*!sleep\s+([\d.]+)') {
            $G.ScriptWait = (Mono) + [long]([double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture) * 1000)
            break
        }
        On-Input $line
    }
    return $did
}

function Tick {
    $now = Mono
    if ($now - $G.LastHello -ge 3000) {
        $G.LastHello = $now
        Send-Hello $null $true
        foreach ($id in @($G.Conns.Keys)) { Send-Roster $id }
    }
    foreach ($id in @($G.Conns.Keys)) {
        $c = $G.Conns[$id]
        if ($null -eq $c) { continue }
        if ((-not $c.peer -and ($now - $c.created) -gt 10000) -or ($now - $c.lastRx) -gt 20000) { Close-Conn $id }
    }
    Update-Reach
    Dial-Peers
    if ($G.Dirty -and ($now - $G.LastSave) -ge 2000) { Save-Store }
    if ($now - $G.LastPrune -ge 30000) {
        $G.LastPrune = $now
        foreach ($k in @($G.Seen.Keys)) { if ($now - $G.Seen[$k] -gt 600000) { $G.Seen.Remove($k) } }
        foreach ($k in @($G.HelloReplied.Keys)) { if ($now - $G.HelloReplied[$k] -gt 10000) { $G.HelloReplied.Remove($k) } }
    }
    if (-not $G.Announced -and ($now - $G.Started) -ge 3000) {
        $G.Announced = $true
        List-Peers
        if ($G.Chats.Count -gt 0) { Out-Line "You have $($G.Chats.Count) saved chat(s): /chats to list them." }
    }
}

# ------------------------------------------------------------------ web mode (local page on 127.0.0.1)

function Clean-Name([string]$n) {
    $n = (-join ($n.ToCharArray() | Where-Object { -not [char]::IsControl($_) })).Trim()
    if ($n.Length -gt 32) { $n = $n.Substring(0, 32) }
    return $n
}

# Sets the keys from the passphrase and loads saved history. $false = passphrase doesn't unlock it.
function Unlock-History([string]$pass) {
    Set-Keys (Derive-Key $pass)
    if (-not [IO.File]::Exists($histPath)) { return $true }
    $v = $null
    $pt = Open-Sealed ([IO.File]::ReadAllText($histPath))
    if ($null -ne $pt) { $v = Parse-Json ($UTF8.GetString($pt)) }
    if ($null -eq $v) { return $false }
    $parsed = Store-Parse $v
    $null = Store-Merge $parsed.chats
    $G.Left = $parsed.left
    return $true
}

function Show-ErrorBox([string]$msg) {
    if (-not $ErrorBox) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $null = [System.Windows.Forms.MessageBox]::Show($msg, 'LanChat', 'OK', 'Error')
        return
    } catch {}
    try { $null = (New-Object -ComObject WScript.Shell).Popup($msg, 0, 'LanChat', 16) } catch {}
}

function Fail-Start([string]$msg) {
    Write-Host $msg
    Show-ErrorBox $msg
    exit 1
}

function Start-Web {
    $ports = @(47880..47899)
    if ($WebPort -gt 0) { $ports = @($WebPort) }
    foreach ($p in $ports) {
        try {
            $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), $p
            $l.Start()
            $G.Web = $l
            $G.WebPort = $p
            break
        } catch {}
    }
    if ($null -eq $G.Web) { Fail-Start "Can't open a local port for the web page (tried $($ports -join ', '))." }
    $G.WebToken = RandHex 16
    $G.WebOn = $true
}

function Web-ParseReq([IO.MemoryStream]$ms) {
    $b = $ms.ToArray()
    $h = $ASCII.GetString($b)
    $i = $h.IndexOf("`r`n`r`n")
    if ($i -lt 0) { return $null }
    $lines = $h.Substring(0, $i) -split "`r`n"
    $first = $lines[0].Split([char[]]@(' '))
    if ($first.Count -lt 2) { return @{ method = ''; target = ''; h = @{}; body = '' } }
    $hdr = @{}
    for ($j = 1; $j -lt $lines.Count; $j++) {
        $k = $lines[$j].IndexOf(':')
        if ($k -gt 0) { $hdr[$lines[$j].Substring(0, $k).Trim().ToLowerInvariant()] = $lines[$j].Substring($k + 1).Trim() }
    }
    $len = 0
    $null = [int]::TryParse([string]$hdr['content-length'], [ref]$len)
    if ($b.Length -lt $i + 4 + $len) { return $null }
    return @{ method = $first[0]; target = $first[1]; h = $hdr; body = $UTF8.GetString($b, $i + 4, $len) }
}

function Web-Send($w, [int]$code, [string]$ctype, [string]$body) {
    $reason = 'OK'
    if ($code -eq 403) { $reason = 'Forbidden' } elseif ($code -eq 404) { $reason = 'Not Found' } elseif ($code -ne 200) { $reason = 'Error' }
    $bytes = $UTF8.GetBytes($body)
    $head = $ASCII.GetBytes("HTTP/1.1 $code $reason`r`nContent-Type: $ctype`r`nContent-Length: $($bytes.Length)`r`nCache-Control: no-store`r`nX-Content-Type-Options: nosniff`r`nX-UA-Compatible: IE=edge`r`nConnection: close`r`n`r`n")
    $w.s.Write($head, 0, $head.Length)
    $w.s.Write($bytes, 0, $bytes.Length)
    $w.s.Flush()
}

function Web-Query([string]$q) {
    $r = @{}
    foreach ($kv in $q.Split([char[]]@('&'))) {
        $k = $kv.IndexOf('=')
        if ($k -gt 0) { try { $r[$kv.Substring(0, $k)] = [Uri]::UnescapeDataString($kv.Substring($k + 1).Replace('+', ' ')) } catch {} }
    }
    return $r
}

function JB([bool]$b) { if ($b) { return 'true' } else { return 'false' } }

function Web-State([string]$q) {
    $qs = Web-Query $q
    if (-not $G.SetupDone) {
        return '{"setup":true,"name":' + (JStr $G.SavedName) + ',"hasHistory":' + (JB $G.HasHistory) + '}'
    }
    $since = [long]0
    $null = [long]::TryParse([string]$qs['seq'], [ref]$since)
    if ($since -gt $G.WebSeq) { $since = 0 }
    $logs = New-Object Collections.ArrayList
    foreach ($e in $G.WebLog) { if ($e.seq -gt $since) { $null = $logs.Add((JStr $e.text)) } }

    $linked = Linked-Set
    $peers = New-Object Collections.ArrayList
    foreach ($id in (Online-Peers)) {
        $p = $G.Peers[$id]
        if ($linked.ContainsKey($id)) { $st = "connected, $($p.ip)" }
        elseif ($p.reachable) { $st = 'via relay' }
        else { $st = "found at $($p.ip), connecting..." }
        $null = $peers.Add('{"id":' + (JStr $id) + ',"name":' + (JStr $p.name) + ',"status":' + (JStr $st) + ',"ok":' + (JB $p.reachable) + '}')
    }

    Refresh-ChatList
    $chats = New-Object Collections.ArrayList
    foreach ($cid in $G.ChatList) {
        $c = $G.Chats[$cid]
        $others = @($c.members | Where-Object { $_.id -ne $G.MyId })
        $online = @($others | Where-Object { Is-Reachable $_.id }).Count
        $mem = @($others | ForEach-Object { JStr ([string]$_.name) }) -join ','
        $null = $chats.Add('{"id":' + (JStr $cid) + ',"name":' + (JStr $c.name) + ',"unread":' + [int]$c.unread + ',"others":' + $others.Count + ',"online":' + $online + ',"count":' + $c.msgs.Count + ',"members":[' + $mem + ']}')
    }

    $cur = ''
    $msgs = 'null'
    $ver = ''
    if ($G.Current -and $G.Chats.ContainsKey($G.Current)) {
        $cur = $G.Current
        $c = $G.Chats[$cur]
        if ($c.msgs.Count -gt 0) { $ver = "$cur/$($c.msgs.Count)/$($c.msgs[$c.msgs.Count - 1].id)" } else { $ver = "$cur/0" }
        $c.unread = 0
        if ([string]$qs['ver'] -ne $ver) {
            $start = [Math]::Max(0, $c.msgs.Count - 300)
            $ms = for ($i = $start; $i -lt $c.msgs.Count; $i++) {
                $m = $c.msgs[$i]
                '{"name":' + (JStr $m.name) + ',"me":' + (JB ($m.from -eq $G.MyId)) + ',"t":' + (JStr (Fmt-Time $m.ts)) + ',"text":' + (JStr $m.text) + '}'
            }
            $msgs = '[' + (@($ms) -join ',') + ']'
        }
    }
    $ips = @((Local-IPs) | ForEach-Object { JStr ([string]$_) }) -join ','
    return '{"setup":false,"me":' + (JStr $G.MyName) + ',"ips":[' + $ips + '],"seq":' + $G.WebSeq + ',"log":[' + ($logs -join ',') + '],"peers":[' + ($peers -join ',') + '],"chats":[' + ($chats -join ',') + '],"current":' + (JStr $cur) + ',"ver":' + (JStr $ver) + ',"msgs":' + $msgs + '}'
}

function Web-Setup([string]$body) {
    if ($G.SetupDone) { return '{"ok":true}' }
    $v = Parse-Json $body
    $nm = Clean-Name (Fs $v 'name')
    if (-not $nm) { $nm = $G.SavedName }
    if (-not $nm) { return '{"ok":false,"error":"Please enter a username."}' }
    $pass = Fs $v 'pass'
    if (-not $pass) { return '{"ok":false,"error":"Please enter the shared passphrase."}' }
    if (-not (Unlock-History $pass)) {
        if ((Fs $v 'reset') -ne '1') {
            return '{"ok":false,"canReset":true,"error":"That passphrase does not unlock your saved history on this computer."}'
        }
        try { Move-Item -LiteralPath $histPath -Destination "$histPath.bak" -Force -ErrorAction Stop } catch {
            return '{"ok":false,"error":' + (JStr "Could not move the old history aside: $($_.Exception.Message)") + '}'
        }
    }
    $G.MyName = $nm
    $G.SetupDone = $true
    return '{"ok":true}'
}

function Web-Handle($w, $req) {
    $hostHdr = [string]$req.h['host']
    if ($hostHdr -ne "127.0.0.1:$($G.WebPort)" -and $hostHdr -ne "localhost:$($G.WebPort)") { Web-Send $w 403 'text/plain' 'Forbidden'; return }
    $path = [string]$req.target
    $q = ''
    $qi = $path.IndexOf('?')
    if ($qi -ge 0) { $q = $path.Substring($qi + 1); $path = $path.Substring(0, $qi) }
    if ($path -eq '/ping') { Web-Send $w 200 'text/plain' 'lanchat'; return }
    if ($req.method -eq 'GET' -and ($path -eq '/' -or $path -eq '/index.html')) {
        Web-Send $w 200 'text/html; charset=utf-8' ($WEB_HTML.Replace('__TOKEN__', $G.WebToken))
        return
    }
    if ([string]$req.h['x-token'] -ne $G.WebToken) { Web-Send $w 403 'text/plain' 'Forbidden'; return }
    $G.WebSeen = $true
    $G.WebLastPoll = Mono
    $json = 'application/json; charset=utf-8'
    if ($path -eq '/api/state') { Web-Send $w 200 $json (Web-State $q) }
    elseif ($path -eq '/api/setup' -and $req.method -eq 'POST') { Web-Send $w 200 $json (Web-Setup $req.body) }
    elseif ($path -eq '/api/input' -and $req.method -eq 'POST') {
        if ($G.SetupDone) { foreach ($l in ($req.body -split "`r?`n")) { if (-not $G.Quit) { On-Input $l } } }
        Web-Send $w 200 $json '{"ok":true}'
    }
    elseif ($path -eq '/api/quit' -and $req.method -eq 'POST') { $G.Quit = $true; Web-Send $w 200 $json '{"ok":true}' }
    else { Web-Send $w 404 'text/plain' 'Not found' }
}

function Poll-Web {
    $did = $false
    try {
        while ($G.Web.Pending()) {
            $cl = $G.Web.AcceptTcpClient()
            $null = $G.WebConns.Add(@{ c = $cl; s = $cl.GetStream(); buf = (New-Object IO.MemoryStream); t = (Mono) })
            $did = $true
        }
    } catch {}
    foreach ($w in @($G.WebConns)) {
        $done = $false
        try {
            while ($w.c.Available -gt 0) {
                $n = $w.s.Read($G.RBuf, 0, [Math]::Min($G.RBuf.Length, $w.c.Available))
                if ($n -le 0) { break }
                $w.buf.Write($G.RBuf, 0, $n)
                $did = $true
            }
            $req = $null
            if ($w.buf.Length -gt 0) { $req = Web-ParseReq $w.buf }
            if ($null -ne $req) { Web-Handle $w $req; $done = $true }
            elseif ((Mono) - $w.t -gt 15000 -or $w.buf.Length -gt 1MB) { $done = $true }
        } catch { $done = $true }
        if ($done) { try { $w.c.Close() } catch {}; $G.WebConns.Remove($w) }
    }
    return $did
}

function Open-Browser([string]$url) {
    if ($IsMacOS) { try { & open $url; return } catch {} }
    try { Start-Process $url -ErrorAction Stop; return } catch {}
    try { (New-Object -ComObject Shell.Application).ShellExecute($url) } catch {}
}

$WEB_HTML = @'
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LanChat</title>
<style>
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; font-family: "Segoe UI", Arial, sans-serif; font-size: 14px; color: #1f2328; background: #f6f8fa; }
.hidden { display: none !important; }
button { font: inherit; padding: 5px 10px; border: 1px solid #d0d7de; border-radius: 6px; background: #fff; cursor: pointer; }
button:hover { background: #f3f4f6; }
button.primary { background: #1f883d; color: #fff; border-color: #1a7f37; }
button[disabled] { opacity: .5; cursor: default; }
input[type=text], input[type=password] { font: inherit; padding: 6px 8px; border: 1px solid #d0d7de; border-radius: 6px; }
#setup { max-width: 380px; margin: 60px auto; background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 24px; }
#setup h1 { margin: 0 0 4px; font-size: 22px; }
#setup label { display: block; margin-top: 14px; font-weight: 600; }
#setup input[type=text], #setup input[type=password] { width: 100%; margin-top: 4px; }
#setup .hint { color: #59636e; font-size: 12px; }
.err { color: #cf222e; margin-top: 12px; }
#side { position: absolute; left: 0; top: 0; bottom: 0; width: 280px; background: #fff; border-right: 1px solid #d0d7de; overflow-y: auto; padding: 12px; }
#side h3 { font-size: 12px; text-transform: uppercase; color: #59636e; margin: 16px 0 6px; }
#me { font-weight: 600; }
#ips { color: #59636e; font-size: 12px; }
.item { padding: 6px 8px; border-radius: 6px; margin-bottom: 2px; }
.peer label { cursor: pointer; display: block; }
.peer .st { color: #59636e; font-size: 12px; margin-left: 22px; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 4px; background: #bf8700; margin-right: 4px; }
.dot.on { background: #1a7f37; }
.chat { cursor: pointer; }
.chat:hover { background: #f3f4f6; }
.chat.cur { background: #ddf4ff; }
.chat .sub { color: #59636e; font-size: 12px; }
.badge { float: right; background: #0969da; color: #fff; border-radius: 10px; padding: 0 7px; font-size: 12px; }
.empty { color: #59636e; font-size: 12px; padding: 4px 8px; }
.btns { margin-top: 6px; }
.btns button { margin: 0 4px 4px 0; }
#connRow input { width: 150px; }
#main { position: absolute; left: 280px; right: 0; top: 0; bottom: 0; }
#head { position: absolute; left: 0; right: 0; top: 0; height: 52px; padding: 8px 170px 8px 14px; background: #fff; border-bottom: 1px solid #d0d7de; }
#title { font-weight: 600; font-size: 16px; white-space: nowrap; overflow: hidden; }
#members { color: #59636e; font-size: 12px; white-space: nowrap; overflow: hidden; }
#headBtns { position: absolute; right: 12px; top: 12px; }
#msgs { position: absolute; left: 0; right: 0; top: 52px; bottom: 166px; overflow-y: auto; padding: 12px 14px; }
.msg { margin: 0 0 8px; max-width: 75%; clear: both; }
.msg .b { display: inline-block; background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 6px 10px; white-space: pre-wrap; word-wrap: break-word; }
.msg.me { float: right; text-align: right; }
.msg.me .b { background: #dafbe1; border-color: #aceebb; text-align: left; }
.msg .who { font-size: 12px; color: #59636e; margin-bottom: 2px; }
.clr { clear: both; }
#notices { position: absolute; left: 0; right: 0; bottom: 52px; height: 114px; overflow-y: auto; padding: 6px 14px; background: #f0f2f4; border-top: 1px solid #d0d7de; font-family: Consolas, Menlo, monospace; font-size: 12px; color: #424a53; white-space: pre-wrap; }
#bar { position: absolute; left: 0; right: 0; bottom: 0; height: 52px; padding: 10px 14px; background: #fff; border-top: 1px solid #d0d7de; }
#text { position: absolute; left: 14px; right: 90px; top: 10px; }
#sendBtn { position: absolute; right: 14px; top: 10px; width: 68px; }
@media (max-width: 760px) {
  #side { width: 200px; padding: 8px; }
  #main { left: 200px; }
  #head { padding-right: 8px; height: 84px; }
  #headBtns { position: static; margin-top: 4px; }
  #msgs { top: 84px; }
  #connRow input { width: 100px; }
}
#gone { max-width: 420px; margin: 80px auto; text-align: center; font-size: 16px; }
</style>
</head>
<body>
<div id="setup" class="hidden">
  <h1>LanChat</h1>
  <div class="hint">Private peer-to-peer chat on your local network.</div>
  <label for="nameIn">Username</label>
  <input type="text" id="nameIn" maxlength="32">
  <label for="passIn">Shared passphrase</label>
  <input type="password" id="passIn">
  <div class="hint">Everyone who wants to chat must use the same passphrase.</div>
  <div id="resetRow" class="hidden" style="margin-top:12px"><label style="font-weight:normal"><input type="checkbox" id="resetIn"> Start a new empty history (the old one is kept as history.dat.bak)</label></div>
  <div id="setupErr" class="err"></div>
  <div style="margin-top:16px"><button class="primary" id="goBtn">Start</button> <span id="setupWait" class="hint"></span></div>
</div>

<div id="app" class="hidden">
  <div id="side">
    <div id="me"></div>
    <div id="ips"></div>
    <h3>Devices on this network</h3>
    <div id="peers"></div>
    <div class="btns">
      <button class="primary" id="startBtn" disabled>Start chat</button>
      <button id="addBtn" disabled>Add to this chat</button>
    </div>
    <div id="connRow" class="btns"><input type="text" id="connIn" placeholder="IP (if not found)"> <button id="connBtn">Connect</button></div>
    <h3>Chats</h3>
    <div id="chats"></div>
    <h3>&nbsp;</h3>
    <button id="helpBtn">Commands</button>
    <button id="quitBtn">Quit LanChat</button>
  </div>
  <div id="main">
    <div id="head">
      <div id="title">No chat open</div>
      <div id="members">Tick devices on the left and press Start chat, or pick a chat.</div>
      <div id="headBtns"><button id="renBtn" disabled>Rename</button> <button id="leaveBtn" disabled>Leave</button></div>
    </div>
    <div id="msgs"></div>
    <div id="notices"></div>
    <div id="bar"><input type="text" id="text" placeholder="Type a message (or a /command) and press Enter"><button class="primary" id="sendBtn">Send</button></div>
  </div>
</div>

<div id="gone" class="hidden">LanChat has stopped. You can close this window.<br><br><span class="hint">Your history is saved.</span></div>

<script>
(function () {
  var TOKEN = '__TOKEN__';
  var seq = 0, ver = '', inflight = false, again = false, fails = 0, stopped = false;
  var selected = {}, lastPeers = '', lastChats = '', curChat = '', chatsById = {}, setupShown = false;

  function $(id) { return document.getElementById(id); }
  function show(id, on) { var e = $(id); if (on) { e.className = e.className.replace(/\s*hidden/g, ''); } else if (e.className.indexOf('hidden') < 0) { e.className += ' hidden'; } }
  function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function on(el, ev, fn) { if (el.addEventListener) { el.addEventListener(ev, fn, false); } else { el.attachEvent('on' + ev, fn); } }

  function req(method, url, body, cb, sync) {
    var x = new XMLHttpRequest();
    x.open(method, url + (url.indexOf('?') < 0 ? '?' : '&') + '_=' + new Date().getTime(), !sync);
    x.setRequestHeader('X-Token', TOKEN);
    if (body !== null) { x.setRequestHeader('Content-Type', 'text/plain; charset=utf-8'); }
    if (!sync) {
      x.onreadystatechange = function () { if (x.readyState === 4) { cb(x.status, x.responseText); } };
    }
    try { x.send(body); } catch (e) { if (!sync) { cb(0, ''); } return; }
    if (sync && cb) { cb(x.status, x.responseText); }
  }

  function stop() {
    stopped = true;
    show('app', false); show('setup', false); show('gone', true);
  }

  function poll() {
    if (stopped) { return; }
    if (inflight) { again = true; return; }
    inflight = true;
    req('GET', '/api/state?seq=' + seq + '&ver=' + encodeURIComponent(ver), null, function (st, txt) {
      inflight = false;
      if (st !== 200) {
        fails++;
        if (fails >= 4) { stop(); return; }
      } else {
        fails = 0;
        try { render(JSON.parse(txt)); } catch (e) {}
      }
      if (again) { again = false; poll(); }
    });
  }

  var outbox = [], sending = false;
  function send(line) {
    outbox.push(line);
    if (!sending) { flush(); }
  }
  function flush() {
    if (!outbox.length) { sending = false; poll(); return; }
    sending = true;
    req('POST', '/api/input', outbox.shift(), function () { flush(); });
  }

  function render(s) {
    if (s.setup) {
      show('app', false); show('setup', true);
      if (!setupShown) {
        setupShown = true;
        $('nameIn').value = s.name || '';
        (s.name ? $('passIn') : $('nameIn')).focus();
      }
      return;
    }
    show('setup', false); show('app', true);
    $('me').innerHTML = esc(s.me);
    $('ips').innerHTML = 'Your IP: ' + esc(s.ips.join(', '));

    var pj = JSON.stringify(s.peers);
    if (pj !== lastPeers) {
      lastPeers = pj;
      var h = '', alive = {};
      for (var i = 0; i < s.peers.length; i++) {
        var p = s.peers[i];
        alive[p.id] = 1;
        h += '<div class="item peer"><label><input type="checkbox" data-id="' + esc(p.id) + '"' + (selected[p.id] ? ' checked' : '') + '> ' +
          '<span class="dot' + (p.ok ? ' on' : '') + '"></span>' + esc(p.name) + '</label><div class="st">' + esc(p.status) + '</div></div>';
      }
      for (var k in selected) { if (!alive[k]) { delete selected[k]; } }
      $('peers').innerHTML = h || '<div class="empty">Searching... (other devices must have LanChat open with the same passphrase)</div>';
      updateButtons();
    }

    curChat = s.current;
    var cj = JSON.stringify(s.chats) + s.current;
    if (cj !== lastChats) {
      lastChats = cj;
      var c, ch = '';
      chatsById = {};
      for (var j = 0; j < s.chats.length; j++) {
        c = s.chats[j];
        chatsById[c.id] = c;
        ch += '<div class="item chat' + (c.id === s.current ? ' cur' : '') + '" data-chat="' + esc(c.id) + '">' +
          (c.unread > 0 && c.id !== s.current ? '<span class="badge">' + c.unread + '</span>' : '') +
          esc(c.name) + '<div class="sub">' + c.online + ' of ' + c.others + ' online - ' + c.count + ' msgs</div></div>';
      }
      $('chats').innerHTML = ch || '<div class="empty">No chats yet.</div>';
      c = chatsById[s.current];
      if (c) {
        $('title').innerHTML = esc(c.name);
        $('members').innerHTML = 'With: ' + esc(c.members.join(', ')) + ' (' + c.online + ' online)';
      } else {
        $('title').innerHTML = 'No chat open';
        $('members').innerHTML = 'Tick devices on the left and press Start chat, or pick a chat.';
      }
      updateButtons();
    }

    if (s.msgs) {
      var box = $('msgs');
      var atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 30 || ver.split('/')[0] !== s.ver.split('/')[0];
      var mh = '';
      for (var m = 0; m < s.msgs.length; m++) {
        var g = s.msgs[m];
        mh += '<div class="msg' + (g.me ? ' me' : '') + '"><div class="who">' + esc(g.me ? 'You' : g.name) + ' &middot; ' + esc(g.t) + '</div><div class="b">' + esc(g.text) + '</div></div>';
      }
      box.innerHTML = (mh || '<div class="empty">No messages yet - say hi!</div>') + '<div class="clr"></div>';
      if (atBottom) { box.scrollTop = box.scrollHeight; }
    } else if (!s.current) {
      $('msgs').innerHTML = '';
    }
    ver = s.ver;

    if (s.log.length) {
      var n = $('notices');
      for (var l = 0; l < s.log.length; l++) {
        var d = document.createElement('div');
        d.appendChild(document.createTextNode(s.log[l]));
        n.appendChild(d);
      }
      while (n.childNodes.length > 300) { n.removeChild(n.firstChild); }
      n.scrollTop = n.scrollHeight;
    }
    seq = s.seq;
  }

  function selIds() { var a = []; for (var k in selected) { a.push(k); } return a; }
  function updateButtons() {
    var n = selIds().length;
    $('startBtn').disabled = n === 0;
    $('addBtn').disabled = n === 0 || !curChat;
    $('renBtn').disabled = !curChat;
    $('leaveBtn').disabled = !curChat;
  }

  function doSetup() {
    var body = JSON.stringify({ name: $('nameIn').value, pass: $('passIn').value, reset: $('resetIn').checked ? '1' : '0' });
    $('setupErr').innerHTML = '';
    $('setupWait').innerHTML = 'Unlocking...';
    $('goBtn').disabled = true;
    req('POST', '/api/setup', body, function (st, txt) {
      $('goBtn').disabled = false;
      $('setupWait').innerHTML = '';
      var r = null;
      try { r = JSON.parse(txt); } catch (e) {}
      if (!r) { $('setupErr').innerHTML = 'LanChat is not responding.'; return; }
      if (!r.ok) {
        $('setupErr').innerHTML = esc(r.error);
        if (r.canReset) { show('resetRow', true); }
        return;
      }
      $('passIn').value = '';
      poll();
    });
  }

  on($('goBtn'), 'click', doSetup);
  on($('passIn'), 'keydown', function (e) { if ((e || window.event).keyCode === 13) { doSetup(); } });
  on($('nameIn'), 'keydown', function (e) { if ((e || window.event).keyCode === 13) { $('passIn').focus(); } });

  on($('peers'), 'click', function (e) {
    var t = (e || window.event).target || window.event.srcElement;
    if (t && t.getAttribute && t.getAttribute('data-id')) {
      if (t.checked) { selected[t.getAttribute('data-id')] = 1; } else { delete selected[t.getAttribute('data-id')]; }
      updateButtons();
    }
  });
  on($('chats'), 'click', function (e) {
    var t = (e || window.event).target || window.event.srcElement;
    while (t && t !== this && !(t.getAttribute && t.getAttribute('data-chat'))) { t = t.parentNode; }
    if (t && t.getAttribute && t.getAttribute('data-chat')) { send('/open ' + t.getAttribute('data-chat')); $('text').focus(); }
  });
  function clearSel() { selected = {}; lastPeers = ''; }
  on($('startBtn'), 'click', function () { var a = selIds(); if (a.length) { send('/chat ' + a.join(' ')); clearSel(); $('text').focus(); } });
  on($('addBtn'), 'click', function () { var a = selIds(); if (a.length && curChat) { send('/add ' + a.join(' ')); clearSel(); } });
  on($('connBtn'), 'click', function () { var v = $('connIn').value.replace(/^\s+|\s+$/g, ''); if (v) { send('/connect ' + v); $('connIn').value = ''; } });
  on($('renBtn'), 'click', function () {
    var c = chatsById[curChat];
    var v = window.prompt('New name for this chat:', c ? c.name : '');
    if (v) { send('/rename ' + v); }
  });
  on($('leaveBtn'), 'click', function () { if (window.confirm('Leave this chat? It will be deleted on this computer.')) { send('/leave'); } });
  on($('helpBtn'), 'click', function () { send('/help'); });
  on($('quitBtn'), 'click', function () {
    if (!window.confirm('Quit LanChat? (others will see you go offline)')) { return; }
    req('POST', '/api/quit', '', function () { stop(); });
  });
  function sendText() {
    var v = $('text').value;
    if (v.replace(/\s+/g, '') === '') { return; }
    $('text').value = '';
    send(v);
  }
  on($('sendBtn'), 'click', sendText);
  on($('text'), 'keydown', function (e) { if ((e || window.event).keyCode === 13) { sendText(); } });

  // Inside LanChat.hta the page is in a frame: closing the window should stop LanChat too.
  if (window.parent !== window) {
    on(window, 'unload', function () { if (!stopped) { try { req('POST', '/api/quit', '', null, true); } catch (e) {} } });
  }

  poll();
  setInterval(poll, 800);
})();
</script>
</body>
</html>
'@

# ------------------------------------------------------------------ startup

trap {
    Show-ErrorBox ("LanChat stopped because of an error:" + [Environment]::NewLine + [Environment]::NewLine + $_.Exception.Message + [Environment]::NewLine + [Environment]::NewLine + $_.InvocationInfo.PositionMessage)
    break
}

$redirected = $false
try { $redirected = [Console]::IsInputRedirected } catch {}
if ($ScriptFile) {
    $sp = Expand-UserPath $ScriptFile
    $G.ScriptLines = @([IO.File]::ReadAllLines($sp))
} elseif ($redirected -and -not $Web) {
    $G.InStream = [Console]::OpenStandardInput()
}

Write-Host '=== LanChat (Windows/PowerShell) - private peer-to-peer chat on your local network ==='

if ($ProfileDir) { $G.Profile = Expand-UserPath $ProfileDir }
elseif ($env:APPDATA) { $G.Profile = Join-Path $env:APPDATA 'LanChat' }
else { $G.Profile = Join-Path $HOME '.lanchat' }
try { $null = [IO.Directory]::CreateDirectory($G.Profile) } catch {
    Fail-Start "Can't create profile folder $($G.Profile): $($_.Exception.Message)"
}

$pfile = Join-Path $G.Profile 'profile.json'
$pv = $null
if ([IO.File]::Exists($pfile)) { try { $pv = Parse-Json ([IO.File]::ReadAllText($pfile)) } catch {} }
$G.MyId = Fs $pv 'id'
if ($G.MyId.Length -ne 32) { $G.MyId = RandHex 16 }
$savedName = Fs $pv 'name'

$histPath = Join-Path $G.Profile 'history.dat'
if ($Web) {
    $G.SavedName = Clean-Name $Name
    if (-not $G.SavedName) { $G.SavedName = $savedName }
    $G.HasHistory = [IO.File]::Exists($histPath)
    Start-Web
    $url = "http://127.0.0.1:$($G.WebPort)/"
    Write-Host "LanChat web page: $url"
    Write-Host 'Keep this window open while you chat (closing it stops LanChat).'
    if (-not $NoBrowser) { Open-Browser $url }
    $setupStart = Mono
    while (-not $G.SetupDone -and -not $G.Quit) {
        if (-not (Poll-Web)) { Start-Sleep -Milliseconds 30 }
        if (-not $G.WebSeen -and (Mono) - $setupStart -gt 600000) { Write-Host 'Nobody opened the page - stopping.'; $G.Quit = $true }
    }
    if ($G.Quit) {
        foreach ($w in @($G.WebConns)) { try { $w.c.Close() } catch {} }
        try { $G.Web.Stop() } catch {}
        Write-Host 'Bye!'
        exit 0
    }
} else {
$myName = $Name
while (-not $myName) {
    if ($savedName) { $p = "Username [$savedName]: " } else { $p = 'Username: ' }
    $myName = (Read-InputLine $p).Trim()
    if (-not $myName) { $myName = $savedName }
    if (-not $myName -and $G.InEof) { Write-Host 'No username given.'; exit 1 }
}
$G.MyName = Clean-Name $myName

$envPass = $env:LANCHAT_PASS
$interactivePrompt = (-not $G.InStream) -and (-not $ScriptFile) -and (-not $envPass)
while ($true) {
    if ($envPass) { $pass = $envPass }
    elseif ($G.InStream) { $pass = Read-InputLine 'Shared passphrase: ' }
    else {
        $ss = Read-Host -AsSecureString -Prompt 'Shared passphrase (everyone must use the same one)'
        $pass = (New-Object Net.NetworkCredential '', $ss).Password
    }
    if (-not $pass) {
        if ($G.InEof) { Write-Host 'No passphrase given.'; exit 1 }
        Write-Host "Passphrase can't be empty."
        continue
    }
    if (-not (Unlock-History $pass)) {
        Write-Host "That passphrase doesn't unlock your saved history."
        if (-not $interactivePrompt) {
            Write-Host 'Refusing to overwrite history. Use the right passphrase or a different -ProfileDir.'
            exit 1
        }
        $a = Read-Host -Prompt '(r)etry, or (n)ew empty history (old file kept as history.dat.bak)? [r]'
        if ($a -ieq 'n') {
            try { Move-Item -LiteralPath $histPath -Destination "$histPath.bak" -Force } catch {}
        } else { continue }
    }
    break
}
}
try { [IO.File]::WriteAllText($pfile, '{"id":' + (JStr $G.MyId) + ',"name":' + (JStr $G.MyName) + '}', $UTF8) } catch {}

# UDP discovery socket
$G.Udp = New-Object Net.Sockets.UdpClient
try {
    $G.Udp.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $G.Udp.EnableBroadcast = $true
    $G.Udp.Client.Bind((New-Object Net.IPEndPoint ([Net.IPAddress]::Any), $UdpPort))
} catch {
    Write-Host "Warning: can't bind UDP $UdpPort ($($_.Exception.Message)); discovery limited."
    try { $G.Udp.Close() } catch {}
    $G.Udp = New-Object Net.Sockets.UdpClient 0
    $G.Udp.EnableBroadcast = $true
}
try { $null = $G.Udp.Client.IOControl(-1744830452, [byte[]](0, 0, 0, 0), $null) } catch {}  # ignore ICMP "port unreachable" resets (Windows)

# TCP listener
if (-not $NoListen) {
    for ($p = $Port; $p -lt $Port + 20; $p++) {
        try {
            $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Any), $p
            $l.Start()
            $G.Listener = $l
            $G.TcpPort = $p
            break
        } catch {}
    }
    if ($G.TcpPort -eq 0) { Write-Host "Warning: couldn't listen on TCP; will only make outgoing connections." }
}

$G.Tty = (-not $G.InStream) -and (-not $ScriptFile) -and (-not $Web)
$oldCtrlC = $false
$oldOutEnc = $null
if ($G.Tty) {
    try { $oldCtrlC = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $true } catch {}
    try { $oldOutEnc = [Console]::OutputEncoding; [Console]::OutputEncoding = $UTF8 } catch { $oldOutEnc = $null }
}
$G.Started = Mono
$G.LastSave = Mono

foreach ($c in $Connect) { foreach ($x in ($c -split ',')) { if ($x.Trim()) { Cmd-Connect $x } } }
$listen = 'outgoing only'
if ($G.TcpPort -gt 0) { $listen = "TCP $($G.TcpPort)" }
Out-Line "Hi $($G.MyName)! Your IP(s): $((Local-IPs) -join ', ')  ($listen, discovery UDP $($G.UdpPort))`nSearching for other devices... Type /help for commands."
if ($G.Tty) { Draw-Input }
Tick

try {
    $lastTick = Mono
    while (-not $G.Quit) {
        $busy = $false
        if (Poll-Udp) { $busy = $true }
        if (Poll-Accept) { $busy = $true }
        if (Poll-Dials) { $busy = $true }
        if (Poll-Conns) { $busy = $true }
        if ($G.WebOn) {
            if (Poll-Web) { $busy = $true }
            if ($G.WebSeen -and (Mono) - $G.WebLastPoll -gt 180000) { Out-Line 'The LanChat page was closed - stopping.'; $G.Quit = $true }
        }
        if ($G.Tty) { if (Poll-Keys) { $busy = $true } }
        elseif ($ScriptFile) { if (Poll-Script) { $busy = $true } }
        elseif ($G.InStream) {
            Pump-Stdin $false
            while ($G.InQueue.Count -gt 0 -and -not $G.Quit) { On-Input ([string]$G.InQueue.Dequeue()); $busy = $true }
        }
        if ($G.Quit) { break }
        if ((Mono) - $lastTick -ge 1000) { $lastTick = Mono; Tick }
        if (-not $busy) { Start-Sleep -Milliseconds 30 }
    }
} finally {
    Save-Store
    foreach ($id in @($G.Conns.Keys)) { Close-Conn $id }
    foreach ($k in @($G.Dialing.Keys)) { try { $G.Dialing[$k].client.Close() } catch {} }
    try { if ($G.Listener) { $G.Listener.Stop() } } catch {}
    try { $G.Udp.Close() } catch {}
    if ($G.Tty) {
        Clear-InputLine
        try { [Console]::TreatControlCAsInput = $oldCtrlC } catch {}
        try { if ($oldOutEnc) { [Console]::OutputEncoding = $oldOutEnc } } catch {}
    }
    $G.Tty = $false
    if ($G.WebOn) {
        foreach ($w in @($G.WebConns)) { try { $w.c.Close() } catch {} }
        try { $G.Web.Stop() } catch {}
        $G.WebOn = $false
    }
    Out-Line 'History saved. Bye!'
}
