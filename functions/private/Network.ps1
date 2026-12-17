# ==========================================================================================
#  Utilidades de direcciones IP: validación, CIDR, rangos y redes protegidas
# ==========================================================================================

function ConvertTo-SUCleanIp {
    # Normaliza una IP suelta (quita puerto, zona, corchetes, ::ffff:). Devuelve $null si no es válida.
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $null }
    $Ip = $Ip.Trim().Trim('[', ']')
    if ($Ip -eq '-' -or $Ip -eq '') { return $null }
    if ($Ip -match '^(\d{1,3}(?:\.\d{1,3}){3}):\d+$') { $Ip = $Matches[1] }
    $Ip = ($Ip -split '%')[0]
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$addr)) { return $null }
    if ($addr.AddressFamily -eq 'InterNetwork' -and $Ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $null }
    if ($addr.AddressFamily -eq 'InterNetworkV6' -and $addr.IsIPv4MappedToIPv6) { $addr = $addr.MapToIPv4() }
    return $addr.ToString()
}

function ConvertTo-SUCleanNetwork {
    # Acepta IP, CIDR (1.2.3.0/24, 2001:db8::/32) o rango (1.2.3.4-1.2.3.50). Devuelve la forma normalizada o $null.
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $v = $Value.Trim()
    if ($v -match '^([^/\-]+)-([^/\-]+)$') {
        $a = ConvertTo-SUCleanIp $Matches[1]; $b = ConvertTo-SUCleanIp $Matches[2]
        if (-not $a -or -not $b) { return $null }
        $ra = ConvertTo-SUIpv4Range $a; $rb = ConvertTo-SUIpv4Range $b
        if (-not $ra -or -not $rb -or $ra[0] -gt $rb[0]) { return $null }
        return "$a-$b"
    }
    if ($v -match '^(.+)/(\d{1,3})$') {
        $ip = ConvertTo-SUCleanIp $Matches[1]
        $bits = [int]$Matches[2]
        if (-not $ip) { return $null }
        $max = if ($ip.Contains(':')) { 128 } else { 32 }
        if ($bits -lt 0 -or $bits -gt $max) { return $null }
        if ($bits -eq $max) { return $ip }
        return "$ip/$bits"
    }
    return (ConvertTo-SUCleanIp $v)
}

function ConvertTo-SUInt64Ip {
    param([string]$Ip)
    $b = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    return ([int64]$b[0] * 16777216) + ([int64]$b[1] * 65536) + ([int64]$b[2] * 256) + [int64]$b[3]
}

function ConvertFrom-SUInt64Ip {
    param([int64]$Value)
    return '{0}.{1}.{2}.{3}' -f (($Value -shr 24) -band 255), (($Value -shr 16) -band 255), (($Value -shr 8) -band 255), ($Value -band 255)
}

function ConvertTo-SUIpv4Range {
    # Devuelve @(inicio, fin) como int64 para IPv4 / CIDR / rango. $null si es IPv6 o inválido.
    param([string]$Entry)
    if ([string]::IsNullOrWhiteSpace($Entry) -or $Entry.Contains(':')) { return $null }
    try {
        if ($Entry -match '^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$') {
            return , @((ConvertTo-SUInt64Ip $Matches[1]), (ConvertTo-SUInt64Ip $Matches[2]))
        }
        if ($Entry -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {
            $ip = ConvertTo-SUInt64Ip $Matches[1]
            $bits = [int]$Matches[2]
            $size = [int64]1 -shl (32 - $bits)
            $start = [int64]([math]::Floor($ip / $size) * $size)
            return , @($start, ($start + $size - 1))
        }
        if ($Entry -match '^\d{1,3}(?:\.\d{1,3}){3}$') {
            $ip = ConvertTo-SUInt64Ip $Entry
            return , @($ip, $ip)
        }
    } catch {}
    return $null
}

function Test-SUIpInNetwork {
    # ¿Está la IP dentro de la red (IP, CIDR o rango)? Funciona con IPv4 e IPv6.
    param([string]$Ip, [string]$Network)
    if (-not $Ip -or -not $Network) { return $false }
    if ($Network.Contains('-')) {
        $r = ConvertTo-SUIpv4Range $Network; $i = ConvertTo-SUIpv4Range $Ip
        if (-not $r -or -not $i) { return $false }
        return ($i[0] -ge $r[0] -and $i[0] -le $r[1])
    }
    $parts = $Network.Split('/')
    $net = $null; $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$net)) { return $false }
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$addr)) { return $false }
    if ($net.AddressFamily -ne $addr.AddressFamily) { return $false }
    $nb = $net.GetAddressBytes(); $ib = $addr.GetAddressBytes()
    $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { $nb.Length * 8 }
    for ($i = 0; $i -lt $nb.Length -and $bits -gt 0; $i++) {
        if ($bits -ge 8) {
            if ($nb[$i] -ne $ib[$i]) { return $false }
            $bits -= 8
        } else {
            $mask = (0xFF -shl (8 - $bits)) -band 0xFF
            if (($nb[$i] -band $mask) -ne ($ib[$i] -band $mask)) { return $false }
            $bits = 0
        }
    }
    return $true
}

function Get-SULocalAddresses {
    if ($script:SULocalAddrCache -and ((Get-Date) - $script:SULocalAddrTime).TotalMinutes -lt 5) { return $script:SULocalAddrCache }
    $list = @('127.0.0.1', '::1', '0.0.0.0', '::')
    try { $list += @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { ($_.IPAddress -split '%')[0] }) } catch {}
    try { $list += @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.NextHop } | Where-Object { $_ -and $_ -ne '0.0.0.0' -and $_ -ne '::' }) } catch {}
    $script:SULocalAddrCache = @($list | Select-Object -Unique)
    $script:SULocalAddrTime = Get-Date
    return $script:SULocalAddrCache
}

function Test-SUHostName {
    # ¿Es un nombre DNS (y no una IP ni una red)?
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name.Trim().TrimEnd('.')
    if ($n -match '^[\d\.:/\-]+$' -or $n.Contains(':')) { return $false }
    return ($n -match '^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')
}

function Resolve-SUHostAddresses {
    # IPs de un nombre DNS, guardadas 5 minutos (si falla la resolución se usan las últimas conocidas)
    param([string]$Name, [switch]$Force)
    if (-not $script:SUDnsCache) { $script:SUDnsCache = @{} }
    $key = $Name.ToLowerInvariant()
    $c = $script:SUDnsCache[$key]
    if (-not $Force -and $c -and ((Get-Date) - $c.Time).TotalMinutes -lt 5) { return @($c.Ips) }
    $ips = @()
    try {
        $task = [Net.Dns]::GetHostAddressesAsync($key)
        if ($task.Wait(3000)) { $ips = @($task.Result | ForEach-Object { ConvertTo-SUCleanIp $_.ToString() } | Where-Object { $_ } | Select-Object -Unique) }
    } catch {}
    if ($ips.Count -eq 0 -and $c) { $ips = @($c.Ips) }
    if ($ips.Count -eq 0) { Write-SULog "Excepción por nombre: no se pudo resolver $key." -Level Warning }
    $script:SUDnsCache[$key] = @{ Ips = $ips; Time = (Get-Date) }
    return @($ips)
}

function Get-SUProtectedNetworks {
    # Redes que NUNCA se bloquean: excepciones del usuario + IPs propias + loopback (+ privadas si está activado)
    $cfg = Get-SUConfig
    $nets = New-Object System.Collections.Generic.List[string]
    foreach ($e in @((Get-SUWhitelist).Entries | Where-Object { $_ })) {
        if (-not $e.Address) { continue }
        if (Test-SUHostName ([string]$e.Address)) { foreach ($a in (Resolve-SUHostAddresses ([string]$e.Address))) { $nets.Add($a) } }
        else { $nets.Add([string]$e.Address) }
    }
    foreach ($a in (Get-SULocalAddresses)) { $nets.Add($a) }
    foreach ($n in '127.0.0.0/8', '::1', '0.0.0.0/8', '224.0.0.0/4', '255.255.255.255') { $nets.Add($n) }
    if ($cfg.Firewall.ProtectPrivateRanges) {
        foreach ($n in '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10') { $nets.Add($n) }
    }
    return @($nets | Select-Object -Unique)
}

function Test-SUProtectedIp {
    param([string]$Ip, [string[]]$Protected)
    if (-not $Protected) { $Protected = Get-SUProtectedNetworks }
    $target = $Ip
    if ($Ip -match '[/-]') {
        # Para un rango/CIDR comprobamos si alguna red protegida cae dentro
        $r = ConvertTo-SUIpv4Range $Ip
        if ($r) {
            foreach ($p in $Protected) {
                $pr = ConvertTo-SUIpv4Range $p
                if ($pr -and $pr[0] -le $r[1] -and $pr[1] -ge $r[0]) { return $true }
            }
            return $false
        }
        $target = ($Ip -split '/')[0]
    }
    foreach ($p in $Protected) { if (Test-SUIpInNetwork -Ip $target -Network $p) { return $true } }
    return $false
}

function Get-SUExclusionRanges {
    # Rangos IPv4 protegidos (ordenados) para restarlos de las listas de países y reputación
    $ranges = New-Object System.Collections.Generic.List[object]
    foreach ($n in (Get-SUProtectedNetworks)) {
        $r = ConvertTo-SUIpv4Range $n
        if ($r) { $ranges.Add($r) }
    }
    return @($ranges | Sort-Object { $_[0] })
}

function Remove-SURangeExclusions {
    # Quita de una lista de redes las partes que se solapan con rangos protegidos.
    # Devuelve redes en formato CIDR original o "inicio-fin" cuando hubo que partir el rango.
    param([string[]]$Entries, [object[]]$Exclusions)
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $Exclusions -or $Exclusions.Count -eq 0) { foreach ($e in $Entries) { $out.Add($e) }; return $out.ToArray() }
    $minEx = $Exclusions[0][0]
    $maxEx = ($Exclusions | ForEach-Object { $_[1] } | Measure-Object -Maximum).Maximum
    foreach ($entry in $Entries) {
        $r = ConvertTo-SUIpv4Range $entry
        if (-not $r -or $r[1] -lt $minEx -or $r[0] -gt $maxEx) { $out.Add($entry); continue }
        $pieces = New-Object System.Collections.Generic.List[object]
        $pieces.Add(@($r[0], $r[1]))
        $changed = $false
        foreach ($ex in $Exclusions) {
            if ($ex[0] -gt $r[1]) { break }
            if ($ex[1] -lt $r[0]) { continue }
            $next = New-Object System.Collections.Generic.List[object]
            foreach ($p in $pieces) {
                if ($ex[1] -lt $p[0] -or $ex[0] -gt $p[1]) { $next.Add($p); continue }
                $changed = $true
                if ($p[0] -lt $ex[0]) { $next.Add(@($p[0], ($ex[0] - 1))) }
                if ($p[1] -gt $ex[1]) { $next.Add(@(($ex[1] + 1), $p[1])) }
            }
            $pieces = $next
        }
        if (-not $changed) { $out.Add($entry); continue }
        foreach ($p in $pieces) {
            if ($p[0] -eq $p[1]) { $out.Add((ConvertFrom-SUInt64Ip $p[0])) }
            else { $out.Add(('{0}-{1}' -f (ConvertFrom-SUInt64Ip $p[0]), (ConvertFrom-SUInt64Ip $p[1]))) }
        }
    }
    return $out.ToArray()
}

function Get-SURdpPort {
    try { return [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction Stop).PortNumber } catch { return 3389 }
}

function Get-SURdpClientAddresses {
    # IPs remotas con sesión RDP establecida ahora mismo (para añadirse a excepciones y no quedarse fuera)
    $port = Get-SURdpPort
    $ips = @(Get-NetTCPConnection -LocalPort $port -State Established -ErrorAction SilentlyContinue | ForEach-Object { ConvertTo-SUCleanIp $_.RemoteAddress })
    return @($ips | Where-Object { $_ } | Select-Object -Unique)
}

function Get-SULocalSubnets {
    $nets = @()
    foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })) {
        $ip = ConvertTo-SUInt64Ip $a.IPAddress
        $size = [int64]1 -shl (32 - [int]$a.PrefixLength)
        $start = [int64]([math]::Floor($ip / $size) * $size)
        $nets += ('{0}/{1}' -f (ConvertFrom-SUInt64Ip $start), $a.PrefixLength)
    }
    return @($nets | Select-Object -Unique)
}
