# ==========================================================================================
#  Detección: fuerza bruta (visor de eventos), DDoS (conexiones TCP) y escaneo de puertos (pfirewall.log)
# ==========================================================================================

function Get-SUEventDataValue {
    param([string]$Xml, [string]$Field)
    $pattern = "<Data Name=['""]" + [regex]::Escape($Field) + "['""]>([^<]*)</Data>"
    if ($Xml -match $pattern) { return [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
    return $null
}

function Get-SUEventDataSection {
    param([string]$Xml)
    $idx = $Xml.IndexOf('<EventData')
    if ($idx -lt 0) { $idx = $Xml.IndexOf('<UserData') }
    if ($idx -lt 0) { return $Xml }
    return $Xml.Substring($idx)
}

function Invoke-SUBruteForceScan {
    $cfg = Get-SUConfig
    $bf = $cfg.BruteForce
    if (-not $bf.Enabled) { return 0 }
    $start = (Get-Date).AddMinutes(-[int]$bf.WindowMinutes)
    $hits = @{}     # ip -> cantidad
    $users = @{}    # ip -> HashSet usuarios
    $srcs = @{}     # ip -> HashSet fuentes
    foreach ($src in @($bf.Sources | Where-Object { $_ -and $_.Enabled })) {
        $filter = @{ LogName = $src.LogName; Id = @($src.Id | ForEach-Object { [int]$_ }); StartTime = $start }
        if ($src.Provider) { $filter.ProviderName = $src.Provider }
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 20000 -ErrorAction SilentlyContinue)
        foreach ($e in $events) {
            $xml = $e.ToXml()
            if ($src.Filter -and $xml -notmatch $src.Filter) { continue }
            $raw = $null
            if ($src.Field) { $raw = Get-SUEventDataValue -Xml $xml -Field $src.Field }
            elseif ($src.Pattern) {
                $section = Get-SUEventDataSection $xml
                if ($section -match $src.Pattern) { $raw = $Matches['ip'] }
            }
            $ip = ConvertTo-SUCleanIp $raw
            if (-not $ip) { continue }
            if (-not $hits.ContainsKey($ip)) {
                $hits[$ip] = 0
                $users[$ip] = New-Object 'System.Collections.Generic.HashSet[string]'
                $srcs[$ip] = New-Object 'System.Collections.Generic.HashSet[string]'
            }
            $hits[$ip]++
            [void]$srcs[$ip].Add($src.Name)
            if ($src.UserField) {
                $u = Get-SUEventDataValue -Xml $xml -Field $src.UserField
                if ($u -and $users[$ip].Count -lt 10) { [void]$users[$ip].Add($u) }
            }
        }
    }
    $blocked = Get-SUBlockedSet
    $protected = Get-SUProtectedNetworks
    $count = 0
    foreach ($ip in $hits.Keys) {
        if ($hits[$ip] -lt [int]$bf.Threshold -or $blocked.Contains($ip)) { continue }
        if (Test-SUProtectedIp -Ip $ip -Protected $protected) { continue }
        $u = if ($users[$ip].Count) { " Usuarios: $((@($users[$ip]) | Select-Object -First 5) -join ', ')." } else { '' }
        $reason = "Fuerza bruta: $($hits[$ip]) intentos fallidos en $($bf.WindowMinutes) min ($(@($srcs[$ip]) -join ', ')).$u"
        if (Add-SUBlock -Ip $ip -Reason $reason -Source 'Fuerza bruta' -Minutes ([int]$bf.BlockMinutes) -Escalate -NoSync -Protected $protected) { $count++ }
    }
    if ($count -gt 0) { Sync-SUBlockRules | Out-Null }
    return $count
}

function Invoke-SUDdosScan {
    $cfg = Get-SUConfig
    $d = $cfg.DDoS
    if (-not $d.Enabled) { return 0 }
    $ports = @($d.Ports | Where-Object { $_ } | ForEach-Object { [int]$_ })
    $all = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
    # Solo conexiones ENTRANTES: las que llegan a un puerto en escucha de este servidor
    $listen = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($c in $all) { if ([string]$c.State -eq 'Listen') { [void]$listen.Add([int]$c.LocalPort) } }
    $conns = @($all | Where-Object {
            $s = [string]$_.State
            ($s -eq 'Established' -or $s -eq 'SynReceived') -and $listen.Contains([int]$_.LocalPort) -and
            ($ports.Count -eq 0 -or $ports -contains [int]$_.LocalPort)
        })
    $total = @{}; $syn = @{}; $synAll = 0
    foreach ($c in $conns) {
        $ip = ConvertTo-SUCleanIp $c.RemoteAddress
        if (-not $ip) { continue }
        if (-not $total.ContainsKey($ip)) { $total[$ip] = 0; $syn[$ip] = 0 }
        $total[$ip]++
        if ([string]$c.State -eq 'SynReceived') { $syn[$ip]++; $synAll++ }
    }
    if ($synAll -ge [int]$d.SynFloodThreshold) {
        $last = Get-SUStateDate 'LastSynFloodAlert'
        if (((Get-Date) - $last).TotalMinutes -ge 10) {
            Send-SUAlert -Severity Critical -Category 'DDoS' -Title 'Posible SYN flood' -Message "Hay $synAll conexiones medio abiertas (SYN_RECEIVED) desde $($syn.Keys.Count) IPs."
            Update-SUState @{ LastSynFloodAlert = (Get-SUNowText) }
        }
    }
    $blocked = Get-SUBlockedSet
    $protected = Get-SUProtectedNetworks
    $count = 0
    foreach ($ip in $total.Keys) {
        if ($blocked.Contains($ip)) { continue }
        $why = $null
        if ($total[$ip] -ge [int]$d.MaxConnectionsPerIp) { $why = "$($total[$ip]) conexiones simultáneas (límite $($d.MaxConnectionsPerIp))" }
        elseif ($syn[$ip] -ge [int]$d.MaxSynPerIp) { $why = "$($syn[$ip]) conexiones SYN medio abiertas (límite $($d.MaxSynPerIp))" }
        if (-not $why) { continue }
        if (Test-SUProtectedIp -Ip $ip -Protected $protected) { continue }
        if (Add-SUBlock -Ip $ip -Reason "DDoS / inundación: $why" -Source 'DDoS' -Minutes ([int]$d.BlockMinutes) -NoSync -Protected $protected) { $count++ }
    }
    if ($count -gt 0) { Sync-SUBlockRules | Out-Null }
    return $count
}

function Invoke-SUPortScanScan {
    $cfg = Get-SUConfig
    $ps = $cfg.PortScan
    if (-not $ps.Enabled -and -not $ps.HoneypotEnabled) { return 0 }
    if (-not (Test-SUFirewallLoggingEnabled)) {
        $last = Get-SUStateDate 'LastFwLogWarning'
        if (((Get-Date) - $last).TotalHours -ge 24) {
            Send-SUAlert -Severity Warning -Category 'Escaneo de puertos' -Title 'El log del Firewall está desactivado' -Message 'Activa "Registrar paquetes descartados" en la pestaña Hardening para detectar escaneos de puertos.'
            Update-SUState @{ LastFwLogWarning = (Get-SUNowText) }
        }
        return 0
    }
    $cut = (Get-Date).AddMinutes(-[int]$ps.WindowMinutes)
    $honey = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in @($ps.HoneypotPorts)) { if ($p) { [void]$honey.Add([string]$p) } }
    $ports = @{}; $honeyHits = @{}
    foreach ($path in (Get-SUFirewallLogPaths)) {
        foreach ($line in (Read-SUFileTail -Path $path -MaxBytes 8MB)) {
            if ($line.StartsWith('#')) { continue }
            $f = $line.Split(' ')
            if ($f.Count -lt 8 -or $f[2] -ne 'DROP') { continue }
            if ($f.Count -gt 16 -and $f[16] -and $f[16] -ne 'RECEIVE') { continue }
            $dt = [datetime]::MinValue
            if (-not [datetime]::TryParseExact("$($f[0]) $($f[1])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dt)) { continue }
            if ($dt -lt $cut) { continue }
            $src = ConvertTo-SUCleanIp $f[4]
            $dport = $f[7]
            if (-not $src -or $dport -eq '-') { continue }
            if (-not $ports.ContainsKey($src)) { $ports[$src] = New-Object 'System.Collections.Generic.HashSet[string]' }
            [void]$ports[$src].Add($dport)
            if ($ps.HoneypotEnabled -and $honey.Contains($dport)) { $honeyHits[$src] = $dport }
        }
    }
    $blocked = Get-SUBlockedSet
    $protected = Get-SUProtectedNetworks
    $count = 0
    foreach ($ip in $ports.Keys) {
        if ($blocked.Contains($ip)) { continue }
        $reason = $null
        if ($ps.HoneypotEnabled -and $honeyHits.ContainsKey($ip)) { $reason = "Acceso a puerto trampa $($honeyHits[$ip])" }
        elseif ($ps.Enabled -and $ports[$ip].Count -ge [int]$ps.DistinctPorts) {
            $sample = (@($ports[$ip]) | Select-Object -First 10) -join ','
            $reason = "Escaneo de puertos: $($ports[$ip].Count) puertos distintos en $($ps.WindowMinutes) min ($sample...)"
        }
        if (-not $reason) { continue }
        if (Test-SUProtectedIp -Ip $ip -Protected $protected) { continue }
        if (Add-SUBlock -Ip $ip -Reason $reason -Source 'Escaneo de puertos' -Minutes ([int]$ps.BlockMinutes) -Escalate -NoSync -Protected $protected) { $count++ }
    }
    if ($count -gt 0) { Sync-SUBlockRules | Out-Null }
    return $count
}
