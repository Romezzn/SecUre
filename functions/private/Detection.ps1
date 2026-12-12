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

function Get-SUFailedLogonStats {
    <#
      Recorre los registros de inicio de sesión fallido (fuentes de fuerza bruta de la configuración) y devuelve
      un hashtable ip -> @{ Count; First; Last; Users (HashSet); Sources (HashSet) }.
      -AllSources incluye también las fuentes desactivadas (para buscar evidencias, no para bloquear).
    #>
    param([datetime]$Start, [int]$MaxEvents = 20000, [switch]$AllSources)
    $cfg = Get-SUConfig
    $stats = @{}
    foreach ($src in @($cfg.BruteForce.Sources | Where-Object { $_ -and ($AllSources -or $_.Enabled) })) {
        $filter = @{ LogName = $src.LogName; Id = @($src.Id | ForEach-Object { [int]$_ }); StartTime = $Start }
        if ($src.Provider) { $filter.ProviderName = $src.Provider }
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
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
            $s = $stats[$ip]
            if (-not $s) {
                $s = @{
                    Count   = 0; First = $e.TimeCreated; Last = $e.TimeCreated
                    Users   = New-Object 'System.Collections.Generic.HashSet[string]'
                    Sources = New-Object 'System.Collections.Generic.HashSet[string]'
                }
                $stats[$ip] = $s
            }
            $s.Count++
            if ($e.TimeCreated -lt $s.First) { $s.First = $e.TimeCreated }
            if ($e.TimeCreated -gt $s.Last) { $s.Last = $e.TimeCreated }
            [void]$s.Sources.Add($src.Name)
            if ($src.UserField) {
                $u = Get-SUEventDataValue -Xml $xml -Field $src.UserField
                if ($u -and $u -ne '-' -and $s.Users.Count -lt 10) { [void]$s.Users.Add($u) }
            }
        }
    }
    return $stats
}

function Invoke-SUBruteForceScan {
    $cfg = Get-SUConfig
    $bf = $cfg.BruteForce
    if (-not $bf.Enabled) { return 0 }
    $stats = Get-SUFailedLogonStats -Start (Get-Date).AddMinutes(-[int]$bf.WindowMinutes)
    $blocked = Get-SUBlockedSet
    $protected = Get-SUProtectedNetworks
    $count = 0
    foreach ($ip in @($stats.Keys)) {
        $s = $stats[$ip]
        if ($s.Count -lt [int]$bf.Threshold -or $blocked.Contains($ip)) { continue }
        if (Test-SUProtectedIp -Ip $ip -Protected $protected) { continue }
        $u = if ($s.Users.Count) { " Usuarios: $((@($s.Users) | Select-Object -First 5) -join ', ')." } else { '' }
        $srcText = @($s.Sources) -join ', '
        $reason = "Fuerza bruta: $($s.Count) intentos fallidos en $($bf.WindowMinutes) min ($srcText).$u"
        $det = @{
            Quien         = $(if ($s.Users.Count) { "Usuarios que intentó usar: $(@($s.Users) -join ', ')" } else { '' })
            Donde         = "Servicio atacado: $srcText - servidor $env:COMPUTERNAME"
            Cuando        = "Intentos entre $($s.First.ToString('dd/MM/yyyy HH:mm:ss')) y $($s.Last.ToString('HH:mm:ss'))"
            Como          = "$($s.Count) inicios de sesión fallidos en $($bf.WindowMinutes) minutos, probando contraseñas contra el servicio."
            PorQue        = "Superó el límite de $($bf.Threshold) intentos fallidos en $($bf.WindowMinutes) minutos: es el patrón de un ataque de fuerza bruta o de diccionario de contraseñas."
            Recomendacion = 'Si es un usuario legítimo que se equivocó de contraseña, desbloquéalo y añádelo a excepciones. Si los usuarios probados existen, cambia sus contraseñas y no expongas RDP/SMB a Internet sin VPN.'
        }
        $sum = "$($s.Count) intentos fallidos de inicio de sesión en $($bf.WindowMinutes) min ($srcText)"
        if (Add-SUBlock -Ip $ip -Reason $reason -Source 'Fuerza bruta' -Minutes ([int]$bf.BlockMinutes) -Escalate -NoSync -Protected $protected -Summary $sum -Details $det) { $count++ }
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
    $total = @{}; $syn = @{}; $synAll = 0; $lports = @{}
    foreach ($c in $conns) {
        $ip = ConvertTo-SUCleanIp $c.RemoteAddress
        if (-not $ip) { continue }
        if (-not $total.ContainsKey($ip)) { $total[$ip] = 0; $syn[$ip] = 0; $lports[$ip] = New-Object 'System.Collections.Generic.HashSet[int]' }
        $total[$ip]++
        [void]$lports[$ip].Add([int]$c.LocalPort)
        if ([string]$c.State -eq 'SynReceived') { $syn[$ip]++; $synAll++ }
    }
    if ($synAll -ge [int]$d.SynFloodThreshold) {
        $last = Get-SUStateDate 'LastSynFloodAlert'
        if (((Get-Date) - $last).TotalMinutes -ge 10) {
            $top = @($syn.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join ', '
            Send-SUAlert -Severity Critical -Category 'DDoS' -Title 'Posible SYN flood' -Message "Hay $synAll conexiones medio abiertas (SYN_RECEIVED) desde $($syn.Keys.Count) IPs." `
                -Summary "$synAll conexiones medio abiertas desde $($syn.Keys.Count) IPs" -Details ([ordered]@{
                    Que           = 'Posible ataque de inundación SYN (SYN flood) contra el servidor.'
                    Quien         = "$($syn.Keys.Count) IPs distintas. Las que más: $top"
                    Donde         = "Servidor $env:COMPUTERNAME - puertos: $((@($conns | Where-Object { [string]$_.State -eq 'SynReceived' } | ForEach-Object { $_.LocalPort } | Select-Object -Unique -First 15)) -join ', ')"
                    Cuando        = (Get-Date).ToString('dd/MM/yyyy HH:mm:ss')
                    Como          = "Se abren conexiones TCP sin completarlas: $synAll conexiones en estado SYN_RECEIVED a la vez."
                    PorQue        = "Supera el umbral de $($d.SynFloodThreshold) conexiones medio abiertas; agota los recursos del servidor y puede dejarlo sin servicio."
                    Accion        = "Se bloquean automáticamente las IPs que superan $($d.MaxSynPerIp) conexiones SYN cada una."
                    Recomendacion = 'Si el ataque viene de muchas IPs (distribuido), conviene protección del proveedor o un firewall perimetral / CDN.'
                })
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
        $pl = (@($lports[$ip]) | Sort-Object | Select-Object -First 15) -join ', '
        $det = @{
            Donde         = "Puerto(s) atacados del servidor: $pl"
            Cuando        = "Detectado: $((Get-Date).ToString('dd/MM/yyyy HH:mm:ss'))"
            Como          = "$($total[$ip]) conexiones TCP abiertas a la vez, $($syn[$ip]) de ellas medio abiertas (SYN)."
            PorQue        = "Inundación de conexiones: $why. Una sola IP no necesita tantas conexiones; satura el servicio."
            Recomendacion = 'Si es un balanceador, proxy o monitor propio, añádelo a excepciones o sube el límite en Detección.'
        }
        if (Add-SUBlock -Ip $ip -Reason "DDoS / inundación: $why" -Source 'DDoS' -Minutes ([int]$d.BlockMinutes) -NoSync -Protected $protected `
                -Summary "Inundación: $why - puertos $pl" -Details $det) { $count++ }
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
    $ports = @{}; $honeyHits = @{}; $times = @{}; $protos = @{}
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
            if (-not $ports.ContainsKey($src)) {
                $ports[$src] = New-Object 'System.Collections.Generic.HashSet[string]'
                $times[$src] = @($dt, $dt)
                $protos[$src] = New-Object 'System.Collections.Generic.HashSet[string]'
            }
            [void]$ports[$src].Add($dport)
            [void]$protos[$src].Add($f[3])
            if ($dt -lt $times[$src][0]) { $times[$src][0] = $dt }
            if ($dt -gt $times[$src][1]) { $times[$src][1] = $dt }
            if ($ps.HoneypotEnabled -and $honey.Contains($dport)) { $honeyHits[$src] = $dport }
        }
    }
    $blocked = Get-SUBlockedSet
    $protected = Get-SUProtectedNetworks
    $count = 0
    foreach ($ip in $ports.Keys) {
        if ($blocked.Contains($ip)) { continue }
        $reason = $null; $why = $null; $sum = $null
        $sample = (@($ports[$ip]) | Sort-Object { [int]$_ } | Select-Object -First 20) -join ', '
        if ($ps.HoneypotEnabled -and $honeyHits.ContainsKey($ip)) {
            $reason = "Acceso a puerto trampa $($honeyHits[$ip])"
            $sum = "Tocó el puerto trampa $($honeyHits[$ip])"
            $why = "El puerto $($honeyHits[$ip]) es un puerto trampa: ningún servicio legítimo lo usa, así que quien lo toca está buscando servicios vulnerables."
        } elseif ($ps.Enabled -and $ports[$ip].Count -ge [int]$ps.DistinctPorts) {
            $reason = "Escaneo de puertos: $($ports[$ip].Count) puertos distintos en $($ps.WindowMinutes) min ($sample...)"
            $sum = "Escaneo de $($ports[$ip].Count) puertos en $($ps.WindowMinutes) min"
            $why = "Probó $($ports[$ip].Count) puertos distintos en $($ps.WindowMinutes) minutos (límite $($ps.DistinctPorts)): es un reconocimiento para buscar servicios que atacar."
        }
        if (-not $reason) { continue }
        if (Test-SUProtectedIp -Ip $ip -Protected $protected) { continue }
        $det = @{
            Donde         = "Puertos probados ($(@($protos[$ip]) -join '/')): $sample"
            Cuando        = "Entre $($times[$ip][0].ToString('dd/MM/yyyy HH:mm:ss')) y $($times[$ip][1].ToString('HH:mm:ss'))"
            Como          = 'Conexiones a puertos cerrados que el Firewall descartó (registro pfirewall.log).'
            PorQue        = $why
            Recomendacion = 'Si es un escáner de seguridad propio o de tu proveedor, añádelo a excepciones.'
        }
        if (Add-SUBlock -Ip $ip -Reason $reason -Source 'Escaneo de puertos' -Minutes ([int]$ps.BlockMinutes) -Escalate -NoSync -Protected $protected -Summary $sum -Details $det) { $count++ }
    }
    if ($count -gt 0) { Sync-SUBlockRules | Out-Null }
    return $count
}
