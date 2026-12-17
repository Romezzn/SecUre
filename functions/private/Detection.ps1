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

function Format-SUUserName {
    # Usuario normalizado para comparar: sin dominio (DOMINIO\u, u@dominio), en minúsculas
    param([string]$User)
    if ([string]::IsNullOrWhiteSpace($User)) { return '' }
    $u = $User.Trim()
    if ($u -eq '-') { return '' }
    if ($u.Contains('\')) { $u = ($u -split '\\')[-1] }
    if ($u.Contains('@')) { $u = ($u -split '@')[0] }
    return $u.ToLowerInvariant()
}

function Get-SUSourceMatch {
    <#
      Extrae IP y usuario de un evento según una fuente de fuerza bruta. Devuelve @{ Ip; User } o $null.
      Fuente: Filter (debe aparecer), Exclude (no debe aparecer), Field (uno o varios campos con la IP),
      Pattern (expresión con los grupos ip y, opcional, user), UserField.
    #>
    param($Source, [string]$Xml)
    if ($Source.Filter -and $Xml -notmatch $Source.Filter) { return $null }
    if ($Source.PSObject.Properties['Exclude'] -and $Source.Exclude -and $Xml -match $Source.Exclude) { return $null }
    $ip = $null; $user = ''
    if ($Source.Field) {
        foreach ($f in @($Source.Field)) {
            $ip = ConvertTo-SUCleanIp (Get-SUEventDataValue -Xml $Xml -Field ([string]$f))
            if ($ip) { break }
        }
    } elseif ($Source.Pattern) {
        $section = Get-SUEventDataSection $Xml
        $m = [regex]::Match($section, [string]$Source.Pattern)
        if ($m.Success) {
            $ip = ConvertTo-SUCleanIp $m.Groups['ip'].Value
            if ($m.Groups['user'].Success) { $user = $m.Groups['user'].Value }
        }
    }
    if (-not $ip) { return $null }
    if ($Source.UserField) { $u = Get-SUEventDataValue -Xml $Xml -Field ([string]$Source.UserField); if ($u) { $user = $u } }
    return @{ Ip = $ip; User = (Format-SUUserName $user) }
}

function Test-SUEventLogExists {
    # ¿Existe el registro en este equipo? (lista en caché 10 minutos)
    param([string]$LogName)
    if (-not $script:SULogNames -or ((Get-Date) - $script:SULogNamesAt).TotalMinutes -ge 10) {
        $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        try { foreach ($n in [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()) { [void]$set.Add($n) } } catch {}
        $script:SULogNames = $set; $script:SULogNamesAt = Get-Date
    }
    if ($script:SULogNames.Count -eq 0) { return $true }
    return $script:SULogNames.Contains($LogName)
}

function Get-SUSourceEvents {
    <#
      Eventos de una fuente de fuerza bruta desde Start. Se consulta con XPath: filtrar por proveedor con
      -FilterHashtable falla ("El parámetro no es correcto") si ese programa (MySQL, Exchange...) no está instalado.
      Un registro que no existe devuelve una lista vacía.
    #>
    param($Source, [datetime]$Start, [int]$MaxEvents = 20000)
    $log = [string]$Source.LogName
    if (-not $log -or -not (Test-SUEventLogExists $log)) { return @() }
    $ms = [int64][Math]::Max(1000, ((Get-Date) - $Start).TotalMilliseconds)
    $cond = @("TimeCreated[timediff(@SystemTime) <= $ms]")
    $ids = @($Source.Id | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [int]$_ })
    if ($ids.Count) { $cond += '(' + (($ids | ForEach-Object { "EventID=$_" }) -join ' or ') + ')' }
    $provs = @($Source.Provider | Where-Object { $_ } | ForEach-Object { ([string]$_).Replace("'", '') })
    if ($provs.Count) { $cond += 'Provider[' + (($provs | ForEach-Object { "@Name='$_'" }) -join ' or ') + ']' }
    $xp = '*[System[' + ($cond -join ' and ') + ']]'
    return @(Get-WinEvent -LogName $log -FilterXPath $xp -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
}

function Get-SULastSuccessfulLogons {
    # IP -> fecha del último inicio de sesión correcto (red o RDP) desde Start
    param([datetime]$Start)
    $out = @{}
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $Start } -MaxEvents 5000 -ErrorAction SilentlyContinue)) {
        $xml = $e.ToXml()
        if ($xml -notmatch "LogonType['""]>(3|10)<") { continue }
        $ip = ConvertTo-SUCleanIp (Get-SUEventDataValue -Xml $xml -Field 'IpAddress')
        if ($ip -and (-not $out.ContainsKey($ip) -or $e.TimeCreated -gt $out[$ip])) { $out[$ip] = $e.TimeCreated }
    }
    return $out
}

function Get-SUFailedLogonStats {
    <#
      Recorre los registros de inicio de sesión fallido (fuentes de fuerza bruta y archivos de log ya leídos)
      y devuelve ip -> @{ Count; First; Last; Users (HashSet); Sources (HashSet) }.
      Un mismo intento que Windows anota en dos registros a la vez (DedupeSeconds) cuenta una sola vez y,
      con ClearOnSuccess, los fallos anteriores a un inicio de sesión correcto de esa IP no cuentan.
      -AllSources incluye también las fuentes desactivadas (para buscar evidencias, no para bloquear).
    #>
    param([datetime]$Start, [int]$MaxEvents = 20000, [switch]$AllSources)
    $cfg = Get-SUConfig
    $bf = $cfg.BruteForce
    $raw = @{}
    $add = {
        param([string]$Ip, [datetime]$Time, [string]$User, [string]$Source)
        $r = $raw[$Ip]
        if (-not $r) {
            $r = @{ Times = New-Object System.Collections.Generic.List[datetime]
                Users = New-Object 'System.Collections.Generic.HashSet[string]'
                Sources = New-Object 'System.Collections.Generic.HashSet[string]' }
            $raw[$Ip] = $r
        }
        $r.Times.Add($Time)
        [void]$r.Sources.Add($Source)
        if ($User -and $r.Users.Count -lt 10) { [void]$r.Users.Add($User) }
    }
    foreach ($src in @($bf.Sources | Where-Object { $_ -and ($AllSources -or $_.Enabled) })) {
        # Cada fuente por separado: si una falla, las demás siguen protegiendo
        try {
            foreach ($e in (Get-SUSourceEvents -Source $src -Start $Start -MaxEvents $MaxEvents)) {
                $m = Get-SUSourceMatch -Source $src -Xml $e.ToXml()
                if ($m) { & $add $m.Ip $e.TimeCreated $m.User $src.Name }
            }
        } catch {
            $k = "BF-$($src.Name)"
            if (-not $script:SUSourceErrors) { $script:SUSourceErrors = @{} }
            if (-not $script:SUSourceErrors.ContainsKey($k)) { $script:SUSourceErrors[$k] = $true; Write-SULog "Fuerza bruta: no se puede leer '$($src.Name)': $($_.Exception.Message)" -Level Warning }
        }
    }
    # Fallos leídos de archivos de log (los guarda el motor al leerlos)
    $logFails = $sync.LogFails
    if ($logFails -and $logFails.Count) {
        foreach ($f in $logFails.ToArray()) { if ($f -and $f.Time -ge $Start) { & $add $f.Ip $f.Time $f.User $f.Source } }
    }
    $success = @{}
    if ($bf.ClearOnSuccess -and $raw.Count) { $success = Get-SULastSuccessfulLogons -Start $Start }
    $dedupe = [Math]::Max(0, [int]$bf.DedupeSeconds)
    $stats = @{}
    foreach ($ip in @($raw.Keys)) {
        $r = $raw[$ip]
        $times = @($r.Times | Sort-Object)
        if ($success.ContainsKey($ip)) { $okAt = $success[$ip]; $times = @($times | Where-Object { $_ -gt $okAt }) }
        if ($times.Count -eq 0) { continue }
        $count = 0; $prev = [datetime]::MinValue
        foreach ($t in $times) {
            if ($dedupe -gt 0 -and $count -gt 0 -and ($t - $prev).TotalSeconds -lt $dedupe) { continue }
            $count++; $prev = $t
        }
        $stats[$ip] = @{ Count = $count; First = $times[0]; Last = $times[-1]; Users = $r.Users; Sources = $r.Sources }
    }
    return $stats
}

function Get-SUEditDistance {
    # Distancia de Levenshtein (cuántas letras hay que cambiar para pasar de una palabra a otra)
    param([string]$A, [string]$B)
    $n = $A.Length; $m = $B.Length
    if ($n -eq 0) { return $m }; if ($m -eq 0) { return $n }
    $prev = New-Object int[] ($m + 1); $cur = New-Object int[] ($m + 1)
    for ($j = 0; $j -le $m; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $m; $j++) {
            $cost = if ($A[$i - 1] -eq $B[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $cost)
        }
        $tmp = $prev; $prev = $cur; $cur = $tmp
    }
    return $prev[$m]
}

function Get-SUExistingAccounts {
    # Cuentas locales del equipo (en minúsculas), en caché 10 minutos
    if ($script:SUAccountsCache -and ((Get-Date) - $script:SUAccountsTime).TotalMinutes -lt 10) { return , $script:SUAccountsCache }
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($u in @(Get-LocalUser -ErrorAction Stop)) { [void]$set.Add($u.Name) } } catch {}
    $script:SUAccountsCache = $set; $script:SUAccountsTime = Get-Date
    return , $set
}

function Get-SUUserVerdict {
    <#
      Regla de usuarios (como IPBan): devuelve 'Trampa' si probó un usuario trampa que no existe en el equipo,
      'Ajeno' si hay lista de usuarios permitidos y probó otro (se admite una errata de hasta 2 letras),
      'Permitido' si solo probó usuarios permitidos, o '' si no hay nada que decir.
    #>
    param([string[]]$Users)
    $bf = (Get-SUConfig).BruteForce
    $users = @($Users | Where-Object { $_ } | ForEach-Object { Format-SUUserName $_ } | Where-Object { $_ })
    if ($users.Count -eq 0) { return '' }
    $existing = Get-SUExistingAccounts
    $traps = @($bf.TrapUsers | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    foreach ($u in $users) { if ($traps -contains $u -and -not $existing.Contains($u)) { return 'Trampa' } }
    $allowed = @($bf.AllowedUsers | Where-Object { $_ } | ForEach-Object { Format-SUUserName ([string]$_) })
    if ($allowed.Count -eq 0) { return '' }
    foreach ($u in $users) {
        if (-not @($allowed | Where-Object { (Get-SUEditDistance $_ $u) -le 2 }).Count) { return 'Ajeno' }
    }
    return 'Permitido'
}

function Invoke-SUBruteForceScan {
    <#
      Decide qué IPs bloquear por inicios de sesión fallidos:
        - rápido: Threshold fallos en WindowMinutes (o AllowedUsersThreshold si solo prueba usuarios permitidos);
        - al momento: si prueba un usuario trampa o, con lista de permitidos, un usuario que no es de la lista;
        - lento: SlowThreshold fallos en SlowWindowHours (ataques que van despacio para no llamar la atención).
    #>
    param([switch]$SkipSlow)
    $cfg = Get-SUConfig
    $bf = $cfg.BruteForce
    if (-not $bf.Enabled) { return 0 }
    $blocked = Get-SUBlockedSet
    $protected = Get-SUProtectedNetworks
    $win = [Math]::Max(1, [int]$bf.WindowMinutes)
    $candidates = @{}
    $stats = Get-SUFailedLogonStats -Start (Get-Date).AddMinutes(-$win)
    foreach ($ip in @($stats.Keys)) {
        $s = $stats[$ip]
        $verdict = Get-SUUserVerdict -Users @($s.Users)
        $limit = [int]$bf.Threshold
        if ($verdict -eq 'Permitido') { $limit = [Math]::Max($limit, [int]$bf.AllowedUsersThreshold) }
        if ($verdict -eq 'Trampa' -or $verdict -eq 'Ajeno' -or $s.Count -ge $limit) { $candidates[$ip] = @{ S = $s; Kind = $(if ($verdict -in 'Trampa', 'Ajeno') { $verdict } else { 'Rapido' }); Minutes = $win } }
    }
    # Ataques lentos: se miran cada 10 minutos como mucho (consultar 24 h de registros cuesta más)
    $slowH = [int]$bf.SlowWindowHours
    if (-not $SkipSlow -and $slowH -gt 0 -and [int]$bf.SlowThreshold -gt 0 -and (-not $script:SULastSlowScan -or ((Get-Date) - $script:SULastSlowScan).TotalMinutes -ge 10)) {
        $script:SULastSlowScan = Get-Date
        $slow = Get-SUFailedLogonStats -Start (Get-Date).AddHours(-$slowH)
        foreach ($ip in @($slow.Keys)) {
            if (-not $candidates.ContainsKey($ip) -and $slow[$ip].Count -ge [int]$bf.SlowThreshold) { $candidates[$ip] = @{ S = $slow[$ip]; Kind = 'Lento'; Minutes = $slowH * 60 } }
        }
    }
    $count = 0
    foreach ($ip in @($candidates.Keys)) {
        if ($blocked.Contains($ip)) { continue }
        if (Test-SUProtectedIp -Ip $ip -Protected $protected) { continue }
        $c = $candidates[$ip]; $s = $c.S
        $period = if ($c.Minutes -ge 120) { "$([Math]::Round($c.Minutes / 60)) h" } else { "$($c.Minutes) min" }
        $usersText = (@($s.Users) | Select-Object -First 5) -join ', '
        $u = if ($s.Users.Count) { " Usuarios: $usersText." } else { '' }
        $srcText = @($s.Sources) -join ', '
        switch ($c.Kind) {
            'Trampa' { $why = "Probó un usuario trampa ($usersText): nombres típicos de los ataques automáticos que no existen en este servidor. Se bloquea al primer intento."; $sum = "Usuario trampa ($usersText) en $srcText" }
            'Ajeno' { $why = "Probó usuarios que no están en la lista de usuarios permitidos ($usersText). Se bloquea al primer intento."; $sum = "Usuario no permitido ($usersText) en $srcText" }
            'Lento' { $why = "Ataque lento: $($s.Count) intentos fallidos en $period (límite $($bf.SlowThreshold)). Van despacio para no superar el límite rápido."; $sum = "$($s.Count) intentos fallidos en $period ($srcText)" }
            default { $why = "Superó el límite de intentos fallidos: $($s.Count) en $period. Es el patrón de un ataque de fuerza bruta o de diccionario de contraseñas."; $sum = "$($s.Count) intentos fallidos de inicio de sesión en $period ($srcText)" }
        }
        $reason = "Fuerza bruta: $sum.$u"
        $det = @{
            Quien         = $(if ($s.Users.Count) { "Usuarios que intentó usar: $(@($s.Users) -join ', ')" } else { '' })
            Donde         = "Servicio atacado: $srcText - servidor $env:COMPUTERNAME"
            Cuando        = "Intentos entre $($s.First.ToString('dd/MM/yyyy HH:mm:ss')) y $($s.Last.ToString('dd/MM HH:mm:ss'))"
            Como          = "$($s.Count) inicios de sesión fallidos en $period, probando contraseñas contra el servicio."
            PorQue        = $why
            Recomendacion = 'Si es un usuario legítimo que se equivocó de contraseña, desbloquéalo y añádelo a excepciones. Si los usuarios probados existen, cambia sus contraseñas y no expongas RDP/SMB a Internet sin VPN.'
        }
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
