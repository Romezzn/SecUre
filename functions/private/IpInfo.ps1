# ==========================================================================================
#  Información de IPs: país de origen (base IP -> país sin conexión), evidencias reales en los
#  registros, IPs ya bloqueadas por otras reglas del Firewall y el desglose "quién / qué / dónde..."
# ==========================================================================================

# ------------------------------- Base de datos IP -> país --------------------------------

function ConvertTo-SUIpKey {
    # Clave int64 ordenable: IPv4 = su valor numérico; IPv6 = sus primeros 64 bits (con el signo invertido para ordenar)
    param([string]$Ip)
    $a = $null
    if (-not [Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $null }
    if ($a.AddressFamily -eq 'InterNetworkV6' -and $a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
    $b = $a.GetAddressBytes()
    if ($b.Length -eq 4) {
        return [pscustomobject]@{ Family = 'v4'; Key = ([int64]$b[0] * 16777216) + ([int64]$b[1] * 65536) + ([int64]$b[2] * 256) + [int64]$b[3] }
    }
    $hi = [byte[]]$b[0..7]; [Array]::Reverse($hi)
    return [pscustomobject]@{ Family = 'v6'; Key = ([BitConverter]::ToInt64($hi, 0) -bxor [int64]::MinValue) }
}

function ConvertTo-SUIpDbBinary {
    # Convierte el CSV (inicio,fin,PAÍS) a un binario que se carga en milisegundos: [n][inicios][fines][códigos]
    param([Parameter(Mandatory)][string]$Csv, [Parameter(Mandatory)][string]$Bin, [ValidateSet('v4', 'v6')][string]$Family)
    $starts = New-Object 'System.Collections.Generic.List[long]'
    $ends = New-Object 'System.Collections.Generic.List[long]'
    $codes = New-Object System.IO.MemoryStream
    $reader = New-Object IO.StreamReader($Csv)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $p = $line.Split(',')
            if ($p.Length -lt 3 -or $p[2].Length -ne 2) { continue }
            if ($Family -eq 'v4') {
                $s = 0L; $e = 0L
                if (-not [long]::TryParse($p[0], [ref]$s) -or -not [long]::TryParse($p[1], [ref]$e)) { continue }
            } else {
                $a1 = $null; $a2 = $null
                if (-not [Net.IPAddress]::TryParse($p[0], [ref]$a1) -or -not [Net.IPAddress]::TryParse($p[1], [ref]$a2)) { continue }
                $h1 = [byte[]]$a1.GetAddressBytes()[0..7]; [Array]::Reverse($h1)
                $h2 = [byte[]]$a2.GetAddressBytes()[0..7]; [Array]::Reverse($h2)
                $s = [BitConverter]::ToInt64($h1, 0) -bxor [int64]::MinValue
                $e = [BitConverter]::ToInt64($h2, 0) -bxor [int64]::MinValue
            }
            $starts.Add($s); $ends.Add($e)
            $codes.WriteByte([byte][char]$p[2][0]); $codes.WriteByte([byte][char]$p[2][1])
        }
    } finally { $reader.Dispose() }
    $n = $starts.Count
    if ($n -lt 1000) { throw "La base IP->país ($Family) parece incompleta ($n rangos)." }
    $bytes = New-Object byte[] (4 + 18 * $n)
    [Buffer]::BlockCopy([BitConverter]::GetBytes([int]$n), 0, $bytes, 0, 4)
    [Buffer]::BlockCopy($starts.ToArray(), 0, $bytes, 4, 8 * $n)
    [Buffer]::BlockCopy($ends.ToArray(), 0, $bytes, 4 + 8 * $n, 8 * $n)
    [Buffer]::BlockCopy($codes.ToArray(), 0, $bytes, 4 + 16 * $n, 2 * $n)
    [IO.File]::WriteAllBytes("$Bin.tmp", $bytes)
    Move-Item -LiteralPath "$Bin.tmp" -Destination $Bin -Force
    return $n
}

function Get-SUIpCountryDb {
    # Carga (y si hace falta descarga/actualiza) la base IP -> país. Queda en memoria en $sync.
    param([ValidateSet('v4', 'v6')][string]$Family = 'v4', [switch]$NoDownload)
    # Camino rápido: ya cargada y comprobada hace menos de 2 min (evita miles de accesos a disco en una tabla grande)
    $key = "IpDb$Family"
    if ($sync -and $sync[$key] -and $sync[$key].Checked -and ((Get-Date) - $sync[$key].Checked).TotalSeconds -lt 120) { return $sync[$key] }
    $cfg = Get-SUConfig
    $bin = Join-Path (Get-SUPath 'Geo') "ipcountry-$Family.bin"
    $exists = Test-Path $bin
    $age = if ($exists) { ((Get-Date) - (Get-Item $bin).LastWriteTime).TotalDays } else { [double]::MaxValue }
    $failKey = "IpDbFail$Family"
    $recentFail = $sync -and $sync[$failKey] -and ((Get-Date) - $sync[$failKey]).TotalMinutes -lt 60
    if (-not $NoDownload -and -not $recentFail -and $age -ge [Math]::Max(1, [int]$cfg.Geo.IpDbRefreshDays)) {
        $url = if ($Family -eq 'v4') { $cfg.Geo.IpDbUrlV4 } else { $cfg.Geo.IpDbUrlV6 }
        $csv = Join-Path (Get-SUPath 'Geo') "ipcountry-$Family.csv"
        try {
            Remove-Item -LiteralPath $csv -ErrorAction SilentlyContinue
            if ($url -and (Get-SURemoteFile -Url $url -Path $csv)) {
                $n = ConvertTo-SUIpDbBinary -Csv $csv -Bin $bin -Family $Family
                Write-SULog "Base IP->país $Family actualizada ($n rangos)."
            } elseif ($sync) { $sync[$failKey] = Get-Date }
        } catch {
            Write-SULog "No se pudo preparar la base IP->país ($Family): $($_.Exception.Message)" -Level Warning
            if ($sync) { $sync[$failKey] = Get-Date }
        } finally { Remove-Item -LiteralPath $csv -ErrorAction SilentlyContinue }
        $exists = Test-Path $bin
    }
    if (-not $exists) { return $null }
    $stamp = (Get-Item $bin).LastWriteTimeUtc.Ticks
    if ($sync -and $sync[$key] -and $sync[$key].Stamp -eq $stamp) { $sync[$key].Checked = Get-Date; return $sync[$key] }
    $bytes = [IO.File]::ReadAllBytes($bin)
    $n = [BitConverter]::ToInt32($bytes, 0)
    if ($n -le 0 -or $bytes.Length -ne (4 + 18 * $n)) { Remove-Item -LiteralPath $bin -ErrorAction SilentlyContinue; return $null }
    $db = [pscustomobject]@{
        Stamp  = $stamp
        Checked = Get-Date
        Starts = New-Object long[] $n
        Ends   = New-Object long[] $n
        Codes  = New-Object byte[] (2 * $n)
    }
    [Buffer]::BlockCopy($bytes, 4, $db.Starts, 0, 8 * $n)
    [Buffer]::BlockCopy($bytes, 4 + 8 * $n, $db.Ends, 0, 8 * $n)
    [Buffer]::BlockCopy($bytes, 4 + 16 * $n, $db.Codes, 0, 2 * $n)
    if ($sync) { $sync[$key] = $db }
    return $db
}

function Get-SUFirstAddress {
    # Primera dirección de una IP / CIDR / rango
    param([string]$Network)
    if (-not $Network) { return $null }
    return ((($Network -split '/')[0]) -split '-')[0]
}

function Test-SUPrivateIp {
    param([string]$Ip)
    $a = $null
    if ([Net.IPAddress]::TryParse($Ip, [ref]$a) -and $a.AddressFamily -eq 'InterNetwork') {
        # IPv4: comparación directa de bytes (se llama miles de veces al pintar la tabla)
        $b = $a.GetAddressBytes()
        return ($b[0] -eq 10 -or $b[0] -eq 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
    }
    foreach ($n in '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10', '::1/128') {
        if (Test-SUIpInNetwork -Ip $Ip -Network $n) { return $true }
    }
    return $false
}

function Find-SUIpCountry {
    # Código ISO del país de una IP / CIDR / rango. 'LAN' = red privada, 'ZZ' = sin datos, $null = base no disponible.
    param([Parameter(Mandatory)][string]$Ip, [switch]$NoDownload)
    $first = ConvertTo-SUCleanIp (Get-SUFirstAddress $Ip)
    if (-not $first) { return $null }
    if (Test-SUPrivateIp $first) { return 'LAN' }
    $k = ConvertTo-SUIpKey $first
    if (-not $k) { return $null }
    $db = Get-SUIpCountryDb -Family $k.Family -NoDownload:$NoDownload
    if (-not $db) { return $null }
    $i = [Array]::BinarySearch($db.Starts, [long]$k.Key)
    if ($i -lt 0) { $i = (-bnot $i) - 1 }
    if ($i -ge 0 -and $k.Key -le $db.Ends[$i]) { return [Text.Encoding]::ASCII.GetString($db.Codes, $i * 2, 2) }
    return 'ZZ'
}

function Get-SUCountryLabel {
    # 'ES' -> 'España (ES)'
    param([string]$Code)
    if (-not $Code) { return '' }
    switch ($Code) {
        'LAN' { return 'Red privada / local' }
        'ZZ' { return 'Desconocido' }
    }
    if (-not $sync.CountryNames) {
        $map = @{}
        foreach ($p in (Get-SUEmbeddedConfig 'countries').PSObject.Properties) { $map[$p.Name.ToUpper()] = [string]$p.Value }
        $sync.CountryNames = $map
    }
    $name = $sync.CountryNames[$Code.ToUpper()]
    if ($name) { return "$name ($Code)" }
    return $Code
}

# ------------------------------------- Evidencias ----------------------------------------

function Get-SUIpEvidence {
    <#
      Busca en los registros (inicios de sesión fallidos de todas las fuentes conocidas y alertas previas de SecUre)
      qué hizo cada IP/red. Devuelve un hashtable red -> @{ Count; First; Last; Users; Sources; Alerts }.
    #>
    param([string[]]$Networks, [int]$Days = 30)
    $result = @{}
    $nets = @($Networks | Where-Object { $_ } | Select-Object -Unique)
    if ($nets.Count -eq 0) { return $result }
    $singles = @{}
    $ranges = @()
    foreach ($n in $nets) { if ($n -match '[/-]') { $ranges += $n } else { $singles[$n] = $n } }
    $matchNet = {
        param($ip)
        if ($singles.ContainsKey($ip)) { return $singles[$ip] }
        foreach ($r in $ranges) {
            if ($r.Contains('-')) {
                $rr = ConvertTo-SUIpv4Range $r; $ri = ConvertTo-SUIpv4Range $ip
                if ($rr -and $ri -and $ri[0] -ge $rr[0] -and $ri[0] -le $rr[1]) { return $r }
            } elseif (Test-SUIpInNetwork -Ip $ip -Network $r) { return $r }
        }
        return $null
    }
    $stats = Get-SUFailedLogonStats -Start (Get-Date).AddDays(-$Days) -MaxEvents 50000 -AllSources
    foreach ($ip in @($stats.Keys)) {
        $net = & $matchNet $ip
        if (-not $net) { continue }
        $s = $stats[$ip]
        $t = $result[$net]
        if (-not $t) {
            $t = @{ Count = 0; First = $s.First; Last = $s.Last; Users = New-Object 'System.Collections.Generic.HashSet[string]'; Sources = New-Object 'System.Collections.Generic.HashSet[string]'; Alerts = @() }
            $result[$net] = $t
        }
        $t.Count += $s.Count
        if ($s.First -lt $t.First) { $t.First = $s.First }
        if ($s.Last -gt $t.Last) { $t.Last = $s.Last }
        foreach ($u in $s.Users) { if ($t.Users.Count -lt 10) { [void]$t.Users.Add($u) } }
        foreach ($x in $s.Sources) { [void]$t.Sources.Add($x) }
    }
    # Alertas anteriores de SecUre sobre esas IPs (intrusiones, RDP, etc.)
    foreach ($a in @(Get-SUAlerts -Last 5000)) {
        if (-not $a -or -not $a.Ip -or $a.Title -like 'IP bloqueada*') { continue }
        $net = & $matchNet ([string]$a.Ip)
        if (-not $net) { continue }
        if (-not $result[$net]) {
            $result[$net] = @{ Count = 0; First = $null; Last = $null; Users = New-Object 'System.Collections.Generic.HashSet[string]'; Sources = New-Object 'System.Collections.Generic.HashSet[string]'; Alerts = @() }
        }
        if ($result[$net].Alerts.Count -lt 5) { $result[$net].Alerts += "$($a.Time) $($a.Title)" }
    }
    return $result
}

function Get-SUEvidenceText {
    # Convierte una evidencia en frases: @{ Summary; How; Who; When }
    param($Evidence, [int]$Days = 30)
    if (-not $Evidence) { return $null }
    $out = @{ Summary = ''; How = ''; Who = ''; When = '' }
    if ($Evidence.Count -gt 0) {
        $src = @($Evidence.Sources) -join ', '
        $out.Summary = "$($Evidence.Count) inicios de sesión fallidos ($src)"
        $out.How = "$($Evidence.Count) intentos de inicio de sesión fallidos en los últimos $Days días a través de: $src."
        $out.When = "Primer intento: $($Evidence.First.ToString('dd/MM/yyyy HH:mm')) - último: $($Evidence.Last.ToString('dd/MM/yyyy HH:mm'))"
        if ($Evidence.Users.Count) { $out.Who = "Usuarios que intentó usar: $(@($Evidence.Users) -join ', ')" }
    }
    if ($Evidence.Alerts.Count) {
        $txt = "Alertas previas de SecUre: $($Evidence.Alerts -join ' | ')"
        $out.How = (($out.How, $txt) | Where-Object { $_ }) -join ' '
        if (-not $out.Summary) { $out.Summary = "Alertas previas: $(@($Evidence.Alerts)[0])" }
    }
    if (-not $out.Summary) { return $null }
    return $out
}

# --------------------------- IPs ya bloqueadas por otras reglas --------------------------

function ConvertFrom-SUFirewallAddress {
    # '1.2.3.0/255.255.255.0' -> '1.2.3.0/24'; quita palabras clave (Any, LocalSubnet...). $null si no es una dirección concreta.
    param([string]$Value)
    if (-not $Value -or $Value -notmatch '[\d:]' -or $Value -match '^(Any|LocalSubnet\d?|DNS|DHCP|WINS|DefaultGateway|Internet|Intranet|IntranetRemoteAccess|PlayToDevice|CaptivePortal|Ply2Renderers)$') { return $null }
    if ($Value -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,3}(?:\.\d{1,3}){3})$') {
        $mask = [Net.IPAddress]::Parse($Matches[2]).GetAddressBytes()
        $bits = 0
        foreach ($b in $mask) { $x = [int]$b; while ($x -gt 0) { $bits += ($x -band 1); $x = $x -shr 1 } }
        $Value = "$($Matches[1])/$bits"
    }
    return (ConvertTo-SUCleanNetwork $Value)
}

function Get-SUToolName {
    # Reconoce herramientas anti fuerza bruta conocidas por el nombre / grupo de la regla
    param([string]$Text)
    switch -Regex ($Text) {
        'IPBan' { return 'IPBan' }
        'RdpGuard' { return 'RdpGuard' }
        'wail2ban' { return 'wail2ban' }
        'Syspeace' { return 'Syspeace' }
        'EvlWatcher' { return 'EvlWatcher' }
        'Cyberarms|IDDS' { return 'Cyberarms IDDS' }
        'BruteForce|Brute.?Force' { return 'herramienta anti fuerza bruta' }
    }
    return $null
}

function Test-SUBanSizedNetwork {
    # Un "baneo" es una IP o una red pequeña. Se ignoran redes enormes (p. ej. 0.0.0.0-126.255.255.255 de sandboxes),
    # loopback y '::', que no son IPs atacantes sino reglas de aislamiento de otras aplicaciones.
    param([string]$Network)
    $first = Get-SUFirstAddress $Network
    if ($first -eq '::' -or $first -eq '0.0.0.0' -or (Test-SUIpInNetwork -Ip $first -Network '127.0.0.0/8') -or $first -eq '::1' -or $first -like '::/*') { return $false }
    if ($Network.Contains(':')) {
        if ($Network -match '/(\d+)$') { return ([int]$Matches[1] -ge 32) }
        return (-not $Network.Contains('-'))
    }
    $r = ConvertTo-SUIpv4Range $Network
    return ($r -and ($r[1] - $r[0]) -lt 65536)
}

function Get-SUExternalBlockedAddresses {
    <#
      IPs concretas bloqueadas (entrada) por reglas activas del Firewall que no son de SecUre.
      Usa la API COM del Firewall (HNetCfg.FwPolicy2): lee miles de reglas en un segundo, frente a minutos con los cmdlets.
      Devuelve hashtable red -> lista de reglas.
    #>
    $found = @{}
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($r in $fw.Rules) {
        # Action 0 = bloquear, Direction 1 = entrada
        if ($r.Action -ne 0 -or -not $r.Enabled -or $r.Direction -ne 1) { continue }
        if ($r.Grouping -eq 'SecUre' -or $r.Name -like 'SecUre-*') { continue }
        $addrs = [string]$r.RemoteAddresses
        if (-not $addrs -or $addrs -eq '*') { continue }
        foreach ($raw in $addrs.Split(',')) {
            $net = ConvertFrom-SUFirewallAddress $raw.Trim()
            if (-not $net -or -not (Test-SUBanSizedNetwork $net)) { continue }
            if (-not $found.ContainsKey($net)) { $found[$net] = New-Object System.Collections.ArrayList }
            $group = [string]$r.Grouping
            if ($group.StartsWith('@')) { $group = '' }
            [void]$found[$net].Add([pscustomobject]@{
                    Name        = [string]$r.Name
                    Raw         = $raw.Trim()
                    DisplayName = [string]$r.Name
                    Group       = $group
                    Description = [string]$r.Description
                    Direction   = 'Entrada'
                })
        }
    }
    return $found
}

function Sync-SUExternalBlocks {
    <#
      Detecta IPs que ya estaban bloqueadas por otras reglas del Firewall (manuales u otras herramientas)
      y las incorpora a la lista de SecUre con su país y el motivo real que se encuentre. Las que ya no
      están bloqueadas por esas reglas se quitan de la lista. Devuelve cuántas se añadieron.
    #>
    $cfg = Get-SUConfig
    if ($cfg.Firewall.PSObject.Properties['DetectExistingBlocks'] -and -not $cfg.Firewall.DetectExistingBlocks) { return 0 }
    $found = Get-SUExternalBlockedAddresses
    $current = @((Get-SUBlockList).Entries | Where-Object { $_ })
    $known = @{}
    foreach ($e in $current) { $known[[string]$e.Ip] = $e }
    $new = @($found.Keys | Where-Object { -not $known.ContainsKey($_) })
    $days = [Math]::Max(1, [int]$cfg.BruteForce.EvidenceDays)
    $evidence = if ($new.Count) { Get-SUIpEvidence -Networks $new -Days $days } else { @{} }
    $protected = Get-SUProtectedNetworks
    $added = @()
    foreach ($net in $new) {
        $rules = @($found[$net])
        $r = $rules[0]
        $ruleNames = @($rules | ForEach-Object { "'$($_.DisplayName)'" } | Select-Object -Unique) -join ', '
        $tool = Get-SUToolName "$($r.Name) $($r.DisplayName) $($r.Group) $($r.Description)"
        $ev = Get-SUEvidenceText -Evidence $evidence[$net] -Days $days
        $country = Find-SUIpCountry -Ip $net -NoDownload
        $why = @()
        if ($r.Description -and $r.Description -ne $r.DisplayName) { $why += "Descripción de la regla: $($r.Description)" }
        if ($ev) { $why += "Evidencia en los registros: $($ev.How)" }
        if (-not $why) { $why += "La regla no indica el motivo y no hay rastro de esta IP en los registros de los últimos $days días." }
        $summary = if ($ev) { $ev.Summary } elseif ($tool) { "Bloqueada por $tool" } else { "Bloqueada por la regla $ruleNames" }
        if (Test-SUProtectedIp -Ip (Get-SUFirstAddress $net) -Protected $protected) { $summary = "ATENCIÓN: está en excepciones. $summary" }
        $where = "Regla(s) del Firewall de Windows: $ruleNames"
        if ($r.Group) { $where += " - grupo '$($r.Group)'" }
        $where += " - dirección: $((@($rules | ForEach-Object { $_.Direction } | Select-Object -Unique)) -join ', ')"
        $details = [ordered]@{
            Que       = 'IP que ya estaba bloqueada en el Firewall antes de SecUre (por otra regla o herramienta).'
            Quien     = ((@("IP/red: $net", "País: $(Get-SUCountryLabel $country)", $(if ($ev) { $ev.Who })) | Where-Object { $_ }) -join "`n")
            Donde     = $where
            Cuando    = $(if ($ev -and $ev.When) { $ev.When } else { 'Fecha del bloqueo original desconocida (la regla no la guarda).' })
            Como      = $(if ($tool) { "Bloqueo creado por $tool." } else { 'Bloqueo creado manualmente o por otra aplicación.' })
            PorQue    = ($why -join "`n")
            Accion    = 'SecUre la muestra y la gestiona: si la desbloqueas aquí se quitará también de esa regla.'
        }
        $added += [pscustomobject]@{
            Ip            = $net
            Reason        = $summary
            Summary       = $summary
            Details       = $details
            Source        = $(if ($tool) { "Regla existente ($tool)" } else { 'Regla existente' })
            Country       = $country
            Created       = Get-SUNowText
            Expires       = $null
            Offenses      = 1
            ExternalRules = @($rules | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Raw = $_.Raw } })
        }
    }
    $stillThere = @{}
    foreach ($k in $found.Keys) { $stillThere[$k] = $true }
    $changed = Invoke-SULocked {
        $data = Get-SUBlockList
        $entries = @($data.Entries | Where-Object { $_ })
        $before = $entries.Count
        # Quitar las externas que ya no bloquea ninguna regla (alguien o la otra herramienta las liberó)
        $entries = @($entries | Where-Object { -not ($_.PSObject.Properties['ExternalRules'] -and $_.ExternalRules) -or $stillThere.ContainsKey([string]$_.Ip) })
        $removed = $before - $entries.Count
        $have = @{}; foreach ($e in $entries) { $have[[string]$e.Ip] = $true }
        $toAdd = @($added | Where-Object { -not $have.ContainsKey($_.Ip) })
        if ($toAdd.Count -or $removed) {
            $data.Entries = @($entries + $toAdd)
            Save-SUBlockList -Data $data
        }
        return @($toAdd.Count, $removed)
    }
    if ($changed[0] -or $changed[1]) {
        Write-SULog ("Bloqueos existentes en el Firewall: {0} incorporados, {1} ya liberados." -f $changed[0], $changed[1])
    }
    Update-SUState @{ LastExternalSync = (Get-SUNowText) }
    return [int]$changed[0]
}

function Remove-SUExternalRuleAddress {
    # Quita direcciones de reglas ajenas al desbloquear. Si la regla se queda vacía se desactiva (vacía = bloquearía TODO).
    param([Parameter(Mandatory)]$Entries)
    $byRule = @{}
    foreach ($e in @($Entries)) {
        foreach ($r in @($e.ExternalRules)) {
            if (-not $r -or -not $r.Name) { continue }
            if (-not $byRule.ContainsKey($r.Name)) { $byRule[$r.Name] = @() }
            $byRule[$r.Name] += [string]$r.Raw
        }
    }
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($r in $fw.Rules) {
        if ($r.Action -ne 0 -or -not $byRule.ContainsKey([string]$r.Name)) { continue }
        $remove = $byRule[[string]$r.Name]
        $current = @(([string]$r.RemoteAddresses).Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $remaining = @($current | Where-Object { $remove -notcontains $_ })
        if ($remaining.Count -eq $current.Count) { continue }
        try {
            if ($remaining.Count -eq 0) {
                $r.Enabled = $false
                Write-SULog "Regla '$($r.Name)' desactivada: ya no le quedaban IPs bloqueadas."
            } else {
                $r.RemoteAddresses = $remaining -join ','
                Write-SULog "Quitadas $($current.Count - $remaining.Count) dirección(es) de la regla '$($r.Name)'."
            }
        } catch {
            Write-SULog "No se pudo modificar la regla externa '$($r.Name)': $($_.Exception.Message)" -Level Warning
        }
    }
}

function Update-SUBlockDetails {
    <#
      Completa los bloqueos que no tienen país o detalle (bloqueos antiguos, manuales o importados):
      país de origen y evidencias reales encontradas en los registros.
    #>
    param([switch]$NoDownload)
    $cfg = Get-SUConfig
    $days = [Math]::Max(1, [int]$cfg.BruteForce.EvidenceDays)
    $entries = @((Get-SUBlockList).Entries | Where-Object { $_ })
    $needCountry = @($entries | Where-Object { -not ($_.PSObject.Properties['Country'] -and $_.Country) })
    $needDetails = @($entries | Where-Object { -not ($_.PSObject.Properties['Details'] -and $_.Details) })
    if ($needCountry.Count -eq 0 -and $needDetails.Count -eq 0) { return 0 }
    if ($needCountry.Count) { [void](Get-SUIpCountryDb -Family 'v4' -NoDownload:$NoDownload) }
    $countries = @{}
    foreach ($e in $needCountry) {
        $c = Find-SUIpCountry -Ip $e.Ip -NoDownload:$NoDownload
        if ($c) { $countries[[string]$e.Ip] = $c }
    }
    $evidence = if ($needDetails.Count) { Get-SUIpEvidence -Networks @($needDetails | ForEach-Object { $_.Ip }) -Days $days } else { @{} }
    $n = Invoke-SULocked {
        $data = Get-SUBlockList
        $changed = 0
        foreach ($e in @($data.Entries | Where-Object { $_ })) {
            $ip = [string]$e.Ip
            if ($countries.ContainsKey($ip) -and -not ($e.PSObject.Properties['Country'] -and $e.Country)) {
                $e | Add-Member -NotePropertyName Country -NotePropertyValue $countries[$ip] -Force; $changed++
            }
            if (-not ($e.PSObject.Properties['Details'] -and $e.Details)) {
                $ev = Get-SUEvidenceText -Evidence $evidence[$ip] -Days $days
                $country = if ($e.PSObject.Properties['Country']) { $e.Country } else { $null }
                $d = [ordered]@{
                    Que    = "IP bloqueada ($($e.Source))."
                    Quien  = ((@("IP/red: $ip", "País: $(Get-SUCountryLabel $country)", $(if ($ev) { $ev.Who })) | Where-Object { $_ }) -join "`n")
                    Donde  = "Firewall de Windows de $env:COMPUTERNAME (reglas SecUre-Block)."
                    Cuando = ((@("Bloqueada: $(ConvertTo-SUDateText $e.Created)", $(if ($ev) { $ev.When })) | Where-Object { $_ }) -join "`n")
                    Como   = $(if ($ev) { $ev.How } else { '' })
                    PorQue = [string]$e.Reason
                    Accion = $(if ($e.Expires) { "Bloqueada hasta $(ConvertTo-SUDateText $e.Expires)." } else { 'Bloqueo permanente.' })
                }
                $e | Add-Member -NotePropertyName Details -NotePropertyValue $d -Force
                $generic = [string]$e.Reason -match '^(Bloqueo manual|Importado de archivo)?$'
                $sum = if ($ev -and $generic) { "$($e.Reason) - $($ev.Summary)" } else { [string]$e.Reason }
                if (-not ($e.PSObject.Properties['Summary'] -and $e.Summary)) { $e | Add-Member -NotePropertyName Summary -NotePropertyValue (Get-SUShortText $sum) -Force }
                $changed++
            }
        }
        if ($changed) { Save-SUBlockList -Data $data }
        return $changed
    }
    return $n
}

# ------------------------------- Resumen y desglose --------------------------------------

function Get-SUShortText {
    # Primera frase, como mucho N caracteres
    param([string]$Text, [int]$Max = 110)
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    $dot = $t.IndexOf('. ')
    if ($dot -gt 20 -and $dot -lt $Max) { $t = $t.Substring(0, $dot) }
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max - 3).TrimEnd() + '...' }
    return $t
}

function Get-SUDetailRows {
    <#
      Desglose de una alerta o un bloqueo para el panel lateral: lista de @{ Label; Text }.
      Usa Details si existe; si no (registros antiguos), lo deduce de los campos disponibles.
    #>
    param([Parameter(Mandatory)]$Item)
    $labels = [ordered]@{
        Que            = 'Qué ha pasado'
        Quien          = 'Quién'
        Donde          = 'Dónde'
        Cuando         = 'Cuándo'
        Como           = 'Cómo'
        PorQue         = 'Por qué'
        Accion         = 'Qué ha hecho SecUre'
        Recomendacion  = 'Qué puedes hacer'
        Datos          = 'Datos técnicos'
    }
    $d = $null
    if ($Item.PSObject.Properties['Details'] -and $Item.Details) { $d = $Item.Details }
    $get = { param($k) if ($d -and $d.PSObject.Properties[$k]) { [string]$d.$k } elseif ($d -is [Collections.IDictionary] -and $d.Contains($k)) { [string]$d[$k] } else { '' } }
    $rows = New-Object System.Collections.ArrayList
    $ip = if ($Item.PSObject.Properties['Ip']) { [string]$Item.Ip } else { '' }
    foreach ($k in $labels.Keys) {
        $v = & $get $k
        if (-not $v) {
            switch ($k) {
                'Que' { if ($Item.PSObject.Properties['Title']) { $v = [string]$Item.Title } }
                'Quien' { if ($ip) { $v = "IP: $ip`nPaís: $(Get-SUCountryLabel (Find-SUIpCountry -Ip $ip -NoDownload))" } }
                'Donde' { if ($Item.PSObject.Properties['Computer'] -and $Item.Computer) { $v = "Servidor $($Item.Computer)" } }
                'Cuando' { if ($Item.PSObject.Properties['Time']) { $v = ConvertTo-SUDateText $Item.Time } }
                'PorQue' {
                    if ($Item.PSObject.Properties['Message'] -and $Item.Message) { $v = [string]$Item.Message }
                    elseif ($Item.PSObject.Properties['Reason']) { $v = [string]$Item.Reason }
                }
            }
        }
        if ($v) { [void]$rows.Add([pscustomobject]@{ Label = $labels[$k]; Text = $v.Trim() }) }
    }
    return , $rows
}
