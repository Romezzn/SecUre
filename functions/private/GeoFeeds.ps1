# ==========================================================================================
#  Geobloqueo por países (ipdeny.com) y listas de reputación públicas
# ==========================================================================================

function Get-SUCountryList {
    $c = Get-SUEmbeddedConfig 'countries'
    $list = foreach ($p in $c.PSObject.Properties) { [pscustomobject]@{ Code = $p.Name; Name = [string]$p.Value } }
    return @($list | Sort-Object Name)
}

function Get-SURemoteFile {
    # Descarga a un archivo con caché: si falla la descarga y hay copia previa, se usa la copia.
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Path, [switch]$UseCache, [switch]$Optional)
    if ($UseCache -and (Test-Path $Path)) { return $true }
    try {
        $tmp = "$Path.download"
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -TimeoutSec 120 -UserAgent 'SecUre/1.0 (Windows Server)'
        if ((Get-Item $tmp).Length -gt 0) { Move-Item -LiteralPath $tmp -Destination $Path -Force }
        return $true
    } catch {
        # -Optional: un 404 significa "no hay datos" (p. ej. países sin rangos IPv6); se guarda vacío y no es un aviso
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch {}
        if ($Optional -and $code -eq 404) {
            [IO.File]::WriteAllText($Path, '')
            Write-SULog "Sin datos en $Url (el origen no tiene esa lista)." -Level Debug
            return $true
        }
        Write-SULog "Descarga fallida $Url : $($_.Exception.Message)" -Level Warning
        return (Test-Path $Path)
    }
}

function ConvertFrom-SUNetList {
    # Extrae IPs / CIDR válidos de un archivo de texto (ignora comentarios y basura). Soporta JSON-lines de Spamhaus.
    param([Parameter(Mandatory)][string]$Path)
    $out = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path $Path)) { return @() }
    foreach ($line in [IO.File]::ReadLines($Path)) {
        $l = $line.Trim()
        if ($l -eq '' -or $l.StartsWith('#') -or $l.StartsWith(';') -or $l.StartsWith('//')) { continue }
        $token = ($l -split '[\s;,#]')[0]
        $n = ConvertTo-SUCleanNetwork $token
        if (-not $n -and $l -match '(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)') { $n = ConvertTo-SUCleanNetwork $Matches[1] }
        if ($n) { $out.Add($n) }
    }
    return $out.ToArray()
}

function Get-SUCountryNetworks {
    param([Parameter(Mandatory)][string]$Code, [switch]$UseCache)
    $cfg = Get-SUConfig
    $cc = $Code.ToLower()
    $dir = Get-SUPath 'Geo'
    $nets = @()
    $f4 = Join-Path $dir "$cc.zone"
    if (Get-SURemoteFile -Url ($cfg.Geo.SourceUrlV4 -f $cc) -Path $f4 -UseCache:$UseCache) { $nets += ConvertFrom-SUNetList -Path $f4 }
    if ($cfg.Geo.IncludeIPv6) {
        $f6 = Join-Path $dir "$cc.v6.zone"
        if (Get-SURemoteFile -Url ($cfg.Geo.SourceUrlV6 -f $cc) -Path $f6 -UseCache:$UseCache -Optional) { $nets += ConvertFrom-SUNetList -Path $f6 }
    }
    return $nets
}

function Get-SUGeoSettingsKey {
    # Lo que, además de los rangos, cambia las reglas de un país: si cambia, hay que rehacerlas
    param($Exclusions)
    $cfg = Get-SUConfig
    $ex = (@($Exclusions | Where-Object { $null -ne $_ }) | ForEach-Object { if ($_ -is [array]) { '{0}-{1}' -f $_[0], $_[-1] } else { [string]$_ } }) -join ','
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $exh = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($ex))).Replace('-', '').Substring(0, 16) } finally { $sha.Dispose() }
    return 'v6={0}|out={1}|chunk={2}|excl={3}' -f [bool]$cfg.Geo.IncludeIPv6, [bool]$cfg.Firewall.BlockOutbound, [int]$cfg.Firewall.MaxAddressesPerRule, $exh
}

function Get-SUGeoApplied {
    # Países aplicados: código -> @{ Fp; Count; Time }
    $out = @{}
    $st = Get-SUState
    if ($st.PSObject.Properties['GeoApplied'] -and $st.GeoApplied) {
        foreach ($p in $st.GeoApplied.PSObject.Properties) { $out[$p.Name] = $p.Value }
    }
    return $out
}

function Get-SUGeoRuleCountries {
    # Países que tienen reglas SecUre-Geo-XX-* en el Firewall (una sola consulta)
    $set = @{}
    foreach ($r in @(Get-NetFirewallRule -Name 'SecUre-Geo-*' -ErrorAction SilentlyContinue)) {
        if ($r.Name -match '^SecUre-Geo-([A-Z]{2})-') {
            if (-not $set.ContainsKey($Matches[1])) { $set[$Matches[1]] = New-Object System.Collections.Generic.List[string] }
            $set[$Matches[1]].Add($r.Name)
        }
    }
    return $set
}

function Update-SUGeoRules {
    <#
      Aplica el geobloqueo de forma incremental:
        - un país ya aplicado, con sus reglas en el Firewall y sin cambios (rangos, IPv6, excepciones...) no se toca;
        - un país nuevo se descarga (o se usa la copia reciente) y se crean sus reglas;
        - un país desmarcado pierde solo sus reglas.
      -UseCache: no descarga nada (cambio de excepciones, restaurar reglas borradas).
      -Refresh : vuelve a descargar todos (tarea periódica del motor) y rehace solo los que hayan cambiado.
    #>
    param([switch]$UseCache, [switch]$Refresh)
    $cfg = Get-SUConfig
    $selected = @()
    if ($cfg.Geo.Enabled) { $selected = @($cfg.Geo.Countries | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpper() } | Select-Object -Unique) }
    $exclusions = Get-SUExclusionRanges
    $key = Get-SUGeoSettingsKey -Exclusions $exclusions
    $applied = Get-SUGeoApplied
    # Primera vez con esta versión: los países que ya tienen reglas se dan por aplicados (no se rehacen)
    $migrate = -not (Get-SUState).PSObject.Properties['GeoApplied']
    $rules = Get-SUGeoRuleCountries
    $dir = Get-SUPath 'Geo'
    $maxAge = [Math]::Max(1, [int]$cfg.Geo.RefreshHours)
    $done = @(); $kept = @(); $removed = @(); $failed = @()
    foreach ($cc in $selected) {
        $lc = $cc.ToLower()
        $files = @(Join-Path $dir "$lc.zone")
        if ($cfg.Geo.IncludeIPv6) { $files += Join-Path $dir "$lc.v6.zone" }
        # Descarga solo si hace falta: copia inexistente o antigua (o refresco periódico)
        $useCache = [bool]$UseCache
        if (-not $UseCache -and -not $Refresh) {
            $fresh = $true
            foreach ($f in $files) { if (-not (Test-Path $f) -or ((Get-Date) - (Get-Item $f).LastWriteTime).TotalHours -ge $maxAge) { $fresh = $false } }
            $useCache = $fresh
        }
        $prev = $applied[$cc]
        $hasRules = $rules.ContainsKey($cc)
        if ($migrate -and $hasRules -and -not $prev -and @($files | Where-Object { -not (Test-Path $_) }).Count -eq 0) {
            $fpm = "$key|" + ((@($files | ForEach-Object { (Get-FileHash $_ -Algorithm SHA256).Hash.Substring(0, 16) })) -join ',')
            $applied[$cc] = [pscustomobject]@{ Fp = $fpm; Count = 0; Time = (Get-SUNowText) }
            $kept += $cc; continue
        }
        # Atajo: ya aplicado, con reglas y con la copia local sin tocar -> nada que hacer
        if ($useCache -and $prev -and $hasRules) {
            $fpNow = "$key|" + ((@($files | ForEach-Object { if (Test-Path $_) { (Get-FileHash $_ -Algorithm SHA256).Hash.Substring(0, 16) } else { 'x' } })) -join ',')
            if ([string]$prev.Fp -eq $fpNow) { $kept += $cc; continue }
        }
        $nets = @(Get-SUCountryNetworks -Code $cc -UseCache:$useCache)
        if ($nets.Count -eq 0) { Write-SULog "País $cc sin rangos descargados." -Level Warning; $failed += $cc; continue }
        $fp = "$key|" + ((@($files | ForEach-Object { if (Test-Path $_) { (Get-FileHash $_ -Algorithm SHA256).Hash.Substring(0, 16) } else { 'x' } })) -join ',')
        if ($prev -and $hasRules -and [string]$prev.Fp -eq $fp) { $kept += $cc; continue }
        $final = @(Remove-SURangeExclusions -Entries $nets -Exclusions $exclusions)
        # Si lo que se bloquearía es exactamente lo que ya está bloqueado, no se reescriben las reglas
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $fh = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((($final | Sort-Object -Unique) -join ',') + "|$([bool]$cfg.Firewall.BlockOutbound)|$([int]$cfg.Firewall.MaxAddressesPerRule)"))).Replace('-', '').Substring(0, 24) } finally { $sha.Dispose() }
        if ($prev -and $hasRules -and $prev.PSObject.Properties['FinalHash'] -and [string]$prev.FinalHash -eq $fh) {
            $applied[$cc] = [pscustomobject]@{ Fp = $fp; FinalHash = $fh; Count = $prev.Count; Time = $prev.Time }
            $kept += $cc; continue
        }
        $n = Set-SUFirewallRuleSet -Prefix "SecUre-Geo-$cc" -Addresses $final -Description "SecUre: geobloqueo del país $cc"
        $applied[$cc] = [pscustomobject]@{ Fp = $fp; FinalHash = $fh; Count = $n; Time = (Get-SUNowText) }
        $done += "$cc ($n rangos)"
    }
    # Solo se quitan los países desmarcados (sus reglas y su estado)
    foreach ($cc in @($rules.Keys)) {
        if ($selected -contains $cc) { continue }
        Remove-NetFirewallRule -Name ([string[]]$rules[$cc]) -ErrorAction SilentlyContinue
        $removed += $cc
    }
    foreach ($cc in @($applied.Keys)) { if ($selected -notcontains $cc) { $applied.Remove($cc); if ($removed -notcontains $cc) { $removed += $cc } } }
    $obj = [ordered]@{}
    foreach ($cc in ($applied.Keys | Sort-Object)) { $obj[$cc] = $applied[$cc] }
    $upd = @{ GeoApplied = [pscustomobject]$obj }
    if ($Refresh -or -not $UseCache) { $upd.LastGeoUpdate = (Get-SUNowText) }
    Update-SUState $upd
    $parts = @()
    if ($done) { $parts += "Bloqueados ahora: $($done -join ', ')." }
    if ($removed) { $parts += "Desbloqueados: $($removed -join ', ')." }
    if ($kept) { $parts += "Sin cambios (no se han tocado): $($kept -join ', ')." }
    if ($failed) { $parts += "Sin rangos descargados (revisa la conexión): $($failed -join ', ')." }
    if (-not $done -and -not $removed -and $kept) { $parts = @("Nada que aplicar: los $($kept.Count) país(es) ya estaban bloqueados ($($kept -join ', ')).") }
    $msg = if ($parts) { "Geobloqueo. $($parts -join ' ')" } else { 'Geobloqueo desactivado / sin países.' }
    Write-SULog $msg
    return $msg
}

function Update-SUFeedRules {
    param([switch]$UseCache)
    $cfg = Get-SUConfig
    $exclusions = Get-SUExclusionRanges
    $active = @()
    $summary = @()
    if ($cfg.Feeds.Enabled) { $active = @($cfg.Feeds.Lists | Where-Object { $_ -and $_.Enabled }) }
    foreach ($f in $active) {
        $safe = ($f.Name -replace '[^A-Za-z0-9]', '')
        $file = Join-Path (Get-SUPath 'Feeds') "$safe.txt"
        if (-not (Get-SURemoteFile -Url $f.Url -Path $file -UseCache:$UseCache)) { continue }
        $nets = @(ConvertFrom-SUNetList -Path $file)
        $final = Remove-SURangeExclusions -Entries $nets -Exclusions $exclusions
        $n = Set-SUFirewallRuleSet -Prefix "SecUre-Feed-$safe" -Addresses $final -Description "SecUre: lista de reputación $($f.Name)"
        $summary += "$($f.Name)=$n"
    }
    $activeNames = @($active | ForEach-Object { $_.Name -replace '[^A-Za-z0-9]', '' })
    Get-NetFirewallRule -Name 'SecUre-Feed-*' -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -match '^SecUre-Feed-([A-Za-z0-9]+)-(In|Out)-\d+$') {
            if ($activeNames -notcontains $Matches[1]) { Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue }
        }
    }
    Update-SUState @{ LastFeedUpdate = (Get-SUNowText) }
    $msg = if ($summary) { "Listas de reputación actualizadas: $($summary -join ', ')" } else { 'Listas de reputación desactivadas.' }
    Write-SULog $msg
    return $msg
}
