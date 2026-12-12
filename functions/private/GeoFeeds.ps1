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
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Path, [switch]$UseCache)
    if ($UseCache -and (Test-Path $Path)) { return $true }
    try {
        $tmp = "$Path.download"
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -TimeoutSec 120 -UserAgent 'SecUre/1.0 (Windows Server)'
        if ((Get-Item $tmp).Length -gt 0) { Move-Item -LiteralPath $tmp -Destination $Path -Force }
        return $true
    } catch {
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
        if (Get-SURemoteFile -Url ($cfg.Geo.SourceUrlV6 -f $cc) -Path $f6 -UseCache:$UseCache) { $nets += ConvertFrom-SUNetList -Path $f6 }
    }
    return $nets
}

function Update-SUGeoRules {
    # Descarga los rangos de cada país seleccionado y regenera las reglas SecUre-Geo-XX-*.
    param([switch]$UseCache)
    $cfg = Get-SUConfig
    $selected = @()
    if ($cfg.Geo.Enabled) { $selected = @($cfg.Geo.Countries | Where-Object { $_ } | ForEach-Object { $_.ToUpper() }) }
    $exclusions = Get-SUExclusionRanges
    $summary = @()
    foreach ($cc in $selected) {
        $nets = @(Get-SUCountryNetworks -Code $cc -UseCache:$UseCache)
        if ($nets.Count -eq 0) { Write-SULog "País $cc sin rangos descargados." -Level Warning; continue }
        $final = Remove-SURangeExclusions -Entries $nets -Exclusions $exclusions
        $n = Set-SUFirewallRuleSet -Prefix "SecUre-Geo-$cc" -Addresses $final -Description "SecUre: geobloqueo del país $cc"
        $summary += "$cc=$n"
    }
    # Quitar reglas de países que ya no están seleccionados
    Get-NetFirewallRule -Name 'SecUre-Geo-*' -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -match '^SecUre-Geo-([A-Z]{2})-') {
            if ($selected -notcontains $Matches[1]) { Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue }
        }
    }
    Update-SUState @{ LastGeoUpdate = (Get-SUNowText) }
    $msg = if ($summary) { "Geobloqueo actualizado: $($summary -join ', ')" } else { 'Geobloqueo desactivado / sin países.' }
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

function Find-SUIpCountry {
    # Busca en la caché local de zonas a qué país (de los descargados) pertenece una IP
    param([Parameter(Mandatory)][string]$Ip)
    $r = ConvertTo-SUIpv4Range $Ip
    if (-not $r) { return $null }
    foreach ($f in @(Get-ChildItem (Get-SUPath 'Geo') -Filter '*.zone' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.v6.zone' })) {
        foreach ($line in [IO.File]::ReadLines($f.FullName)) {
            $z = ConvertTo-SUIpv4Range $line.Trim()
            if ($z -and $r[0] -ge $z[0] -and $r[0] -le $z[1]) { return $f.BaseName.ToUpper() }
        }
    }
    return $null
}
