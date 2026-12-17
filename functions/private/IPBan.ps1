# ==========================================================================================
#  Migración desde IPBan: importa sus bloqueos, excepciones, lista negra y ajustes para dejar de usarlo
# ==========================================================================================

function Get-SUIPBanInfo {
    # ¿Está IPBan instalado? Devuelve servicio, carpeta, ajustes leídos y nº de IPs que bloquean sus reglas.
    $info = [ordered]@{ Installed = $false; Running = $false; ServiceName = ''; Folder = ''; Settings = @{}; Prefix = 'IPBan_'; Blocked = 0 }
    $svc = Get-Service -Name 'IPBAN', 'IPBan*', 'DigitalRuby*' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc) {
        $info.Installed = $true
        $info.Running = ([string]$svc.Status -eq 'Running')
        $info.ServiceName = $svc.Name
        try {
            $img = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)" -Name ImagePath -ErrorAction Stop).ImagePath
            if ($img -match '^"([^"]+)"' -or $img -match '^(\S+)') { $info.Folder = Split-Path -Parent $Matches[1] }
        } catch {}
    }
    if (-not $info.Folder) {
        foreach ($d in "$env:ProgramFiles\IPBan", "${env:ProgramFiles(x86)}\IPBan", 'C:\IPBan') { if ($d -and (Test-Path -LiteralPath (Join-Path $d 'ipban.config'))) { $info.Folder = $d; $info.Installed = $true; break } }
    }
    if ($info.Folder) { $info.Settings = Read-SUIPBanSettings -Folder $info.Folder }
    if ($info.Settings['FirewallRulePrefix']) { $info.Prefix = [string]$info.Settings['FirewallRulePrefix'] }
    try {
        $found = Get-SUExternalBlockedAddresses
        $info.Blocked = @($found.Keys | Where-Object { @($found[$_] | Where-Object { $_.Name -like "$($info.Prefix)*" }).Count }).Count
        if ($info.Blocked -gt 0) { $info.Installed = $true }
    } catch {}
    return [pscustomobject]$info
}

function Read-SUIPBanSettings {
    # appSettings de ipban.config y ipban.override.config (el override manda)
    param([string]$Folder)
    $out = @{}
    foreach ($name in 'ipban.config', 'ipban.override.config') {
        $p = Join-Path $Folder $name
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            [xml]$x = Get-Content -LiteralPath $p -Raw -Encoding UTF8
            foreach ($a in @($x.SelectNodes('//appSettings/add'))) { if ($a.key) { $out[[string]$a.key] = [string]$a.value } }
        } catch { Write-SULog "No se pudo leer $p : $($_.Exception.Message)" -Level Warning }
    }
    return $out
}

function ConvertFrom-SUIPBanTimeSpan {
    # Formato de IPBan DD:HH:MM:SS -> minutos (0 si no se entiende)
    param([string]$Text)
    $p = @($Text.Trim() -split ':' | ForEach-Object { [int]0 + ($_ -replace '[^\d]', '') })
    if ($p.Count -eq 4) { return ($p[0] * 1440 + $p[1] * 60 + $p[2] + [Math]::Ceiling($p[3] / 60)) }
    if ($p.Count -eq 3) { return ($p[0] * 60 + $p[1] + [Math]::Ceiling($p[2] / 60)) }
    return 0
}

function Get-SUIPBanListEntries {
    # Listas de IPBan (Whitelist/Blacklist): separadas por comas o líneas; "valor?comentario" -> valor
    param([string]$Text)
    return @($Text -split '[,\r\n]' | ForEach-Object { ($_ -split '\?')[0].Trim() } | Where-Object { $_ })
}

function Import-SUIPBan {
    <#
      Importa de IPBan:
        - las IPs que bloquean sus reglas (pasan a ser bloqueos de SecUre, con la duración de IPBan);
        - su lista blanca (excepciones, también nombres DNS) y su lista negra (bloqueos permanentes y usuarios trampa);
        - con -Settings, sus ajustes: intentos y periodo, duraciones, usuarios permitidos y programa al bloquear.
      Devuelve un texto con el resumen.
    #>
    param([switch]$Settings)
    $info = Get-SUIPBanInfo
    $s = $info.Settings
    $cfg = Get-SUConfig -NoCache
    $res = [ordered]@{ Bloqueos = 0; Excepciones = 0; ListaNegra = 0; Trampa = 0; Ajustes = @() }
    # 1) Excepciones (antes que los bloqueos para no importar IPs que deben quedar libres)
    foreach ($w in (Get-SUIPBanListEntries ([string]$s['Whitelist']))) {
        try { if (Add-SUWhitelist -Address $w -Comment 'Importado de IPBan') { $res.Excepciones++ } } catch { Write-SULog "IPBan: excepción no válida '$w'." -Level Warning }
    }
    $protected = Get-SUProtectedNetworks
    # 2) Bloqueos de sus reglas
    $banMinutes = @(([string]$s['BanTime']) -split ',' | ForEach-Object { ConvertFrom-SUIPBanTimeSpan $_ } | Where-Object { $_ -gt 0 })
    $mins = if ($banMinutes.Count) { $banMinutes[0] } else { [int]$cfg.BruteForce.BlockMinutes }
    $found = Get-SUExternalBlockedAddresses
    $nets = @($found.Keys | Where-Object { @($found[$_] | Where-Object { $_.Name -like "$($info.Prefix)*" }).Count })
    $expires = (Get-Date).AddMinutes($mins).ToString('s')
    $mk = {
        param([string]$Net, [string]$Why, $Exp)
        $country = $null; try { $country = Find-SUIpCountry -Ip $Net -NoDownload } catch {}
        [pscustomobject]@{
            Ip = $Net; Reason = $Why; Summary = $Why; Source = 'IPBan (importado)'; Country = $country
            Details = [ordered]@{ Que = 'IP bloqueada por IPBan e importada a SecUre.'; Quien = "IP/red: $Net`nPaís: $(Get-SUCountryLabel $country)"
                Cuando = "Importada: $(ConvertTo-SUDateText (Get-SUNowText))"; PorQue = $Why
                Accion = $(if ($Exp) { "Bloqueada hasta el $(ConvertTo-SUDateText $Exp) (la duración de IPBan)." } else { 'Bloqueada de forma permanente.' }) }
            Created = Get-SUNowText; Expires = $Exp; Offenses = 1
        }
    }
    $black = @(Get-SUIPBanListEntries ([string]$s['Blacklist']))
    $blackNets = @($black | ForEach-Object { ConvertTo-SUCleanNetwork $_ } | Where-Object { $_ })
    $blackUsers = @($black | Where-Object { -not (ConvertTo-SUCleanNetwork $_) -and -not (Test-SUHostName $_) } | ForEach-Object { Format-SUUserName $_ } | Where-Object { $_ })
    $counts = Invoke-SULocked {
        $data = Get-SUBlockList
        $entries = New-Object System.Collections.Generic.List[object]
        foreach ($e in @($data.Entries | Where-Object { $_ })) { $entries.Add($e) }
        $byIp = @{}; foreach ($e in $entries) { $byIp[[string]$e.Ip] = $e }
        $nb = 0; $nl = 0
        foreach ($n in $nets) {
            if (Test-SUProtectedIp -Ip (Get-SUFirstAddress $n) -Protected $protected) { continue }
            $new = & $mk $n 'Bloqueada por IPBan (fuerza bruta). Importada a SecUre.' $expires
            if ($byIp.ContainsKey($n)) {
                $old = $byIp[$n]
                # Solo se convierten las que SecUre conocía únicamente por la regla de IPBan
                if (-not ($old.PSObject.Properties['ExternalRules'] -and $old.ExternalRules)) { continue }
                [void]$entries.Remove($old)
            }
            $entries.Add($new); $byIp[$n] = $new; $nb++
        }
        foreach ($n in $blackNets) {
            if ($byIp.ContainsKey($n) -or (Test-SUProtectedIp -Ip (Get-SUFirstAddress $n) -Protected $protected)) { continue }
            $new = & $mk $n 'Lista negra de IPBan. Importada a SecUre.' $null
            $entries.Add($new); $byIp[$n] = $new; $nl++
        }
        if ($nb -or $nl) { $data.Entries = $entries.ToArray(); Save-SUBlockList -Data $data }
        return @($nb, $nl)
    }
    $res.Bloqueos = [int]$counts[0]; $res.ListaNegra = [int]$counts[1]
    if ($res.Bloqueos -or $res.ListaNegra) { Sync-SUBlockRules | Out-Null }
    # 3) Usuarios de su lista negra -> usuarios trampa; 4) ajustes
    $cfg = Get-SUConfig -NoCache
    $traps = @($cfg.BruteForce.TrapUsers | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    foreach ($u in $blackUsers) { if ($traps -notcontains $u) { $traps += $u; $res.Trampa++ } }
    $cfg.BruteForce.TrapUsers = @($traps)
    if ($Settings) {
        $fails = 0
        if ([int]::TryParse([string]$s['FailedLoginAttemptsBeforeBan'], [ref]$fails) -and $fails -gt 0) {
            $cfg.BruteForce.SlowThreshold = $fails; $res.Ajustes += "intentos antes de bloquear: $fails"
            $exp = ConvertFrom-SUIPBanTimeSpan ([string]$s['ExpireTime'])
            if ($exp -gt 0) { $cfg.BruteForce.SlowWindowHours = [int][Math]::Max(1, [Math]::Round($exp / 60)); $res.Ajustes += "en un periodo de $($cfg.BruteForce.SlowWindowHours) h" }
            if ($fails -lt [int]$cfg.BruteForce.Threshold) { $cfg.BruteForce.Threshold = $fails }
        }
        if ($banMinutes.Count) {
            $cfg.BruteForce.BlockMinutes = $banMinutes[0]; $res.Ajustes += "primer bloqueo: $(ConvertTo-SUDurationText $banMinutes[0])"
            if ($banMinutes.Count -gt 1) { $cfg.BruteForce.RepeatBlockMinutes = @($banMinutes[1..($banMinutes.Count - 1)]); $res.Ajustes += "reincidencias: $((@($banMinutes[1..($banMinutes.Count - 1)]) | ForEach-Object { ConvertTo-SUDurationText $_ }) -join ', ')" }
        }
        $allowed = @(Get-SUIPBanListEntries ([string]$s['UserNameWhitelist']) | ForEach-Object { Format-SUUserName $_ } | Where-Object { $_ })
        if ($allowed.Count) { $cfg.BruteForce.AllowedUsers = $allowed; $res.Ajustes += "usuarios permitidos: $($allowed -join ', ')" }
        $au = 0; if ([int]::TryParse([string]$s['FailedLoginAttemptsBeforeBanUserNameWhitelist'], [ref]$au) -and $au -gt 0) { $cfg.BruteForce.AllowedUsersThreshold = $au }
        foreach ($k in @(@('ProcessToRunOnBan', 'RunOnBan'), @('ProcessToRunOnUnban', 'RunOnUnban'))) {
            $v = [string]$s[$k[0]]
            if ($v) {
                # IPBan: "programa|argumentos" con ###IPADDRESS###
                $parts = $v -split '\|', 2
                $line = ('"{0}" {1}' -f $parts[0].Trim(), $(if ($parts.Count -gt 1) { $parts[1] } else { '' })).Trim().Replace('###IPADDRESS###', '{ip}').Replace('###SOURCE###', '{source}')
                $cfg.Firewall.($k[1]) = $line; $res.Ajustes += "programa al $(if ($k[1] -eq 'RunOnBan') { 'bloquear' } else { 'desbloquear' })"
            }
        }
        if ([string]$s['ClearFailedLoginsOnSuccessfulLogin'] -eq 'true') { $cfg.BruteForce.ClearOnSuccess = $true; $res.Ajustes += 'olvidar fallos tras un inicio correcto' }
    }
    Save-SUConfig -Config $cfg
    $txt = "Importado de IPBan: $($res.Bloqueos) IP(s) bloqueadas, $($res.Excepciones) excepción(es), $($res.ListaNegra) de su lista negra, $($res.Trampa) usuario(s) trampa."
    if ($res.Ajustes) { $txt += "`nAjustes: $($res.Ajustes -join '; ')." }
    Write-SULog $txt
    return $txt
}

function Disable-SUIPBan {
    # Tras importar: detiene y desactiva el servicio de IPBan y quita sus reglas de bloqueo (SecUre ya las tiene)
    $info = Get-SUIPBanInfo
    $done = @()
    if ($info.ServiceName) {
        try { Stop-Service -Name $info.ServiceName -Force -ErrorAction Stop; $done += 'servicio detenido' } catch { Write-SULog "IPBan: no se pudo detener el servicio: $($_.Exception.Message)" -Level Warning }
        try { Set-Service -Name $info.ServiceName -StartupType Disabled -ErrorAction Stop; $done += 'inicio desactivado' } catch {}
    }
    $n = 0
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $names = @($fw.Rules | Where-Object { $_.Action -eq 0 -and ([string]$_.Name) -like "$($info.Prefix)*" } | ForEach-Object { [string]$_.Name } | Select-Object -Unique)
    foreach ($name in $names) { try { $fw.Rules.Remove($name); $n++ } catch {} }
    if ($n) { $done += "$n regla(s) de bloqueo de IPBan quitadas" }
    # Lo que SecUre aún tuviera apuntado como "regla de IPBan" deja de existir
    try { Sync-SUExternalBlocks | Out-Null } catch {}
    $txt = if ($done) { "IPBan: $($done -join ', '). Ya puedes desinstalarlo desde Aplicaciones." } else { 'IPBan no está instalado o no había nada que desactivar.' }
    Write-SULog $txt
    return $txt
}
