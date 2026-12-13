# ==========================================================================================
#  Firewall de Windows: conjuntos de reglas de bloqueo gestionados por SecUre
#  Todas las reglas viven en el grupo "SecUre" y su nombre empieza por "SecUre-".
# ==========================================================================================

function Set-SUFirewallRuleSet {
    # Crea/actualiza las reglas <Prefijo>-In-001.. (y -Out-) repartiendo las direcciones en bloques.
    param(
        [Parameter(Mandatory)][string]$Prefix,
        [string[]]$Addresses,
        [string]$Description = 'Regla gestionada por SecUre'
    )
    $cfg = Get-SUConfig
    $chunkSize = [Math]::Max(100, [int]$cfg.Firewall.MaxAddressesPerRule)
    $addrs = @($Addresses | Where-Object { $_ } | Select-Object -Unique)
    $directions = @('Inbound')
    if ($cfg.Firewall.BlockOutbound) { $directions += 'Outbound' }
    $wanted = @{}
    foreach ($dir in $directions) {
        $tag = if ($dir -eq 'Inbound') { 'In' } else { 'Out' }
        for ($i = 0; ($i * $chunkSize) -lt $addrs.Count; $i++) {
            $from = $i * $chunkSize
            $to = [Math]::Min($from + $chunkSize, $addrs.Count) - 1
            $chunk = @($addrs[$from..$to])
            $name = '{0}-{1}-{2:D3}' -f $Prefix, $tag, ($i + 1)
            $wanted[$name] = $true
            try {
                $existing = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
                if ($existing) {
                    Set-NetFirewallRule -Name $name -RemoteAddress $chunk -Enabled True -Action Block -Direction $dir -ErrorAction Stop
                } else {
                    New-NetFirewallRule -Name $name -DisplayName $name -Group 'SecUre' -Description $Description `
                        -Direction $dir -Action Block -RemoteAddress $chunk -Profile Any -Enabled True -ErrorAction Stop | Out-Null
                }
            } catch {
                Write-SULog "Error creando la regla $name : $($_.Exception.Message)" -Level Error
            }
        }
    }
    foreach ($tag in 'In', 'Out') {
        Get-NetFirewallRule -Name "$Prefix-$tag-*" -ErrorAction SilentlyContinue |
            Where-Object { -not $wanted.ContainsKey($_.Name) } |
            ForEach-Object { Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue }
    }
    return $addrs.Count
}

function Remove-SUFirewallRuleSet {
    param([Parameter(Mandatory)][string]$Prefix)
    foreach ($tag in 'In', 'Out') {
        Get-NetFirewallRule -Name "$Prefix-$tag-*" -ErrorAction SilentlyContinue | ForEach-Object { Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue }
    }
}

function Get-SUFirewallRuleCount {
    # Número de reglas de SecUre con la API COM (rápido incluso con miles de reglas de otras herramientas)
    try {
        $n = 0
        foreach ($r in (New-Object -ComObject HNetCfg.FwPolicy2).Rules) { if ($r.Grouping -eq 'SecUre') { $n++ } }
        return $n
    } catch { return @(Get-SUFirewallRules).Count }
}

function Get-SUFirewallRules {
    return @(Get-NetFirewallRule -Group 'SecUre' -ErrorAction SilentlyContinue)
}

function Remove-SUAllFirewallRules {
    # Botón de emergencia: quita TODAS las reglas de SecUre (no borra listas ni configuración)
    Get-NetFirewallRule -Group 'SecUre' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-SULog 'Se han eliminado todas las reglas de Firewall de SecUre (emergencia).' -Level Warning
}

function Get-SUFirewallLogPaths {
    $paths = @()
    foreach ($p in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
        if ($p.LogFileName) { $paths += [Environment]::ExpandEnvironmentVariables($p.LogFileName) }
    }
    return @($paths | Select-Object -Unique)
}

function Test-SUFirewallLoggingEnabled {
    # Configuración EFECTIVA (ActiveStore: incluye GPO y netsh), igual que la comprobación del ajuste de Hardening.
    # Sin -PolicyStore se lee solo la configuración local guardada, que puede decir "NotConfigured" aunque el log esté activo.
    try { $p = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) } catch { $p = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue) }
    return (@($p | Where-Object { [string]$_.LogBlocked -eq 'True' }).Count -gt 0)
}

function Test-SURuleHealth {
    # Comprueba que nadie haya borrado o desactivado las reglas de SecUre; si es así, las restaura y avisa.
    $cfg = Get-SUConfig
    $rules = Get-SUFirewallRules
    $names = @{}
    foreach ($r in $rules) { $names[$r.Name] = $r }

    $disabled = @($rules | Where-Object { $_.Enabled -ne 'True' })
    if ($disabled.Count -gt 0) {
        $disabled | ForEach-Object { Enable-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue }
        Send-SUAlert -Severity Critical -Category 'Manipulación' -Title 'Reglas de SecUre desactivadas' `
            -Message ("Alguien desactivó {0} regla(s) de SecUre. Se han vuelto a activar: {1}" -f $disabled.Count, (($disabled | Select-Object -First 5 -ExpandProperty Name) -join ', '))
    }

    $needBlock = @((Get-SUBlockList).Entries | Where-Object { $_ -and -not (Test-SUExternalEntry $_) }).Count -gt 0
    if ($needBlock -and -not $names.ContainsKey('SecUre-Block-In-001')) {
        Send-SUAlert -Severity Critical -Category 'Manipulación' -Title 'Reglas de bloqueo eliminadas' -Message 'Las reglas SecUre-Block fueron eliminadas externamente. Restaurando.'
        Sync-SUBlockRules
    }
    if ($cfg.Geo.Enabled) {
        $missing = @()
        foreach ($cc in @($cfg.Geo.Countries)) {
            if (-not $cc) { continue }
            $zone = Join-Path (Get-SUPath 'Geo') ("{0}.zone" -f $cc.ToLower())
            if ((Test-Path $zone) -and -not $names.ContainsKey("SecUre-Geo-$($cc.ToUpper())-In-001")) { $missing += $cc }
        }
        if ($missing.Count -gt 0) {
            Send-SUAlert -Severity Critical -Category 'Manipulación' -Title 'Reglas de países eliminadas' -Message ("Faltan reglas de: {0}. Restaurando desde caché." -f ($missing -join ', '))
            Update-SUGeoRules -UseCache | Out-Null
        }
    }
}
