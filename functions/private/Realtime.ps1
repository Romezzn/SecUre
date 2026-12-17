# ==========================================================================================
#  Tiempo real: el motor se suscribe a los registros de eventos y Windows le avisa en el momento
#  en que aparece un evento. La vuelta periódica queda como red de seguridad.
# ==========================================================================================

function Get-SURealtimeSpec {
    <#
      Qué vigilar en cada registro: log -> @{ Ids; Purposes = id -> lista de propósitos }.
      Propósitos: BF:<n> (fuerza bruta, fuente n), IN (intrusión), IG (pedir comprobación de integridad),
      PR (proceso nuevo -> VirusTotal), SY (Sysmon), PE (persistencia nueva -> análisis de arranque).
    #>
    $cfg = Get-SUConfig
    $spec = @{}
    $addId = {
        param([string]$Log, [int[]]$Ids, [string]$Purpose)
        if (-not $spec.ContainsKey($Log)) { $spec[$Log] = @{} }
        foreach ($i in $Ids) {
            if (-not $spec[$Log].ContainsKey($i)) { $spec[$Log][$i] = New-Object System.Collections.Generic.List[string] }
            if (-not $spec[$Log][$i].Contains($Purpose)) { $spec[$Log][$i].Add($Purpose) }
        }
    }
    if ($cfg.BruteForce.Enabled) {
        $n = 0
        foreach ($src in @($cfg.BruteForce.Sources)) {
            if ($src -and $src.Enabled) {
                # Sin número de evento (MySQL, PostgreSQL, formato de IPBan...): todos los eventos del registro (-1)
                $ids = @($src.Id | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [int]$_ })
                if ($ids.Count -eq 0) { $ids = @(-1) }
                & $addId $src.LogName $ids "BF:$n"
            }
            $n++
        }
    }
    if ($cfg.Intrusion.Enabled) {
        foreach ($r in @($cfg.Intrusion.Events | Where-Object { $_ -and $_.Enabled })) { & $addId $r.LogName @($r.Id | ForEach-Object { [int]$_ }) 'IN' }
    }
    if ($cfg.Integrity.Enabled) {
        & $addId 'Security' @(4719, 4720, 4722, 4726, 4728, 4732, 4756, 4698, 4702, 1102) 'IG'
        & $addId 'System' @(7045, 7040) 'IG'
        & $addId 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' @(2003, 2004, 2005, 2006, 2033, 2082) 'IG'
        & $addId 'Microsoft-Windows-Windows Defender/Operational' @(5001, 5007, 5010, 5012) 'IG'
    }
    if ($cfg.Malware.VirusTotalEnabled -and $cfg.Malware.ScanNewProcesses) { & $addId 'Security' @(4688) 'PR' }
    & $addId 'System' @(7045) 'PE'
    & $addId 'Security' @(4698) 'PE'
    & $addId 'Microsoft-Windows-Sysmon/Operational' @(1, 6, 8, 10, 11, 12, 13, 14, 19, 20, 21, 25) 'SY'
    return $spec
}

function Stop-SURealtime {
    foreach ($w in @($sync.RtWatchers)) {
        try { Unregister-Event -SourceIdentifier $w.Id -ErrorAction SilentlyContinue } catch {}
        try { $w.Watcher.Enabled = $false; $w.Watcher.Dispose() } catch {}
    }
    Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like 'SU_RT_*' } | Remove-Event -ErrorAction SilentlyContinue
    $sync.RtWatchers = @()
    $sync.RtSignature = ''
}

function Update-SURealtime {
    # Crea (o rehace si cambió la configuración o apareció un registro nuevo, p. ej. Sysmon) las suscripciones
    $cfg = Get-SUConfig
    if (-not $cfg.Realtime.Enabled) { if ($sync.RtWatchers) { Stop-SURealtime; Write-SULog 'Tiempo real desactivado.' }; return 0 }
    $spec = Get-SURealtimeSpec
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $existing = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $session.GetLogNames()) { [void]$existing.Add($n) }
    $logs = @($spec.Keys | Where-Object { $existing.Contains($_) } | Sort-Object)
    $sig = ($logs | ForEach-Object { $l = $_; "$l=" + ((@($spec[$l].Keys) | Sort-Object | ForEach-Object { "$_" + ':' + ($spec[$l][$_] -join '+') }) -join ',') }) -join ';'
    if ($sig -eq $sync.RtSignature) { return @($sync.RtWatchers).Count }
    Stop-SURealtime
    $list = @()
    $i = 0
    foreach ($log in $logs) {
        $ids = @($spec[$log].Keys | Sort-Object)
        # Un registro con una fuente sin número de evento se vigila entero (una sola suscripción)
        $groups = @()
        if ($ids -contains -1) { $groups += , @('*') }
        else { for ($k = 0; $k -lt $ids.Count; $k += 20) { $groups += , @($ids[$k..([Math]::Min($k + 19, $ids.Count - 1))]) } }
        # XPath limita el número de condiciones: se agrupan de 20 en 20
        foreach ($chunk in $groups) {
            $xp = if ($chunk[0] -eq '*') { '*' } else { '*[System[(' + (($chunk | ForEach-Object { "EventID=$_" }) -join ' or ') + ')]]' }
            try {
                $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xp)
                $w = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($q)
                $id = "SU_RT_$i"
                Register-ObjectEvent -InputObject $w -EventName EventRecordWritten -SourceIdentifier $id -MessageData $log | Out-Null
                $w.Enabled = $true
                $list += @{ Id = $id; Log = $log; Watcher = $w }
                $i++
            } catch { Write-SULog "Tiempo real: no se puede vigilar '$log': $($_.Exception.Message)" -Level Warning }
        }
    }
    $sync.RtWatchers = $list
    $sync.RtSpec = $spec
    $sync.RtSignature = $sig
    Write-SULog "Tiempo real activo: $($list.Count) suscripción(es) en $(@($list | ForEach-Object { $_.Log } | Select-Object -Unique).Count) registro(s)."
    return $list.Count
}

function Read-SURealtimeEvents {
    <#
      Vacía la cola de eventos recibidos y marca qué hay que hacer. Devuelve un hashtable de trabajos pendientes.
      Fuerza bruta: se cuentan los fallos por IP en memoria; al llegar al límite se lanza el análisis completo
      (que es el que decide y bloquea), así el bloqueo llega en uno o dos segundos.
    #>
    $todo = @{}
    $evs = @(Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like 'SU_RT_*' })
    if ($evs.Count -eq 0) { return $todo }
    $cfg = Get-SUConfig
    $bf = $cfg.BruteForce
    if (-not $sync.RtFails) { $sync.RtFails = @{} }
    $win = [Math]::Max(1, [int]$bf.WindowMinutes)
    foreach ($ev in $evs) {
        Remove-Event -EventIdentifier $ev.EventIdentifier -ErrorAction SilentlyContinue
        $rec = $null
        try { $rec = $ev.SourceEventArgs.EventRecord } catch {}
        if (-not $rec) { continue }
        $log = [string]$ev.MessageData
        $purposes = @()
        try { $purposes += @($sync.RtSpec[$log][[int]$rec.Id]) } catch {}
        try { if ($sync.RtSpec[$log].ContainsKey(-1)) { $purposes += @($sync.RtSpec[$log][-1]) } } catch {}
        $purposes = @($purposes | Where-Object { $_ })
        if (-not $purposes.Count) { continue }
        $xml = $null
        foreach ($p in $purposes) {
            switch -Wildcard ($p) {
                'BF:*' {
                    if (-not $xml) { $xml = $rec.ToXml() }
                    $src = @($bf.Sources)[[int]$p.Substring(3)]
                    if ($src.Provider -and @($src.Provider) -notcontains [string]$rec.ProviderName) { break }
                    $m = Get-SUSourceMatch -Source $src -Xml $xml
                    if (-not $m) { break }
                    $ip = $m.Ip
                    # Usuario trampa o no permitido: se bloquea ya, sin esperar al límite
                    if ($m.User -and (Get-SUUserVerdict -Users @($m.User)) -in 'Trampa', 'Ajeno') { $todo.BruteForce = $true; break }
                    $l = $sync.RtFails[$ip]
                    if (-not $l) { $l = New-Object System.Collections.Generic.List[datetime]; $sync.RtFails[$ip] = $l }
                    $now = Get-Date
                    # El mismo intento anotado en dos registros cuenta una vez
                    if ($l.Count -and ($now - $l[$l.Count - 1]).TotalSeconds -lt [Math]::Max(0, [int]$bf.DedupeSeconds)) { break }
                    $l.Add($now)
                    $cut = $now.AddMinutes(-$win)
                    while ($l.Count -and $l[0] -lt $cut) { $l.RemoveAt(0) }
                    if ($l.Count -ge [int]$bf.Threshold) { $todo.BruteForce = $true; $sync.RtFails.Remove($ip) }
                }
                'IN' { $todo.Intrusion = $true }
                'IG' { $todo.Integrity = $true }
                'SY' { $todo.Sysmon = $true }
                'PE' { $todo.Persistence = $true }
                'PR' {
                    if (-not $xml) { $xml = $rec.ToXml() }
                    $path = Get-SUEventDataValue -Xml $xml -Field 'NewProcessName'
                    if ($path) { Add-SUVtQueue -Path $path -Source 'Proceso nuevo' }
                }
            }
        }
        try { $rec.Dispose() } catch {}
    }
    # Limpieza: IPs que dejaron de fallar
    if ($sync.RtFails.Count -gt 5000) { $sync.RtFails = @{} }
    return $todo
}

function Wait-SURealtime {
    <#
      Espera hasta Until atendiendo los eventos al instante. También ejecuta los análisis rápidos (DDoS y escaneo de
      puertos cada FastScanSeconds), pide la comprobación de integridad tras un cambio y procesa la cola de VirusTotal.
    #>
    param([Parameter(Mandatory)][datetime]$Until)
    $cfg = Get-SUConfig
    $fast = [Math]::Max(5, [int]$cfg.Realtime.FastScanSeconds)
    $igDelay = [Math]::Max(5, [int]$cfg.Realtime.IntegrityDelaySeconds)
    if (-not $sync.RtLast) { $sync.RtLast = @{} }
    $due = { param($k, $sec) $t = $sync.RtLast[$k]; return (-not $t -or ((Get-Date) - $t).TotalSeconds -ge $sec) }
    while ((Get-Date) -lt $Until) {
        [void](Wait-Event -Timeout 1 -ErrorAction SilentlyContinue)
        $todo = Read-SURealtimeEvents
        if ($todo.BruteForce -and (& $due 'BF' 2)) { $sync.RtLast.BF = Get-Date; Invoke-SUStep 'Fuerza bruta (tiempo real)' { Invoke-SUBruteForceScan } | Out-Null }
        if ($todo.Intrusion -and (& $due 'IN' 2)) { $sync.RtLast.IN = Get-Date; Invoke-SUStep 'Intrusión (tiempo real)' { Invoke-SUIntrusionScan } | Out-Null }
        elseif ($todo.Intrusion) { $sync.RtPendingIN = $true }
        if ($sync.RtPendingIN -and (& $due 'IN' 2)) { $sync.RtPendingIN = $false; $sync.RtLast.IN = Get-Date; Invoke-SUStep 'Intrusión (tiempo real)' { Invoke-SUIntrusionScan } | Out-Null }
        if ($todo.Sysmon) { $sync.RtPendingSY = $true }
        if ($sync.RtPendingSY -and (& $due 'SY' 2)) { $sync.RtPendingSY = $false; $sync.RtLast.SY = Get-Date; Invoke-SUStep 'Sysmon (tiempo real)' { Invoke-SUSysmonScan } | Out-Null }
        if ($todo.Integrity) { $sync.RtIntegrityAt = (Get-Date).AddSeconds($igDelay) }
        if ($todo.Persistence) { $sync.RtPersistenceAt = (Get-Date).AddSeconds($igDelay) }
        if ($sync.RtIntegrityAt -and (Get-Date) -ge $sync.RtIntegrityAt) {
            $sync.RtIntegrityAt = $null
            Update-SUState @{ IntegrityRequested = (Get-SUNowText) }
            Invoke-SUStep 'Tareas en segundo plano' { Update-SUSlowJob } | Out-Null
        }
        if ($sync.RtPersistenceAt -and (Get-Date) -ge $sync.RtPersistenceAt) {
            $sync.RtPersistenceAt = $null
            Update-SUState @{ PersistenceRequested = (Get-SUNowText) }
            Invoke-SUStep 'Tareas en segundo plano' { Update-SUSlowJob } | Out-Null
        }
        if (& $due 'FAST' $fast) {
            $sync.RtLast.FAST = Get-Date
            Invoke-SUStep 'DDoS' { Invoke-SUDdosScan } | Out-Null
            Invoke-SUStep 'Escaneo de puertos' { Invoke-SUPortScanScan } | Out-Null
            # Archivos de log (Exchange, IIS, correo...): si hay fallos nuevos se decide al momento
            $nLog = Invoke-SUStep 'Archivos de log' { Invoke-SULogFileScan }
            if ([int](@($nLog)[-1]) -gt 0) { $sync.RtLast.BF = Get-Date; Invoke-SUStep 'Fuerza bruta (logs)' { Invoke-SUBruteForceScan -SkipSlow } | Out-Null }
        }
        if ($sync.VtQueue -and $sync.VtQueue.Count) { Invoke-SUStep 'VirusTotal' { Invoke-SUVtQueue -MaxSeconds 3 } | Out-Null }
        # Tras cualquier análisis el estado vuelve a "en espera" (y el latido se renueva cada 15 s)
        if ($todo.Count -or (& $due 'HB' 15) -or ($sync.RtLast.FAST -and ((Get-Date) - $sync.RtLast.FAST).TotalMilliseconds -lt 1500)) { $sync.RtLast.HB = Get-Date; Set-SUHeartbeat -Step 'En espera (tiempo real)' }
    }
}
