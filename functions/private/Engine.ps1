# ==========================================================================================
#  Motor de vigilancia: tarea programada como SYSTEM que ejecuta el ciclo de detección
# ==========================================================================================


function Get-SUEngineScriptPath { return (Join-Path (Get-SUPath 'Bin') 'secure.ps1') }

function Install-SUEngine {
    Initialize-SUEnvironment
    $bin = Get-SUEngineScriptPath
    if ($sync.ScriptPath -and (Test-Path $sync.ScriptPath)) {
        if ((Resolve-Path $sync.ScriptPath).Path -ne $bin) { Copy-Item -LiteralPath $sync.ScriptPath -Destination $bin -Force }
    } else {
        # Ejecutado con "irm | iex": no hay archivo, se descarga la misma versión publicada
        Invoke-WebRequest -Uri $sync.SourceUrl -OutFile $bin -UseBasicParsing
    }
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$bin`" -Engine"
    $triggers = @(
        (New-ScheduledTaskTrigger -AtStartup),
        # Vigilante: si el motor muere, se relanza en 5 minutos (MultipleInstances IgnoreNew evita duplicados)
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5))
    )
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName 'SecUre Engine' -TaskPath '\' -Action $action -Trigger $triggers -Principal $principal -Settings $settings `
        -Description 'SecUre: motor de detección y bloqueo automático' -Force | Out-Null
    Stop-ScheduledTask -TaskName 'SecUre Engine' -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName 'SecUre Engine'
    Install-SUShortcuts
    try { Set-SUTrayTask -Enabled ([bool](Get-SUConfig).Ui.StartAtLogon) } catch { Write-SULog "No se pudo crear la tarea de la bandeja: $($_.Exception.Message)" -Level Warning }
    Update-SUState @{ InstalledRelease = (Get-SUFileRelease -Path $bin) }
    Write-SULog "SecUre instalado en $bin (release $(Get-SUFileRelease -Path $bin)) y motor arrancado."
}

function Uninstall-SUEngine {
    param([switch]$RemoveRules, [switch]$RemoveData)
    Stop-ScheduledTask -TaskName 'SecUre Engine' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'SecUre Engine' -Confirm:$false -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*SecUre\bin\secure.ps1*-Engine*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Remove-SUShortcuts
    Set-SUTrayTask -Enabled $false
    if ($RemoveRules) { Remove-SUAllFirewallRules }
    if ($RemoveData) { Remove-Item -LiteralPath (Get-SUPath 'Root') -Recurse -Force -ErrorAction SilentlyContinue }
    Write-SULog 'Motor desinstalado.'
}

function Start-SUEngineTask { Start-ScheduledTask -TaskName 'SecUre Engine' }

function Stop-SUEngineTask {
    Stop-ScheduledTask -TaskName 'SecUre Engine' -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*secure.ps1*-Engine*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Get-SUEngineTaskInfo {
    # Estado de la tarea con la API COM del Programador (milisegundos; Get-ScheduledTask tarda casi 1 s)
    try {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $t = $svc.GetFolder('\').GetTask('SecUre Engine')
        $name = switch ([int]$t.State) { 1 { 'Disabled' } 2 { 'Queued' } 3 { 'Ready' } 4 { 'Running' } default { 'Unknown' } }
        return [pscustomobject]@{ State = $name }
    } catch {
        if ($_.Exception.HResult -eq -2147024894) { return $null }   # 0x80070002: la tarea no existe
        $task = Get-ScheduledTask -TaskName 'SecUre Engine' -ErrorAction SilentlyContinue
        if ($task) { return [pscustomobject]@{ State = [string]$task.State } }
        return $null
    }
}

function Get-SUEngineStatus {
    $task = Get-SUEngineTaskInfo
    $state = Get-SUState
    $hb = Get-SUStateDate 'Heartbeat'
    $interval = [int](Get-SUConfig).Engine.IntervalSeconds
    # Con el latido por paso, más de 3 min sin latido = un paso atascado o el proceso colgado
    $limit = [Math]::Max(180, $interval * 4)
    $age = if ($hb -ne [datetime]::MinValue) { ((Get-Date) - $hb).TotalSeconds } else { [double]::MaxValue }
    $alive = $age -lt $limit
    $running = $task -and [string]$task.State -eq 'Running'
    $step = [string]$state.CurrentStep
    $bg = [string]$state.BackgroundTask
    $hung = $false
    $text = if (-not $task) { 'No instalado' }
    elseif ($alive) { if ($bg) { "Activo (en segundo plano: $bg)" } else { 'Activo' } }
    elseif ($running -and $hb -eq [datetime]::MinValue) { 'Arrancando' }
    elseif ($running) { $hung = $true; "Sin respuesta desde las $($hb.ToString('HH:mm')) (paso: $step)" }
    else { "Detenido ($($task.State))" }
    return [pscustomobject]@{
        Installed = [bool]$task
        TaskState = if ($task) { [string]$task.State } else { '' }
        Alive     = $alive
        Hung      = $hung
        Heartbeat = $hb
        Step      = $step
        Background = $bg
        Text      = $text
    }
}

function Set-SUHeartbeat {
    # Latido del motor: se guarda al empezar cada paso (no solo al acabar el ciclo), con el nombre del paso.
    # Solo lo escribe el proceso del motor: un ciclo lanzado desde la ventana no debe hacerlo parecer vivo.
    param([string]$Step)
    if ($sync.Mode -ne 'Engine' -or $global:SUBackgroundJob) { return }
    # Un fallo al guardar el latido nunca debe parar el ciclo (se reintenta en el siguiente paso)
    try { Update-SUState @{ Heartbeat = (Get-SUNowText); CurrentStep = $Step } } catch { Write-SULog "No se pudo guardar el latido: $($_.Exception.Message)" -Level Warning }
}

function Invoke-SUStep {
    param([string]$Name, [scriptblock]$Action)
    Set-SUHeartbeat -Step $Name
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { return (& $Action) }
    catch { Write-SULog "Error en '$Name': $($_.Exception.Message)" -Level Error; return $null }
    finally { if ($sw.Elapsed.TotalSeconds -ge 60) { Write-SULog ("El paso '{0}' tardó {1:N0} s." -f $Name, $sw.Elapsed.TotalSeconds) -Level Warning } }
}

function Get-SUSlowTasks {
    # Tareas pesadas que tocan (integridad, países, listas, base IP->país y bloqueos existentes)
    $cfg = Get-SUConfig
    $now = Get-Date
    $due = @()
    $lastInt = Get-SUStateDate 'LastIntegrity'
    if ($cfg.Integrity.Enabled -and (($now - $lastInt).TotalMinutes -ge [int]$cfg.Integrity.IntervalMinutes -or (Get-SUStateDate 'IntegrityRequested') -gt $lastInt)) { $due += 'Integridad' }
    $lastPer = Get-SUStateDate 'LastPersistenceScan'
    if (($now - $lastPer).TotalMinutes -ge [Math]::Max(5, [int]$cfg.Malware.PersistenceMinutes) -or (Get-SUStateDate 'PersistenceRequested') -gt $lastPer) { $due += 'Persistencia' }
    if ($cfg.Hardening.Enforce -and @($cfg.Hardening.Applied | Where-Object { $_ }).Count -and ($now - (Get-SUStateDate 'LastHardeningCheck')).TotalMinutes -ge [Math]::Max(5, [int]$cfg.Hardening.EnforceMinutes)) { $due += 'Hardening' }
    if ($cfg.Geo.Enabled -and ($now - (Get-SUStateDate 'LastGeoUpdate')).TotalHours -ge [int]$cfg.Geo.RefreshHours) { $due += 'Geobloqueo' }
    if ($cfg.Feeds.Enabled -and ($now - (Get-SUStateDate 'LastFeedUpdate')).TotalHours -ge [int]$cfg.Feeds.RefreshHours) { $due += 'Listas' }
    if (($now - (Get-SUStateDate 'LastExternalSync')).TotalMinutes -ge [Math]::Max(5, [int]$cfg.Firewall.ExistingRulesMinutes)) { $due += 'Existentes' }
    return $due
}

function Invoke-SUSlowTasks {
    param([string[]]$Tasks)
    $r = [ordered]@{}
    foreach ($t in $Tasks) {
        switch ($t) {
            'Integridad' { $r.Integridad = @(Invoke-SUStep 'Integridad' { Invoke-SUIntegrityCheck } | Where-Object { $_ }).Count }
            'Geobloqueo' { Invoke-SUStep 'Geobloqueo' { Update-SUGeoRules -Refresh } | Out-Null }
            'Hardening' { $r.Hardening = Invoke-SUStep 'Mantener hardening' { Invoke-SUHardeningEnforce } }
            'Persistencia' { $r.Persistencia = Invoke-SUStep 'Ubicaciones de arranque' { Invoke-SUPersistenceScan } }
            'Listas' { Invoke-SUStep 'Listas de reputación' { Update-SUFeedRules } | Out-Null }
            'Existentes' {
                # Base IP->país (se descarga/actualiza aquí, no en la detección), IPs ya bloqueadas por otras reglas y país/detalle
                Invoke-SUStep 'Base IP->país' { [void](Get-SUIpCountryDb -Family 'v4'); if (@((Get-SUBlockList).Entries | Where-Object { $_ -and ([string]$_.Ip).Contains(':') }).Count) { [void](Get-SUIpCountryDb -Family 'v6') } } | Out-Null
                $r.Existentes = Invoke-SUStep 'Bloqueos existentes' { Sync-SUExternalBlocks }
                Invoke-SUStep 'Detalle de bloqueos' { Update-SUBlockDetails } | Out-Null
            }
        }
    }
    return $r
}

function Update-SUSlowJob {
    # Motor: las tareas pesadas van en un hilo aparte para que la detección (cada 30 s) no se pare mientras tanto.
    if ($sync.SlowJob) {
        $job = $sync.SlowJob
        $mins = ((Get-Date) - $job.Started).TotalMinutes
        if (-not $job.Handle.IsCompleted -and $mins -lt 30) { return }
        if (-not $job.Handle.IsCompleted) {
            Write-SULog "Tareas en segundo plano ($($job.Name)) atascadas más de 30 min: se cancelan." -Level Error
            try { $job.PS.Stop() } catch {}
        } else {
            try {
                $res = @($job.PS.EndInvoke($job.Handle))[-1]
                # Los archivos de arranque se encolan para VirusTotal aquí, en el hilo del motor (la cola no es compartida)
                if ($res -and $res.Contains('Persistencia') -and $res.Persistencia) { foreach ($p in @($res.Persistencia.Paths)) { Add-SUVtQueue -Path $p.Path -Source $p.Source } }
            } catch { Write-SULog "Error en segundo plano ($($job.Name)): $($_.Exception.Message)" -Level Error }
        }
        Stop-SURunspaceJob $job
        $sync.SlowJob = $null
        Update-SUState @{ BackgroundTask = '' }
    }
    $due = @(Get-SUSlowTasks)
    if ($due.Count -eq 0) { return }
    $job = Start-SURunspaceJob -ArgumentList (, $due) -ScriptBlock {
        param($tasks)
        $ErrorActionPreference = 'Stop'
        $global:SUBackgroundJob = $true   # variable propia de este hilo ($sync es compartido)
        Invoke-SUSlowTasks -Tasks $tasks
    }
    $job.Name = $due -join ', '
    $job.Started = Get-Date
    $sync.SlowJob = $job
    Update-SUState @{ BackgroundTask = $job.Name; BackgroundStarted = (Get-SUNowText) }
}

function Invoke-SUEngineCycle {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = [ordered]@{}
    $r.Expirados = Invoke-SUStep 'Expiración' { Remove-SUExpiredBlocks }
    $r.Logs = Invoke-SUStep 'Archivos de log' { Invoke-SULogFileScan }
    $r.FuerzaBruta = Invoke-SUStep 'Fuerza bruta' { Invoke-SUBruteForceScan }
    $r.DDoS = Invoke-SUStep 'DDoS' { Invoke-SUDdosScan }
    $r.Escaneo = Invoke-SUStep 'Escaneo de puertos' { Invoke-SUPortScanScan }
    $r.Intrusion = Invoke-SUStep 'Intrusión' { Invoke-SUIntrusionScan }
    if ((Get-SUSysmonStatus).Running) { $r.Sysmon = Invoke-SUStep 'Sysmon' { Invoke-SUSysmonScan } }
    $r.Procesos = Invoke-SUStep 'Procesos nuevos' { Invoke-SUProcessSweep }
    if ($sync.Mode -eq 'Engine') {
        Invoke-SUStep 'Tareas en segundo plano' { Update-SUSlowJob } | Out-Null
    } else {
        # Ciclo lanzado a mano desde la ventana o -RunOnce: todo en este mismo hilo
        $slow = Invoke-SUSlowTasks -Tasks @(Get-SUSlowTasks)
        foreach ($k in $slow.Keys) { $r[$k] = $slow[$k] }
        if ($slow.Contains('Persistencia') -and $slow.Persistencia) { foreach ($p in @($slow.Persistencia.Paths)) { Add-SUVtQueue -Path $p.Path -Source $p.Source } }
        Invoke-SUVtQueue -MaxSeconds 20 | Out-Null
    }
    Invoke-SUStep 'Salud de reglas' { Test-SURuleHealth } | Out-Null
    Invoke-SUStep 'Mantenimiento' { Limit-SUEventsFile } | Out-Null
    $sw.Stop()
    $st = @{ LastCycleMs = [int]$sw.ElapsedMilliseconds; LastCycle = $r }
    if ($sync.Mode -eq 'Engine') { $st.Heartbeat = Get-SUNowText; $st.CurrentStep = 'En espera' }
    Update-SUState $st
    return $r
}

function Start-SUEngine {
    Initialize-SUEnvironment
    $created = $false
    $engineMutex = New-Object System.Threading.Mutex($true, 'Global\SecUreEngineInstance', [ref]$created)
    if (-not $created) { Write-SULog 'Ya hay un motor en ejecución; saliendo.'; return }
    Write-SULog "Motor SecUre $($sync.Version) iniciado (PID $PID)."
    Send-SUAlert -Severity Info -Category 'Motor' -Title 'Motor iniciado' -Message "SecUre vigilando $env:COMPUTERNAME."
    try {
        while ($true) {
            $cfg = Get-SUConfig
            if ($cfg.Engine.Enabled) {
                try { Invoke-SUEngineCycle | Out-Null } catch { Write-SULog "Error en el ciclo: $($_.Exception.Message)" -Level Error }
            } else {
                Update-SUState @{ Heartbeat = (Get-SUNowText) }
            }
            # Actualización automática: si se instala una versión nueva, el motor se reinicia con ella
            if (Invoke-SUStep 'Actualizaciones' { Invoke-SUAutoUpdate }) {
                Write-SULog 'Reiniciando el motor con la versión nueva...'
                Restart-SUEngineDeferred
                break
            }
            $until = (Get-Date).AddSeconds([Math]::Max(10, [int]$cfg.Engine.IntervalSeconds))
            $rt = 0
            if ($cfg.Engine.Enabled) { try { $rt = Update-SURealtime } catch { Write-SULog "Tiempo real: $($_.Exception.Message)" -Level Error } }
            if ($rt -gt 0) {
                # Entre vuelta y vuelta se atienden los eventos en el momento en que llegan
                try { Wait-SURealtime -Until $until } catch { Write-SULog "Error en tiempo real: $($_.Exception.Message)" -Level Error; Start-Sleep -Seconds 5 }
            } else {
                Start-Sleep -Seconds ([Math]::Max(1, [int]($until - (Get-Date)).TotalSeconds))
            }
        }
    } finally {
        Stop-SURealtime
        $engineMutex.ReleaseMutex(); $engineMutex.Dispose()
    }
}
