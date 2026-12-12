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
    Write-SULog "Motor instalado en $bin y arrancado."
}

function Uninstall-SUEngine {
    param([switch]$RemoveRules, [switch]$RemoveData)
    Stop-ScheduledTask -TaskName 'SecUre Engine' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'SecUre Engine' -Confirm:$false -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*SecUre\bin\secure.ps1*-Engine*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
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

function Get-SUEngineStatus {
    $task = Get-ScheduledTask -TaskName 'SecUre Engine' -ErrorAction SilentlyContinue
    $hb = Get-SUStateDate 'Heartbeat'
    $interval = [int](Get-SUConfig).Engine.IntervalSeconds
    $alive = ($hb -ne [datetime]::MinValue) -and (((Get-Date) - $hb).TotalSeconds -lt [Math]::Max(180, $interval * 4))
    $text = if (-not $task) { 'No instalado' } elseif ($alive) { 'Activo' } elseif ([string]$task.State -eq 'Running') { 'Arrancando / sin latido' } else { "Detenido ($($task.State))" }
    return [pscustomobject]@{
        Installed = [bool]$task
        TaskState = if ($task) { [string]$task.State } else { '' }
        Alive     = $alive
        Heartbeat = $hb
        Text      = $text
    }
}

function Invoke-SUStep {
    param([string]$Name, [scriptblock]$Action)
    try { return (& $Action) } catch { Write-SULog "Error en '$Name': $($_.Exception.Message)" -Level Error; return $null }
}

function Invoke-SUEngineCycle {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $cfg = Get-SUConfig
    $now = Get-Date
    $r = [ordered]@{}
    $r.Expirados = Invoke-SUStep 'Expiración' { Remove-SUExpiredBlocks }
    $r.FuerzaBruta = Invoke-SUStep 'Fuerza bruta' { Invoke-SUBruteForceScan }
    $r.DDoS = Invoke-SUStep 'DDoS' { Invoke-SUDdosScan }
    $r.Escaneo = Invoke-SUStep 'Escaneo de puertos' { Invoke-SUPortScanScan }
    $r.Intrusion = Invoke-SUStep 'Intrusión' { Invoke-SUIntrusionScan }
    if ($cfg.Integrity.Enabled -and ($now - (Get-SUStateDate 'LastIntegrity')).TotalMinutes -ge [int]$cfg.Integrity.IntervalMinutes) {
        $d = Invoke-SUStep 'Integridad' { Invoke-SUIntegrityCheck }
        $r.Integridad = @($d).Count
    }
    if ($cfg.Geo.Enabled -and ($now - (Get-SUStateDate 'LastGeoUpdate')).TotalHours -ge [int]$cfg.Geo.RefreshHours) {
        Invoke-SUStep 'Geobloqueo' { Update-SUGeoRules } | Out-Null
    }
    if ($cfg.Feeds.Enabled -and ($now - (Get-SUStateDate 'LastFeedUpdate')).TotalHours -ge [int]$cfg.Feeds.RefreshHours) {
        Invoke-SUStep 'Listas de reputación' { Update-SUFeedRules } | Out-Null
    }
    if (($now - (Get-SUStateDate 'LastExternalSync')).TotalMinutes -ge [Math]::Max(5, [int]$cfg.Firewall.ExistingRulesMinutes)) {
        # Base IP->país (se descarga/actualiza aquí, no en la detección), IPs ya bloqueadas por otras reglas y país/detalle de los bloqueos
        Invoke-SUStep 'Base IP->país' { [void](Get-SUIpCountryDb -Family 'v4'); if (@((Get-SUBlockList).Entries | Where-Object { $_ -and ([string]$_.Ip).Contains(':') }).Count) { [void](Get-SUIpCountryDb -Family 'v6') } } | Out-Null
        $r.Existentes = Invoke-SUStep 'Bloqueos existentes' { Sync-SUExternalBlocks }
        Invoke-SUStep 'Detalle de bloqueos' { Update-SUBlockDetails } | Out-Null
    }
    Invoke-SUStep 'Salud de reglas' { Test-SURuleHealth } | Out-Null
    Invoke-SUStep 'Mantenimiento' { Limit-SUEventsFile } | Out-Null
    $sw.Stop()
    Update-SUState @{ Heartbeat = (Get-SUNowText); LastCycleMs = [int]$sw.ElapsedMilliseconds; LastCycle = $r }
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
            Start-Sleep -Seconds ([Math]::Max(10, [int]$cfg.Engine.IntervalSeconds))
        }
    } finally {
        $engineMutex.ReleaseMutex(); $engineMutex.Dispose()
    }
}
