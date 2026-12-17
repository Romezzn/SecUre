# ==========================================================================================
#  Núcleo: rutas, JSON, bloqueo entre procesos, registro, configuración y estado
# ==========================================================================================

function Get-SUPath {
    param([Parameter(Mandatory)][string]$Name)
    $base = Join-Path $env:ProgramData 'SecUre'
    switch ($Name) {
        'Root'      { return $base }
        'Config'    { return (Join-Path $base 'config.json') }
        'Whitelist' { return (Join-Path $base 'whitelist.json') }
        'Processes' { return (Join-Path $base 'processes.json') }
        'Blocked'   { return (Join-Path $base 'blocked.json') }
        'State'     { return (Join-Path $base 'state.json') }
        'Baseline'  { return (Join-Path $base 'baseline.json') }
        'Events'    { return (Join-Path $base 'events.jsonl') }
        'LogDir'    { return (Join-Path $base 'logs') }
        'Log'       { return (Join-Path $base 'logs\secure.log') }
        'Geo'       { return (Join-Path $base 'geo') }
        'Feeds'     { return (Join-Path $base 'feeds') }
        'Bin'       { return (Join-Path $base 'bin') }
        'Secrets'   { return (Join-Path $base 'secrets.json') }
        'VtCache'   { return (Join-Path $base 'virustotal.json') }
        'Quarantine' { return (Join-Path $base 'quarantine') }
        'QuarantineIndex' { return (Join-Path $base 'quarantine\index.json') }
        default     { throw "Ruta desconocida: $Name" }
    }
}

function Get-SUEmbeddedConfig {
    # Devuelve una copia nueva (deserializada) de un JSON embebido por Compile.ps1
    param([Parameter(Mandatory)][string]$Name)
    if (-not $sync.configJson.ContainsKey($Name)) { throw "Configuración embebida no encontrada: $Name" }
    return ($sync.configJson[$Name] | ConvertFrom-Json)
}

function Read-SUJson {
    param([Parameter(Mandatory)][string]$Path, $Default = $null)
    if (-not [IO.File]::Exists($Path)) {
        # Puede estar justo en mitad de un reemplazo de otro proceso: se mira otra vez un instante después
        $seen = $false
        foreach ($wait in 20, 40, 80) { Start-Sleep -Milliseconds $wait; if ([IO.File]::Exists($Path)) { $seen = $true; break } }
        if (-not $seen) { return $Default }
    }
    try {
        # Lectura que deja a otro proceso reemplazar el archivo a la vez (el motor guarda mientras la ventana lee)
        $raw = $null
        for ($try = 1; $null -eq $raw; $try++) {
            $fs = $null
            try {
                $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
                $raw = $sr.ReadToEnd()
            } catch [System.IO.FileNotFoundException] {
                if ($try -ge 5) { return $Default }
                Start-Sleep -Milliseconds (30 * $try)
            } catch {
                if ($try -ge 5) { throw }
                Start-Sleep -Milliseconds (30 * $try)
            } finally { if ($fs) { $fs.Dispose() } }
        }
        if ([string]::IsNullOrWhiteSpace($raw)) { return $Default }
        return ($raw | ConvertFrom-Json)
    } catch {
        Write-SULog "No se pudo leer $Path : $($_.Exception.Message)" -Level Error
        return $Default
    }
}

function Write-SUJson {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 12
    # Nombre temporal único: en el motor varios hilos (mismo PID) pueden guardar el mismo archivo a la vez
    $tmp = "$Path.$PID.$([guid]::NewGuid().ToString('N').Substring(0, 8)).tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
    # Reemplazo atómico (File.Replace); si el destino aún no existe, File.Move. Reintentos si otro lo tiene abierto.
    for ($try = 1; ; $try++) {
        try {
            # [NullString]::Value: sin copia de seguridad (con $null PowerShell pasaría "" y falla)
            if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) } else { [IO.File]::Move($tmp, $Path) }
            return
        } catch {
            if ($try -ge 8) {
                try { [IO.File]::Delete($tmp) } catch {}
                throw
            }
            Start-Sleep -Milliseconds (40 * $try)
        }
    }
}

function Test-SUIsObject {
    param($Value)
    return ($null -ne $Value -and $Value.GetType().FullName -eq 'System.Management.Automation.PSCustomObject')
}

function New-SUSessionState {
    # Estado inicial de un hilo de fondo: todas las funciones *-SU* y $sync
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($f in (Get-ChildItem function: | Where-Object { $_.Name -like '*-SU*' })) {
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($f.Name, $f.Definition)))
    }
    $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry('sync', $sync, $null)))
    return $iss
}

function Initialize-SURunspacePool {
    # Ventana: hilos de fondo reutilizables. Crear un runspace nuevo en cada refresco cuesta ~0,5 s en el hilo de la UI.
    if ($sync.Pool) { return }
    $pool = [runspacefactory]::CreateRunspacePool(1, 4, (New-SUSessionState), $Host)
    $pool.ApartmentState = 'STA'
    $pool.Open()
    $sync.Pool = $pool
}

function Start-SURunspaceJob {
    # Ejecuta un scriptblock en segundo plano con todas las funciones *-SU* y $sync. Devuelve @{ PS; RS; Handle }.
    # Usa el pool de la ventana si existe; si no (motor), un runspace propio.
    param([Parameter(Mandatory)][scriptblock]$ScriptBlock, [object[]]$ArgumentList = @())
    $ps = [powershell]::Create()
    $rs = $null
    if ($sync.Pool -and [string]$sync.Pool.RunspacePoolStateInfo.State -eq 'Opened') {
        $ps.RunspacePool = $sync.Pool
    } else {
        $rs = [runspacefactory]::CreateRunspace((New-SUSessionState))
        $rs.ApartmentState = 'STA'
        $rs.ThreadOptions = 'ReuseThread'
        $rs.Open()
        $ps.Runspace = $rs
    }
    [void]$ps.AddScript($ScriptBlock.ToString())
    foreach ($a in $ArgumentList) { [void]$ps.AddArgument($a) }
    return @{ PS = $ps; RS = $rs; Handle = $ps.BeginInvoke() }
}

function Stop-SURunspaceJob {
    param($Job)
    if (-not $Job) { return }
    try { $Job.PS.Dispose() } catch {}
    if ($Job.RS) { try { $Job.RS.Close(); $Job.RS.Dispose() } catch {} }
}

function Invoke-SULocked {
    # Mutex global compartido por la GUI y el motor (SYSTEM) para no pisarse los archivos de datos
    param([Parameter(Mandatory)][scriptblock]$ScriptBlock, [int]$TimeoutMs = 60000)
    $mutex = $null
    try {
        $sec = New-Object System.Security.AccessControl.MutexSecurity
        foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
            $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($id, 'FullControl', 'Allow')))
        }
        $created = $false
        $mutex = New-Object System.Threading.Mutex($false, 'Global\SecUreDataLock', [ref]$created, $sec)
    } catch {
        try { $mutex = [System.Threading.Mutex]::OpenExisting('Global\SecUreDataLock') } catch { $mutex = $null }
    }
    $acquired = $false
    try {
        if ($mutex) {
            try { $acquired = $mutex.WaitOne($TimeoutMs) } catch [System.Threading.AbandonedMutexException] { $acquired = $true }
            if (-not $acquired) { throw 'Tiempo de espera agotado esperando el bloqueo de datos de SecUre.' }
        }
        return (& $ScriptBlock)
    } finally {
        if ($mutex) {
            if ($acquired) { try { $mutex.ReleaseMutex() } catch {} }
            $mutex.Dispose()
        }
    }
}

function Write-SULog {
    param([string]$Message, [ValidateSet('Info', 'Warning', 'Error', 'Debug')][string]$Level = 'Info')
    $line = '{0} [{1,-7}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpper(), $Message
    try {
        $path = Get-SUPath 'Log'
        $dir = Split-Path $path
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ((Test-Path $path) -and ((Get-Item $path).Length -gt 10MB)) {
            try { if ([IO.File]::Exists("$path.1")) { [IO.File]::Replace($path, "$path.1", [NullString]::Value) } else { [IO.File]::Move($path, "$path.1") } } catch {}
        }
        [IO.File]::AppendAllText($path, $line + [Environment]::NewLine, (New-Object Text.UTF8Encoding($false)))
    } catch {}
    if ($sync.Mode -eq 'Cli') {
        $color = switch ($Level) { 'Warning' { 'Yellow' } 'Error' { 'Red' } 'Debug' { 'DarkGray' } default { 'Gray' } }
        Write-Host $line -ForegroundColor $color
    }
}

function Read-SUFileTail {
    # Lee las últimas líneas de un archivo aunque otro proceso lo tenga abierto (pfirewall.log, logs)
    param([Parameter(Mandatory)][string]$Path, [long]$MaxBytes = 4MB)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        $skipFirst = $false
        if ($fs.Length -gt $MaxBytes) { [void]$fs.Seek(-$MaxBytes, [IO.SeekOrigin]::End); $skipFirst = $true }
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
        $text = $sr.ReadToEnd()
        $lines = $text -split "`r?`n"
        if ($skipFirst -and $lines.Count -gt 0) { $lines = $lines[1..($lines.Count - 1)] }
        return @($lines | Where-Object { $_ -ne '' })
    } catch {
        return @()
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Merge-SUConfig {
    # Añade a $User las claves nuevas de $Default (para que las actualizaciones no rompan configuraciones viejas)
    param($Default, $User)
    if ($null -eq $User) { return $Default }
    foreach ($p in $Default.PSObject.Properties) {
        $u = $User.PSObject.Properties[$p.Name]
        if ($null -eq $u) {
            $User | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
        } elseif ((Test-SUIsObject $p.Value) -and (Test-SUIsObject $u.Value)) {
            [void](Merge-SUConfig -Default $p.Value -User $u.Value)
        }
    }
    return $User
}

function Get-SUConfig {
    param([switch]$NoCache)
    $path = Get-SUPath 'Config'
    $stamp = if (Test-Path $path) { (Get-Item $path).LastWriteTimeUtc.Ticks } else { 0 }
    if (-not $NoCache -and $script:SUConfigCache -and $script:SUConfigStamp -eq $stamp) { return $script:SUConfigCache }
    $default = Get-SUEmbeddedConfig 'settings'
    $user = Read-SUJson -Path $path
    # Migración: la subida a VirusTotal pasa a estar activada por defecto (solo archivos sospechosos)
    if ($user -and $user.Malware -and -not $user.Malware.PSObject.Properties['UploadOnlySuspicious']) { $user.Malware.UploadUnknown = $true }
    $cfg = Merge-SUConfig -Default $default -User $user
    # Fuentes de fuerza bruta nuevas de esta versión: se añaden a las del usuario (sin tocar las suyas)
    if ($user -and $cfg.BruteForce -and $default.BruteForce) {
        $have = @($cfg.BruteForce.Sources | Where-Object { $_ } | ForEach-Object { [string]$_.Name })
        $extra = @($default.BruteForce.Sources | Where-Object { $have -notcontains [string]$_.Name })
        if ($extra.Count) { $cfg.BruteForce.Sources = @(@($cfg.BruteForce.Sources | Where-Object { $_ }) + $extra) }
    }
    $script:SUConfigCache = $cfg
    $script:SUConfigStamp = $stamp
    return $cfg
}

function Save-SUConfig {
    param([Parameter(Mandatory)]$Config)
    Invoke-SULocked { Write-SUJson -Path (Get-SUPath 'Config') -Object $Config } | Out-Null
    $script:SUConfigCache = $null
}

function Get-SUState {
    $s = Read-SUJson -Path (Get-SUPath 'State')
    if (-not $s) { $s = [pscustomobject]@{} }
    return $s
}

function Update-SUState {
    param([Parameter(Mandatory)][hashtable]$Values)
    Invoke-SULocked {
        $s = Get-SUState
        foreach ($k in $Values.Keys) { $s | Add-Member -NotePropertyName $k -NotePropertyValue $Values[$k] -Force }
        Write-SUJson -Path (Get-SUPath 'State') -Object $s
    } | Out-Null
}

function Get-SUStateDate {
    # Lee una fecha guardada en state.json (o DateTime.MinValue)
    param([string]$Name)
    $s = Get-SUState
    $v = $s.PSObject.Properties[$Name]
    if ($v -and $v.Value) { try { return [datetime]::Parse([string]$v.Value, [Globalization.CultureInfo]::InvariantCulture) } catch {} }
    return [datetime]::MinValue
}

function Initialize-SUEnvironment {
    foreach ($d in 'Root', 'Geo', 'Feeds', 'Bin', 'LogDir', 'Quarantine') {
        $p = Get-SUPath $d
        if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
    $root = Get-SUPath 'Root'
    $marker = Join-Path $root '.acl'
    if (-not (Test-Path $marker)) {
        # Solo Administradores y SYSTEM pueden modificar la configuración (protección contra manipulación)
        & icacls.exe $root /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /T /C /Q | Out-Null
        Set-Content -Path $marker -Value (Get-Date -Format s)
    }
    if (-not (Test-Path (Get-SUPath 'Config'))) { Write-SUJson -Path (Get-SUPath 'Config') -Object (Get-SUEmbeddedConfig 'settings') }
    if (-not (Test-Path (Get-SUPath 'Whitelist'))) { Write-SUJson -Path (Get-SUPath 'Whitelist') -Object ([ordered]@{ Entries = @() }) }
    if (-not (Test-Path (Get-SUPath 'Blocked'))) { Write-SUJson -Path (Get-SUPath 'Blocked') -Object ([ordered]@{ Entries = @(); Offenses = @{} }) }
    try {
        if (-not [Diagnostics.EventLog]::SourceExists('SecUre')) { New-EventLog -LogName Application -Source 'SecUre' }
    } catch {}
}

function ConvertTo-SUDateText {
    param($Value)
    if (-not $Value) { return '' }
    try { return ([datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture)).ToString('yyyy-MM-dd HH:mm') } catch { return [string]$Value }
}

function Get-SUNowText { return (Get-Date).ToString('s') }
