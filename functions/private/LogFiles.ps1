# ==========================================================================================
#  Archivos de log (como IPBan): Exchange, SmarterMail, MailEnable, Apache/Tomcat, RD Web y logs propios.
#  Se leen solo las líneas nuevas de cada archivo; cada línea que encaja es un inicio de sesión fallido.
# ==========================================================================================

function Resolve-SULogFilePaths {
    <#
      Expande rutas con comodines: * en un nombre de carpeta o archivo y ** para "cualquier subcarpeta".
      Varias rutas separadas por |. Solo archivos modificados en los últimos 2 días.
    #>
    param([string]$Path)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($one in @($Path -split '\|' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $parts = $one -split '[\\/]'
        # Carpeta base: hasta el primer trozo con comodín
        $i = 0
        while ($i -lt $parts.Count - 1 -and $parts[$i] -notmatch '[\*\?]') { $i++ }
        $base = ($parts[0..([Math]::Max(0, $i - 1))]) -join '\'
        if ($base -match '^[A-Za-z]:$') { $base += '\' }
        if (-not $base -or -not (Test-Path -LiteralPath $base -PathType Container)) { continue }
        $rest = ($parts[$i..($parts.Count - 1)]) -join '\'
        # Patrón de la ruta completa: ** = cualquier cosa (también \), * = cualquier cosa sin \
        $rx = '^' + [regex]::Escape((Join-Path $base $rest)).Replace('\*\*\\', '(?:.*\\)?').Replace('\*\*', '.*').Replace('\*', '[^\\]*').Replace('\?', '[^\\]') + '$'
        $recurse = $rest.Contains('**') -or $rest.Contains('\')
        $cut = (Get-Date).AddDays(-2)
        try {
            $files = if ($recurse) { Get-ChildItem -LiteralPath $base -File -Recurse -ErrorAction SilentlyContinue } else { Get-ChildItem -LiteralPath $base -File -ErrorAction SilentlyContinue }
            foreach ($f in @($files)) { if ($f.LastWriteTime -ge $cut -and $f.FullName -match $rx) { $out.Add($f.FullName) } }
        } catch {}
    }
    return @($out | Select-Object -Unique)
}

function Read-SULogFileTail {
    # Devuelve las líneas añadidas desde la última lectura (máx. 4 MB por pasada) y la nueva posición
    param([string]$Path, [long]$Position)
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        $len = $fs.Length
        if ($Position -gt $len) { $Position = 0 }   # el archivo se ha vaciado o rotado
        $take = [Math]::Min($len - $Position, 4MB)
        if ($take -le 0) { return @{ Lines = @(); Position = $Position } }
        [void]$fs.Seek($Position, 'Begin')
        $buf = New-Object byte[] $take
        $read = $fs.Read($buf, 0, $take)
        $text = [Text.Encoding]::UTF8.GetString($buf, 0, $read)
        # La última línea puede estar a medio escribir: se deja para la próxima vez
        $lastNl = $text.LastIndexOf("`n")
        if ($lastNl -lt 0) { return @{ Lines = @(); Position = $Position } }
        $complete = $text.Substring(0, $lastNl + 1)
        $used = [Text.Encoding]::UTF8.GetByteCount($complete)
        return @{ Lines = @($complete -split "`r?`n" | Where-Object { $_ }); Position = $Position + $used }
    } catch {
        return @{ Lines = @(); Position = $Position }
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Invoke-SULogFileScan {
    <#
      Lee las líneas nuevas de los archivos de log configurados (BruteForce.LogFiles) y guarda cada fallo
      (IP, usuario, hora) para que el análisis de fuerza bruta los cuente junto a los del visor de eventos.
      La primera vez que ve un archivo empieza por el final: no castiga lo que pasó antes de vigilarlo.
      Devuelve cuántos fallos nuevos ha encontrado.
    #>
    $cfg = Get-SUConfig
    $bf = $cfg.BruteForce
    if (-not $bf.Enabled) { return 0 }
    $sources = @($bf.LogFiles | Where-Object { $_ -and $_.Enabled -and $_.Path -and $_.Pattern })
    if ($sources.Count -eq 0) { return 0 }
    if (-not $sync.LogPositions) { $sync.LogPositions = @{} }
    if ($null -eq $sync.LogFails) { $sync.LogFails = New-Object System.Collections.Generic.List[object] }
    # La lista de archivos se recalcula cada 5 minutos (recorrer carpetas cuesta)
    if (-not $sync.LogFileList -or -not $sync.LogFileListAt -or ((Get-Date) - $sync.LogFileListAt).TotalMinutes -ge 5) {
        $list = @()
        foreach ($src in $sources) { foreach ($f in (Resolve-SULogFilePaths -Path ([string]$src.Path))) { $list += @{ File = $f; Source = $src } } }
        $sync.LogFileList = $list
        $sync.LogFileListAt = Get-Date
    }
    $found = 0
    foreach ($it in @($sync.LogFileList)) {
        $f = $it.File; $src = $it.Source
        if (-not $sync.LogPositions.ContainsKey($f)) {
            try { $sync.LogPositions[$f] = (Get-Item -LiteralPath $f -ErrorAction Stop).Length } catch { $sync.LogPositions[$f] = 0 }
            continue
        }
        $r = Read-SULogFileTail -Path $f -Position ([long]$sync.LogPositions[$f])
        $sync.LogPositions[$f] = $r.Position
        foreach ($line in $r.Lines) {
            $m = [regex]::Match($line, [string]$src.Pattern)
            if (-not $m.Success) { continue }
            $ip = ConvertTo-SUCleanIp $m.Groups['ip'].Value
            if (-not $ip) { continue }
            $user = if ($m.Groups['user'].Success) { Format-SUUserName $m.Groups['user'].Value } else { '' }
            $sync.LogFails.Add([pscustomobject]@{ Ip = $ip; User = $user; Time = (Get-Date); Source = "$($src.Name) (log)" })
            $found++
        }
    }
    # Se guardan solo los del periodo más largo que se analiza (ataques lentos)
    $keepH = [Math]::Max(1, [Math]::Max([int]$bf.SlowWindowHours, [Math]::Ceiling([int]$bf.WindowMinutes / 60)))
    $cut = (Get-Date).AddHours(-$keepH)
    if ($sync.LogFails.Count -and $sync.LogFails[0].Time -lt $cut) {
        $keep = @($sync.LogFails.ToArray() | Where-Object { $_.Time -ge $cut })
        $sync.LogFails = New-Object System.Collections.Generic.List[object]
        foreach ($k in $keep) { $sync.LogFails.Add($k) }
    }
    if ($sync.LogFails.Count -gt 100000) { $sync.LogFails.RemoveRange(0, $sync.LogFails.Count - 100000) }
    return $found
}
