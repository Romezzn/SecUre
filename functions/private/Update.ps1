# ==========================================================================================
#  Instalación en el equipo y actualizaciones automáticas desde las releases de GitHub
# ==========================================================================================

function Get-SUReleaseNumber {
    # 'v1.0.0.26.12.13-r9' -> 9. Una compilación local (sin release) devuelve 0.
    param([string]$Tag)
    if ($Tag -match '-r(\d+)$') { return [int]$Matches[1] }
    return 0
}

function Get-SUFileRelease {
    # Release grabada dentro de un secure.ps1 ya descargado
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    # Está al principio del archivo: se leen solo las primeras líneas y se cierra el archivo siempre
    $sr = $null
    try {
        $sr = New-Object IO.StreamReader($Path)
        for ($i = 0; $i -lt 400 -and -not $sr.EndOfStream; $i++) {
            $l = $sr.ReadLine()
            if ($l -match '^\$sync\.Release\s*=\s*''([^'']*)''') { return $Matches[1] }
        }
    } catch {} finally { if ($sr) { $sr.Dispose() } }
    return ''
}

function Get-SUReleaseApiUrl {
    # https://github.com/<dueño>/<repo>/releases/latest/download/secure.ps1 -> API de la última release
    if ([string]$sync.SourceUrl -match 'github\.com/([^/]+)/([^/]+)/releases') { return "https://api.github.com/repos/$($Matches[1])/$($Matches[2])/releases/latest" }
    throw "No se reconoce el origen de las actualizaciones: $($sync.SourceUrl)"
}

function Get-SULatestRelease {
    $headers = @{ 'User-Agent' = 'SecUre-Updater'; 'Accept' = 'application/vnd.github+json' }
    $r = Invoke-RestMethod -Uri (Get-SUReleaseApiUrl) -Headers $headers -TimeoutSec 30 -UseBasicParsing
    $asset = @($r.assets | Where-Object { $_.name -eq 'secure.ps1' }) | Select-Object -First 1
    if (-not $asset) { throw "La release $($r.tag_name) no contiene secure.ps1." }
    $digest = ''
    if ($asset.PSObject.Properties['digest'] -and [string]$asset.digest -match '^sha256:([0-9a-fA-F]{64})$') { $digest = $Matches[1].ToUpperInvariant() }
    return [pscustomobject]@{
        Tag       = [string]$r.tag_name
        Number    = Get-SUReleaseNumber ([string]$r.tag_name)
        Url       = [string]$asset.browser_download_url
        Sha256    = $digest
        Published = [string]$r.published_at
    }
}

function Test-SUScriptFile {
    # Un secure.ps1 descargado solo se instala si es PowerShell válido de SecUre y de la release esperada
    param([Parameter(Mandatory)][string]$Path, [string]$ExpectedTag, [string]$Sha256)
    if ($Sha256) {
        $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        if ($h -ne $Sha256) { throw "La descarga no coincide con la huella publicada por GitHub ($h)." }
    }
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "La descarga no es un script válido: $($errors[0].Message)" }
    $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false) | ForEach-Object { $_.Name })
    foreach ($f in 'Start-SUEngine', 'Install-SUEngine', 'Invoke-SUAutoUpdate') {
        if ($names -notcontains $f) { throw "La descarga no parece SecUre (falta $f)." }
    }
    if ($ExpectedTag -and (Get-SUFileRelease -Path $Path) -ne $ExpectedTag) { throw "La descarga no es la release $ExpectedTag." }
}

function Install-SUUpdate {
    <#
      Descarga la última release, la comprueba y sustituye el SecUre instalado (bin\secure.ps1).
      La versión anterior se guarda como secure.ps1.bak. Devuelve la release instalada o $null si ya era la última.
    #>
    param([switch]$Force)
    $latest = Get-SULatestRelease
    $bin = Get-SUEngineScriptPath
    $installed = Get-SUReleaseNumber (Get-SUFileRelease -Path $bin)
    if (-not $Force -and $installed -ge $latest.Number) { return $null }
    $tmp = "$bin.download"
    try {
        Invoke-WebRequest -Uri $latest.Url -OutFile $tmp -UseBasicParsing -TimeoutSec 120 -Headers @{ 'User-Agent' = 'SecUre-Updater' }
        Test-SUScriptFile -Path $tmp -ExpectedTag $latest.Tag -Sha256 $latest.Sha256
        if (Test-Path -LiteralPath $bin) { Copy-Item -LiteralPath $bin -Destination "$bin.bak" -Force }
        Move-Item -LiteralPath $tmp -Destination $bin -Force
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    Update-SUState @{ InstalledRelease = $latest.Tag; LastUpdate = (Get-SUNowText) }
    Write-SULog "SecUre actualizado a la release $($latest.Tag)."
    return $latest
}

function Restart-SUEngineDeferred {
    # Arranca de nuevo la tarea del motor unos segundos después de que este proceso termine
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    Start-Process -FilePath $ps -WindowStyle Hidden -ArgumentList '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 8; Start-ScheduledTask -TaskName ''SecUre Engine''"'
}

function Invoke-SUAutoUpdate {
    <#
      Motor: busca actualizaciones cada Update.CheckHours. Si instala una, devuelve $true y el motor se reinicia
      con la versión nueva. Una compilación local (sin número de release) no se actualiza sola.
    #>
    $cfg = Get-SUConfig
    if (-not $cfg.Update.Auto) { return $false }
    if ((Get-SUReleaseNumber $sync.Release) -eq 0) { return $false }
    $last = Get-SUStateDate 'LastUpdateCheck'
    if (((Get-Date) - $last).TotalHours -lt [Math]::Max(1, [int]$cfg.Update.CheckHours)) { return $false }
    Update-SUState @{ LastUpdateCheck = (Get-SUNowText) }
    try {
        $new = Install-SUUpdate
    } catch {
        # Sin red (p. ej. recién arrancado el servidor): se reintenta en una hora
        $retry = (Get-Date).AddHours(1 - [Math]::Max(1, [int]$cfg.Update.CheckHours)).ToString('s')
        Update-SUState @{ LastUpdateCheck = $retry }
        Write-SULog "No se pudo comprobar o instalar la actualización: $($_.Exception.Message)" -Level Warning
        return $false
    }
    if (-not $new) { return $false }
    Send-SUAlert -Severity Info -Category 'Motor' -Title 'SecUre actualizado' -Message "Instalada la release $($new.Tag) (antes $($sync.Release)). El motor se reinicia con la versión nueva."
    return $true
}

function Get-SUShortcutPaths {
    return @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\SecUre.lnk'),
        (Join-Path $env:PUBLIC 'Desktop\SecUre.lnk')
    )
}

function Install-SUShortcuts {
    # Accesos directos (menú Inicio y escritorio) que abren el SecUre instalado como administrador
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $bin = Get-SUEngineScriptPath
    $shell = New-Object -ComObject WScript.Shell
    foreach ($lnk in (Get-SUShortcutPaths)) {
        try {
            $dir = Split-Path $lnk
            if (-not (Test-Path $dir)) { continue }
            $s = $shell.CreateShortcut($lnk)
            $s.TargetPath = $ps
            $s.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$bin`""
            $s.WorkingDirectory = Split-Path $bin
            $s.IconLocation = "$env:SystemRoot\System32\shell32.dll,47"
            $s.Description = 'SecUre: seguridad para Windows Server'
            $s.Save()
            # Marca "Ejecutar como administrador" (byte 0x15, bit 0x20 del .lnk)
            $b = [IO.File]::ReadAllBytes($lnk)
            $b[0x15] = $b[0x15] -bor 0x20
            [IO.File]::WriteAllBytes($lnk, $b)
        } catch { Write-SULog "No se pudo crear el acceso directo $lnk : $($_.Exception.Message)" -Level Warning }
    }
}

function Remove-SUShortcuts {
    foreach ($lnk in (Get-SUShortcutPaths)) { Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue }
}

function Start-SUInstalledGui {
    # Abre la ventana desde el SecUre instalado (tras actualizar); con -Tray arranca oculto en la bandeja
    param([switch]$Tray)
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $extra = if ($Tray) { ' -Tray' } else { '' }
    Start-Process -FilePath $ps -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Get-SUEngineScriptPath)`"$extra"
}

function Set-SUTrayTask {
    <#
      Tarea "SecUre Bandeja": al iniciar sesión un administrador, SecUre arranca oculto en la bandeja del sistema
      (con permisos elevados, sin pedir confirmación de UAC en cada inicio de sesión).
    #>
    param([bool]$Enabled)
    if (-not $Enabled) { Unregister-ScheduledTask -TaskName 'SecUre Bandeja' -Confirm:$false -ErrorAction SilentlyContinue; return }
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $bin = Get-SUEngineScriptPath
    $admins = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value
    $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$bin`" -Tray"
    $principal = New-ScheduledTaskPrincipal -GroupId $admins -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel
    Register-ScheduledTask -TaskName 'SecUre Bandeja' -TaskPath '\' -Action $action -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Principal $principal -Settings $settings `
        -Description 'SecUre: icono en la bandeja del sistema con avisos de las alertas' -Force | Out-Null
}

function Get-SUUpdateInfo {
    # Ventana: qué release se está ejecutando, cuál está instalada y cuál es la última publicada
    $r = [ordered]@{ Running = [string]$sync.Release; Installed = ''; Latest = $null; Error = '' }
    $r.Installed = Get-SUFileRelease -Path (Get-SUEngineScriptPath)
    try { $r.Latest = Get-SULatestRelease } catch { $r.Error = $_.Exception.Message }
    return [pscustomobject]$r
}
