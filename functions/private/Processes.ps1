# ==========================================================================================
#  Procesos excluidos: programas de confianza (p. ej. IPBan) cuyas acciones no generan alertas
#  (reglas de Firewall que crean/cambian, servicios que instalan, etc.)
# ==========================================================================================

function Get-SUProcessExclusions {
    $d = Read-SUJson -Path (Get-SUPath 'Processes')
    if (-not $d) { $d = [pscustomobject]@{} }
    foreach ($k in 'Entries', 'LearnedRules') {
        if (-not $d.PSObject.Properties[$k]) { $d | Add-Member -NotePropertyName $k -NotePropertyValue @() -Force }
    }
    return $d
}

function Save-SUProcessExclusions {
    param([Parameter(Mandatory)]$Data)
    Write-SUJson -Path (Get-SUPath 'Processes') -Object ([ordered]@{
            Entries      = @($Data.Entries | Where-Object { $_ })
            LearnedRules = @($Data.LearnedRules | Where-Object { $_ } | Select-Object -Last 5000)
        })
}

function ConvertTo-SUProcessPath {
    # Normaliza una ruta de programa: quita comillas y argumentos ("C:\x\y.exe" -k -> c:\x\y.exe), variables de entorno y \??\
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $v = [Environment]::ExpandEnvironmentVariables($Value.Trim()) -replace '^\\\?\?\\', ''
    if ($v -match '^"([^"]+)"') { $v = $Matches[1] }
    elseif ($v -match '^(.+?\.(exe|dll|ps1|bat|cmd|com|sys))(\s|$)') { $v = $Matches[1] }
    $v = $v.Trim()
    if ($v -eq '' -or $v -eq '-' -or $v -eq 'System') { return $null }
    return $v.ToLowerInvariant()
}

function Get-SUAlertProcesses {
    # Procesos que aparecen en una alerta: campo Processes (alertas nuevas) o deducidos del mensaje (antiguas)
    param([Parameter(Mandatory)]$Alert)
    $out = @()
    if ($Alert.PSObject.Properties['Processes'] -and $Alert.Processes) { $out += @($Alert.Processes) }
    $msg = [string]$Alert.Message
    foreach ($f in 'ModifyingApplication', 'ProcessName', 'NewProcessName', 'Application', 'ImagePath') {
        if ($msg -match ([regex]::Escape($f) + '=([^;]+)')) { $out += $Matches[1] }
    }
    return @($out | ForEach-Object { ConvertTo-SUProcessPath $_ } | Where-Object { $_ } | Select-Object -Unique)
}

function Find-SUExcludedProcess {
    # Devuelve la exclusión que coincide con alguno de los procesos (ruta completa o solo nombre del .exe)
    param([string[]]$Processes, $Exclusions)
    if (-not $Exclusions) { $Exclusions = Get-SUProcessExclusions }
    $entries = @($Exclusions.Entries | Where-Object { $_ })
    if ($entries.Count -eq 0) { return $null }
    foreach ($p in @($Processes | ForEach-Object { ConvertTo-SUProcessPath $_ } | Where-Object { $_ })) {
        $leaf = Split-Path $p -Leaf
        foreach ($e in $entries) {
            $x = [string]$e.Path
            if ($x.Contains('\')) { if ($p -eq $x) { return $e } }
            elseif ($leaf -eq $x) { return $e }
        }
    }
    return $null
}

function Add-SUProcessExclusion {
    param([Parameter(Mandatory)][string]$Path, [string]$Comment = '')
    $p = ConvertTo-SUProcessPath $Path
    if (-not $p) { throw "Proceso no válido: $Path" }
    $added = Invoke-SULocked {
        $d = Get-SUProcessExclusions
        if (@($d.Entries | Where-Object { $_ -and $_.Path -eq $p }).Count) { return $false }
        $d.Entries = @($d.Entries | Where-Object { $_ }) + [pscustomobject]@{ Path = $p; Comment = $Comment; Added = (Get-SUNowText) }
        Save-SUProcessExclusions -Data $d
        return $true
    }
    if ($added) { Write-SULog "Proceso excluido de las alertas: $p ($Comment)" }
    return $added
}

function Remove-SUProcessExclusion {
    param([Parameter(Mandatory)][string[]]$Path)
    Invoke-SULocked {
        $d = Get-SUProcessExclusions
        $d.Entries = @($d.Entries | Where-Object { $_ -and $Path -notcontains $_.Path })
        Save-SUProcessExclusions -Data $d
    } | Out-Null
    Write-SULog ("Procesos quitados de exclusiones: {0}" -f ($Path -join ', '))
}

function Add-SULearnedRules {
    # Reglas de Firewall creadas/cambiadas por un proceso excluido: la comprobación de integridad las ignora
    param([string[]]$Rules)
    $Rules = @($Rules | Where-Object { $_ })
    if ($Rules.Count -eq 0) { return }
    Invoke-SULocked {
        $d = Get-SUProcessExclusions
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($r in @($d.LearnedRules)) { if ($r) { [void]$set.Add([string]$r) } }
        $n = $set.Count
        foreach ($r in $Rules) { [void]$set.Add($r) }
        if ($set.Count -ne $n) { $d.LearnedRules = @($set); Save-SUProcessExclusions -Data $d }
    } | Out-Null
}
