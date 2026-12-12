# ==========================================================================================
#  Hardening: ajustes definidos en config/tweaks.json (mismo formato que los tweaks de WinUtil)
# ==========================================================================================

function Get-SUTweaks {
    $t = Get-SUEmbeddedConfig 'tweaks'
    return @(foreach ($p in $t.PSObject.Properties) { $p.Value | Add-Member -NotePropertyName Key -NotePropertyValue $p.Name -Force -PassThru })
}

function Set-SURegistryValue {
    param([string]$Path, [string]$Name, [string]$Type, [string]$Value)
    if ($Value -eq '<RemoveEntry>') {
        Remove-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
        return
    }
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    $v = switch ($Type) { 'DWord' { [int]$Value } 'QWord' { [long]$Value } default { $Value } }
    Set-ItemProperty -Path $Path -Name $Name -Type $Type -Value $v -Force
}

function Invoke-SUTweak {
    param([Parameter(Mandatory)][string]$Key, [switch]$Undo)
    $tw = Get-SUTweaks | Where-Object { $_.Key -eq $Key }
    if (-not $tw) { throw "Ajuste desconocido: $Key" }
    foreach ($r in @($tw.Registry | Where-Object { $_ })) {
        $val = if ($Undo) { $r.OriginalValue } else { $r.Value }
        Set-SURegistryValue -Path $r.Path -Name $r.Name -Type $r.Type -Value $val
    }
    $scripts = if ($Undo) { @($tw.UndoScript) } else { @($tw.InvokeScript) }
    foreach ($s in ($scripts | Where-Object { $_ })) {
        & ([scriptblock]::Create($s))
    }
    $verb = if ($Undo) { 'Deshecho' } else { 'Aplicado' }
    Write-SULog "$verb ajuste de hardening: $($tw.Content)"
}

function Invoke-SUTweaks {
    # Aplica/deshace varios ajustes y lleva a la linea base de integridad solo lo que ellos cambian,
    # para que SecUre no se alerte de sus propios cambios
    param([Parameter(Mandatory)][string[]]$Keys, [switch]$Undo)
    $cats = @('FirewallProfiles', 'LocalUsers', 'Services', 'SecurityRegistry', 'AuditPolicy', 'Defender')
    $haveBase = Test-Path (Get-SUPath 'Baseline')
    $before = $null
    if ($haveBase) { try { $before = Get-SUSystemSnapshot -Categories $cats } catch {} }
    $errs = @()
    foreach ($k in $Keys) { try { Invoke-SUTweak -Key $k -Undo:$Undo } catch { $errs += "$k : $($_.Exception.Message)" } }
    if ($before) {
        try {
            $after = Get-SUSystemSnapshot -Categories $cats
            $verb = if ($Undo) { 'deshechos' } else { 'aplicados' }
            Update-SUBaselineDelta -Before $before -After $after -Reason "ajustes de hardening $verb desde SecUre" | Out-Null
        } catch { Write-SULog "No se pudo actualizar la linea base tras los ajustes: $($_.Exception.Message)" -Level Warning }
    }
    return , $errs
}

function Test-SUTweak {
    # $true aplicado, $false no aplicado, $null desconocido
    param([Parameter(Mandatory)]$Tweak)
    try {
        if ($Tweak.Check) { return [bool](& ([scriptblock]::Create($Tweak.Check))) }
        $regs = @($Tweak.Registry | Where-Object { $_ })
        if ($regs.Count -eq 0) { return $null }
        foreach ($r in $regs) {
            $cur = $null
            try { $cur = (Get-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction Stop).($r.Name) } catch {}
            if ([string]$cur -ne [string]$r.Value) { return $false }
        }
        return $true
    } catch { return $null }
}

function Get-SUTweakStatus {
    $h = @{}
    foreach ($t in (Get-SUTweaks)) { $h[$t.Key] = Test-SUTweak -Tweak $t }
    return $h
}
