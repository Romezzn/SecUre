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
    # Devuelve 'Hecho' o 'Saltado' (ya estaba como se pedía); lanza error si falla
    param([Parameter(Mandatory)][string]$Key, [switch]$Undo)
    $tw = Get-SUTweaks | Where-Object { $_.Key -eq $Key }
    if (-not $tw) { throw "Ajuste desconocido: $Key" }
    $before = Test-SUTweak -Tweak $tw
    if ((-not $Undo -and $before -eq $true) -or ($Undo -and $before -eq $false)) { return 'Saltado' }
    if ($Undo -and @($tw.Registry | Where-Object { $_ }).Count -eq 0 -and @($tw.UndoScript | Where-Object { $_ }).Count -eq 0) {
        if ($tw.NoUndo) { throw [string]$tw.NoUndo }
        throw 'este ajuste no tiene accion de deshacer.'
    }
    foreach ($r in @($tw.Registry | Where-Object { $_ })) {
        $val = if ($Undo) { $r.OriginalValue } else { $r.Value }
        Set-SURegistryValue -Path $r.Path -Name $r.Name -Type $r.Type -Value $val
    }
    $scripts = if ($Undo) { @($tw.UndoScript) } else { @($tw.InvokeScript) }
    foreach ($s in ($scripts | Where-Object { $_ })) {
        # Errores visibles: cmdlets con Stop y comandos nativos (auditpol, netsh) por codigo de salida
        $global:LASTEXITCODE = 0
        $out = & {
            $ErrorActionPreference = 'Stop'
            & ([scriptblock]::Create($s))
        }
        if ($global:LASTEXITCODE -ne 0) {
            $msg = (@($out) | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() }) -join ' '
            throw "fallo '$s' (codigo $global:LASTEXITCODE) $msg"
        }
    }
    $verb = if ($Undo) { 'Deshecho' } else { 'Aplicado' }
    Write-SULog "$verb ajuste de hardening: $($tw.Content)"
    # Comprobar que el cambio ha surtido efecto
    $ok = Test-SUTweak -Tweak $tw
    $bad = if ($Undo) { $ok -eq $true } else { $ok -eq $false }
    if ($bad) {
        $msg = if ($Undo) { 'se ejecuto sin errores pero sigue aplicado.' } else { 'se ejecuto sin errores pero sigue sin aplicarse.' }
        $diag = @()
        if ($tw.Diagnose) { try { $diag = @(& ([scriptblock]::Create($tw.Diagnose)) | ForEach-Object { [string]$_ }) } catch {} }
        if ($diag.Count) { $msg += "`n    " + ($diag -join "`n    ") }
        if (-not $Undo -or -not $diag.Count) { $msg += "`n    Normalmente es porque una directiva de grupo (GPO) del dominio controla este ajuste y lo sobrescribe: revisalo con 'gpresult /h informe.html'." }
        throw $msg
    }
    return 'Hecho'
}

function Get-SUAuditSettings {
    # GUID de subcategoria -> 0 nada, 1 aciertos, 2 errores, 3 ambos (independiente del idioma)
    $h = @{}
    $tmp = Join-Path $env:TEMP ("su-audit-{0}.csv" -f [guid]::NewGuid().ToString('N'))
    try {
        auditpol.exe /backup /file:"$tmp" 2>&1 | Out-Null
        if (Test-Path $tmp) {
            # Columnas por posicion (las cabeceras pueden venir traducidas): 3 = GUID, 6 = valor
            $rows = Get-Content -Path $tmp | Select-Object -Skip 1 | ConvertFrom-Csv -Header 'M', 'T', 'S', 'G', 'I', 'E', 'V'
            foreach ($r in $rows) {
                $g = [string]$r.G
                $v = 0
                if ($g -match '^\{[0-9A-Fa-f-]+\}$' -and [int]::TryParse([string]$r.V, [ref]$v)) { $h[$g.ToUpperInvariant()] = $v }
            }
        }
    } catch {} finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    return $h
}

function Test-SUAuditTweak {
    # Comprueba un ajuste formado por lineas "auditpol /set": $null si no es de ese tipo o no se puede leer
    param([Parameter(Mandatory)]$Tweak, $Current)
    $want = @(foreach ($l in @($Tweak.InvokeScript)) {
            if ([string]$l -match "auditpol\s+/set\s+/subcategory:'?(\{[0-9A-Fa-f-]+\})'?(.*)$") {
                $guid = $Matches[1].ToUpperInvariant(); $opts = $Matches[2]; $v = 0
                if ($opts -match '/success:enable') { $v = $v -bor 1 }
                if ($opts -match '/failure:enable') { $v = $v -bor 2 }
                [pscustomobject]@{ Guid = $guid; Bits = $v }
            }
        })
    if ($want.Count -eq 0) { return $null }
    if (-not $Current) { $Current = Get-SUAuditSettings }
    if ($Current.Count -eq 0) { return $null }
    foreach ($w in $want) {
        if (-not $Current.ContainsKey($w.Guid)) { return $null }
        if (($Current[$w.Guid] -band $w.Bits) -ne $w.Bits) { return $false }
    }
    return $true
}

function Invoke-SUWithBaselineDelta {
    # Ejecuta un cambio hecho por SecUre y lleva a la línea base de integridad solo lo que ese cambio modifica,
    # para que SecUre no se alerte de sus propios cambios. Devuelve la salida de Action.
    param([Parameter(Mandatory)][scriptblock]$Action, [string]$Reason = 'cambio hecho por SecUre')
    $baseCats = @('FirewallProfiles', 'LocalUsers', 'Services', 'SecurityRegistry', 'AuditPolicy', 'Defender', 'ScheduledTasks', 'Autoruns')
    $snapBefore = $null
    if (Test-Path (Get-SUPath 'Baseline')) { try { $snapBefore = Get-SUSystemSnapshot -Categories $baseCats } catch {} }
    try { & $Action }
    finally {
        if ($snapBefore) {
            try { Update-SUBaselineDelta -Before $snapBefore -After (Get-SUSystemSnapshot -Categories $baseCats) -Reason $Reason | Out-Null }
            catch { Write-SULog "No se pudo actualizar la línea base: $($_.Exception.Message)" -Level Warning }
        }
    }
}

function Invoke-SUTweaks {
    <#
      Aplica/deshace varios ajustes sin que integridad los tome por cambios no autorizados. Los que ya están
      como se pide se saltan. Con -Remember se guarda qué ajustes aplicó el usuario, para mantenerlos.
      Devuelve @{ Done; Skipped; Errors } (listas de nombres / textos de error).
    #>
    param([Parameter(Mandatory)][string[]]$Keys, [switch]$Undo, [switch]$Remember)
    $verb = if ($Undo) { 'deshechos' } else { 'aplicados' }
    $names = @{}
    foreach ($t in (Get-SUTweaks)) { $names[$t.Key] = [string]$t.Content }
    $res = @(Invoke-SUWithBaselineDelta -Reason "ajustes de hardening $verb desde SecUre" -Action {
            foreach ($k in $Keys) {
                try { [pscustomobject]@{ Key = $k; Result = [string](Invoke-SUTweak -Key $k -Undo:$Undo); Error = '' } }
                catch { [pscustomobject]@{ Key = $k; Result = 'Error'; Error = $_.Exception.Message } }
            }
        } | Where-Object { $_ -and $_.PSObject.Properties['Key'] })
    $out = [pscustomobject]@{
        Done    = @($res | Where-Object { $_.Result -eq 'Hecho' } | ForEach-Object { $names[$_.Key] })
        Skipped = @($res | Where-Object { $_.Result -eq 'Saltado' } | ForEach-Object { $names[$_.Key] })
        Errors  = @($res | Where-Object { $_.Result -eq 'Error' } | ForEach-Object { "$($names[$_.Key]): $($_.Error)" })
    }
    foreach ($e in $out.Errors) { Write-SULog "Hardening: $e" -Level Error }
    if ($out.Skipped.Count) { Write-SULog "Hardening: ya estaban $verb, se saltan: $($out.Skipped -join '; ')" }
    if ($Remember) {
        $ok = @($res | Where-Object { $_.Result -ne 'Error' } | ForEach-Object { $_.Key })
        $cfg = Get-SUConfig -NoCache
        $applied = [Collections.Generic.List[string]]::new()
        foreach ($k in @($cfg.Hardening.Applied | Where-Object { $_ })) { if (-not $applied.Contains([string]$k)) { $applied.Add([string]$k) } }
        foreach ($k in $ok) { if ($Undo) { [void]$applied.Remove($k) } elseif (-not $applied.Contains($k)) { $applied.Add($k) } }
        $cfg.Hardening.Applied = @($applied)
        Save-SUConfig -Config $cfg
    }
    return $out
}

function Save-SUHardeningSelection {
    # Ventana: guarda qué ajustes están marcados para que no se pierdan al cerrar
    param([string[]]$Keys)
    $cfg = Get-SUConfig -NoCache
    $cfg.Hardening.Selected = @($Keys | Where-Object { $_ })
    $cfg.Hardening.SelectionSaved = $true
    Save-SUConfig -Config $cfg
}

function Invoke-SUHardeningEnforce {
    <#
      Motor: los ajustes que el usuario aplicó desde SecUre se mantienen. Si alguien (o algo) los deshace,
      se vuelven a aplicar y se avisa. Si no se pueden reaplicar (p. ej. una GPO los pisa), se avisa una sola vez.
    #>
    $cfg = Get-SUConfig
    Update-SUState @{ LastHardeningCheck = (Get-SUNowText) }
    $keys = @($cfg.Hardening.Applied | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if (-not $keys.Count) { return 0 }
    $audit = Get-SUAuditSettings
    $tweaks = @(Get-SUTweaks | Where-Object { $keys -contains $_.Key })
    $reverted = @($tweaks | Where-Object { (Test-SUTweak -Tweak $_ -Audit $audit) -eq $false })
    $failing = @((Get-SUState).HardeningFailing | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if (-not $reverted.Count) {
        if ($failing.Count) { Update-SUState @{ HardeningFailing = @() } }
        return 0
    }
    $r = Invoke-SUTweaks -Keys @($reverted | ForEach-Object { $_.Key })
    if ($r.Done.Count) {
        Send-SUAlert -Severity Warning -Category 'Hardening' -Title 'Ajustes de hardening deshechos y restaurados' `
            -Message "Se habían deshecho fuera de SecUre y se han vuelto a aplicar: $($r.Done -join '; ')."
    }
    $nowFailing = @($reverted | Where-Object { $r.Done -notcontains [string]$_.Content } | ForEach-Object { $_.Key })
    $newFail = @($nowFailing | Where-Object { $failing -notcontains $_ })
    if ($newFail.Count -and $r.Errors.Count) {
        Send-SUAlert -Severity Warning -Category 'Hardening' -Title 'No se pueden mantener algunos ajustes de hardening' `
            -Message ("Se deshicieron y no se pueden volver a aplicar (no se volverá a avisar hasta que se arreglen):`n" + ($r.Errors -join "`n"))
    }
    Update-SUState @{ HardeningFailing = @($nowFailing) }
    return $r.Done.Count
}

function Test-SUTweak {
    # $true aplicado, $false no aplicado, $null desconocido
    param([Parameter(Mandatory)]$Tweak, $Audit)
    try {
        if ($Tweak.Check) { return [bool](& ([scriptblock]::Create($Tweak.Check))) }
        $a = Test-SUAuditTweak -Tweak $Tweak -Current $Audit
        if ($null -ne $a) {
            if (-not $a) { return $false }
            if (@($Tweak.Registry | Where-Object { $_ }).Count -eq 0) { return $true }
        }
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
    $audit = Get-SUAuditSettings
    foreach ($t in (Get-SUTweaks)) { $h[$t.Key] = Test-SUTweak -Tweak $t -Audit $audit }
    return $h
}
