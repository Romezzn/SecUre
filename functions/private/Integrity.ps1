# ==========================================================================================
#  Integridad: línea base de la configuración de seguridad y detección de cambios no autorizados
# ==========================================================================================

function Get-SULocalAdminMembers {
    try {
        return @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name)|$($_.ObjectClass)" })
    } catch {
        try {
            $name = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            $group = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
            return @($group.psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', '' })
        } catch { return @('ERROR: no se pudo leer el grupo Administradores') }
    }
}

function Get-SUSystemSnapshot {
    param([string[]]$Categories)
    $cfg = Get-SUConfig
    $cats = @($cfg.Integrity.Categories)
    if ($Categories) { $cats = @($cats | Where-Object { $Categories -contains $_ }) }
    $s = [ordered]@{}
    if ($cats -contains 'FirewallProfiles') {
        $s.FirewallProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
                '{0}|Activo={1}|Entrada={2}|Salida={3}|LogBloqueados={4}' -f $_.Name, $_.Enabled, $_.DefaultInboundAction, $_.DefaultOutboundAction, $_.LogBlocked })
    }
    if ($cats -contains 'FirewallRules') {
        $ports = @{}; $addrs = @{}
        try { Get-NetFirewallPortFilter -All -ErrorAction Stop | ForEach-Object { $ports[$_.InstanceID] = "$($_.Protocol):$(($_.LocalPort) -join ',')" } } catch {}
        try { Get-NetFirewallAddressFilter -All -ErrorAction Stop | ForEach-Object { $addrs[$_.InstanceID] = (($_.RemoteAddress) -join ',') } } catch {}
        $s.FirewallRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'SecUre-*' } | ForEach-Object {
                $extra = ''
                if ($_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow') { $extra = "|Puertos=$($ports[$_.Name])|Remoto=$($addrs[$_.Name])" }
                '{0}|{1}|{2}|{3}|Activa={4}{5}' -f $_.Name, $_.DisplayName, $_.Direction, $_.Action, $_.Enabled, $extra })
    }
    if ($cats -contains 'LocalAdmins') { $s.LocalAdmins = Get-SULocalAdminMembers }
    if ($cats -contains 'LocalUsers') {
        try { $s.LocalUsers = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { '{0}|Activa={1}|SinCaducidad={2}' -f $_.Name, $_.Enabled, (-not $_.PasswordExpires) }) } catch { $s.LocalUsers = @() }
    }
    if ($cats -contains 'Services') {
        $s.Services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Name, $_.StartMode, $_.StartName, $_.PathName })
    }
    if ($cats -contains 'ScheduledTasks') {
        $s.ScheduledTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
                $acts = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; '
                $usr = if ($_.Principal) { $_.Principal.UserId } else { '' }
                '{0}{1}|Deshabilitada={2}|Usuario={3}|{4}' -f $_.TaskPath, $_.TaskName, ([string]$_.State -eq 'Disabled'), $usr, $acts })
    }
    if ($cats -contains 'Autoruns') {
        # Todas las ubicaciones de arranque salvo servicios y tareas (que tienen su propia categoría)
        $s.Autoruns = @(Get-SUPersistenceItems -NoServices -NoTasks | ForEach-Object { '{0}\{1}|{2}|{3}' -f $_.Location, $_.Name, $_.Kind, $_.Command })
    }
    if ($cats -contains 'HostsFile') {
        $h = "$env:SystemRoot\System32\drivers\etc\hosts"
        $s.HostsFile = @(if (Test-Path $h) { "hosts|SHA256=$((Get-FileHash $h -Algorithm SHA256).Hash)" })
    }
    if ($cats -contains 'ListeningPorts') {
        $procs = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
        $s.ListeningPorts = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                Where-Object { -not ($cfg.Integrity.IgnoreDynamicPorts -and $_.LocalPort -ge 49152) } |
                ForEach-Object { 'TCP {0}|{1}' -f $_.LocalPort, $procs[[int]$_.OwningProcess] } | Select-Object -Unique)
    }
    if ($cats -contains 'Shares') {
        try { $s.Shares = @(Get-SmbShare -ErrorAction Stop | ForEach-Object { '{0}|{1}' -f $_.Name, $_.Path }) } catch { $s.Shares = @() }
    }
    if ($cats -contains 'SecurityRegistry') {
        $s.SecurityRegistry = @(foreach ($r in @($cfg.Integrity.Registry)) {
                $v = '(no existe)'
                try { $v = (Get-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction Stop).($r.Name) } catch {}
                "$($r.Path)\$($r.Name)=$v"
            })
    }
    if ($cats -contains 'AuditPolicy') {
        try {
            $csv = @(auditpol.exe /get /category:* /r 2>$null | Where-Object { $_ -match ',' } | Select-Object -Skip 1)
            $s.AuditPolicy = @($csv | ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion' | ForEach-Object { '{0}|{1}={2}' -f $_.Guid, $_.Subcategory, $_.Inclusion })
        } catch { $s.AuditPolicy = @() }
    }
    if ($cats -contains 'Defender') {
        $d = @()
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            $d += "TiempoReal=$($st.RealTimeProtectionEnabled)"; $d += "Antivirus=$($st.AntivirusEnabled)"
            $d += "Comportamiento=$($st.BehaviorMonitorEnabled)"; $d += "ProteccionManipulacion=$($st.IsTamperProtected)"
            $pref = Get-MpPreference -ErrorAction Stop
            foreach ($x in @($pref.ExclusionPath)) { if ($x) { $d += "ExclusionRuta=$x" } }
            foreach ($x in @($pref.ExclusionProcess)) { if ($x) { $d += "ExclusionProceso=$x" } }
            foreach ($x in @($pref.ExclusionExtension)) { if ($x) { $d += "ExclusionExtension=$x" } }
            foreach ($x in @($pref.ExclusionIpAddress)) { if ($x) { $d += "ExclusionIP=$x" } }
        } catch { $d += 'Defender=no disponible' }
        $s.Defender = $d
    }
    foreach ($k in @($s.Keys)) { $s[$k] = @($s[$k] | Where-Object { $_ } | Sort-Object -Unique) }
    return $s
}

function New-SUBaseline {
    $snap = Get-SUSystemSnapshot
    $obj = [ordered]@{ Created = (Get-SUNowText); Computer = $env:COMPUTERNAME; AutorunsV2 = $true; Categories = $snap }
    Write-SUJson -Path (Get-SUPath 'Baseline') -Object $obj
    Update-SUState @{ IntegrityDiffHash = ''; LastIntegrity = (Get-SUNowText) }
    Write-SULog 'Línea base de integridad creada/actualizada.'
    return $obj.Created
}

function Update-SUBaselineDelta {
    # Lleva a la linea base solo lo que cambio entre dos instantaneas (cambios hechos por SecUre).
    # Lo que ya era distinto antes sigue marcado como diferencia.
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After, [string]$Reason = 'cambio hecho por SecUre')
    $path = Get-SUPath 'Baseline'
    $base = Read-SUJson -Path $path
    if (-not $base -or -not $base.Categories) { return 0 }
    $n = 0
    foreach ($cat in @($After.Keys)) {
        $prop = $base.Categories.PSObject.Properties[$cat]
        if (-not $prop -or -not $Before.Contains($cat)) { continue }
        $b = @($Before[$cat] | Where-Object { $_ }); $a = @($After[$cat] | Where-Object { $_ })
        $bSet = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList (, [string[]]$b)
        $aSet = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList (, [string[]]$a)
        $gone = @($b | Where-Object { -not $aSet.Contains($_) })
        $new = @($a | Where-Object { -not $bSet.Contains($_) })
        if (($gone.Count + $new.Count) -eq 0) { continue }
        $newKeys = @{}; foreach ($x in $new) { $newKeys[(Get-SUItemKey $x)] = $true }
        $goneSet = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList (, [string[]]$gone)
        $list = New-Object System.Collections.Generic.List[string]
        foreach ($x in @($prop.Value | Where-Object { $_ })) {
            if ($goneSet.Contains([string]$x) -or $newKeys.ContainsKey((Get-SUItemKey $x))) { continue }
            $list.Add([string]$x)
        }
        foreach ($x in $new) { $list.Add([string]$x) }
        $prop.Value = @($list | Sort-Object -Unique)
        $n += $gone.Count + $new.Count
    }
    if ($n -gt 0) {
        Write-SUJson -Path $path -Object $base
        Update-SUState @{ IntegrityDiffHash = '' }
        Write-SULog "Linea base actualizada con $n elemento(s): $Reason."
    }
    return $n
}

function Get-SUAuditLevel {
    # Bits: 1 = aciertos, 2 = errores; $null si el texto no se reconoce (otro idioma)
    param([string]$Text)
    $t = $Text.ToLowerInvariant()
    if ($t -match 'sin auditor|no auditing') { return 0 }
    $v = 0
    if ($t -match 'acierto|success') { $v = $v -bor 1 }
    if ($t -match 'error|failure') { $v = $v -bor 2 }
    if ($v -eq 0) { return $null }
    return $v
}

function Test-SUAuditIncrease {
    # $true si un cambio de AuditPolicy solo amplia lo que se audita (no oculta nada)
    param([Parameter(Mandatory)]$Diff)
    if ($Diff.Category -ne 'AuditPolicy' -or $Diff.Change -ne 'Modificado') { return $false }
    if ([string]$Diff.Detail -notmatch '^ANTES: (.*)\s+->\s+AHORA: (.*)$') { return $false }
    $old = Get-SUAuditLevel (($Matches[1].Trim() -split '=', 2)[-1])
    $new = Get-SUAuditLevel (($Matches[2].Trim() -split '=', 2)[-1])
    if ($null -eq $old -or $null -eq $new) { return $false }
    return (($new -band $old) -eq $old -and $new -ne $old)
}

function Get-SUItemKey {
    param([string]$Item)
    $k = ($Item -split '\|')[0]
    if ($k -match '^(.+?)=') { $k = $Matches[1] }
    return $k
}

function Compare-SUBaseline {
    # Devuelve la lista de diferencias entre la línea base y el estado actual
    $base = Read-SUJson -Path (Get-SUPath 'Baseline')
    if (-not $base) { return $null }
    $cur = Get-SUSystemSnapshot
    if (-not $base.PSObject.Properties['AutorunsV2'] -and $cur.Contains('Autoruns') -and $base.Categories.PSObject.Properties['Autoruns']) {
        # La categoría Autoruns ahora cubre muchas más ubicaciones: se adopta el estado actual sin avisar una sola vez
        $base.Categories.Autoruns = @($cur.Autoruns)
        $base | Add-Member -NotePropertyName AutorunsV2 -NotePropertyValue $true -Force
        Write-SUJson -Path (Get-SUPath 'Baseline') -Object $base
        Write-SULog 'Línea base: la categoría Autoruns se ha ampliado a todas las ubicaciones de arranque.'
    }
    # Servicios cuyo tipo de inicio alterna Windows por su cuenta (BITS, TrustedInstaller...):
    # se comparan sin el tipo de inicio; la ruta y la cuenta siguen vigiladas
    $volatile = @{}
    foreach ($n in @((Get-SUConfig).Integrity.IgnoreStartModeServices)) { if ($n) { $volatile[([string]$n).ToLowerInvariant()] = $true } }
    $diffs = New-Object System.Collections.Generic.List[object]
    foreach ($cat in $cur.Keys) {
        $prop = $base.Categories.PSObject.Properties[$cat]
        if (-not $prop) { continue }
        $old = @($prop.Value | Where-Object { $_ })
        $new = @($cur[$cat])
        if ($cat -eq 'Services' -and $volatile.Count -gt 0) {
            $strip = {
                param($x)
                $p = ([string]$x) -split '\|', 4
                if ($p.Count -eq 4 -and $volatile.ContainsKey($p[0].ToLowerInvariant())) { $p[1] = '*'; return ($p -join '|') }
                return [string]$x
            }
            $old = @($old | ForEach-Object { & $strip $_ } | Sort-Object -Unique)
            $new = @($new | ForEach-Object { & $strip $_ } | Sort-Object -Unique)
        }
        $oldSet = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList (, [string[]]$old)
        $newSet = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList (, [string[]]$new)
        $removed = @($old | Where-Object { -not $newSet.Contains($_) })
        $added = @($new | Where-Object { -not $oldSet.Contains($_) })
        $addedByKey = @{}
        foreach ($a in $added) { $addedByKey[(Get-SUItemKey $a)] = $a }
        foreach ($r in $removed) {
            $k = Get-SUItemKey $r
            if ($addedByKey.ContainsKey($k)) {
                $diffs.Add([pscustomobject]@{ Category = $cat; Change = 'Modificado'; Item = $k; Detail = "ANTES: $r  ->  AHORA: $($addedByKey[$k])" })
                $addedByKey.Remove($k)
            } else {
                $diffs.Add([pscustomobject]@{ Category = $cat; Change = 'Eliminado'; Item = $k; Detail = $r })
            }
        }
        foreach ($k in $addedByKey.Keys) { $diffs.Add([pscustomobject]@{ Category = $cat; Change = 'Agregado'; Item = $k; Detail = $addedByKey[$k] }) }
    }
    return , $diffs.ToArray()
}

function Get-SUPossibleAuthors {
    <#
      Las instantáneas no dicen quién hizo un cambio: se buscan los eventos de Windows que sí lo registran
      (cuentas, grupos, servicios, tareas, Firewall, auditoría, Defender, Sysmon) en el periodo del cambio.
      Los que nombran el elemento cambiado van primero ("coincide"). Si ningún evento lo dice, se indican
      las sesiones abiertas en ese periodo. Devuelve @{ Short; Text; Matched }.
    #>
    param([Parameter(Mandatory)][string]$Category, [string[]]$Items, [object[]]$Activity)
    $ids = switch ($Category) {
        'LocalAdmins'      { 4728, 4732, 4756, 4729, 4733, 4757 }
        'LocalUsers'       { 4720, 4722, 4725, 4726, 4738, 4767, 4723, 4724, 4728, 4732, 4729, 4733 }
        'Services'         { 7045, 7040, 13 }
        'ScheduledTasks'   { 4698, 4699, 4700, 4701, 4702 }
        'Autoruns'         { 12, 13, 14, 11, 4698, 4702, 7045 }
        'FirewallProfiles' { 2003, 2082 }
        'FirewallRules'    { 2004, 2005, 2006, 2033, 2097, 2099 }
        'AuditPolicy'      { 4719 }
        'SecurityRegistry' { 13, 14, 4719 }
        'Defender'         { 5001, 5007, 5010, 5012 }
        default            { @() }
    }
    $keys = @($Items | Where-Object { $_ } | ForEach-Object { ([string]$_ -split '[\\|]')[-1].Trim() } | Where-Object { $_.Length -ge 3 } | Select-Object -Unique)
    $evRows = @(foreach ($r in @($Activity)) {
            if ([string]$r.Data -notmatch 'Evento: (\d+) ' -or @($ids) -notcontains [int]$Matches[1]) { continue }
            $hit = $false
            foreach ($k in $keys) { if (([string]$r.Text).IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$r.Data).IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break } }
            # Sysmon de archivos/registro solo cuenta si nombra el elemento (si no, es ruido)
            if (-not $hit -and [int]$Matches[1] -in 11, 12, 13, 14) { continue }
            $r | Add-Member -NotePropertyName Match -NotePropertyValue $hit -Force -PassThru
        })
    $evRows = @($evRows | Sort-Object @{ Expression = { $_.Match }; Descending = $true }, @{ Expression = { $_.Time }; Descending = $true })
    $matched = @($evRows | Where-Object { $_.Match })
    $userText = {
        param($rows)
        $c = [ordered]@{}
        foreach ($r in $rows) { $u = if ($r.User) { [string]$r.User } else { 'desconocido' }; $c[$u] = [int]$c[$u] + 1 }
        # Primero las personas y después las cuentas del sistema
        @($c.Keys | Sort-Object { [int](Test-SUNoiseUser $_) } | ForEach-Object { $tag = if ((Test-SUNoiseUser $_) -and $_ -ne 'desconocido') { ', cuenta del sistema: Windows o un programa instalado' } else { '' }; "$_ ($($c[$_])$tag)" }) -join ', '
    }
    if ($evRows.Count) {
        $lines = @($evRows | Select-Object -First 6 | ForEach-Object { "- $($_.TimeText) $(if ($_.Match) { '[coincide] ' })$($_.Text)" })
        if ($evRows.Count -gt 6) { $lines += "- ... y $($evRows.Count - 6) evento(s) más en Actividad" }
        $best = if ($matched.Count) { $matched } else { $evRows }
        $short = & $userText $best
        $intro = if ($matched.Count) { "Posibles autores (el evento nombra el elemento cambiado): $short" } else { "Posibles autores (cambios del mismo tipo en ese periodo): $short" }
        return [pscustomobject]@{ Short = $(if ($matched.Count) { $short } else { "¿${short}?" }); Text = (@($intro) + $lines) -join "`n"; Matched = [bool]$matched.Count }
    }
    $sess = @(@($Activity) | Where-Object { [string]$_.Data -match 'Evento: (4624|4778) ' -and $_.User -and -not (Test-SUNoiseUser $_.User) } | Sort-Object Time -Descending)
    if ($sess.Count) {
        $users = @($sess | ForEach-Object { [string]$_.User } | Select-Object -Unique)
        $lines = @($sess | Select-Object -First 5 | ForEach-Object { "- $($_.TimeText) $($_.Text)" })
        return [pscustomobject]@{ Short = "¿$($users -join ', ')? (sesiones abiertas)"; Text = (@("Ningún evento registra quién lo hizo. Posibles autores: quien tenía sesión abierta en ese periodo: $($users -join ', ')") + $lines) -join "`n"; Matched = $false }
    }
    return [pscustomobject]@{ Short = 'desconocido'; Text = 'No hay eventos de ese periodo que indiquen quién lo hizo. Para que Windows lo registre, aplica el nivel de auditoría Recomendado (pestaña Hardening).'; Matched = $false }
}

function Invoke-SUIntegrityCheck {
    param([switch]$Force)
    $cfg = Get-SUConfig
    if (-not $cfg.Integrity.Enabled -and -not $Force) { return @() }
    if (-not (Test-Path (Get-SUPath 'Baseline'))) { New-SUBaseline | Out-Null; return @() }
    $prevCheck = Get-SUStateDate 'LastIntegrity'
    $diffs = Compare-SUBaseline
    $state = @{ LastIntegrity = (Get-SUNowText) }
    if (-not $diffs) { $diffs = @() }
    # Cambios hechos por procesos excluidos (p. ej. las reglas que crea IPBan) no cuentan
    $ex = Get-SUProcessExclusions
    $rules = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in @($ex.LearnedRules)) { if ($r) { [void]$rules.Add([string]$r) } }
    $paths = @($ex.Entries | Where-Object { $_ -and ([string]$_.Path).Contains('\') } | ForEach-Object { [string]$_.Path })
    $diffs = @($diffs | Where-Object {
            $d = $_
            if ($d.Category -eq 'FirewallRules') {
                $parts = ([string]$d.Detail -split '\s+->\s+')[-1].Replace('AHORA: ', '').Split('|')
                if ($rules.Contains([string]$d.Item) -or ($parts.Count -gt 1 -and $rules.Contains($parts[1]))) { return $false }
            }
            $low = ([string]$d.Detail).ToLowerInvariant()
            foreach ($p in $paths) { if ($low.Contains($p)) { return $false } }
            return $true
        })

    # Ampliar la auditoria no oculta nada: se acepta sola en la linea base
    $wider = @($diffs | Where-Object { Test-SUAuditIncrease $_ })
    if ($wider.Count -gt 0) {
        $before = @{ AuditPolicy = @($wider | ForEach-Object { ($_.Detail -replace '^ANTES: (.*?)\s+->\s+AHORA: .*$', '$1').Trim() }) }
        $after = @{ AuditPolicy = @($wider | ForEach-Object { ($_.Detail -replace '^ANTES: .*?\s+->\s+AHORA: (.*)$', '$1').Trim() }) }
        Update-SUBaselineDelta -Before $before -After $after -Reason 'auditoria ampliada (no reduce la visibilidad)' | Out-Null
        $diffs = @($diffs | Where-Object { -not (Test-SUAuditIncrease $_) })
    }

    # Auto-remediación de lo más crítico
    if ($cfg.Integrity.AutoRemediateFirewall) {
        $off = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled })
        if ($off.Count -gt 0) {
            Set-NetFirewallProfile -Name ($off | ForEach-Object { $_.Name }) -Enabled True -ErrorAction SilentlyContinue
            Send-SUAlert -Severity Critical -Category 'Integridad' -Title 'Firewall desactivado: reactivado automáticamente' -Message ("Perfiles: {0}" -f (($off | ForEach-Object { $_.Name }) -join ', '))
        }
    }
    if ($cfg.Integrity.AutoRemediateDefender) {
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            if ($st.AntivirusEnabled -and -not $st.RealTimeProtectionEnabled) {
                Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                Send-SUAlert -Severity Critical -Category 'Integridad' -Title 'Defender en tiempo real desactivado: reactivado' -Message 'La protección en tiempo real estaba desactivada y se ha vuelto a activar.'
            }
        } catch {}
    }

    # Posibles autores: eventos de Windows desde la comprobación anterior (como mucho 24 h) hasta ahora
    $authors = @{}
    if ($diffs.Count) {
        $now = Get-Date
        $from = if ($prevCheck -eq [datetime]::MinValue -or ($now - $prevCheck).TotalHours -gt 24) { $now.AddHours(-24) } else { $prevCheck.AddMinutes(-2) }
        $act = @()
        try { $act = @(Get-SUActivity -Start $from -End $now -Types 'Accesos', 'Cuentas y grupos', 'Programas y servicios', 'Red y Firewall', 'Antivirus y malware', 'Cambios de seguridad' | ForEach-Object { $_ }) } catch {}
        foreach ($g in ($diffs | Group-Object Category)) {
            try { $authors[$g.Name] = Get-SUPossibleAuthors -Category $g.Name -Items @($g.Group | ForEach-Object { $_.Item }) -Activity $act } catch {}
        }
        foreach ($d in $diffs) {
            $pa = $null
            try { $pa = Get-SUPossibleAuthors -Category $d.Category -Items @($d.Item) -Activity $act } catch {}
            $d | Add-Member -NotePropertyName PossibleAuthor -NotePropertyValue $(if ($pa) { $pa.Short } else { '' }) -Force
        }
    }

    $hashSrc = ($diffs | ForEach-Object { "$($_.Category)|$($_.Change)|$($_.Detail)" }) -join "`n"
    $hash = if ($hashSrc) { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($hashSrc))) } else { '' }
    # Solo se avisa de los cambios NUEVOS: los ya avisados que siguen pendientes no se repiten en cada comprobación
    $sha = [Security.Cryptography.SHA256]::Create()
    $keyOf = { param($d) [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($d.Category)|$($d.Change)|$($d.Item)|$($d.Detail)"))).Replace('-', '').Substring(0, 20) }
    $st0 = Get-SUState
    $prev = [string]$st0.IntegrityDiffHash
    $alerted = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($st0.PSObject.Properties['IntegrityAlerted']) { foreach ($k in @($st0.IntegrityAlerted)) { if ($k) { [void]$alerted.Add([string]$k) } } }
    elseif ($hash -and $hash -eq $prev) { foreach ($d in $diffs) { [void]$alerted.Add((& $keyOf $d)) } }   # versión anterior: ya se avisó de todo esto
    $newDiffs = @($diffs | Where-Object { -not $alerted.Contains((& $keyOf $_)) })
    if ($newDiffs.Count -gt 0) {
        $critical = @('FirewallProfiles', 'LocalAdmins', 'Defender', 'AuditPolicy', 'SecurityRegistry', 'HostsFile')
        $byCat = $newDiffs | Group-Object Category
        foreach ($g in $byCat) {
            $sev = if ($critical -contains $g.Name) { 'Critical' } else { 'Warning' }
            $lines = @($g.Group | Select-Object -First 8 | ForEach-Object { "[$($_.Change)] $($_.Detail)" })
            if ($g.Count -gt 8) { $lines += "... y $($g.Count - 8) cambios más" }
            $kinds = @($g.Group | Group-Object Change | ForEach-Object { "$($_.Count) $($_.Name.ToLower())" }) -join ', '
            $items = @($g.Group | Select-Object -First 3 | ForEach-Object { $_.Item }) -join ', '
            $why = switch ($g.Name) {
                'LocalAdmins' { 'Cambios en el grupo Administradores: alguien puede haber obtenido control total del servidor.' }
                'FirewallProfiles' { 'Cambios en los perfiles del Firewall pueden dejar el servidor expuesto.' }
                'FirewallRules' { 'Una regla nueva o modificada puede abrir un puerto a Internet.' }
                'Defender' { 'Cambios en Defender (exclusiones, protección) pueden permitir que el malware pase desapercibido.' }
                'AuditPolicy' { 'Cambios en la auditoría pueden ocultar la actividad de un atacante.' }
                'SecurityRegistry' { 'Claves del registro de seguridad (RDP, LSA, UAC, accesibilidad) usadas por atacantes para persistir o robar credenciales.' }
                'HostsFile' { 'El archivo hosts puede redirigir dominios legítimos a servidores del atacante.' }
                'Services' { 'Servicios nuevos o modificados son una vía típica de persistencia.' }
                'ScheduledTasks' { 'Las tareas programadas se usan para ejecutar código malicioso de forma periódica.' }
                'Autoruns' { 'Los programas de inicio automático se usan para mantener el acceso tras reiniciar.' }
                'ListeningPorts' { 'Un puerto nuevo en escucha puede ser un servicio expuesto o una puerta trasera.' }
                default { 'La configuración ya no coincide con la línea base aprobada.' }
            }
            $pending = @($diffs | Where-Object { $_.Category -eq $g.Name }).Count - $g.Count
            if ($pending -gt 0) { $lines += "(además siguen pendientes $pending cambio(s) de $($g.Name) ya avisados antes)" }
            Send-SUAlert -Severity $sev -Category 'Integridad' -Title "Cambios detectados en $($g.Name) ($($g.Count))" -Message ($lines -join "`n") `
                -Summary (Get-SUShortText "$kinds en $($g.Name): $items$(if ($authors[$g.Name] -and $authors[$g.Name].Short -ne 'desconocido') { " - autor: $($authors[$g.Name].Short)" })") -Details ([ordered]@{
                    Que           = "La configuración de $($g.Name) ha cambiado respecto a la línea base: $kinds."
                    Quien         = $(if ($authors[$g.Name]) { $authors[$g.Name].Text } else { 'No se pudo averiguar: revisa la pestaña Actividad a la misma hora.' })
                    Donde         = "Servidor $env:COMPUTERNAME - categoría $($g.Name)"
                    Cuando        = "Detectado en la comprobación de $((Get-Date).ToString('dd/MM/yyyy HH:mm')) (línea base anterior como referencia)."
                    Como          = ($lines -join "`n")
                    PorQue        = $why
                    Accion        = 'Solo aviso. Firewall y Defender se corrigen solos si la auto-corrección está activada.'
                    Recomendacion = 'Si los cambios son legítimos, pulsa "Aceptar estado actual como línea base" en Integridad; si no, revísalos y deshazlos.'
                })
        }
    }
    $state.IntegrityDiffHash = $hash
    # Se guardan los pendientes de ahora: si uno se resuelve y vuelve a aparecer, se avisa otra vez
    $state.IntegrityAlerted = @($diffs | ForEach-Object { & $keyOf $_ })
    $state.IntegrityDiffCount = $diffs.Count
    Update-SUState $state
    return , $diffs
}
