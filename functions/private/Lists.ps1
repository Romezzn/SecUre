# ==========================================================================================
#  Lista de bloqueos (blocked.json) y lista de excepciones (whitelist.json)
# ==========================================================================================

# ---------------------------------- Excepciones ------------------------------------------

function Get-SUWhitelist {
    $d = Read-SUJson -Path (Get-SUPath 'Whitelist')
    if (-not $d -or -not $d.PSObject.Properties['Entries']) { $d = [pscustomobject]@{ Entries = @() } }
    return $d
}

function Add-SUWhitelist {
    param([Parameter(Mandatory)][string]$Address, [string]$Comment = '')
    $clean = ConvertTo-SUCleanNetwork $Address
    if (-not $clean) { throw "Dirección o red no válida: $Address" }
    $added = Invoke-SULocked {
        $wl = Get-SUWhitelist
        $entries = @($wl.Entries | Where-Object { $_ })
        if ($entries | Where-Object { $_.Address -eq $clean }) { return $false }
        $entries += [pscustomobject]@{ Address = $clean; Comment = $Comment; Added = (Get-SUNowText) }
        Write-SUJson -Path (Get-SUPath 'Whitelist') -Object ([ordered]@{ Entries = @($entries) })
        return $true
    }
    if ($added) {
        Write-SULog "Excepción agregada: $clean ($Comment)"
        # Si estaba bloqueada, se desbloquea al momento
        $blocked = @((Get-SUBlockList).Entries | Where-Object { $_ -and ((Test-SUIpInNetwork -Ip (($_.Ip -split '/')[0]) -Network $clean) -or $_.Ip -eq $clean) })
        if ($blocked.Count -gt 0) { Remove-SUBlock -Ip @($blocked | ForEach-Object { $_.Ip }) | Out-Null }
    }
    return $added
}

function Remove-SUWhitelist {
    param([Parameter(Mandatory)][string[]]$Address)
    Invoke-SULocked {
        $wl = Get-SUWhitelist
        $entries = @($wl.Entries | Where-Object { $_ -and $Address -notcontains $_.Address })
        Write-SUJson -Path (Get-SUPath 'Whitelist') -Object ([ordered]@{ Entries = @($entries) })
    } | Out-Null
    Write-SULog ("Excepciones eliminadas: {0}" -f ($Address -join ', '))
}

# ---------------------------------- Bloqueos ---------------------------------------------

function Get-SUBlockList {
    $d = Read-SUJson -Path (Get-SUPath 'Blocked')
    if (-not $d) { $d = [pscustomobject]@{} }
    if (-not $d.PSObject.Properties['Entries']) { $d | Add-Member -NotePropertyName Entries -NotePropertyValue @() -Force }
    if (-not $d.PSObject.Properties['Offenses'] -or -not $d.Offenses) { $d | Add-Member -NotePropertyName Offenses -NotePropertyValue ([pscustomobject]@{}) -Force }
    return $d
}

function Save-SUBlockList {
    param([Parameter(Mandatory)]$Data)
    Write-SUJson -Path (Get-SUPath 'Blocked') -Object ([ordered]@{ Entries = @($Data.Entries | Where-Object { $_ }); Offenses = $Data.Offenses })
}

function Add-SUBlock {
    <#
      Bloquea una IP / CIDR / rango. Minutes = 0 -> permanente.
      -Escalate: aplica reincidencia (tras N bloqueos la IP queda bloqueada para siempre).
      -NoSync: no toca el Firewall (para bloquear muchas de golpe y sincronizar una sola vez).
    #>
    param(
        [Parameter(Mandatory)][string]$Ip,
        [string]$Reason = 'Bloqueo manual',
        [string]$Source = 'Manual',
        [int]$Minutes = 0,
        [switch]$Escalate,
        [switch]$NoSync,
        [switch]$Quiet,
        [string[]]$Protected,
        # Resumen corto para la tabla y desglose (Que, Quien, Donde, Cuando, Como, PorQue, Recomendacion, Datos)
        [string]$Summary,
        [hashtable]$Details
    )
    $clean = ConvertTo-SUCleanNetwork $Ip
    if (-not $clean) { throw "Dirección no válida: $Ip" }
    if (Test-SUProtectedIp -Ip $clean -Protected $Protected) {
        Write-SULog "No se bloquea $clean ($Reason): está en excepciones o es una red protegida." -Level Warning
        return $false
    }
    $cfg = Get-SUConfig
    $country = $null
    try { $country = Find-SUIpCountry -Ip $clean -NoDownload } catch {}
    if (-not $Summary) { $Summary = Get-SUShortText $Reason }
    $result = Invoke-SULocked {
        $data = Get-SUBlockList
        $entries = @($data.Entries | Where-Object { $_ })
        if ($entries | Where-Object { $_.Ip -eq $clean }) { return $null }
        $off = $data.Offenses.PSObject.Properties[$clean]
        $count = if ($off) { [int]$off.Value + 1 } else { 1 }
        $data.Offenses | Add-Member -NotePropertyName $clean -NotePropertyValue $count -Force
        $mins = $Minutes
        $note = ''
        if ($Escalate -and [int]$cfg.BruteForce.PermanentAfter -gt 0 -and $count -ge [int]$cfg.BruteForce.PermanentAfter) {
            $mins = 0; $note = " (reincidente: $count bloqueos -> permanente)"
        }
        $expires = if ($mins -gt 0) { (Get-Date).AddMinutes($mins).ToString('s') } else { $null }
        $dur = if ($expires) { "hasta el $(ConvertTo-SUDateText $expires)" } else { 'de forma permanente' }
        $d = [ordered]@{}
        $d.Que = "IP bloqueada en el Firewall por $Source."
        $who = @("IP/red: $clean", "País: $(Get-SUCountryLabel $country)")
        if ($Details -and $Details.Quien) { $who += [string]$Details.Quien }
        $d.Quien = $who -join "`n"
        $d.Donde = if ($Details -and $Details.Donde) { [string]$Details.Donde } else { "Servidor $env:COMPUTERNAME" }
        $d.Cuando = if ($Details -and $Details.Cuando) { "$($Details.Cuando)`nBloqueada: $(ConvertTo-SUDateText (Get-SUNowText))" } else { "Bloqueada: $(ConvertTo-SUDateText (Get-SUNowText))" }
        $d.Como = if ($Details -and $Details.Como) { [string]$Details.Como } else { '' }
        $d.PorQue = if ($Details -and $Details.PorQue) { [string]$Details.PorQue } else { [string]$Reason }
        if ($note) { $d.PorQue += "`nEs reincidente: es su bloqueo número $count, por eso pasa a ser permanente." }
        $d.Accion = "Bloqueada $dur (regla SecUre-Block del Firewall de Windows). Veces bloqueada: $count."
        $d.Recomendacion = if ($Details -and $Details.Recomendacion) { [string]$Details.Recomendacion } else { 'Si es una IP legítima, usa "Desbloquear y añadir a excepciones".' }
        if ($Details -and $Details.Datos) { $d.Datos = [string]$Details.Datos }
        $entry = [pscustomobject]@{
            Ip       = $clean
            Reason   = "$Reason$note"
            Summary  = "$Summary$note"
            Details  = $d
            Source   = $Source
            Country  = $country
            Created  = Get-SUNowText
            Expires  = $expires
            Offenses = $count
        }
        $data.Entries = @($entries + $entry)
        Save-SUBlockList -Data $data
        return $entry
    }
    if (-not $result) { return $false }
    if (-not $NoSync) { Sync-SUBlockRules }
    if (-not $Quiet) {
        $dur = if ($result.Expires) { "hasta $(ConvertTo-SUDateText $result.Expires)" } else { 'permanente' }
        $where = if ($result.Country -and $result.Country -ne 'ZZ') { " ($(Get-SUCountryLabel $result.Country))" } else { '' }
        Send-SUAlert -Severity Warning -Category $Source -Title "IP bloqueada: $clean$where" -Message "$($result.Reason) - Bloqueo $dur." -Ip $clean `
            -Summary $result.Summary -Details $result.Details
    }
    return $true
}

function Remove-SUBlock {
    param([Parameter(Mandatory)][string[]]$Ip, [switch]$NoSync)
    $gone = @(Invoke-SULocked {
            $data = Get-SUBlockList
            $before = @($data.Entries | Where-Object { $_ })
            $data.Entries = @($before | Where-Object { $Ip -notcontains $_.Ip })
            Save-SUBlockList -Data $data
            return @($before | Where-Object { $Ip -contains $_.Ip })
        } | Where-Object { $_ })
    $removed = $gone.Count
    if ($removed -gt 0) {
        # Las que venían de reglas ajenas se quitan también de esas reglas
        $external = @($gone | Where-Object { $_.PSObject.Properties['ExternalRules'] -and $_.ExternalRules })
        if ($external.Count) { Remove-SUExternalRuleAddress -Entries $external }
        if (-not $NoSync) { Sync-SUBlockRules }
        Write-SULog ("Desbloqueadas {0} dirección(es): {1}" -f $removed, (($Ip | Select-Object -First 10) -join ', '))
    }
    return $removed
}

function Clear-SUBlocks {
    $all = @((Get-SUBlockList).Entries | Where-Object { $_ } | ForEach-Object { [string]$_.Ip })
    if ($all.Count) { Remove-SUBlock -Ip $all | Out-Null } else { Sync-SUBlockRules | Out-Null }
    Write-SULog 'Se han eliminado todos los bloqueos de IP.' -Level Warning
}

function Remove-SUExpiredBlocks {
    $now = Get-Date
    $expired = @((Get-SUBlockList).Entries | Where-Object {
            $_ -and $_.Expires -and ([datetime]::Parse([string]$_.Expires, [Globalization.CultureInfo]::InvariantCulture) -le $now)
        } | ForEach-Object { $_.Ip })
    if ($expired.Count -gt 0) {
        Remove-SUBlock -Ip $expired | Out-Null
        Write-SULog ("Bloqueos expirados liberados: {0}" -f $expired.Count)
    }
    return $expired.Count
}

function Test-SUExternalEntry {
    param($Entry)
    return [bool]($Entry.PSObject.Properties['ExternalRules'] -and $Entry.ExternalRules)
}

function Sync-SUBlockRules {
    # Las IPs que ya bloquea otra regla del Firewall no se duplican en las reglas de SecUre
    $addrs = @((Get-SUBlockList).Entries | Where-Object { $_ -and -not (Test-SUExternalEntry $_) } | ForEach-Object { $_.Ip })
    if ($addrs.Count -eq 0) { Remove-SUFirewallRuleSet -Prefix 'SecUre-Block'; return 0 }
    return (Set-SUFirewallRuleSet -Prefix 'SecUre-Block' -Addresses $addrs -Description 'SecUre: IPs bloqueadas automática o manualmente')
}

function Get-SUBlockedSet {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($e in @((Get-SUBlockList).Entries | Where-Object { $_ })) { [void]$set.Add([string]$e.Ip) }
    return , $set
}

function Import-SUBlockFile {
    # Importa un archivo de texto con una IP/CIDR por línea como bloqueos permanentes
    param([Parameter(Mandatory)][string]$Path, [string]$Reason = 'Importado de archivo')
    $protected = Get-SUProtectedNetworks
    $n = 0
    foreach ($line in (Get-Content -LiteralPath $Path)) {
        $t = ($line -split '[#;\s,]')[0]
        if (-not (ConvertTo-SUCleanNetwork $t)) { continue }
        $det = @{ Como = "Importada desde el archivo $Path por $env:USERDOMAIN\$env:USERNAME."; PorQue = $Reason }
        if (Add-SUBlock -Ip $t -Reason $Reason -Source 'Importación' -NoSync -Quiet -Protected $protected -Details $det) { $n++ }
    }
    if ($n -gt 0) { Sync-SUBlockRules | Out-Null }
    Write-SULog "Importados $n bloqueos desde $Path"
    return $n
}
