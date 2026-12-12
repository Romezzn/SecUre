# ==========================================================================================
#  Detección de intrusiones: eventos críticos de seguridad (cuentas, servicios, auditoría, Defender...)
# ==========================================================================================

function Get-SUEventFields {
    # Devuelve "Campo=valor; ..." con los campos pedidos (o los primeros 8 si no se piden)
    param([string]$Xml, [string[]]$Fields)
    $pairs = @()
    $ms = [regex]::Matches($Xml, "<Data Name=['""]([^'""]+)['""]>([^<]*)</Data>")
    foreach ($m in $ms) {
        $name = $m.Groups[1].Value
        $val = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)
        if ($Fields -and $Fields.Count -gt 0) { if ($Fields -notcontains $name) { continue } }
        elseif ($pairs.Count -ge 8) { break }
        if ($val -and $val -ne '-') { $pairs += "$name=$val" }
    }
    return ($pairs -join '; ')
}

function Invoke-SUIntrusionScan {
    $cfg = Get-SUConfig
    $int = $cfg.Intrusion
    if (-not $int.Enabled) { return 0 }
    $now = Get-Date
    $since = Get-SUStateDate 'LastIntrusionScan'
    if ($since -eq [datetime]::MinValue -or ($now - $since).TotalHours -gt 24) { $since = $now.AddMinutes(-5) }
    $protected = $null
    $total = 0
    foreach ($rule in @($int.Events | Where-Object { $_ -and $_.Enabled })) {
        if ($rule.Type -eq 'RdpLogon' -and -not $int.AlertRdpLogons) { continue }
        $filter = @{ LogName = $rule.LogName; Id = @($rule.Id | ForEach-Object { [int]$_ }); StartTime = $since; EndTime = $now }
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 500 -ErrorAction SilentlyContinue)
        if ($events.Count -eq 0) { continue }
        $sent = 0; $skipped = 0
        foreach ($e in ($events | Sort-Object TimeCreated)) {
            $xml = $e.ToXml()
            if ($rule.Match -and $xml -notmatch $rule.Match) { continue }
            if ($rule.Exclude -and $xml -match $rule.Exclude) { continue }
            $severity = [string]$rule.Severity
            $ip = ConvertTo-SUCleanIp (Get-SUEventDataValue -Xml $xml -Field 'IpAddress')
            $title = $rule.Name
            if ($rule.Type -eq 'RdpLogon') {
                if (-not $protected) { $protected = Get-SUProtectedNetworks }
                if ($ip -and -not (Test-SUProtectedIp -Ip $ip -Protected $protected)) {
                    $severity = 'Warning'; $title = 'Inicio de sesión RDP desde IP fuera de excepciones'
                }
            }
            $total++
            if ($sent -ge [int]$int.MaxAlertsPerRule) { $skipped++; continue }
            $details = Get-SUEventFields -Xml $xml -Fields @($rule.Fields)
            $msg = "Evento $($e.Id) en $($rule.LogName) a las $($e.TimeCreated.ToString('HH:mm:ss')). $details"
            Send-SUAlert -Severity $severity -Category 'Intrusión' -Title $title -Message $msg -Ip ([string]$ip)
            $sent++
        }
        if ($skipped -gt 0) {
            Send-SUAlert -Severity $rule.Severity -Category 'Intrusión' -Title "$($rule.Name) (resumen)" -Message "Se omitieron $skipped eventos adicionales de este tipo en este ciclo."
        }
    }
    Update-SUState @{ LastIntrusionScan = $now.ToString('s') }
    return $total
}
