# ==========================================================================================
#  Alertas: archivo events.jsonl + Visor de eventos (Application/SecUre) + webhook
# ==========================================================================================

function Get-SUSeverityRank {
    param([string]$Severity)
    switch ($Severity) { 'Critical' { 3 } 'Warning' { 2 } 'Info' { 1 } default { 0 } }
}

function Send-SUAlert {
    param(
        [ValidateSet('Info', 'Warning', 'Critical')][string]$Severity = 'Info',
        [string]$Category = 'General',
        [Parameter(Mandatory)][string]$Title,
        [string]$Message = '',
        [string]$Ip = '',
        # Resumen de una línea para la tabla y desglose para el panel de detalle
        [string]$Summary = '',
        [System.Collections.IDictionary]$Details,
        # Programas implicados (para poder excluirlos con el botón derecho)
        [string[]]$Processes
    )
    if (-not $Summary) { $Summary = Get-SUShortText $Message }
    $evt = [ordered]@{
        Time     = Get-SUNowText
        Severity = $Severity
        Category = $Category
        Title    = $Title
        Summary  = $Summary
        Message  = $Message
        Ip       = $Ip
        Computer = $env:COMPUTERNAME
    }
    if ($Details) { $evt.Details = $Details }
    if ($Processes) { $evt.Processes = @($Processes) }
    try {
        $line = ConvertTo-Json -InputObject $evt -Compress -Depth 4
        [IO.File]::AppendAllText((Get-SUPath 'Events'), $line + [Environment]::NewLine, (New-Object Text.UTF8Encoding($false)))
    } catch {}
    $lvl = switch ($Severity) { 'Critical' { 'Error' } 'Warning' { 'Warning' } default { 'Info' } }
    Write-SULog "[$Category] $Title - $Message" -Level $lvl
    try {
        $type = switch ($Severity) { 'Critical' { 'Error' } 'Warning' { 'Warning' } default { 'Information' } }
        $id = switch ($Severity) { 'Critical' { 3000 } 'Warning' { 2000 } default { 1000 } }
        Write-EventLog -LogName Application -Source 'SecUre' -EntryType $type -EventId $id -Message "[$Category] $Title`r`n$Message" -ErrorAction Stop
    } catch {}
    $cfg = Get-SUConfig
    if ((Get-SUSeverityRank $Severity) -ge (Get-SUSeverityRank $cfg.Notifications.MinSeverity)) {
        Send-SUWebhook -AlertEvent $evt | Out-Null
    }
}

function Send-SUWebhook {
    param([Parameter(Mandatory)]$AlertEvent, [switch]$Force)
    $n = (Get-SUConfig).Notifications
    if (-not $n.WebhookUrl -or $n.WebhookType -eq 'Ninguno') { return $false }
    # Límite de envíos por minuto para no saturar el canal durante un ataque masivo
    $minute = (Get-Date).ToString('yyyyMMddHHmm')
    if ($script:SUWebhookMinute -ne $minute) { $script:SUWebhookMinute = $minute; $script:SUWebhookCount = 0 }
    if (-not $Force -and $script:SUWebhookCount -ge [int]$n.MaxPerMinute) { return $false }
    $script:SUWebhookCount++

    $icon = switch ($AlertEvent.Severity) { 'Critical' { '[CRITICO]' } 'Warning' { '[AVISO]' } default { '[INFO]' } }
    $text = "$icon $($AlertEvent.Computer) - $($AlertEvent.Title)`n$($AlertEvent.Message)"
    if ($AlertEvent.Contains('Details') -and $AlertEvent.Details) {
        $rows = Get-SUDetailRows -Item ([pscustomobject]@{ Details = $AlertEvent.Details })
        $text = "$icon $($AlertEvent.Computer) - $($AlertEvent.Title)`n" + (($rows | ForEach-Object { "$($_.Label): $($_.Text)" }) -join "`n")
    }
    if ($text.Length -gt 1900) { $text = $text.Substring(0, 1900) + '...' }
    switch ($n.WebhookType) {
        'Discord'  { $body = @{ content = $text } }
        'Slack'    { $body = @{ text = $text } }
        'Teams'    { $body = @{ text = $text } }
        'Telegram' { $body = @{ chat_id = $n.TelegramChatId; text = $text } }
        default    { $body = $AlertEvent }
    }
    try {
        $json = ConvertTo-Json -InputObject $body -Depth 5 -Compress
        Invoke-RestMethod -Uri $n.WebhookUrl -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($json)) -ContentType 'application/json; charset=utf-8' -TimeoutSec 15 | Out-Null
        return $true
    } catch {
        Write-SULog "Error enviando webhook: $($_.Exception.Message)" -Level Warning
        return $false
    }
}

function Get-SUAlerts {
    param([int]$Last = 300)
    $lines = Read-SUFileTail -Path (Get-SUPath 'Events') -MaxBytes 2MB
    if ($lines.Count -gt $Last) { $lines = $lines[($lines.Count - $Last)..($lines.Count - 1)] }
    # Todas las líneas de una vez como un único JSON (mucho más rápido); si alguna está dañada, línea a línea
    $good = @($lines | Where-Object { $_ -and $_.StartsWith('{') -and $_.EndsWith('}') })
    $arr = @()
    if ($good.Count) {
        try { $arr = @(('[' + ($good -join ',') + ']') | ConvertFrom-Json) | ForEach-Object { $_ } }
        catch { $arr = @(foreach ($l in $good) { try { $l | ConvertFrom-Json } catch {} }) }
    }
    $arr = @($arr)
    [array]::Reverse($arr)
    return $arr
}

function Limit-SUEventsFile {
    $path = Get-SUPath 'Events'
    if (-not (Test-Path $path)) { return }
    $max = [int](Get-SUConfig).Logging.MaxEvents
    if ((Get-Item $path).Length -lt 5MB) { return }
    $lines = Read-SUFileTail -Path $path -MaxBytes 8MB
    if ($lines.Count -gt $max) { $lines = $lines[($lines.Count - $max)..($lines.Count - 1)] }
    Invoke-SULocked { [IO.File]::WriteAllLines($path, [string[]]$lines, (New-Object Text.UTF8Encoding($false))) } | Out-Null
}
