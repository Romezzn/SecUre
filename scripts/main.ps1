# ==========================================================================================
#  Punto de entrada: motor / línea de comandos / interfaz gráfica
# ==========================================================================================

Initialize-SUEnvironment

# ------------------------------------ Modo motor -----------------------------------------
if ($Engine) { Start-SUEngine; return }

# --------------------------------- Línea de comandos -------------------------------------
if ($sync.Mode -eq 'Cli') {
    if ($Allow) { if (Add-SUWhitelist -Address $Allow -Comment $Comment) { Write-Host "Excepción añadida: $Allow" -ForegroundColor Green } else { Write-Host "$Allow ya estaba en excepciones." } }
    if ($Unblock) { $n = Remove-SUBlock -Ip @($Unblock); Write-Host "Desbloqueadas: $n" -ForegroundColor Green }
    if ($Block) {
        if (Add-SUBlock -Ip $Block -Reason $Comment -Source 'Manual (CLI)' -Minutes $Minutes) { Write-Host "Bloqueada: $Block" -ForegroundColor Green }
        else { Write-Host "No se bloqueó $Block (ya bloqueada o protegida por excepciones)." -ForegroundColor Yellow }
    }
    if ($RunOnce) {
        $r = Invoke-SUEngineCycle
        $r.GetEnumerator() | ForEach-Object { Write-Host ("{0,-12} {1}" -f $_.Key, $_.Value) }
    }
    if ($Status) {
        $st = Get-SUEngineStatus
        $cfg = Get-SUConfig
        Write-Host "SecUre $($sync.Version)" -ForegroundColor Cyan
        Write-Host ("Motor           : {0}" -f $st.Text)
        Write-Host ("IPs bloqueadas  : {0}" -f @((Get-SUBlockList).Entries | Where-Object { $_ }).Count)
        Write-Host ("Excepciones     : {0}" -f @((Get-SUWhitelist).Entries | Where-Object { $_ }).Count)
        Write-Host ("Geobloqueo      : {0} {1}" -f $cfg.Geo.Enabled, (@($cfg.Geo.Countries) -join ','))
        Write-Host ("Reglas Firewall : {0}" -f @(Get-SUFirewallRules).Count)
        Write-Host 'Últimas alertas:'
        Get-SUAlerts -Last 10 | ForEach-Object { Write-Host ("  {0} [{1}] {2} - {3}" -f $_.Time, $_.Severity, $_.Title, $_.Message) }
    }
    return
}

# ------------------------------------ Interfaz -------------------------------------------
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

$inputXML = $inputXML -replace 'mc:Ignorable="d"', '' -replace 'x:Class=".*?"', ''
[xml]$xaml = $inputXML
try {
    $reader = New-Object System.Xml.XmlNodeReader $xaml
    $sync.Form = [Windows.Markup.XamlReader]::Load($reader)
} catch {
    Write-Host "No se pudo cargar la interfaz: $($_.Exception.Message)" -ForegroundColor Red
    return
}
$xaml.SelectNodes('//*[@Name]') | ForEach-Object { $sync[$_.Name] = $sync.Form.FindName($_.Name) }
$sync.BusyCount = 0

Initialize-SUPanels
Initialize-SURunspacePool
Sync-SUConfigToUi
$sync.VersionText.Text = "SecUre $($sync.Version)  |  Datos en $(Get-SUPath 'Root')"

# ---------------------------------------- Panel ------------------------------------------
$sync.BtnInstallEngine.Add_Click({
        Invoke-SUBackground -BusyText 'Instalando el motor...' -ScriptBlock { Install-SUEngine; 'ok' } -OnComplete {
            param($r, $e)
            if (-not $e) { Show-SUMessage "Motor instalado como tarea programada 'SecUre Engine' (SYSTEM).`nArranca con Windows y se relanza solo si se detiene." }
            Update-SUDashboard
        }
    })
$sync.BtnStartEngine.Add_Click({
        try {
            $st = Get-SUEngineStatus
            if ($st.TaskState -eq 'Running') { Stop-SUEngineTask; Start-Sleep -Milliseconds 800 }
            Update-SUState @{ Heartbeat = ''; CurrentStep = ''; BackgroundTask = '' }
            Start-SUEngineTask; Set-SUStatus 'Motor (re)iniciado.'
        } catch { Show-SUMessage $_.Exception.Message -Icon Error }
        Update-SUDashboard
    })
$sync.BtnStopEngine.Add_Click({
        if (Confirm-SU 'Detener el motor deja el servidor sin detección automática (los bloqueos existentes siguen activos). ¿Continuar?') {
            Stop-SUEngineTask; Set-SUStatus 'Motor detenido (se relanzará en 5 minutos salvo que lo desinstales).'; Update-SUDashboard
        }
    })
$sync.BtnRunCycle.Add_Click({
        Invoke-SUBackground -BusyText 'Ejecutando un ciclo de detección...' -ScriptBlock { Invoke-SUEngineCycle } -OnComplete {
            param($r, $e)
            $d = @($r)[0]
            if ($d) { Set-SUStatus ('Ciclo completado: ' + (($d.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '  ')) }
            Update-SUDashboard; Update-SUBlocksGrid
        }
    })
$sync.BtnUninstallEngine.Add_Click({
        if (-not (Confirm-SU '¿Desinstalar el motor de SecUre?')) { return }
        $rules = Confirm-SU '¿Eliminar también TODAS las reglas de Firewall creadas por SecUre? (las listas y la configuración se conservan)'
        Invoke-SUBackground -BusyText 'Desinstalando...' -ArgumentList @($rules) -ScriptBlock { param($r) Uninstall-SUEngine -RemoveRules:$r; 'ok' } -OnComplete { param($r, $e) Update-SUDashboard }
    })
$sync.BtnPanic.Add_Click({
        $msg = "EMERGENCIA: se detendrá el motor, se desactivarán geobloqueo y listas, y se eliminarán TODAS las reglas de Firewall de SecUre.`n`nÚsalo si te has quedado sin acceso o algo legítimo está bloqueado. La lista de IPs bloqueadas se conserva. ¿Continuar?"
        if (-not (Confirm-SU $msg)) { return }
        Invoke-SUBackground -BusyText 'Quitando todas las reglas...' -ScriptBlock {
            Stop-SUEngineTask
            $cfg = Get-SUConfig -NoCache
            $cfg.Engine.Enabled = $false; $cfg.Geo.Enabled = $false; $cfg.Feeds.Enabled = $false
            Save-SUConfig -Config $cfg
            Remove-SUAllFirewallRules
            'ok'
        } -OnComplete {
            param($r, $e)
            Sync-SUConfigToUi; Update-SUDashboard
            Show-SUMessage "Reglas eliminadas y motor en pausa (Ajustes > 'Motor activo' desmarcado).`nCuando lo soluciones, vuelve a marcar 'Motor activo', guarda y pulsa 'Iniciar'." -Icon Warning
        }
    })
$sync.BtnRefreshAlerts.Add_Click({ Update-SUDashboard })
$sync.AlertsGrid.Add_SelectionChanged({
        $row = $sync.AlertsGrid.SelectedItem
        if (-not $row) { return }   # el refresco periódico quita la selección: el panel se queda como está
        $sync.AlertDetailItem = $row.Raw
        Show-SUDetail -Prefix 'Alert' -Item $row.Raw -Title "[$($row.Severity)] $($row.Title)"
        $hasIp = [bool]($row.Raw.PSObject.Properties['Ip'] -and $row.Raw.Ip)
        $sync.BtnAlertDetailBlock.IsEnabled = $hasIp; $sync.BtnAlertDetailAllow.IsEnabled = $hasIp
    })
$sync.AlertsGrid.Add_ContextMenuOpening({ Update-SUAlertsMenu })
$sync.BtnAlertDetailClose.Add_Click({ $sync.AlertDetailPanel.Visibility = 'Collapsed'; $sync.AlertsGrid.UnselectAll() })
$sync.BtnAlertDetailCopy.Add_Click({ if ($sync.AlertDetailText) { [System.Windows.Clipboard]::SetText($sync.AlertDetailText); Set-SUStatus 'Detalle copiado al portapapeles.' } })
$sync.BtnAlertDetailBlock.Add_Click({
        $a = $sync.AlertDetailItem
        if (-not $a -or -not $a.Ip) { return }
        $ip = [string]$a.Ip
        if (-not (Confirm-SU "¿Bloquear $ip de forma permanente?")) { return }
        Invoke-SUBackground -BusyText "Bloqueando $ip..." -ArgumentList @($ip, [string]$a.Title) -ScriptBlock {
            param($ip, $title)
            Add-SUBlock -Ip $ip -Reason "Bloqueo manual desde la alerta: $title" -Source 'Manual' -Details @{ Como = "Bloqueada a mano por $env:USERDOMAIN\$env:USERNAME desde el detalle de una alerta."; PorQue = "Alerta: $title" }
        } -OnComplete {
            param($r, $e)
            if (-not $e -and -not (@($r)[0])) { Show-SUMessage 'No se bloqueó: ya estaba bloqueada o está protegida (excepciones, IP propia o red privada).' -Icon Warning }
            Update-SUBlocksGrid; Update-SUDashboard
        }
    })
$sync.BtnAlertDetailAllow.Add_Click({
        $a = $sync.AlertDetailItem
        if (-not $a -or -not $a.Ip) { return }
        $ip = [string]$a.Ip
        if (-not (Confirm-SU "¿Añadir $ip a excepciones? Nunca se bloqueará y se desbloquea si lo estaba.")) { return }
        try { [void](Add-SUWhitelist -Address $ip -Comment "Desde la alerta: $($a.Title)") } catch { Show-SUMessage $_.Exception.Message -Icon Error; return }
        Update-SUWhitelistGrid; Update-SUBlocksGrid; Update-SUDashboard; Invoke-SURebuildListRules
    })

# --------------------------------------- Bloqueos ----------------------------------------
$sync.BtnBlock.Add_Click({
        $ip = $sync.BlockIpBox.Text.Trim()
        if (-not (ConvertTo-SUCleanNetwork $ip)) { Show-SUMessage 'Introduce una IP, CIDR o rango válido.' -Icon Warning; return }
        $mins = [int]$sync.BlockDuration.SelectedItem.Tag
        $reason = $sync.BlockReasonBox.Text.Trim(); if (-not $reason) { $reason = 'Bloqueo manual' }
        Invoke-SUBackground -BusyText "Bloqueando $ip..." -ArgumentList @($ip, $reason, $mins) -ScriptBlock {
            param($ip, $reason, $mins) Add-SUBlock -Ip $ip -Reason $reason -Source 'Manual' -Minutes $mins
        } -OnComplete {
            param($r, $e)
            if (-not $e -and -not (@($r)[0])) { Show-SUMessage 'No se bloqueó: ya estaba bloqueada o está protegida (excepciones, IP propia o red privada).' -Icon Warning }
            $sync.BlockIpBox.Text = ''; $sync.BlockReasonBox.Text = ''
            Update-SUBlocksGrid; Update-SUDashboard
        }
    })
$sync.BtnUnblock.Add_Click({
        $sel = @($sync.BlocksGrid.SelectedItems | ForEach-Object { $_.Ip })
        if ($sel.Count -eq 0) { return }
        Invoke-SUBackground -BusyText 'Desbloqueando...' -ArgumentList @(, $sel) -ScriptBlock { param($ips) Remove-SUBlock -Ip $ips } -OnComplete { param($r, $e) Update-SUBlocksGrid; Update-SUDashboard }
    })
$sync.BtnBlockToWhitelist.Add_Click({
        $sel = @($sync.BlocksGrid.SelectedItems | ForEach-Object { $_.Ip })
        if ($sel.Count -eq 0) { return }
        Invoke-SUBackground -BusyText 'Moviendo a excepciones...' -ArgumentList @(, $sel) -ScriptBlock {
            param($ips) foreach ($i in $ips) { Add-SUWhitelist -Address $i -Comment 'Desde la lista de bloqueos' | Out-Null }; Remove-SUBlock -Ip $ips | Out-Null
        } -OnComplete { param($r, $e) Update-SUBlocksGrid; Update-SUWhitelistGrid; Update-SUDashboard; Invoke-SURebuildListRules }
    })
$sync.BtnClearBlocks.Add_Click({
        if (Confirm-SU '¿Desbloquear TODAS las IPs?') {
            Invoke-SUBackground -BusyText 'Desbloqueando todo...' -ScriptBlock { Clear-SUBlocks } -OnComplete { param($r, $e) Update-SUBlocksGrid; Update-SUDashboard }
        }
    })
$sync.BtnRefreshBlocks.Add_Click({ Update-SUBlocksGrid })
$sync.BlocksGrid.Add_SelectionChanged({
        $row = $sync.BlocksGrid.SelectedItem
        if (-not $row) { return }
        Show-SUDetail -Prefix 'Block' -Item $row.Raw -Title "$($row.Ip) - $($row.Origin)"
    })
$sync.BtnBlockDetailClose.Add_Click({ $sync.BlockDetailPanel.Visibility = 'Collapsed'; $sync.BlocksGrid.UnselectAll() })
$sync.BtnBlockDetailCopy.Add_Click({ if ($sync.BlockDetailText) { [System.Windows.Clipboard]::SetText($sync.BlockDetailText); Set-SUStatus 'Detalle copiado al portapapeles.' } })
$sync.DetectBlocksAction = {
    Invoke-SUBackground -BusyText 'Detectando IPs ya bloqueadas, su país y el motivo (la primera vez descarga la base IP-país)...' -ScriptBlock {
        [void](Get-SUIpCountryDb -Family 'v4')
        if (@((Get-SUBlockList).Entries | Where-Object { $_ -and ([string]$_.Ip).Contains(':') }).Count) { [void](Get-SUIpCountryDb -Family 'v6') }
        $n = Sync-SUExternalBlocks
        [void](Update-SUBlockDetails)
        $n
    } -OnComplete {
        param($r, $e)
        $n = [int](@($r)[-1])
        if (-not $e) { Set-SUStatus "Detección de bloqueos existentes: $n IP(s) nuevas incorporadas desde otras reglas del Firewall." }
        Update-SUBlocksGrid; Update-SUDashboard
    }
}
$sync.BtnDetectBlocks.Add_Click({ & $sync.DetectBlocksAction })
$sync.BlockFilterBox.Add_TextChanged({ if ($null -ne $sync.BlockRows) { Show-SUBlockRows } })
$sync.BtnExportBlocks.Add_Click({
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'Texto (*.txt)|*.txt|CSV (*.csv)|*.csv'; $dlg.FileName = "secure-bloqueos-$(Get-Date -Format yyyyMMdd)"
        if ($dlg.ShowDialog()) {
            $entries = @((Get-SUBlockList).Entries | Where-Object { $_ })
            if ($dlg.FileName -like '*.csv') { $entries | Export-Csv -Path $dlg.FileName -NoTypeInformation -Encoding UTF8 }
            else { $entries | ForEach-Object { $_.Ip } | Set-Content -Path $dlg.FileName -Encoding UTF8 }
            Set-SUStatus "Exportadas $($entries.Count) entradas a $($dlg.FileName)"
        }
    })
$sync.BtnImportBlocks.Add_Click({
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'Texto (*.txt;*.csv;*.netset)|*.txt;*.csv;*.netset|Todos|*.*'
        if ($dlg.ShowDialog()) {
            Invoke-SUBackground -BusyText 'Importando...' -ArgumentList @($dlg.FileName) -ScriptBlock { param($p) Import-SUBlockFile -Path $p } -OnComplete {
                param($r, $e) if (-not $e) { Show-SUMessage "Importadas $(@($r)[0]) direcciones como bloqueos permanentes." }; Update-SUBlocksGrid; Update-SUDashboard
            }
        }
    })

# ----------------------------------- Países y listas -------------------------------------
$sync.CountryFilter.Add_TextChanged({
        $q = $sync.CountryFilter.Text.Trim()
        foreach ($cb in $sync.CountryPanel.Children) {
            $cb.Visibility = if (-not $q -or ([string]$cb.Content) -like "*$q*") { 'Visible' } else { 'Collapsed' }
        }
    })
$sync.BtnCountriesNone.Add_Click({ foreach ($cb in $sync.CountryPanel.Children) { $cb.IsChecked = $false }; Update-SUGeoSelectedText })
$sync.BtnApplyGeo.Add_Click({
        $sel = @($sync.CountryPanel.Children | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag })
        if ($sync.cfg_Geo_Enabled.IsChecked -and $sel.Count -gt 0) {
            $wl = @((Get-SUWhitelist).Entries | Where-Object { $_ }).Count
            $rdp = @(Get-SURdpClientAddresses)
            $warn = "Se bloqueará todo el tráfico entrante de: $($sel -join ', ').`n"
            if ($wl -eq 0) { $warn += "`nATENCIÓN: no tienes excepciones. Si tu IP pertenece a uno de esos países perderás el acceso." }
            if ($rdp.Count -gt 0) { $warn += "`nSesiones RDP activas desde: $($rdp -join ', ') (si no están en excepciones, añádelas antes)." }
            $warn += "`n`n¿Continuar?"
            if (-not (Confirm-SU $warn)) { return }
        }
        if (-not (Save-SUUiConfig)) { return }
        Invoke-SUBackground -BusyText 'Descargando rangos de países y creando reglas (puede tardar unos minutos)...' -ScriptBlock { Update-SUGeoRules } -OnComplete {
            param($r, $e) if (-not $e) { Show-SUMessage (@($r)[-1]) }; Update-SUDashboard
        }
    })
$sync.BtnApplyFeeds.Add_Click({
        if (-not (Save-SUUiConfig)) { return }
        Invoke-SUBackground -BusyText 'Descargando listas de reputación y creando reglas...' -ScriptBlock { Update-SUFeedRules } -OnComplete {
            param($r, $e) if (-not $e) { Show-SUMessage (@($r)[-1]) }; Update-SUDashboard
        }
    })
$sync.BtnLookupIp.Add_Click({
        $ip = ConvertTo-SUCleanIp $sync.LookupIpBox.Text
        if (-not $ip) { $sync.LookupResult.Text = 'IP no válida.'; return }
        Invoke-SUBackground -BusyText 'Buscando...' -ArgumentList @($ip) -ScriptBlock { param($ip) Find-SUIpCountry -Ip $ip } -OnComplete {
            param($r, $e)
            $cc = @($r)[-1]
            $sync.LookupResult.Text = if ($cc -and $cc -ne 'ZZ') { "$ip : $(Get-SUCountryLabel $cc)" } elseif ($cc) { "$ip no aparece en la base IP-país." } else { 'No se pudo descargar la base IP-país (¿sin Internet?).' }
        }
    })

# --------------------------------------- Detección ---------------------------------------
$sync.BtnSaveDetection.Add_Click({ if (Save-SUUiConfig) { Show-SUMessage 'Configuración de detección guardada.' } })
$sync.BtnReloadDetection.Add_Click({ Sync-SUConfigToUi; Set-SUStatus 'Cambios descartados.' })

# -------------------------------------- Excepciones --------------------------------------
$sync.BtnWlAdd.Add_Click({
        $addr = $sync.WlAddressBox.Text.Trim()
        if (-not (ConvertTo-SUCleanNetwork $addr)) { Show-SUMessage 'Introduce una IP, CIDR o rango válido.' -Icon Warning; return }
        try { [void](Add-SUWhitelist -Address $addr -Comment $sync.WlCommentBox.Text.Trim()) } catch { Show-SUMessage $_.Exception.Message -Icon Error; return }
        $sync.WlAddressBox.Text = ''; $sync.WlCommentBox.Text = ''
        Update-SUWhitelistGrid; Update-SUBlocksGrid; Update-SUDashboard; Invoke-SURebuildListRules
    })
$sync.BtnWlRdp.Add_Click({
        $ips = @(Get-SURdpClientAddresses)
        if ($ips.Count -eq 0) { Show-SUMessage 'No hay sesiones RDP establecidas ahora mismo.'; return }
        if (-not (Confirm-SU "Se añadirán a excepciones: $($ips -join ', '). ¿Continuar?")) { return }
        foreach ($i in $ips) { [void](Add-SUWhitelist -Address $i -Comment "Sesión RDP de $env:USERNAME") }
        Update-SUWhitelistGrid; Update-SUDashboard; Invoke-SURebuildListRules
    })
$sync.BtnWlLocal.Add_Click({
        $nets = @(Get-SULocalSubnets)
        if ($nets.Count -eq 0) { Show-SUMessage 'No se encontraron redes locales IPv4.'; return }
        if (-not (Confirm-SU "Se añadirán a excepciones: $($nets -join ', '). ¿Continuar?")) { return }
        foreach ($n in $nets) { [void](Add-SUWhitelist -Address $n -Comment 'Red local') }
        Update-SUWhitelistGrid; Update-SUDashboard; Invoke-SURebuildListRules
    })
$sync.BtnWlRemove.Add_Click({
        $sel = @($sync.WhitelistGrid.SelectedItems | ForEach-Object { $_.Address })
        if ($sel.Count -eq 0) { return }
        if (-not (Confirm-SU "¿Quitar de excepciones: $($sel -join ', ')?")) { return }
        Remove-SUWhitelist -Address $sel
        Update-SUWhitelistGrid; Update-SUDashboard; Invoke-SURebuildListRules
    })
$sync.BtnWlRebuild.Add_Click({ Invoke-SURebuildListRules })
$sync.BtnProcAdd.Add_Click({
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'Programas (*.exe)|*.exe|Todos|*.*'; $dlg.Title = 'Programa de confianza que no debe generar alertas'
        if (-not $dlg.ShowDialog()) { return }
        try { [void](Add-SUProcessExclusion -Path $dlg.FileName -Comment 'Añadido a mano') } catch { Show-SUMessage $_.Exception.Message -Icon Error; return }
        Update-SUWhitelistGrid; Update-SUDashboard
    })
$sync.BtnProcRunning.Add_Click({
        $list = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Sort-Object Path -Unique |
                Select-Object @{ n = 'Proceso'; e = { $_.ProcessName } }, @{ n = 'Ruta'; e = { $_.Path } }, @{ n = 'Descripción'; e = { $_.Description } })
        $pick = @($list | Out-GridView -Title 'Elige los procesos de confianza (Ctrl+clic para varios) y pulsa Aceptar' -PassThru)
        if ($pick.Count -eq 0) { return }
        foreach ($p in $pick) { try { [void](Add-SUProcessExclusion -Path $p.Ruta -Comment "Proceso en ejecución: $($p.Proceso)") } catch {} }
        Update-SUWhitelistGrid; Update-SUDashboard
    })
$sync.BtnProcRemove.Add_Click({
        $sel = @($sync.ProcessGrid.SelectedItems | ForEach-Object { $_.Path })
        if ($sel.Count -eq 0) { return }
        if (-not (Confirm-SU "¿Volver a vigilar: $($sel -join ', ')?")) { return }
        Remove-SUProcessExclusion -Path $sel
        Update-SUWhitelistGrid; Update-SUDashboard
    })

# --------------------------------------- Integridad --------------------------------------
$sync.BtnIntegrityCheck.Add_Click({
        Invoke-SUBackground -BusyText 'Comparando con la línea base (puede tardar un poco)...' -ScriptBlock { Invoke-SUIntegrityCheck -Force } -OnComplete {
            param($r, $e)
            $rows = @($r | Where-Object { $_ })
            $sync.IntegrityGrid.ItemsSource = $rows
            Set-SUStatus "Integridad: $($rows.Count) diferencia(s)."
            Update-SUIntegrityInfo
        }
    })
$sync.BtnIntegrityBaseline.Add_Click({
        if (-not (Confirm-SU 'El estado actual del sistema pasará a ser la referencia (los cambios actuales se darán por buenos). ¿Continuar?')) { return }
        Invoke-SUBackground -BusyText 'Creando línea base...' -ScriptBlock { New-SUBaseline } -OnComplete {
            param($r, $e) $sync.IntegrityGrid.ItemsSource = @(); Update-SUIntegrityInfo
        }
    })

# --------------------------------------- Hardening ---------------------------------------
$sync.BtnTweaksRecommended.Add_Click({
        $rec = @(Get-SUTweaks | Where-Object { $_.Recommended } | ForEach-Object { $_.Key })
        foreach ($cb in (Get-SUTweakCheckBoxes)) { $cb.IsChecked = ($rec -contains [string]$cb.Tag) }
    })
$sync.BtnTweaksNone.Add_Click({ foreach ($cb in (Get-SUTweakCheckBoxes)) { $cb.IsChecked = $false } })
$tweakRunner = {
    param([bool]$undo)
    $keys = @(Get-SUTweakCheckBoxes | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
    if ($keys.Count -eq 0) { Show-SUMessage 'Marca al menos un ajuste.'; return }
    $verb = if ($undo) { 'deshacer' } else { 'aplicar' }
    if (-not (Confirm-SU "¿$verb $($keys.Count) ajuste(s) de hardening?")) { return }
    Invoke-SUBackground -BusyText 'Aplicando ajustes...' -ArgumentList @($keys, $undo) -ScriptBlock {
        param($keys, $undo)
        $errs = @()
        foreach ($k in $keys) { try { Invoke-SUTweak -Key $k -Undo:$undo } catch { $errs += "$k : $($_.Exception.Message)" } }
        , $errs
    } -OnComplete {
        param($r, $e)
        $errs = @($r | Where-Object { $_ })
        if ($errs.Count) { Show-SUMessage ("Algunos ajustes fallaron:`n" + ($errs -join "`n")) -Icon Warning } else { Set-SUStatus 'Ajustes aplicados. Algunos requieren reiniciar.' }
        Update-SUTweakStatus; Update-SUDashboard
    }
}
$sync.TweakRunner = $tweakRunner
$sync.BtnTweaksApply.Add_Click({ & $sync.TweakRunner $false })
$sync.BtnTweaksUndo.Add_Click({ & $sync.TweakRunner $true })
$sync.BtnTweaksStatus.Add_Click({ Update-SUTweakStatus })

# ---------------------------------------- Registro ---------------------------------------
$sync.BtnLogRefresh.Add_Click({ Update-SULogView })
$sync.BtnLogOpen.Add_Click({ Start-Process explorer.exe (Get-SUPath 'Root') })
$sync.BtnEventViewer.Add_Click({ Start-Process eventvwr.msc })

# ---------------------------------------- Ajustes ----------------------------------------
$sync.BtnSaveSettings.Add_Click({ if (Save-SUUiConfig) { Show-SUMessage 'Ajustes guardados.' } })
$sync.BtnTestWebhook.Add_Click({
        if (-not (Save-SUUiConfig)) { return }
        Invoke-SUBackground -BusyText 'Enviando prueba...' -ScriptBlock {
            Send-SUWebhook -Force -AlertEvent ([ordered]@{ Time = (Get-SUNowText); Severity = 'Info'; Category = 'Prueba'; Title = 'Notificación de prueba de SecUre'; Message = 'Si ves esto, las notificaciones funcionan.'; Ip = ''; Computer = $env:COMPUTERNAME })
        } -OnComplete { param($r, $e) if (@($r)[0]) { Show-SUMessage 'Prueba enviada correctamente.' } else { Show-SUMessage 'No se pudo enviar. Revisa la URL / tipo y el registro.' -Icon Warning } }
    })
$sync.BtnExportConfig.Add_Click({
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'ZIP (*.zip)|*.zip'; $dlg.FileName = "secure-backup-$env:COMPUTERNAME-$(Get-Date -Format yyyyMMdd)"
        if ($dlg.ShowDialog()) {
            $files = @('Config', 'Whitelist', 'Processes', 'Blocked', 'Baseline') | ForEach-Object { Get-SUPath $_ } | Where-Object { Test-Path $_ }
            Compress-Archive -Path $files -DestinationPath $dlg.FileName -Force
            Set-SUStatus "Copia guardada en $($dlg.FileName)"
        }
    })
$sync.BtnImportConfig.Add_Click({
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'ZIP (*.zip)|*.zip'
        if (-not $dlg.ShowDialog()) { return }
        if (-not (Confirm-SU 'Se reemplazarán la configuración, excepciones y bloqueos actuales. ¿Continuar?')) { return }
        $tmp = Join-Path $env:TEMP ("secure-import-" + [guid]::NewGuid())
        Expand-Archive -Path $dlg.FileName -DestinationPath $tmp -Force
        foreach ($n in 'config.json', 'whitelist.json', 'processes.json', 'blocked.json', 'baseline.json') {
            $src = Join-Path $tmp $n
            if (Test-Path $src) {
                if (-not (Read-SUJson -Path $src)) { Show-SUMessage "$n no es un JSON válido; se omite." -Icon Warning; continue }
                Copy-Item $src (Join-Path (Get-SUPath 'Root') $n) -Force
            }
        }
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        Sync-SUConfigToUi; Update-SUBlocksGrid; Update-SUWhitelistGrid
        Invoke-SUBackground -BusyText 'Aplicando la configuración importada...' -ScriptBlock { Sync-SUBlockRules | Out-Null; Update-SUGeoRules; Update-SUFeedRules } -OnComplete { param($r, $e) Update-SUDashboard; Show-SUMessage 'Configuración importada y aplicada.' }
    })

# ------------------------------------ Arranque de la UI ----------------------------------
$sync.MainTabs.Add_SelectionChanged({
        param($s, $e)
        if ($e.OriginalSource -ne $sync.MainTabs) { return }
        switch ($sync.MainTabs.SelectedIndex) {
            0 { Update-SUDashboard }
            1 { Update-SUBlocksGrid }
            4 { Update-SUWhitelistGrid }
            5 { Update-SUIntegrityInfo }
            7 { Update-SULogView }
        }
    })

$sync.RefreshTimer = New-Object System.Windows.Threading.DispatcherTimer
$sync.RefreshTimer.Interval = [TimeSpan]::FromSeconds(10)
$sync.RefreshTimer.Add_Tick({ if ($sync.BusyCount -eq 0 -and -not $sync.AlertsGrid.ContextMenu.IsOpen) { Update-SUDashboard } })

$sync.Form.Add_ContentRendered({
        Update-SUDashboard
        Update-SUBlocksGrid
        Update-SUWhitelistGrid
        Update-SUIntegrityInfo
        Update-SUTweakStatus
        $sync.RefreshTimer.Start()
        & $sync.DetectBlocksAction
    })
$sync.Form.Add_Closing({ $sync.RefreshTimer.Stop(); if ($sync.Pool) { try { $sync.Pool.Close(); $sync.Pool.Dispose() } catch {} } })

[void]$sync.Form.ShowDialog()
