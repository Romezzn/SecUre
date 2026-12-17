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

# Una sola ventana por sesión: si SecUre ya está abierto (o en la bandeja), se le pide que se muestre y se sale
$created = $false
$sync.GuiMutex = New-Object System.Threading.Mutex($true, 'Local\SecUreGui', [ref]$created)
if (-not $created) {
    try { [void]([System.Threading.EventWaitHandle]::OpenExisting('Local\SecUreGuiShow')).Set() } catch {}
    $sync.GuiMutex.Dispose()
    if (-not $Tray) { Write-Host 'SecUre ya está abierto: se muestra la ventana que había (mira también junto al reloj).' -ForegroundColor Yellow }
    return
}
$sync.ShowEvent = New-Object System.Threading.EventWaitHandle($false, 'AutoReset', 'Local\SecUreGuiShow')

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
Register-SUAutoSave
$sync.VersionText.Text = "SecUre $($sync.Version)  |  Datos en $(Get-SUPath 'Root')"

# ---------------------------------------- Panel ------------------------------------------
$sync.BtnInstallEngine.Add_Click({
        Invoke-SUBackground -BusyText 'Instalando SecUre...' -ScriptBlock { Invoke-SUWithBaselineDelta -Reason 'instalación de SecUre' -Action { Install-SUEngine }; 'ok' } -OnComplete {
            param($r, $e)
            if ($e) { Show-SUMessage "No se pudo instalar SecUre:`n$e" -Icon Error }
            else { Show-SUMessage "SecUre instalado en $(Get-SUEngineScriptPath).`n`n- Accesos directos 'SecUre' en el menú Inicio y en el escritorio.`n- Motor como tarea programada 'SecUre Engine' (SYSTEM): arranca con Windows y se relanza solo si se detiene.`n- Se actualiza solo desde GitHub (Ajustes > Actualizar SecUre automáticamente)." }
            Update-SUDashboard; Update-SUUpdateInfo
        }
    })
$sync.BtnCheckUpdate.Add_Click({ Update-SUUpdateInfo -Interactive })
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
        Invoke-SUBackground -BusyText 'Desinstalando...' -ArgumentList @($rules) -ScriptBlock { param($r) Invoke-SUWithBaselineDelta -Reason 'desinstalación de SecUre' -Action { Uninstall-SUEngine -RemoveRules:$r }; 'ok' } -OnComplete { param($r, $e) Update-SUDashboard }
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
$sync.BtnIPBanImport.Add_Click({
        $msg = "Se pasarán a SecUre los datos de IPBan:`n`n- las IPs que bloquean sus reglas (con la duración de IPBan)`n- su lista blanca (excepciones) y su lista negra`n`nNo se desactiva IPBan todavía. ¿Continuar?"
        if (-not (Confirm-SU $msg)) { return }
        $withSettings = Confirm-SU "¿Importar también sus ajustes?`n`n(intentos antes de bloquear y en qué periodo, duraciones de bloqueo, usuarios permitidos y programa al bloquear)`n`nSi respondes No, SecUre mantiene los suyos."
        Invoke-SUBackground -BusyText 'Importando de IPBan...' -ArgumentList @($withSettings) -ScriptBlock { param($w) Import-SUIPBan -Settings:$w } -OnComplete {
            param($r, $e)
            $txt = @($r | Where-Object { $_ -is [string] -and $_ -like 'Importado de IPBan*' })[-1]
            # Sin resumen = la importación no terminó (el error ya se ha mostrado); con resumen se sigue aunque hubiera avisos
            if (-not $txt) { return }
            Sync-SUConfigToUi; Update-SUBlocksGrid; Update-SUWhitelistGrid; Update-SUDashboard
            if ($e) { $txt += "`n`n(Hubo avisos durante la importación; están en el Registro.)" }
            if (Confirm-SU "$txt`n`n¿Desactivar IPBan ahora? Se detiene su servicio y se quitan sus reglas de bloqueo (SecUre ya bloquea esas IPs). Después podrás desinstalarlo.") {
                Invoke-SUBackground -BusyText 'Desactivando IPBan...' -ScriptBlock { Disable-SUIPBan } -OnComplete { param($r2, $e2) if (-not $e2) { Show-SUMessage (@($r2)[-1]) }; Update-SUBlocksGrid; Update-SUIPBanPanel }
            } else { Update-SUIPBanPanel }
        }
    })
$sync.BtnIPBanDisable.Add_Click({
        if (-not (Confirm-SU "¿Desactivar IPBan?`n`nSe detiene su servicio, se desactiva su inicio automático y se quitan sus reglas de bloqueo.`nSi no has importado sus bloqueos, esas IPs quedarán libres hasta que vuelvan a atacar.")) { return }
        Invoke-SUBackground -BusyText 'Desactivando IPBan...' -ScriptBlock { Disable-SUIPBan } -OnComplete { param($r, $e) if (-not $e) { Show-SUMessage (@($r)[-1]) }; Update-SUBlocksGrid; Update-SUIPBanPanel }
    })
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
$sync.cfg_Geo_Enabled.Add_Click({ Update-SUGeoSelectedText })
$sync.BtnApplyGeo.Add_Click({
        $sel = @($sync.CountryPanel.Children | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
        # Solo se avisa de los países que se van a bloquear ahora (los ya aplicados no cambian)
        $applied = @{}; try { $applied = Get-SUGeoApplied } catch {}
        $new = @($sel | Where-Object { -not $applied.ContainsKey($_) })
        if ($sync.cfg_Geo_Enabled.IsChecked -and $new.Count -gt 0) {
            $wlEntries = @((Get-SUWhitelist).Entries | Where-Object { $_ -and $_.Address } | ForEach-Object { [string]$_.Address })
            # IPs con sesión RDP abierta que NO están protegidas (excepciones, IPs propias, redes privadas)
            $prot = @(Get-SUProtectedNetworks)
            $rdp = @(Get-SURdpClientAddresses | Where-Object { -not (Test-SUProtectedIp -Ip $_ -Protected $prot) })
            $warn = "Se bloqueará todo el tráfico entrante de: $($new -join ', ').`n"
            if ($wlEntries.Count -eq 0) { $warn += "`nATENCIÓN: no tienes excepciones. Si tu IP pertenece a uno de esos países perderás el acceso." }
            if ($rdp.Count -gt 0) { $warn += "`nATENCIÓN: hay sesiones RDP abiertas desde $($rdp -join ', ') y esa IP no está en excepciones. Añádela antes si es tuya." }
            $warn += "`n`n¿Continuar?"
            if (-not (Confirm-SU $warn)) { return }
        }
        if (-not (Save-SUUiConfig)) { return }
        Invoke-SUBackground -BusyText 'Aplicando los cambios de países (solo los nuevos o desmarcados)...' -ScriptBlock { Update-SUGeoRules } -OnComplete {
            param($r, $e) if (-not $e) { Show-SUMessage (@($r)[-1]) }; Update-SUGeoSelectedText; Update-SUDashboard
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
        if (-not (ConvertTo-SUCleanNetwork $addr) -and -not (Test-SUHostName $addr)) { Show-SUMessage 'Introduce una IP, CIDR, rango o nombre DNS válido (p. ej. micasa.duckdns.org).' -Icon Warning; return }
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
            # Invoke-SUIntegrityCheck devuelve la lista como un solo objeto: hay que desplegarla
            $rows = @($r | ForEach-Object { $_ } | Where-Object { $_ })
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
        # Añade los recomendados a lo que ya hay marcado (no desmarca nada)
        $rec = @(Get-SUTweaks | Where-Object { $_.Recommended } | ForEach-Object { $_.Key })
        foreach ($cb in (Get-SUTweakCheckBoxes)) { if ($rec -contains [string]$cb.Tag) { $cb.IsChecked = $true } }
        Save-SUTweakSelection
    })
$sync.BtnTweaksNone.Add_Click({ foreach ($cb in (Get-SUTweakCheckBoxes)) { $cb.IsChecked = $false }; Save-SUTweakSelection })
$sync.cfg_Hardening_Enforce.Add_Click({
        try {
            $cfg = Get-SUConfig -NoCache; $cfg.Hardening.Enforce = [bool]$sync.cfg_Hardening_Enforce.IsChecked; Save-SUConfig -Config $cfg
            Set-SUStatus $(if ($cfg.Hardening.Enforce) { 'Los ajustes aplicados desde SecUre se mantendrán.' } else { 'Los ajustes ya no se vuelven a aplicar solos.' })
            Update-SUTweakStatus
        } catch { Show-SUMessage $_.Exception.Message -Icon Error }
    })
$tweakRunner = {
    param([bool]$undo)
    $keys = @(Get-SUTweakCheckBoxes | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
    if ($keys.Count -eq 0) { Show-SUMessage 'Marca al menos un ajuste.'; return }
    $verb = if ($undo) { 'deshacer' } else { 'aplicar' }
    if (-not (Confirm-SU "¿$verb $($keys.Count) ajuste(s) de hardening?")) { return }
    Save-SUTweakSelection
    Invoke-SUBackground -BusyText 'Aplicando ajustes...' -ArgumentList @($keys, $undo) -ScriptBlock {
        param($keys, $undo)
        Invoke-SUTweaks -Keys $keys -Undo:$undo -Remember
    } -OnComplete {
        param($r, $e)
        if ($e) { Show-SUMessage "Error al aplicar los ajustes:`n$e" -Icon Error; Update-SUTweakStatus; return }
        $res = @($r | Where-Object { $_ -and $_.PSObject.Properties['Errors'] })[-1]
        $verb = if ($undo) { 'deshechos' } else { 'aplicados' }
        $sum = "$(@($res.Done).Count) $verb, $(@($res.Skipped).Count) ya lo estaban (saltados), $(@($res.Errors).Count) con error."
        if (@($res.Errors).Count) { Show-SUMessage ("$sum`n`nFallaron:`n" + (@($res.Errors) -join "`n`n")) -Title 'SecUre - Hardening' -Icon Warning }
        else { Set-SUStatus "$sum Algunos requieren reiniciar." }
        Update-SUTweakStatus; Update-SUDashboard
    }
}
$sync.TweakRunner = $tweakRunner
$sync.BtnTweaksApply.Add_Click({ & $sync.TweakRunner $false })
$sync.BtnTweaksUndo.Add_Click({ & $sync.TweakRunner $true })
$sync.BtnTweaksStatus.Add_Click({ Update-SUTweakStatus })

# ---------------------------------------- Registro ---------------------------------------
$sync.BtnLogRefresh.Add_Click({ Update-SULogView })
$sync.LogErrorsOnly.Add_Click({ $sync.LogErrorsOnlyValue = [bool]$sync.LogErrorsOnly.IsChecked; Update-SULogView })
$sync.BtnLogCopy.Add_Click({
        $t = if ($sync.LogText.SelectionLength -gt 0) { $sync.LogText.SelectedText } else { $sync.LogText.Text }
        if ($t) { [System.Windows.Clipboard]::SetText($t); Set-SUStatus $(if ($sync.LogText.SelectionLength -gt 0) { 'Selección copiada al portapapeles.' } else { 'Registro copiado al portapapeles.' }) }
    })
$sync.BtnLogOpen.Add_Click({ Start-Process explorer.exe (Get-SUPath 'Root') })
$sync.BtnEventViewer.Add_Click({ Start-Process eventvwr.msc })

# ---------------------------------------- Ajustes ----------------------------------------
$sync.BtnSaveSettings.Add_Click({
        if (-not (Save-SUUiConfig)) { return }
        # Arranque en la bandeja al iniciar sesión: solo si SecUre está instalado en el equipo
        if (Test-Path (Get-SUEngineScriptPath)) {
            try { $on = [bool](Get-SUConfig -NoCache).Ui.StartAtLogon; Invoke-SUWithBaselineDelta -Reason 'tarea de la bandeja de SecUre' -Action { Set-SUTrayTask -Enabled $on } } catch { Show-SUMessage "No se pudo cambiar el arranque al iniciar sesión:`n$($_.Exception.Message)" -Icon Warning; return }
        }
        Show-SUMessage 'Ajustes guardados.'
    })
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
        Invoke-SUBackground -BusyText 'Aplicando la configuración importada...' -ScriptBlock { Sync-SUBlockRules | Out-Null; Update-SUGeoRules; Update-SUFeedRules } -OnComplete { param($r, $e) Update-SUGeoSelectedText; Update-SUDashboard; Show-SUMessage 'Configuración importada y aplicada.' }
    })

# ------------------------------------------ Actividad ------------------------------------------
[void]$sync.ActType.Items.Add('Todos los tipos')
foreach ($t in (Get-SUActivityTypes)) { [void]$sync.ActType.Items.Add($t) }
$sync.ActType.SelectedIndex = 0
$sync.BtnActRefresh.Add_Click({ Update-SUActivity })
$sync.ActRange.Add_SelectionChanged({ if ($sync.ActRows) { Update-SUActivity } })
$sync.ActType.Add_SelectionChanged({ if ($sync.ActRows) { Update-SUActivity } })
$sync.ActSev.Add_SelectionChanged({ if ($sync.ActRows) { Show-SUActivityRows } })
$sync.ActFilter.Add_TextChanged({ if ($sync.ActRows) { Show-SUActivityRows } })
$sync.ActGrid.Add_SelectionChanged({
        $r = $sync.ActGrid.SelectedItem
        $sync.ActDetail.Text = if ($r) { "$($r.Text)`r`n$(if ($r.User) { "Usuario: $($r.User)   " })$(if ($r.Ip) { "IP: $($r.Ip) ($($r.Origin))" })`r`n`r`n$($r.Data -replace "`n", "`r`n")" } else { '' }
    })
$sync.BtnActReport.Add_Click({
        $hours = [int]$sync.ActRange.SelectedItem.Tag
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'Informe HTML (*.html)|*.html'
        $dlg.FileName = "SecUre-informe-$env:COMPUTERNAME-$((Get-Date).ToString('yyyyMMdd-HHmm')).html"
        $dlg.InitialDirectory = [Environment]::GetFolderPath('MyDocuments')
        if (-not $dlg.ShowDialog()) { return }
        Invoke-SUBackground -BusyText 'Generando el informe de auditoría...' -ArgumentList @($hours, $dlg.FileName) -ScriptBlock {
            param($hours, $path)
            New-SUAuditReport -Start (Get-Date).AddHours(-$hours) -End (Get-Date) -Path $path
        } -OnComplete {
            param($r, $e)
            if ($e) { Show-SUMessage $e -Icon Error; return }
            Start-Process (@($r)[-1])
        }
    })

# ------------------------------------- Nivel de auditoría -------------------------------------
$sync.AuditLevelBox.Add_SelectionChanged({ $n = [string]$sync.AuditLevelBox.SelectedItem.Content; if ($n) { $sync.AuditLevelText.Text = (Get-SUAuditLevels)[$n].Text } })
$sync.BtnAuditLevelApply.Add_Click({
        $level = [string]$sync.AuditLevelBox.SelectedItem.Content
        if (-not (Confirm-SU "¿Aplicar el nivel de auditoría «$level»?`n`n$((Get-SUAuditLevels)[$level].Text)`n`nTambién se amplía el registro de seguridad para que quepa el historial.")) { return }
        Invoke-SUBackground -BusyText "Aplicando nivel de auditoría $level..." -ArgumentList @($level) -ScriptBlock { param($level) Set-SUAuditLevel -Level $level } -OnComplete {
            param($r, $e)
            $errs = @($r | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [string]$_ })
            if ($e) { Show-SUMessage $e -Icon Error }
            elseif ($errs.Count) { Show-SUMessage ("Algunas partes no se pudieron aplicar:`n" + ($errs -join "`n")) -Icon Warning }
            else { Set-SUStatus 'Nivel de auditoría aplicado.' }
            Update-SUAuditLevelInfo; Update-SUTweakStatus
        }
    })

# ------------------------------------------- Malware -------------------------------------------
$sync.BtnSaveSysmon.Add_Click({ if (Save-SUUiConfig) { Set-SUStatus "Respuesta ante ataques de Sysmon: $([string]$sync.cfg_Sysmon_Response.SelectedItem.Content). El motor la aplica en su próximo análisis." } })
$sync.BtnSaveMalware.Add_Click({ if (Save-SUUiConfig) { Show-SUMessage 'Configuración de malware guardada. El motor la aplicará en su próximo ciclo.' } })
$sync.BtnVtKeySave.Add_Click({
        $k = $sync.VtKeyBox.Password.Trim()
        if (-not $k -and -not (Confirm-SU '¿Borrar la clave guardada de VirusTotal?')) { return }
        Set-SUVtApiKey -ApiKey $k
        $sync.VtKeyBox.Password = ''
        # Guardar una clave es querer usar VirusTotal: se activa y queda guardado
        $on = ''
        if ($k -and -not $sync.cfg_Malware_VirusTotalEnabled.IsChecked) {
            $sync.cfg_Malware_VirusTotalEnabled.IsChecked = $true
            Save-SUControlNow -Name 'cfg_Malware_VirusTotalEnabled'
            $on = ' VirusTotal activado.'
        }
        Update-SUMalwareTab
        Set-SUStatus $(if ($k) { "Clave de VirusTotal guardada (cifrada).$on" } else { 'Clave de VirusTotal borrada.' })
    })
$sync.BtnVtKeyTest.Add_Click({
        $k = $sync.VtKeyBox.Password.Trim()
        Invoke-SUBackground -BusyText 'Probando la clave de VirusTotal...' -ArgumentList @($k) -ScriptBlock { param($k) Test-SUApiKeyVt -ApiKey $(if ($k) { $k } else { Get-SUVtApiKey }) } -OnComplete {
            param($r, $e)
            if ($e) { Show-SUMessage $e -Icon Warning } else { Show-SUMessage (@($r)[-1]) }
        }
    })
$sync.BtnSysmonInstall.Add_Click({
        $msg = "SecUre descargará Sysmon desde la web oficial de Microsoft (download.sysinternals.com), comprobará que está firmado por Microsoft y lo instalará con una configuración pensada para servidores.`n`nAl instalarlo aceptas la licencia de Sysinternals (https://learn.microsoft.com/sysinternals/license-terms).`n`nSi ya está instalado, solo se actualiza su configuración. ¿Continuar?"
        if (-not (Confirm-SU $msg)) { return }
        Invoke-SUBackground -BusyText 'Instalando Sysmon...' -ScriptBlock { Install-SUSysmon } -OnComplete {
            param($r, $e)
            if ($e) { Show-SUMessage "No se pudo instalar Sysmon:`n$e" -Icon Error } else { Show-SUMessage "$(@($r)[-1])`n`nEl motor empezará a vigilarlo en su próximo ciclo." }
            Update-SUMalwareTab
        }
    })
$sync.BtnSysmonUninstall.Add_Click({
        if (-not (Confirm-SU '¿Desinstalar Sysmon? SecUre dejará de ver los procesos, inyecciones y accesos a LSASS que registra.')) { return }
        Invoke-SUBackground -BusyText 'Desinstalando Sysmon...' -ScriptBlock { Uninstall-SUSysmon } -OnComplete { param($r, $e) if ($e) { Show-SUMessage $e -Icon Error } else { Set-SUStatus (@($r)[-1]) }; Update-SUMalwareTab }
    })
$sync.BtnPersistScan.Add_Click({ Update-SUPersistGrid })
$sync.BtnPersistVt.Add_Click({
        $sel = @($sync.PersistGrid.SelectedItems | Where-Object { $_.Path -and $_.Path -ne 'WMI' })
        if ($sel.Count -eq 0) { Show-SUMessage 'Selecciona una o varias filas con archivo.'; return }
        $paths = @($sel | ForEach-Object { $_.Path } | Select-Object -Unique)
        Invoke-SUBackground -BusyText "Comprobando $($paths.Count) archivo(s) en VirusTotal..." -ArgumentList (, $paths) -ScriptBlock {
            param($paths)
            $out = @{}
            foreach ($p in $paths) {
                $r = Test-SUFileWithVt -Path $p -Source 'Comprobación manual' -Force
                $out[$p] = if ($null -eq $r) { 'Límite de consultas: prueba en un minuto' } elseif ($r -is [string]) { switch ($r) { 'Gone' { 'El archivo no existe' } 'Excluded' { 'Proceso excluido' } default { $r } } } else { Get-SUVtVerdictText $r }
            }
            $out
        } -OnComplete {
            param($r, $e)
            if ($e) { Show-SUMessage $e -Icon Warning; return }
            $res = @($r)[-1]
            foreach ($row in @($sync.PersistGrid.ItemsSource)) { if ($row.Path -and $res.ContainsKey([string]$row.Path)) { $row.VirusTotal = $res[[string]$row.Path] } }
            $sync.PersistGrid.Items.Refresh()
            Update-SUMalwareTab
        }
    })
$sync.BtnPersistVtWeb.Add_Click({
        $r = $sync.PersistGrid.SelectedItem
        if (-not $r -or -not $r.Sha256) { Show-SUMessage 'Selecciona una fila con archivo.'; return }
        Start-Process "https://www.virustotal.com/gui/file/$($r.Sha256)"
    })
$sync.BtnPersistOpen.Add_Click({
        $r = $sync.PersistGrid.SelectedItem
        if (-not $r -or -not $r.Path -or -not (Test-Path -LiteralPath $r.Path)) { Show-SUMessage 'Selecciona una fila con un archivo que exista.'; return }
        Start-Process explorer.exe "/select,`"$($r.Path)`""
    })
$sync.BtnPersistQuarantine.Add_Click({
        $r = $sync.PersistGrid.SelectedItem
        if (-not $r -or -not $r.Path -or $r.Path -eq 'WMI') { Show-SUMessage 'Selecciona una fila con archivo. Las suscripciones WMI se eliminan desde PowerShell (Get-CimInstance -Namespace root\subscription).'; return }
        if (-not (Confirm-SU "Se detendrán los procesos de:`n$($r.Path)`n`nse bloqueará su acceso a la red, se desactivará su arranque automático y el archivo se moverá a la cuarentena de SecUre.`n`nSe puede deshacer desde Cuarentena. ¿Continuar?")) { return }
        Invoke-SUBackground -BusyText 'Enviando a cuarentena...' -ArgumentList @($r.Path) -ScriptBlock {
            param($path)
            $info = Get-SUFileInfo -Path $path
            if (-not $info) { throw 'El archivo no existe.' }
            $why = Test-SUCriticalFile $info
            if ($why) { throw "No se envía a cuarentena: $why." }
            Invoke-SUWithBaselineDelta -Reason 'cuarentena manual desde SecUre' -Action {
                Invoke-SUMalwareResponse -Info $info -Verdict ([pscustomobject]@{ Malicious = 0; Total = 0; Label = 'Manual' }) -Source 'Manual' -ForceAction 'Cuarentena'
            }
        } -OnComplete { param($res, $e) if ($e) { Show-SUMessage $e -Icon Warning } else { Set-SUStatus 'Enviado a cuarentena.' }; Update-SUMalwareTab; Update-SUPersistGrid }
    })
$sync.BtnQuarRefresh.Add_Click({ Update-SUMalwareTab })
$sync.BtnQuarRestore.Add_Click({
        $r = $sync.QuarGrid.SelectedItem
        if (-not $r) { Show-SUMessage 'Selecciona un elemento de la cuarentena.'; return }
        if (-not (Confirm-SU "¿Restaurar $($r.OriginalPath)?`n`nVolverá a su sitio, se reactivará su arranque y su conexión a la red, y SecUre lo considerará de confianza.")) { return }
        Invoke-SUBackground -BusyText 'Restaurando...' -ArgumentList @($r.Sha256) -ScriptBlock { param($h) Invoke-SUWithBaselineDelta -Reason 'restauración de cuarentena' -Action { Restore-SUQuarantine -Sha256 $h } } -OnComplete { param($x, $e) if ($e) { Show-SUMessage $e -Icon Error } else { Set-SUStatus 'Restaurado.' }; Update-SUMalwareTab }
    })
$sync.BtnQuarDelete.Add_Click({
        $r = $sync.QuarGrid.SelectedItem
        if (-not $r) { Show-SUMessage 'Selecciona un elemento de la cuarentena.'; return }
        if (-not (Confirm-SU "¿Eliminar definitivamente $($r.OriginalPath)?`n`nEl archivo se borrará y no se podrá recuperar.")) { return }
        Invoke-SUBackground -BusyText 'Eliminando...' -ArgumentList @($r.Sha256) -ScriptBlock { param($h) Remove-SUQuarantineItem -Sha256 $h } -OnComplete { param($x, $e) if ($e) { Show-SUMessage $e -Icon Error }; Update-SUMalwareTab }
    })

# ------------------------------------ Arranque de la UI ----------------------------------
$sync.MainTabs.Add_SelectionChanged({
        param($s, $e)
        if ($e.OriginalSource -ne $sync.MainTabs) { return }
        switch ([string]$sync.MainTabs.SelectedItem.Header) {
            'Panel' { Update-SUDashboard }
            'Actividad' { if (-not $sync.ActRows) { Update-SUActivity } }
            'Bloqueos de IP' { Update-SUBlocksGrid }
            'Excepciones' { Update-SUWhitelistGrid }
            'Integridad' { Update-SUIntegrityInfo }
            'Malware' { Update-SUMalwareTab }
            'Hardening' { Update-SUAuditLevelInfo }
            'Registro' { Update-SULogView }
        }
    })

$sync.RefreshTimer = New-Object System.Windows.Threading.DispatcherTimer
$sync.RefreshTimer.Interval = [TimeSpan]::FromSeconds(10)
$sync.RefreshTimer.Add_Tick({ if ($sync.Form.IsVisible -and $sync.BusyCount -eq 0 -and -not $sync.AlertsGrid.ContextMenu.IsOpen) { Update-SUDashboard } })

# Cualquier error no previsto de la ventana: al registro y en una ventana con Copiar, sin cerrar SecUre
$sync.Form.Dispatcher.Add_UnhandledException({
        param($s, $e)
        $e.Handled = $true
        $ex = $e.Exception
        $txt = "$($ex.GetType().Name): $($ex.Message)"
        if ($ex.InnerException) { $txt += "`n$($ex.InnerException.Message)" }
        if ($ex.StackTrace) { $txt += "`n`n$($ex.StackTrace)" }
        try { Show-SUMessage $txt -Title 'SecUre - Error inesperado' -Icon Error } catch {}
    })

$sync.Form.Add_ContentRendered({
        if ($sync.Rendered) { return }
        $sync.Rendered = $true
        Update-SUDashboard
        Update-SUBlocksGrid
        Update-SUWhitelistGrid
        Update-SUIntegrityInfo
        Update-SUTweakStatus
        Update-SUUpdateInfo -Startup
        Update-SUIPBanPanel
        $sync.RefreshTimer.Start()
        & $sync.DetectBlocksAction
    })
# La X oculta la ventana en la bandeja (SecUre sigue en segundo plano); "Salir" en el icono la cierra del todo
$sync.Form.Add_Closing({
        param($s, $e)
        $toTray = $true
        try { $toTray = [bool](Get-SUConfig).Ui.CloseToTray } catch {}
        if (-not $sync.ReallyClose -and $toTray -and $sync.Tray) { $e.Cancel = $true; Hide-SUToTray; return }
    })
$sync.Form.Add_Closed({
        foreach ($t in $sync.RefreshTimer, $sync.TrayTimer, $sync.ShowTimer) { if ($t) { $t.Stop() } }
        if ($sync.Tray) { $sync.Tray.Visible = $false; $sync.Tray.Dispose(); $sync.Tray = $null }
        if ($sync.Pool) { try { $sync.Pool.Close(); $sync.Pool.Dispose() } catch {} }
        Unlock-SUGuiInstance
        $sync.Form.Dispatcher.InvokeShutdown()
    })

try { Initialize-SUTray } catch { Write-SULog "No se pudo crear el icono de la bandeja: $($_.Exception.Message)" -Level Warning }
# Bucle de la ventana: sigue vivo aunque la ventana esté oculta en la bandeja
if (-not $Tray -or -not $sync.Tray) { $sync.Form.Show() }
[System.Windows.Threading.Dispatcher]::Run()
