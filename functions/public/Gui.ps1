# ==========================================================================================
#  Interfaz gráfica (WPF): utilidades, enlace de configuración y llenado de paneles
# ==========================================================================================

function Set-SUStatus {
    param([string]$Text)
    if ($sync.StatusText) { $sync.StatusText.Text = $Text }
}

function Set-SUBusy {
    param([bool]$Busy, [string]$Text = '')
    if (-not $sync.Form) { return }
    if ($Busy) { $sync.BusyCount = [int]$sync.BusyCount + 1 } else { $sync.BusyCount = [Math]::Max(0, [int]$sync.BusyCount - 1) }
    $sync.BusyBar.Visibility = if ($sync.BusyCount -gt 0) { 'Visible' } else { 'Collapsed' }
    if ($Text) { Set-SUStatus $Text }
}

function Write-SUUiError {
    # Errores de la ventana al registro (sin repetir el mismo mensaje dos veces seguidas)
    param([string]$Text, [string]$Level = 'Error')
    if (-not $Text) { return }
    $key = "$Level|$Text"
    if ($sync.LastUiError -eq $key -and $sync.LastUiErrorAt -and ((Get-Date) - $sync.LastUiErrorAt).TotalSeconds -lt 10) { return }
    $sync.LastUiError = $key; $sync.LastUiErrorAt = Get-Date
    Write-SULog "Ventana: $($Text -replace '\r?\n', ' | ')" -Level $Level
}

function Show-SUErrorWindow {
    # Ventana de error/aviso con el texto seleccionable y un botón Copiar (para poder pegarlo donde haga falta)
    param([string]$Text, [string]$Title = 'SecUre', [string]$Icon = 'Error')
    $w = New-Object System.Windows.Window
    $w.Title = $Title; $w.Width = 640; $w.SizeToContent = 'Height'; $w.MaxHeight = 560
    $w.WindowStartupLocation = if ($sync.Form -and $sync.Form.IsVisible) { 'CenterOwner' } else { 'CenterScreen' }
    if ($sync.Form -and $sync.Form.IsVisible) { $w.Owner = $sync.Form }
    $w.Background = '#161925'; $w.Foreground = '#E6E8EF'; $w.ResizeMode = 'CanResizeWithGrip'
    $dp = New-Object System.Windows.Controls.DockPanel; $dp.Margin = '16'
    $head = New-Object System.Windows.Controls.TextBlock
    $head.Text = if ($Icon -eq 'Error') { 'Se ha producido un error' } else { 'Aviso' }
    $head.FontSize = 16; $head.FontWeight = 'SemiBold'; $head.Margin = '0,0,0,8'
    $head.Foreground = if ($Icon -eq 'Error') { '#F87171' } else { '#FBBF24' }
    [System.Windows.Controls.DockPanel]::SetDock($head, 'Top'); [void]$dp.Children.Add($head)
    $bar = New-Object System.Windows.Controls.StackPanel; $bar.Orientation = 'Horizontal'; $bar.HorizontalAlignment = 'Right'; $bar.Margin = '0,10,0,0'
    $hint = New-Object System.Windows.Controls.TextBlock; $hint.Foreground = '#9AA3BF'; $hint.VerticalAlignment = 'Center'; $hint.Margin = '0,0,12,0'
    $copy = New-Object System.Windows.Controls.Button; $copy.Content = 'Copiar'; $copy.Padding = '16,6'; $copy.Margin = '0,0,8,0'
    $ok = New-Object System.Windows.Controls.Button; $ok.Content = 'Aceptar'; $ok.Padding = '16,6'; $ok.IsDefault = $true; $ok.IsCancel = $true
    [void]$bar.Children.Add($hint); [void]$bar.Children.Add($copy); [void]$bar.Children.Add($ok)
    [System.Windows.Controls.DockPanel]::SetDock($bar, 'Bottom'); [void]$dp.Children.Add($bar)
    $tb = New-Object System.Windows.Controls.TextBox
    $tb.Text = $Text; $tb.IsReadOnly = $true; $tb.TextWrapping = 'Wrap'; $tb.FontFamily = 'Consolas'; $tb.FontSize = 12
    $tb.VerticalScrollBarVisibility = 'Auto'; $tb.MinHeight = 80; $tb.MaxHeight = 400; $tb.Padding = '6'
    $tb.Background = '#1E2233'; $tb.Foreground = '#E6E8EF'; $tb.BorderBrush = '#323853'
    [void]$dp.Children.Add($tb)
    $w.Content = $dp
    $full = "$Title`r`n$($Text -replace '(?<!\r)\n', "`r`n")`r`n`r`nSecUre $($sync.Version) $($sync.Release) | $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))"
    $copy.Tag = @{ Text = $full; Hint = $hint }
    $copy.Add_Click({ param($s, $e) try { [System.Windows.Clipboard]::SetText($s.Tag.Text); $s.Tag.Hint.Text = 'Copiado al portapapeles.' } catch { $s.Tag.Hint.Text = 'No se pudo copiar.' } })
    $ok.Add_Click({ param($s, $e) [System.Windows.Window]::GetWindow($s).Close() })
    [void]$w.ShowDialog()
}

function Show-SUMessage {
    param([string]$Text, [string]$Title = 'SecUre', [string]$Icon = 'Information')
    if ($Icon -in 'Error', 'Warning') {
        $lvl = if ($Icon -eq 'Error') { 'Error' } else { 'Warning' }
        Write-SUUiError -Text $Text -Level $lvl
        try { Show-SUErrorWindow -Text $Text -Title $Title -Icon $Icon; return } catch {}
    }
    [void][System.Windows.MessageBox]::Show($Text, $Title, 'OK', $Icon)
}

function Confirm-SU {
    param([string]$Text, [string]$Title = 'SecUre - Confirmar')
    return ([System.Windows.MessageBox]::Show($Text, $Title, 'YesNo', 'Warning') -eq 'Yes')
}

function Invoke-SUBackground {
    <#
      Ejecuta un scriptblock en un runspace aparte (para no congelar la ventana) con todas las
      funciones *-SU* cargadas. Al terminar llama a OnComplete($result, $errorText) en el hilo de la UI.
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [scriptblock]$OnComplete,
        [string]$BusyText = 'Trabajando...'
    )
    $job = Start-SURunspaceJob -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
    $ps = $job.PS; $rs = $job.RS; $handle = $job.Handle
    Set-SUBusy $true $BusyText

    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(250)
    $timer.Tag = @{ PS = $ps; Handle = $handle; RS = $rs; OnComplete = $OnComplete }
    $timer.Add_Tick({
            param($s, $e)
            $job = $s.Tag
            if (-not $job.Handle.IsCompleted) { return }
            $s.Stop()
            $result = $null; $err = $null
            try { $result = $job.PS.EndInvoke($job.Handle) } catch { $err = $_.Exception.InnerException.Message; if (-not $err) { $err = $_.Exception.Message } }
            if (-not $err -and $job.PS.Streams.Error.Count -gt 0) { $err = ($job.PS.Streams.Error | Select-Object -First 3 | ForEach-Object { $_.ToString() }) -join "`n" }
            # Dónde ocurrió (función y línea), solo en el registro, para poder localizar el fallo
            foreach ($er in @($job.PS.Streams.Error | Select-Object -First 3)) {
                $where = (([string]$er.ScriptStackTrace) -split "`r?`n" | Select-Object -First 3) -join ' <- '
                if ($where) { Write-SULog "Ventana (detalle): $($er.ToString()) | en $where" -Level Debug }
            }
            Stop-SURunspaceJob $job
            Set-SUBusy $false
            if ($err) { Set-SUStatus "Error: $err"; Write-SUUiError -Text $err } else { Set-SUStatus 'Listo.' }
            if ($job.OnComplete) {
                try { & $job.OnComplete $result $err } catch { Show-SUMessage "Error: $($_.Exception.Message)" -Icon Error }
            } elseif ($err) {
                Show-SUMessage $err -Icon Error
            }
        })
    $timer.Start()
}

# ------------------------------- Enlace config <-> controles ------------------------------

function Get-SUConfigControls {
    return @($sync.Keys | Where-Object { $_ -like 'cfg_*' } | Sort-Object)
}

function Get-SUConfigNode {
    param($Config, [string[]]$Parts)
    $node = $Config
    foreach ($p in $Parts) { $node = $node.$p }
    return $node
}

function Sync-SUConfigToUi {
    $sync.SyncingUi = $true
    try { Sync-SUConfigToUiCore } finally { $sync.SyncingUi = $false }
}

function Sync-SUConfigToUiCore {
    $cfg = Get-SUConfig -NoCache
    foreach ($name in (Get-SUConfigControls)) {
        $ctrl = $sync[$name]
        $parts = $name.Substring(4).Split('_')
        $val = Get-SUConfigNode -Config $cfg -Parts $parts
        switch ($ctrl.GetType().Name) {
            'CheckBox' { $ctrl.IsChecked = [bool]$val }
            'TextBox' { $ctrl.Text = if ($val -is [array]) { ($val -join ', ') } else { [string]$val } }
            'ComboBox' {
                foreach ($it in $ctrl.Items) { if ([string]$it.Content -eq [string]$val) { $ctrl.SelectedItem = $it } }
            }
        }
    }
    # Fuentes de fuerza bruta y eventos de intrusión
    $i = 0
    foreach ($cb in $sync.BruteSourcesPanel.Children) { $cb.IsChecked = [bool]$cfg.BruteForce.Sources[$i].Enabled; $i++ }
    $i = 0
    foreach ($cb in $sync.IntrusionEventsPanel.Children) { $cb.IsChecked = [bool]$cfg.Intrusion.Events[$i].Enabled; $i++ }
    $i = 0
    foreach ($cb in $sync.LogFilesPanel.Children) { $cb.IsChecked = [bool]$cfg.BruteForce.LogFiles[$i].Enabled; $i++ }
    $i = 0
    foreach ($cb in $sync.FeedsPanel.Children) { $cb.IsChecked = [bool]$cfg.Feeds.Lists[$i].Enabled; $i++ }
    $sel = @($cfg.Geo.Countries | ForEach-Object { ([string]$_).ToUpper() })
    foreach ($cb in $sync.CountryPanel.Children) { $cb.IsChecked = ($sel -contains [string]$cb.Tag) }
    Update-SUGeoSelectedText
}

function Set-SUConfigFromControl {
    # Copia en $Config el valor de un control cfg_* (lanza error si un número no es válido)
    param($Config, [string]$Name)
    $ctrl = $sync[$Name]
    $parts = $Name.Substring(4).Split('_')
    $parent = Get-SUConfigNode -Config $Config -Parts ($parts[0..($parts.Count - 2)])
    $leaf = $parts[-1]
    $cur = $parent.$leaf
    $new = $null
    switch ($ctrl.GetType().Name) {
        'CheckBox' { $new = [bool]$ctrl.IsChecked }
        'ComboBox' { $new = if ($ctrl.SelectedItem) { [string]$ctrl.SelectedItem.Content } else { $cur } }
        'TextBox' {
            $t = $ctrl.Text.Trim()
            if ($cur -is [array]) {
                $items = @($t -split '[,;\s]+' | Where-Object { $_ })
                $nums = @($items | Where-Object { $_ -match '^\d+$' })
                $new = if ($items.Count -gt 0 -and $nums.Count -eq $items.Count) { @($items | ForEach-Object { [int]$_ }) } else { @($items) }
            } elseif ($cur -is [int] -or $cur -is [long] -or $cur -is [double]) {
                $n = 0
                if (-not [int]::TryParse($t, [ref]$n) -or $n -lt 0) { throw "Valor numérico no válido en '$($Name.Substring(4) -replace '_',' > ')': '$t'" }
                $new = $n
            } else { $new = $t }
        }
    }
    $parent.$leaf = $new
}

function Set-SUConfigFromPanels {
    # Listas de casillas (fuentes de fuerza bruta, eventos de intrusión, listas de IPs y países)
    param($Config)
    $i = 0
    foreach ($cb in $sync.BruteSourcesPanel.Children) { $Config.BruteForce.Sources[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $i = 0
    foreach ($cb in $sync.IntrusionEventsPanel.Children) { $Config.Intrusion.Events[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $i = 0
    foreach ($cb in $sync.LogFilesPanel.Children) { $Config.BruteForce.LogFiles[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $i = 0
    foreach ($cb in $sync.FeedsPanel.Children) { $Config.Feeds.Lists[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $Config.Geo.Countries = @($sync.CountryPanel.Children | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
}

function Get-SUUiConfig {
    # Construye la configuración a partir de lo que hay en pantalla (lanza error si un número no es válido)
    $cfg = Get-SUConfig -NoCache
    foreach ($name in (Get-SUConfigControls)) { Set-SUConfigFromControl -Config $cfg -Name $name }
    Set-SUConfigFromPanels -Config $cfg
    return $cfg
}

function Save-SUControlNow {
    <#
      Guardado inmediato: cada opción se guarda en cuanto se cambia (sin depender del botón Guardar),
      así se conserva al cerrar, al reiniciar y tras una actualización. Solo guarda lo que ha cambiado,
      para que un número a medio escribir en otro campo no bloquee el resto.
    #>
    param([string]$Name, [switch]$Panels)
    if ($sync.SyncingUi) { return }
    try {
        $cfg = Get-SUConfig -NoCache
        if ($Panels) {
            $i = 0
            foreach ($cb in $sync.BruteSourcesPanel.Children) { $cfg.BruteForce.Sources[$i].Enabled = [bool]$cb.IsChecked; $i++ }
            $i = 0
            foreach ($cb in $sync.IntrusionEventsPanel.Children) { $cfg.Intrusion.Events[$i].Enabled = [bool]$cb.IsChecked; $i++ }
            $i = 0
            foreach ($cb in $sync.LogFilesPanel.Children) { $cfg.BruteForce.LogFiles[$i].Enabled = [bool]$cb.IsChecked; $i++ }
        } else { Set-SUConfigFromControl -Config $cfg -Name $Name }
        Save-SUConfig -Config $cfg
        if ($Name -eq 'cfg_Ui_StartAtLogon' -and (Test-Path (Get-SUEngineScriptPath))) {
            $on = [bool]$cfg.Ui.StartAtLogon
            Invoke-SUWithBaselineDelta -Reason 'tarea de la bandeja de SecUre' -Action { Set-SUTrayTask -Enabled $on }
        }
        Set-SUStatus 'Cambio guardado. El motor lo aplicará en su próximo ciclo.'
    } catch {
        Set-SUStatus "No guardado: $($_.Exception.Message)"
    }
}

function Register-SUAutoSave {
    # Geobloqueo y listas de IPs quedan fuera: bloquean tráfico y se aplican con su botón (que avisa antes)
    foreach ($name in @(Get-SUConfigControls | Where-Object { $_ -notlike 'cfg_Geo_*' -and $_ -notlike 'cfg_Feeds_*' })) {
        $ctrl = $sync[$name]
        switch ($ctrl.GetType().Name) {
            'CheckBox' { $ctrl.Add_Click({ param($s, $e) Save-SUControlNow -Name $s.Name }) }
            'ComboBox' { $ctrl.Add_SelectionChanged({ param($s, $e) Save-SUControlNow -Name $s.Name }) }
            'TextBox' { $ctrl.Add_LostFocus({ param($s, $e) Save-SUControlNow -Name $s.Name }) }
        }
    }
    foreach ($panel in @($sync.BruteSourcesPanel, $sync.IntrusionEventsPanel, $sync.LogFilesPanel)) {
        foreach ($cb in @($panel.Children)) { $cb.Add_Click({ Save-SUControlNow -Panels }) }
    }
}

function Save-SUUiConfig {
    try {
        $cfg = Get-SUUiConfig
        Save-SUConfig -Config $cfg
        Set-SUStatus 'Configuración guardada. El motor la aplicará en su próximo ciclo.'
        return $true
    } catch {
        Show-SUMessage $_.Exception.Message -Icon Warning
        return $false
    }
}

# ------------------------------- Construcción de paneles ----------------------------------

function New-SUCheckBox {
    param([string]$Text, $Tag, [string]$ToolTip)
    $cb = New-Object System.Windows.Controls.CheckBox
    $cb.Content = $Text
    $cb.Tag = $Tag
    if ($ToolTip) { $cb.ToolTip = $ToolTip }
    return $cb
}

function Initialize-SUPanels {
    $cfg = Get-SUConfig -NoCache
    $i = 0
    foreach ($s in @($cfg.BruteForce.Sources)) {
        $tip = "Registro: $($s.LogName)  |  Eventos: $(@($s.Id) -join ', ')"
        [void]$sync.BruteSourcesPanel.Children.Add((New-SUCheckBox -Text $s.Name -Tag $i -ToolTip $tip)); $i++
    }
    $i = 0
    foreach ($ev in @($cfg.Intrusion.Events)) {
        $tip = "[$($ev.Severity)] Registro: $($ev.LogName)  |  Eventos: $(@($ev.Id) -join ', ')"
        [void]$sync.IntrusionEventsPanel.Children.Add((New-SUCheckBox -Text $ev.Name -Tag $i -ToolTip $tip)); $i++
    }
    $i = 0
    foreach ($lf in @($cfg.BruteForce.LogFiles)) {
        $tip = "Archivos: $(([string]$lf.Path) -replace '\|', "`n")"
        [void]$sync.LogFilesPanel.Children.Add((New-SUCheckBox -Text $lf.Name -Tag $i -ToolTip $tip)); $i++
    }
    $i = 0
    foreach ($f in @($cfg.Feeds.Lists)) {
        $cb = New-SUCheckBox -Text $f.Name -Tag $i -ToolTip "$($f.Description)`n$($f.Url)"
        [void]$sync.FeedsPanel.Children.Add($cb); $i++
    }
    foreach ($c in (Get-SUCountryList)) {
        $cb = New-SUCheckBox -Text "$($c.Name) ($($c.Code))" -Tag $c.Code
        $cb.Width = 210
        $cb.Add_Click({ Update-SUGeoSelectedText })
        [void]$sync.CountryPanel.Children.Add($cb)
    }
    # Hardening agrupado por categoría
    $sync.TweakStatusBlocks = @{}
    foreach ($g in (Get-SUTweaks | Group-Object Category)) {
        $h = New-Object System.Windows.Controls.TextBlock
        $h.Text = $g.Name; $h.FontSize = 15; $h.FontWeight = 'SemiBold'; $h.Foreground = '#93C5FD'; $h.Margin = '0,10,0,4'
        [void]$sync.TweaksPanel.Children.Add($h)
        foreach ($t in $g.Group) {
            $sp = New-Object System.Windows.Controls.StackPanel
            $sp.Orientation = 'Horizontal'
            $tb = New-Object System.Windows.Controls.TextBlock; $tb.Text = $t.Content
            if ($t.Recommended) { $tb.Text += '  (recomendado)' }
            $st = New-Object System.Windows.Controls.TextBlock; $st.Margin = '12,0,0,0'; $st.Foreground = '#9AA3BF'
            [void]$sp.Children.Add($tb); [void]$sp.Children.Add($st)
            $cb = New-SUCheckBox -Text '' -Tag $t.Key -ToolTip $t.Description
            $cb.Content = $sp
            $cb.IsChecked = (@($cfg.Hardening.Selected) -contains $t.Key)
            $cb.Add_Click({ Save-SUTweakSelection })
            [void]$sync.TweaksPanel.Children.Add($cb)
            $sync.TweakStatusBlocks[$t.Key] = $st
        }
    }
}

function Get-SUTweakCheckBoxes {
    return @($sync.TweaksPanel.Children | Where-Object { $_ -is [System.Windows.Controls.CheckBox] })
}

function Save-SUTweakSelection {
    # Lo que se marca en Hardening se guarda al momento: al volver a abrir SecUre sigue marcado
    try { Save-SUHardeningSelection -Keys @(Get-SUTweakCheckBoxes | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag }) }
    catch { Write-SUUiError -Text "No se pudo guardar la selección de hardening: $($_.Exception.Message)" -Level Warning }
}

function Update-SUGeoSelectedText {
    # Estado de cada país: aplicado, pendiente de aplicar o se quitará al aplicar
    $applied = @{}
    try { $applied = Get-SUGeoApplied } catch {}
    $geoOn = [bool]$sync.cfg_Geo_Enabled.IsChecked
    $ok = @(); $pend = @(); $drop = @()
    foreach ($cb in $sync.CountryPanel.Children) {
        $cc = [string]$cb.Tag
        if (-not $sync.CountryLabels) { $sync.CountryLabels = @{} }
        if (-not $sync.CountryLabels.ContainsKey($cc)) { $sync.CountryLabels[$cc] = [string]$cb.Content }
        $label = $sync.CountryLabels[$cc]
        $isApplied = $applied.ContainsKey($cc)
        $want = [bool]$cb.IsChecked -and $geoOn
        if ($want -and $isApplied) {
            $ok += $cc
            $n = [int]$applied[$cc].Count
            $cb.Content = "$label - aplicado"
            $cb.Foreground = [Windows.Media.Brushes]::LightGreen
            $cb.ToolTip = "Bloqueado desde $(ConvertTo-SUDateText ([string]$applied[$cc].Time))$(if ($n -gt 0) { " ($n rangos)" }). Al aplicar no se vuelve a tocar."
        } elseif ($want) {
            $pend += $cc
            $cb.Content = "$label - pendiente"
            $cb.Foreground = [Windows.Media.Brushes]::Orange
            $cb.ToolTip = 'Se bloqueará al pulsar "Guardar y aplicar".'
        } elseif ($isApplied) {
            $drop += $cc
            $cb.Content = "$label - se quitará"
            $cb.Foreground = [Windows.Media.Brushes]::IndianRed
            $cb.ToolTip = 'Está bloqueado: al pulsar "Guardar y aplicar" se quitan solo sus reglas.'
        } else {
            $cb.Content = $label
            $cb.ClearValue([Windows.Controls.Control]::ForegroundProperty)
            $cb.ToolTip = $null
        }
    }
    $t = @()
    if ($ok) { $t += "Aplicados ($($ok.Count)): $($ok -join ', ')" }
    if ($pend) { $t += "Pendientes de aplicar ($($pend.Count)): $($pend -join ', ')" }
    if ($drop) { $t += "Se quitarán ($($drop.Count)): $($drop -join ', ')" }
    $sync.GeoSelectedText.Text = if ($t) { $t -join "`n" } elseif (-not $geoOn) { 'Geobloqueo desactivado.' } else { 'Ningún país seleccionado.' }
}

# ------------------------------- Refresco de datos ----------------------------------------

function Invoke-SURefresh {
    <#
      Refresco sin congelar la ventana: Data se ejecuta en un hilo de fondo y Apply($resultado) pinta en la UI.
      Si ya hay un refresco con el mismo nombre en marcha, se repite una sola vez al terminar (nunca se acumulan).
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][scriptblock]$Data, [Parameter(Mandatory)][scriptblock]$Apply)
    if (-not $sync.Refreshing) { $sync.Refreshing = @{}; $sync.RefreshPending = @{} }
    if ($sync.Refreshing[$Name]) { $sync.RefreshPending[$Name] = @{ Data = $Data; Apply = $Apply }; return }
    $sync.Refreshing[$Name] = $true
    $job = Start-SURunspaceJob -ScriptBlock $Data
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(100)
    $timer.Tag = @{ Job = $job; Apply = $Apply; Name = $Name }
    $timer.Add_Tick({
            param($s, $e)
            $t = $s.Tag
            if (-not $t.Job.Handle.IsCompleted) { return }
            $s.Stop()
            $result = $null
            try { $result = $t.Job.PS.EndInvoke($t.Job.Handle) } catch { $m = "Error al actualizar ($($t.Name)): $($_.Exception.InnerException.Message)"; Set-SUStatus $m; Write-SUUiError -Text $m }
            Stop-SURunspaceJob $t.Job
            try { if ($null -ne $result) { & $t.Apply (@($result)[-1]) } } catch { $m = "Error al mostrar ($($t.Name)): $($_.Exception.Message)"; Set-SUStatus $m; Write-SUUiError -Text $m }
            $sync.Refreshing[$t.Name] = $false
            $next = $sync.RefreshPending[$t.Name]
            if ($next) { $sync.RefreshPending[$t.Name] = $null; Invoke-SURefresh -Name $t.Name -Data $next.Data -Apply $next.Apply }
        })
    $timer.Start()
}

function Get-SUDashboardData {
    # Todo lo que necesita el Panel, calculado fuera del hilo de la ventana
    param([switch]$WithAlerts)
    $st = Get-SUEngineStatus
    $state = Get-SUState
    $cfg = Get-SUConfig
    $wlCount = @((Get-SUWhitelist).Entries | Where-Object { $_ }).Count
    $alerts = @(Get-SUAlerts -Last 400)
    $since = (Get-Date).AddHours(-24).ToString('s')
    $rows = $null
    if ($WithAlerts) {
        # Las alertas de procesos excluidos (también las anteriores a la exclusión) no se muestran
        $ex = Get-SUProcessExclusions
        $list = $alerts
        if (@($ex.Entries | Where-Object { $_ }).Count) {
            $list = @($list | Where-Object { $pp = @(Get-SUAlertProcesses -Alert $_); $pp.Count -eq 0 -or -not (Find-SUExcludedProcess -Processes $pp -Exclusions $ex) })
        }
        $rows = @($list | Select-Object -First 200 | ForEach-Object {
                $sum = if ($_.PSObject.Properties['Summary'] -and $_.Summary) { [string]$_.Summary } else { Get-SUShortText ([string]$_.Message) }
                [pscustomobject]@{ TimeText = (ConvertTo-SUDateText $_.Time); Severity = $_.Severity; Category = $_.Category; Title = $_.Title; SummaryText = $sum; Raw = $_ } })
    }
    $hb = if ($st.Heartbeat -ne [datetime]::MinValue) { $st.Heartbeat.ToString('yyyy-MM-dd HH:mm:ss') } else { 'nunca' }
    $lc = $state.LastCycle
    $lcText = if ($lc) { ($lc.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '  ' } else { '-' }
    $now = if ($st.Step) { "   |   Paso actual: $($st.Step)" } else { '' }
    $detail = "Motor: $($st.Text)   |   Último latido: $hb$now   |   Duración del ciclo: $($state.LastCycleMs) ms`nÚltimo ciclo: $lcText"
    if ($st.Hung) { $detail += "`nEl motor no responde: pulsa 'Iniciar / reiniciar' y revisa el Registro (verás qué paso tardó demasiado)." }
    $tips = @()
    if (-not $st.Installed) { $tips += 'El motor no está instalado: sin él no hay detección automática. Pulsa "Instalar / actualizar motor".' }
    if (-not (Test-SUFirewallLoggingEnabled)) { $tips += 'El log de paquetes descartados del Firewall está apagado (necesario para escaneos de puertos): actívalo en Hardening.' }
    if ($wlCount -eq 0) { $tips += 'No tienes excepciones: añade tu IP de administración en Excepciones antes de activar el geobloqueo.' }
    return [pscustomobject]@{
        Status    = $st
        Detail    = $detail
        Blocked   = @((Get-SUBlockList).Entries | Where-Object { $_ }).Count
        Countries = $(if ($cfg.Geo.Enabled) { @($cfg.Geo.Countries | Where-Object { $_ }).Count } else { 0 })
        Whitelist = $wlCount
        Rules     = Get-SUFirewallRuleCount
        Alerts24  = @($alerts | Where-Object { [string]$_.Time -ge $since -and $_.Severity -ne 'Info' }).Count
        Rows      = $rows
        Tips      = ($tips -join "`n")
    }
}

function Update-SUDashboard {
    # Las tarjetas y la insignia del motor siempre; la tabla de alertas solo si el Panel está a la vista
    $withAlerts = ($sync.MainTabs.SelectedIndex -eq 0)
    $data = if ($withAlerts) { { Get-SUDashboardData -WithAlerts } } else { { Get-SUDashboardData } }
    Invoke-SURefresh -Name 'Dashboard' -Data $data -Apply {
        param($d)
        $st = $d.Status
        $sync.EngineBadgeText.Text = "Motor: $($st.Text)"
        $sync.EngineBadge.Background = if ($st.Alive) { '#15803D' } elseif ($st.Hung) { '#B91C1C' } elseif ($st.Installed) { '#B45309' } else { '#7F1D1D' }
        $sync.EngineDetail.Text = $d.Detail
        $sync.StatBlocked.Text = [string]$d.Blocked
        $sync.StatCountries.Text = [string]$d.Countries
        $sync.StatWhitelist.Text = [string]$d.Whitelist
        $sync.StatRules.Text = [string]$d.Rules
        $sync.StatAlerts.Text = [string]$d.Alerts24
        $sync.PrereqText.Text = $d.Tips
        if ($null -ne $d.Rows -and -not $sync.AlertsGrid.ContextMenu.IsOpen) {
            $selKey = if ($sync.AlertsGrid.SelectedItem) { "$($sync.AlertsGrid.SelectedItem.TimeText)|$($sync.AlertsGrid.SelectedItem.Title)" } else { $null }
            $sync.AlertsGrid.ItemsSource = @($d.Rows)
            if ($selKey) { $sync.AlertsGrid.SelectedItem = @($d.Rows | Where-Object { "$($_.TimeText)|$($_.Title)" -eq $selKey } | Select-Object -First 1)[0] }
        }
    }
}

function Get-SUBlockRows {
    # Filas de la tabla de bloqueos (con el país ya resuelto), calculadas fuera del hilo de la ventana
    [void](Get-SUIpCountryDb -Family 'v4' -NoDownload)
    $rows = @((Get-SUBlockList).Entries | Where-Object { $_ } | ForEach-Object {
            $cc = if ($_.PSObject.Properties['Country'] -and $_.Country) { [string]$_.Country } else { Find-SUIpCountry -Ip $_.Ip -NoDownload }
            $sum = if ($_.PSObject.Properties['Summary'] -and $_.Summary) { [string]$_.Summary } else { Get-SUShortText ([string]$_.Reason) }
            [pscustomobject]@{
                Ip       = $_.Ip
                Origin   = $(if ($cc) { Get-SUCountryLabel $cc } else { '(pendiente)' })
                Source   = $_.Source
                Created  = ConvertTo-SUDateText $_.Created
                Expires  = if ($_.Expires) { ConvertTo-SUDateText $_.Expires } else { 'Permanente' }
                Offenses = $_.Offenses
                Reason   = $sum
                Raw      = $_
            } })
    return , @($rows | Sort-Object Created -Descending)
}

function Show-SUBlockRows {
    # Aplica el filtro sobre las filas ya cargadas (instantáneo, sin releer nada)
    $rows = @($sync.BlockRows)
    $filter = $sync.BlockFilterBox.Text.Trim()
    if ($filter) { $rows = @($rows | Where-Object { $_.Ip -like "*$filter*" -or $_.Reason -like "*$filter*" -or $_.Source -like "*$filter*" -or $_.Origin -like "*$filter*" }) }
    $sync.BlocksGrid.ItemsSource = $rows
    $sync.BlockCountText.Text = if ($filter) { "$($rows.Count) de $(@($sync.BlockRows).Count)" } else { "$($rows.Count) bloqueos" }
}

function Update-SUBlocksGrid {
    Invoke-SURefresh -Name 'Blocks' -Data { Get-SUBlockRows } -Apply {
        param($rows)
        $sync.BlockRows = @($rows)
        Show-SUBlockRows
    }
}

function Show-SUDetail {
    # Rellena un panel lateral con el desglose (quién, qué, dónde, cuándo, cómo, por qué...) de una alerta o bloqueo
    param([Parameter(Mandatory)][string]$Prefix, $Item, [string]$Title)
    $panel = $sync["$($Prefix)DetailPanel"]
    $body = $sync["$($Prefix)DetailBody"]
    if (-not $Item) { $panel.Visibility = 'Collapsed'; return }
    $sync["$($Prefix)DetailTitle"].Text = $Title
    $body.Children.Clear()
    $copy = @($Title, '')
    foreach ($r in (Get-SUDetailRows -Item $Item)) {
        $h = New-Object System.Windows.Controls.TextBlock
        $h.Text = $r.Label.ToUpper(); $h.FontSize = 11; $h.FontWeight = 'SemiBold'
        $h.Foreground = '#93C5FD'; $h.Margin = '0,8,0,2'
        $t = New-Object System.Windows.Controls.TextBox
        $t.Text = $r.Text; $t.IsReadOnly = $true; $t.TextWrapping = 'Wrap'; $t.BorderThickness = 0
        $t.Background = 'Transparent'; $t.Padding = 0; $t.Margin = 0
        if ($r.Label -eq 'Datos técnicos') { $t.FontFamily = 'Consolas'; $t.FontSize = 11; $t.Foreground = '#9AA3BF' }
        [void]$body.Children.Add($h); [void]$body.Children.Add($t)
        $copy += "$($r.Label): $($r.Text)"
    }
    # Alertas con programas: resultado de VirusTotal de cada uno
    if ($Prefix -eq 'Alert') {
        $vt = ''
        try { $vt = Get-SUAlertVtText -Alert $Item } catch {}
        if ($vt) {
            $h = New-Object System.Windows.Controls.TextBlock
            $h.Text = 'VIRUSTOTAL'; $h.FontSize = 11; $h.FontWeight = 'SemiBold'; $h.Foreground = '#93C5FD'; $h.Margin = '0,8,0,2'
            $t = New-Object System.Windows.Controls.TextBox
            $t.Text = $vt; $t.IsReadOnly = $true; $t.TextWrapping = 'Wrap'; $t.BorderThickness = 0; $t.Background = 'Transparent'; $t.Padding = 0; $t.Margin = 0
            if ($vt -match '¡Peligroso!') { $t.Foreground = '#F87171' }
            [void]$body.Children.Add($h); [void]$body.Children.Add($t)
            $copy += "VirusTotal: $vt"
        }
    }
    $sync["$($Prefix)DetailText"] = $copy -join "`r`n"
    $panel.Visibility = 'Visible'
}

function Update-SUWhitelistGrid {
    $sync.WhitelistGrid.ItemsSource = @((Get-SUWhitelist).Entries | Where-Object { $_ } | ForEach-Object {
            $com = [string]$_.Comment
            if (Test-SUHostName ([string]$_.Address)) { $ips = @(Resolve-SUHostAddresses ([string]$_.Address)); $com = "$com [IP ahora: $(if ($ips) { $ips -join ', ' } else { 'no se resuelve' })]".Trim() }
            [pscustomobject]@{ Address = $_.Address; Comment = $com; Added = (ConvertTo-SUDateText $_.Added) } })
    $sync.ProcessGrid.ItemsSource = @((Get-SUProcessExclusions).Entries | Where-Object { $_ } | ForEach-Object {
            [pscustomobject]@{ Path = $_.Path; Comment = $_.Comment; Added = (ConvertTo-SUDateText $_.Added) } })
}

function New-SUMenuItem {
    param([string]$Header, [scriptblock]$OnClick, $Tag, [bool]$Enabled = $true)
    $mi = New-Object System.Windows.Controls.MenuItem
    $mi.Header = $Header; $mi.Tag = $Tag; $mi.IsEnabled = $Enabled
    if ($OnClick) { $mi.Add_Click($OnClick) }
    return $mi
}

function Invoke-SUAlertVtCheck {
    # Botón derecho > Analizar en VirusTotal: comprueba los programas y muestra el resultado en el detalle de la alerta
    param([string[]]$Paths)
    $paths = @($Paths | Where-Object { $_ })
    if (-not $paths.Count) { return }
    $alert = $sync.AlertDetailItem
    $title = if ($sync.AlertsGrid.SelectedItem) { "[$($sync.AlertsGrid.SelectedItem.Severity)] $($sync.AlertsGrid.SelectedItem.Title)" } else { [string]$alert.Title }
    if ($alert) { Show-SUDetail -Prefix 'Alert' -Item $alert -Title $title }
    $sync.VtCheckTarget = @{ Alert = $alert; Title = $title }
    Invoke-SUBackground -BusyText "Analizando $($paths.Count) programa(s) en VirusTotal..." -ArgumentList (, $paths) -ScriptBlock {
        param($paths)
        Invoke-SUManualVtCheck -Paths $paths
    } -OnComplete {
        param($r, $e)
        if ($e) { Show-SUMessage "No se pudo analizar en VirusTotal:`n$e" -Icon Warning; return }
        $res = @($r | Where-Object { $_ -is [Collections.IDictionary] })[-1]
        $txt = @(foreach ($k in $res.Keys) { "$(Split-Path $k -Leaf): $($res[$k])" }) -join ' | '
        Set-SUStatus "VirusTotal: $txt"
        $t = $sync.VtCheckTarget
        # El detalle se rehace con el resultado (si sigue abierta la misma alerta)
        $cur = $sync.AlertDetailItem
        if ($t -and $t.Alert -and $cur -and [string]$cur.Time -eq [string]$t.Alert.Time -and [string]$cur.Title -eq [string]$t.Alert.Title) { Show-SUDetail -Prefix 'Alert' -Item $t.Alert -Title $t.Title }
        Update-SUDashboard; Update-SUMalwareTab
    }
}

function Update-SUAlertsMenu {
    # Menú del botón derecho de una alerta: excluir sus procesos, bloquear / permitir su IP, ver detalle, copiar
    $menu = $sync.AlertsGrid.ContextMenu
    $menu.Items.Clear()
    $row = $sync.AlertsGrid.SelectedItem
    if (-not $row) { [void]$menu.Items.Add((New-SUMenuItem -Header 'Selecciona una alerta' -Enabled $false)); return }
    $a = $row.Raw
    $sync.AlertDetailItem = $a
    $procs = @(Get-SUAlertProcesses -Alert $a)
    $ex = Get-SUProcessExclusions
    if ($procs.Count -eq 0) {
        [void]$menu.Items.Add((New-SUMenuItem -Header 'Esta alerta no indica ningún proceso' -Enabled $false))
    }
    foreach ($p in $procs) {
        $leaf = Split-Path $p -Leaf
        if (Find-SUExcludedProcess -Processes @($p) -Exclusions $ex) {
            [void]$menu.Items.Add((New-SUMenuItem -Header "$leaf ya está excluido" -Enabled $false))
            continue
        }
        [void]$menu.Items.Add((New-SUMenuItem -Header "Excluir proceso: $leaf  ($p)" -Tag @{ Path = $p; Title = [string]$a.Title } -OnClick {
                    param($s, $e)
                    $t = $s.Tag
                    if (-not (Confirm-SU "Las acciones de $($t.Path) dejarán de generar alertas (reglas de Firewall, servicios...).`nÚsalo solo con programas de confianza como IPBan. ¿Continuar?")) { return }
                    try { [void](Add-SUProcessExclusion -Path $t.Path -Comment "Desde la alerta: $($t.Title)") } catch { Show-SUMessage $_.Exception.Message -Icon Error; return }
                    Set-SUStatus "Proceso excluido: $($t.Path)"
                    Update-SUWhitelistGrid; Update-SUDashboard
                }))
        [void]$menu.Items.Add((New-SUMenuItem -Header "Excluir cualquier $leaf (en cualquier carpeta)" -Tag @{ Path = $leaf; Title = [string]$a.Title } -OnClick {
                    param($s, $e)
                    $t = $s.Tag
                    if (-not (Confirm-SU "Cualquier programa llamado $($t.Path), esté donde esté, dejará de generar alertas. Es menos seguro que excluir la ruta completa. ¿Continuar?")) { return }
                    try { [void](Add-SUProcessExclusion -Path $t.Path -Comment "Desde la alerta: $($t.Title)") } catch { Show-SUMessage $_.Exception.Message -Icon Error; return }
                    Set-SUStatus "Proceso excluido: $($t.Path)"
                    Update-SUWhitelistGrid; Update-SUDashboard
                }))
    }
    if ($procs.Count) {
        [void]$menu.Items.Add((New-Object System.Windows.Controls.Separator))
        $files = @($procs | Where-Object { Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue })
        foreach ($p in $procs) {
            $leaf = Split-Path $p -Leaf
            $exists = $files -contains $p
            $hdr = if ($exists) { "Analizar en VirusTotal: $leaf" } else { "Analizar en VirusTotal: $leaf (el archivo ya no existe)" }
            [void]$menu.Items.Add((New-SUMenuItem -Header $hdr -Enabled $exists -Tag @($p) -OnClick { param($s, $e) Invoke-SUAlertVtCheck -Paths $s.Tag }))
        }
        if ($files.Count -gt 1) {
            [void]$menu.Items.Add((New-SUMenuItem -Header "Analizar en VirusTotal: los $($files.Count) programas" -Tag $files -OnClick { param($s, $e) Invoke-SUAlertVtCheck -Paths $s.Tag }))
        }
        foreach ($p in $procs) {
            $e = Get-SUVtEntryForPath -Path $p
            if ($e -and $e.Sha256) {
                [void]$menu.Items.Add((New-SUMenuItem -Header "Abrir informe de $(Split-Path $p -Leaf) en virustotal.com" -Tag ([string]$e.Sha256) -OnClick { param($s, $e) Start-Process "https://www.virustotal.com/gui/file/$($s.Tag)" }))
            }
        }
    }
    [void]$menu.Items.Add((New-Object System.Windows.Controls.Separator))
    $hasIp = [bool]($a.PSObject.Properties['Ip'] -and $a.Ip)
    $ipText = if ($hasIp) { " $($a.Ip)" } else { '' }
    [void]$menu.Items.Add((New-SUMenuItem -Header "Bloquear IP$ipText" -Enabled $hasIp -OnClick { $sync.BtnAlertDetailBlock.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }))
    [void]$menu.Items.Add((New-SUMenuItem -Header "Añadir IP$ipText a excepciones" -Enabled $hasIp -OnClick { $sync.BtnAlertDetailAllow.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }))
    [void]$menu.Items.Add((New-Object System.Windows.Controls.Separator))
    [void]$menu.Items.Add((New-SUMenuItem -Header 'Ver detalle' -OnClick {
                $r = $sync.AlertsGrid.SelectedItem
                if ($r) { Show-SUDetail -Prefix 'Alert' -Item $r.Raw -Title "[$($r.Severity)] $($r.Title)" }
            }))
    [void]$menu.Items.Add((New-SUMenuItem -Header 'Copiar detalle' -OnClick {
                $r = $sync.AlertsGrid.SelectedItem
                if ($r) { Show-SUDetail -Prefix 'Alert' -Item $r.Raw -Title "[$($r.Severity)] $($r.Title)"; [System.Windows.Clipboard]::SetText($sync.AlertDetailText); Set-SUStatus 'Detalle copiado al portapapeles.' }
            }))
}

function Update-SULogView {
    Invoke-SURefresh -Name 'Log' -Data {
        $lines = @(Read-SUFileTail -Path (Get-SUPath 'Log') -MaxBytes 2MB)
        if ($sync.LogErrorsOnlyValue) { $lines = @($lines | Where-Object { $_ -match '^\S+ \S+ \[(ERROR|WARNING)' }) }
        if ($lines.Count -gt 600) { $lines = $lines[($lines.Count - 600)..($lines.Count - 1)] }
        ($lines -join "`r`n")
    } -Apply { param($text) $sync.LogText.Text = [string]$text; $sync.LogText.ScrollToEnd() }
}

function Update-SUTweakStatus {
    Invoke-SUBackground -BusyText 'Comprobando estado del hardening...' -ScriptBlock { Get-SUTweakStatus } -OnComplete {
        param($result, $err)
        $h = @($result)[0]
        if (-not $h) { return }
        # Primera vez: se marcan los que ya están aplicados, para que la selección refleje el estado real
        if (-not (Get-SUConfig -NoCache).Hardening.SelectionSaved) {
            foreach ($cb in (Get-SUTweakCheckBoxes)) { if ($h[[string]$cb.Tag] -eq $true) { $cb.IsChecked = $true } }
            Save-SUTweakSelection
        }
        $hcfg = (Get-SUConfig).Hardening
        $applied = if ($hcfg.Enforce) { @($hcfg.Applied) } else { @() }
        foreach ($k in $sync.TweakStatusBlocks.Keys) {
            $tb = $sync.TweakStatusBlocks[$k]
            switch ($h[$k]) {
                $true { $tb.Text = if ($applied -contains $k) { '[aplicado, se mantiene]' } else { '[aplicado]' }; $tb.Foreground = '#4ADE80' }
                $false { $tb.Text = '[no aplicado]'; $tb.Foreground = '#FBBF24' }
                default { $tb.Text = ''; }
            }
        }
    }
}

function Update-SUIntegrityInfo {
    Invoke-SURefresh -Name 'Integrity' -Data {
        # Solo la fecha de la línea base: el archivo puede ser grande, se lee el principio
        $created = $null
        $path = Get-SUPath 'Baseline'
        if (Test-Path $path) {
            $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
            try { $buf = New-Object byte[] 4096; $n = $fs.Read($buf, 0, 4096); $head = [Text.Encoding]::UTF8.GetString($buf, 0, $n) } finally { $fs.Dispose() }
            if ($head -match '"Created"\s*:\s*"([^"]+)"') { $created = $Matches[1] } else { $b = Read-SUJson -Path $path; if ($b) { $created = [string]$b.Created } }
            if (-not $created) { $created = (Get-Item $path).LastWriteTime.ToString('s') }
        }
        $last = Get-SUStateDate 'LastIntegrity'
        $lastText = if ($last -ne [datetime]::MinValue) { $last.ToString('yyyy-MM-dd HH:mm') } else { 'nunca' }
        if ($created) { "Línea base del $(ConvertTo-SUDateText $created). Última comprobación del motor: $lastText." } else { 'Aún no hay línea base: pulsa "Aceptar estado actual como línea base".' }
    } -Apply { param($t) $sync.IntegrityInfo.Text = [string]$t }
}

function Invoke-SURebuildListRules {
    # Tras cambiar excepciones: recorta de nuevo los rangos de países/listas (usa la caché, sin descargar)
    $cfg = Get-SUConfig
    if (-not $cfg.Geo.Enabled -and -not $cfg.Feeds.Enabled) { return }
    Invoke-SUBackground -BusyText 'Reaplicando excepciones a países y listas...' -ScriptBlock {
        $a = Update-SUGeoRules -UseCache
        $b = Update-SUFeedRules -UseCache
        "$a`n$b"
    } -OnComplete { param($r, $e) Update-SUGeoSelectedText; Update-SUDashboard; if ($r) { Set-SUStatus ((@($r) -join ' ') -replace "`n", ' | ') } }
}

# ------------------------------------------ Actividad ------------------------------------------

function Update-SUActivity {
    # Busca la actividad del periodo y tipo elegidos (en segundo plano) y la muestra
    $hours = [int]$sync.ActRange.SelectedItem.Tag
    $type = [string]$sync.ActType.SelectedItem
    $sync.ActQuery = @{ Hours = $hours; Types = $(if ($type -and $type -ne 'Todos los tipos') { @($type) } else { $null }) }
    $sync.ActCount.Text = 'Buscando...'
    Invoke-SURefresh -Name 'Activity' -Data {
        $q = $sync.ActQuery
        Get-SUActivity -Start (Get-Date).AddHours(-$q.Hours) -End (Get-Date) -Types $q.Types
    } -Apply {
        param($rows)
        $sync.ActRows = @($rows)
        Show-SUActivityRows
    }
}

function Show-SUActivityRows {
    # Filtro instantáneo por texto e importancia sobre lo ya cargado
    $rows = @($sync.ActRows)
    $f = $sync.ActFilter.Text.Trim()
    $sevIdx = $sync.ActSev.SelectedIndex
    $shown = @($rows | Where-Object {
            ($sevIdx -eq 0 -or ($sevIdx -eq 1 -and $_.Sev -ne 'Normal') -or ($sevIdx -eq 2 -and $_.Sev -eq 'Grave')) -and
            (-not $f -or $_.Text -like "*$f*" -or $_.Ip -like "*$f*" -or $_.User -like "*$f*" -or $_.Origin -like "*$f*")
        })
    $sync.ActGrid.ItemsSource = $shown
    $sync.ActCount.Text = if ($shown.Count -eq $rows.Count) { "$($rows.Count) eventos" } else { "$($shown.Count) de $($rows.Count) eventos" }
    $sync.ActDetail.Text = ''
}

# ------------------------------------- Nivel de auditoría -------------------------------------

function Update-SUAuditLevelInfo {
    $name = [string]$sync.AuditLevelBox.SelectedItem.Content
    if ($name) { $sync.AuditLevelText.Text = (Get-SUAuditLevels)[$name].Text }
    Invoke-SURefresh -Name 'AuditLevel' -Data { Get-SUCurrentAuditLevel } -Apply {
        param($cur)
        $sync.AuditLevelCurrent.Text = if ($cur) { "Nivel actual: $cur" } else { 'Nivel actual: desconocido (hace falta ejecutar como administrador)' }
    }
}

# ------------------------------------------- Malware -------------------------------------------

function Update-SUMalwareTab {
    Invoke-SURefresh -Name 'Malware' -Data {
        @{ Sysmon = (Get-SUSysmonStatus); HasKey = [bool](Get-SUVtApiKey); Quarantine = @(Get-SUQuarantine) }
    } -Apply {
        param($d)
        $sync.SysmonStatus.Text = $d.Sysmon.Text
        $sync.SysmonStatus.Foreground = if ($d.Sysmon.Running) { '#4ADE80' } else { '#FBBF24' }
        $sync.BtnSysmonUninstall.IsEnabled = [bool]$d.Sysmon.Installed
        $sync.VtKeyStatus.Text = if ($d.HasKey) { 'Clave guardada' } else { 'Sin clave' }
        $sync.QuarGrid.ItemsSource = @($d.Quarantine | ForEach-Object {
                [pscustomobject]@{
                    Sha256 = $_.Sha256; Date = (ConvertTo-SUDateText $_.Date); Detections = $_.Detections; Label = $_.Label; OriginalPath = $_.OriginalPath
                    State = $(if ($_.QuarantinePath) { 'En cuarentena' } else { 'Detenido y aislado' })
                }
            })
    }
}

function Update-SUPersistGrid {
    $show = [bool]$sync.PersistShowMs.IsChecked
    Invoke-SUBackground -BusyText 'Analizando programas de arranque (la primera vez tarda un poco)...' -ArgumentList @($show) -ScriptBlock {
        param($show)
        Get-SUPersistenceReport -IncludeMicrosoft:$show
    } -OnComplete {
        param($r, $e)
        if ($e) { Show-SUMessage $e -Icon Error; return }
        $rows = @($r | ForEach-Object { $_ })
        $sync.PersistGrid.ItemsSource = $rows
        $hi = @($rows | Where-Object { $_.Risk -eq 'Alto' }).Count
        $mid = @($rows | Where-Object { $_.Risk -eq 'Medio' }).Count
        $sync.PersistCount.Text = "$($rows.Count) entradas: $hi de riesgo alto, $mid medio"
    }
}

# ------------------------------- Actualizaciones ------------------------------------------

function Invoke-SUGuiUpdate {
    # Instala la última release, reinicia el motor y vuelve a abrir la ventana con la versión nueva
    param([bool]$Installed)
    if (-not $Installed) {
        # SecUre no está instalado: se vuelve a abrir con "irm | iex", que siempre trae la última
        $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        Unlock-SUGuiInstance
        Start-Process -FilePath $ps -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"irm '$($sync.SourceUrl)' | iex`""
        Exit-SUGui
        return
    }
    Invoke-SUBackground -BusyText 'Actualizando SecUre...' -ScriptBlock {
        [void](Install-SUUpdate)
        if (Get-SUEngineTaskInfo) { Stop-SUEngineTask; Start-Sleep -Milliseconds 800; Start-SUEngineTask }
        'ok'
    } -OnComplete {
        param($r, $e)
        if ($e) { Show-SUMessage "No se pudo actualizar SecUre:`n$e" -Icon Error; return }
        Unlock-SUGuiInstance
        Start-SUInstalledGui
        Exit-SUGui
    }
}

function Update-SUUpdateInfo {
    param([switch]$Startup, [switch]$Interactive)
    $sync.UpdateMode = if ($Interactive) { 'Interactive' } elseif ($Startup) { 'Startup' } else { '' }
    Invoke-SURefresh -Name 'Update' -Data { Get-SUUpdateInfo } -Apply {
        param($u)
        $mode = $sync.UpdateMode; $sync.UpdateMode = ''
        $run = Get-SUReleaseNumber $u.Running
        $ins = Get-SUReleaseNumber $u.Installed
        $lat = if ($u.Latest) { $u.Latest.Number } else { 0 }
        $runText = if ($run) { $u.Running } else { 'compilación local' }
        $insText = if ($u.Installed) { $(if ($ins) { $u.Installed } else { 'compilación local' }) } else { 'no instalado' }
        $latText = if ($u.Latest) { $u.Latest.Tag } else { "no se pudo consultar ($($u.Error))" }
        $sync.UpdateText.Text = "Versión en uso: $runText  |  Instalada en el equipo: $insText  |  Última publicada: $latText"
        if (-not $u.Latest) {
            if ($mode -eq 'Interactive') { Show-SUMessage "No se pudo consultar GitHub:`n$($u.Error)" -Icon Warning }
            return
        }
        $installed = [bool]$u.Installed
        if ($mode -eq 'Startup' -and $installed -and $ins -gt 0 -and $ins -lt $lat -and $run -ge $lat) {
            # Abierto con la última versión (irm) y la instalada es más vieja: se actualiza sola, sin preguntar
            Invoke-SUBackground -BusyText 'Actualizando el SecUre instalado...' -ScriptBlock {
                [void](Install-SUUpdate)
                if (Get-SUEngineTaskInfo) { Stop-SUEngineTask; Start-Sleep -Milliseconds 800; Start-SUEngineTask }
                'ok'
            } -OnComplete { param($r, $e) if (-not $e) { Set-SUStatus 'El SecUre instalado se ha actualizado a esta versión y el motor se ha reiniciado.' }; Update-SUUpdateInfo }
            return
        }
        $newer = $lat -gt $run
        if (-not $newer) {
            if ($mode -eq 'Interactive') { Show-SUMessage "Ya tienes la última versión ($($u.Latest.Tag))." }
            return
        }
        if ($mode -eq 'Startup' -and ($run -eq 0 -or [string](Get-SUState).UpdateDeclined -eq $u.Latest.Tag)) { return }
        if (-not $mode) { return }
        $msg = "Hay una versión nueva de SecUre: $($u.Latest.Tag) (estás usando $runText).`n`n¿Actualizar ahora? La ventana se cerrará y se abrirá de nuevo con la versión nueva; el motor también se reinicia."
        if (Confirm-SU $msg 'SecUre - Actualización') { Invoke-SUGuiUpdate -Installed $installed }
        else { Update-SUState @{ UpdateDeclined = $u.Latest.Tag }; Set-SUStatus 'Actualización pospuesta: se puede hacer desde Panel > Buscar actualizaciones.' }
    }
}

# ------------------------------- Bandeja del sistema --------------------------------------

function Show-SUMainWindow {
    if (-not $sync.Form) { return }
    $sync.Form.Show()
    if ($sync.Form.WindowState -eq 'Minimized') { $sync.Form.WindowState = 'Normal' }
    [void]$sync.Form.Activate()
    $sync.Form.Topmost = $true; $sync.Form.Topmost = $false
    if ($sync.Rendered) { Update-SUDashboard }
}

function Exit-SUGui {
    # Cierra SecUre del todo (el motor sigue protegiendo el servidor)
    $sync.ReallyClose = $true
    $sync.Form.Close()
}

function Unlock-SUGuiInstance {
    # Libera "solo una ventana abierta" antes de abrir otra (al actualizar)
    if ($sync.GuiMutex) { try { $sync.GuiMutex.ReleaseMutex() } catch {}; try { $sync.GuiMutex.Dispose() } catch {}; $sync.GuiMutex = $null }
    if ($sync.ShowEvent) { try { $sync.ShowEvent.Dispose() } catch {}; $sync.ShowEvent = $null }
}

function Initialize-SUTray {
    Add-Type -AssemblyName System.Drawing
    $ni = New-Object System.Windows.Forms.NotifyIcon
    $ni.Icon = [System.Drawing.SystemIcons]::Shield
    $ni.Text = 'SecUre'
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $open = $menu.Items.Add('Abrir SecUre'); $open.Font = New-Object System.Drawing.Font($open.Font, [System.Drawing.FontStyle]::Bold)
    $open.Add_Click({ Show-SUMainWindow })
    $scan = $menu.Items.Add('Ejecutar análisis ahora')
    $scan.Add_Click({ Show-SUMainWindow; $sync.BtnRunCycle.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $quit = $menu.Items.Add('Salir (el motor sigue protegiendo)')
    $quit.Add_Click({ Exit-SUGui })
    $ni.ContextMenuStrip = $menu
    $ni.Add_MouseClick({ param($s, $e) if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) { Show-SUMainWindow } })
    $ni.Add_BalloonTipClicked({ Show-SUMainWindow })
    $ni.Visible = $true
    $sync.Tray = $ni

    # Cada 20 s: avisos de alertas nuevas, estado del motor en el icono y si hay que pasar a una versión nueva
    $sync.TrayTimer = New-Object System.Windows.Threading.DispatcherTimer
    $sync.TrayTimer.Interval = [TimeSpan]::FromSeconds(20)
    $sync.TrayTimer.Add_Tick({ Update-SUTray })
    $sync.TrayTimer.Start()
    # Otra copia de SecUre pidió mostrar esta ventana (se abre el acceso directo con SecUre ya en la bandeja)
    $sync.ShowTimer = New-Object System.Windows.Threading.DispatcherTimer
    $sync.ShowTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $sync.ShowTimer.Add_Tick({ if ($sync.ShowEvent -and $sync.ShowEvent.WaitOne(0)) { Show-SUMainWindow } })
    $sync.ShowTimer.Start()
    Update-SUTray
}

function Update-SUTray {
    Invoke-SURefresh -Name 'Tray' -Data {
        [pscustomobject]@{
            Alerts    = @(Get-SUAlerts -Last 40 | Where-Object { [string]$_.Severity -in 'Warning', 'Critical' })
            Engine    = (Get-SUEngineStatus).Text
            Installed = Get-SUFileRelease -Path (Get-SUEngineScriptPath)
        }
    } -Apply {
        param($d)
        if (-not $sync.Tray) { return }
        $tip = "SecUre - Motor: $($d.Engine)"
        $sync.Tray.Text = if ($tip.Length -gt 63) { $tip.Substring(0, 63) } else { $tip }
        # Alertas nuevas desde la última vez (la primera vez solo se toma la referencia)
        $latest = [string](@($d.Alerts | ForEach-Object { [string]$_.Time } | Sort-Object -Descending) | Select-Object -First 1)
        if ($null -eq $sync.TraySeen) { $sync.TraySeen = $latest; $new = @() }
        else { $new = @($d.Alerts | Where-Object { [string]$_.Time -gt $sync.TraySeen }) }
        if ($latest -and $latest -gt [string]$sync.TraySeen) { $sync.TraySeen = $latest }
        $cfg = Get-SUConfig
        if ($new.Count -and $cfg.Ui.TrayNotifications -and -not ($sync.Form.IsVisible -and $sync.Form.IsActive)) {
            $crit = @($new | Where-Object { [string]$_.Severity -eq 'Critical' })
            $top = if ($crit.Count) { $crit[0] } else { $new[0] }
            $title = if ($new.Count -gt 1) { "SecUre: $($new.Count) alertas nuevas" } else { "SecUre: $($top.Title)" }
            $msg = [string]$top.Message
            if ($new.Count -gt 1) { $msg = "$($top.Title): $msg" }
            if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 217) + '...' }
            $icon = if ($crit.Count) { [System.Windows.Forms.ToolTipIcon]::Error } else { [System.Windows.Forms.ToolTipIcon]::Warning }
            $sync.Tray.ShowBalloonTip(10000, $title, $msg, $icon)
        }
        # El motor instaló una versión nueva: si la ventana está oculta, se reabre sola con ella
        if (-not $sync.Form.IsVisible -and (Get-SUReleaseNumber $sync.Release) -gt 0 -and (Get-SUReleaseNumber $d.Installed) -gt (Get-SUReleaseNumber $sync.Release)) {
            Write-SULog "Ventana en la bandeja: pasando a la versión instalada $($d.Installed)."
            Unlock-SUGuiInstance
            Start-SUInstalledGui -Tray
            Exit-SUGui
        }
    }
}

function Hide-SUToTray {
    $sync.Form.Hide()
    if (-not $sync.TrayHintShown -and $sync.Tray) {
        $sync.TrayHintShown = $true
        $sync.Tray.ShowBalloonTip(6000, 'SecUre sigue en segundo plano', 'Está aquí, junto al reloj. Clic para abrirlo; clic derecho > Salir para cerrarlo del todo. El motor protege el servidor aunque cierres SecUre.', [System.Windows.Forms.ToolTipIcon]::Info)
    }
}

# --------------------------------------------- IPBan ---------------------------------------------

function Update-SUIPBanPanel {
    # Si IPBan está instalado (o quedan reglas suyas) se muestra la opción de pasarse a SecUre
    Invoke-SUBackground -ScriptBlock { Get-SUIPBanInfo } -OnComplete {
        param($r, $e)
        $i = @($r)[-1]
        if ($e -or -not $i -or (-not $i.Installed -and -not $i.Blocked)) { $sync.IPBanPanel.Visibility = 'Collapsed'; return }
        $state = if ($i.Running) { 'en marcha' } elseif ($i.ServiceName) { 'instalado (detenido)' } else { 'sus reglas siguen en el Firewall' }
        $sync.IPBanText.Text = "IPBan: $state, $($i.Blocked) IP(s) bloqueadas por sus reglas. SecUre hace lo mismo: importa sus datos y desactívalo para no tener dos programas bloqueando a la vez."
        $sync.IPBanPanel.Visibility = 'Visible'
    }
}
