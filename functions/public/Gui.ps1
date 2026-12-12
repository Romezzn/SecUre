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

function Show-SUMessage {
    param([string]$Text, [string]$Title = 'SecUre', [string]$Icon = 'Information')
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
            $job.PS.Dispose(); $job.RS.Close(); $job.RS.Dispose()
            Set-SUBusy $false
            if ($err) { Set-SUStatus "Error: $err" } else { Set-SUStatus 'Listo.' }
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
    foreach ($cb in $sync.FeedsPanel.Children) { $cb.IsChecked = [bool]$cfg.Feeds.Lists[$i].Enabled; $i++ }
    $sel = @($cfg.Geo.Countries | ForEach-Object { ([string]$_).ToUpper() })
    foreach ($cb in $sync.CountryPanel.Children) { $cb.IsChecked = ($sel -contains [string]$cb.Tag) }
    Update-SUGeoSelectedText
}

function Get-SUUiConfig {
    # Construye la configuración a partir de lo que hay en pantalla (lanza error si un número no es válido)
    $cfg = Get-SUConfig -NoCache
    foreach ($name in (Get-SUConfigControls)) {
        $ctrl = $sync[$name]
        $parts = $name.Substring(4).Split('_')
        $parent = Get-SUConfigNode -Config $cfg -Parts ($parts[0..($parts.Count - 2)])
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
                    if (-not [int]::TryParse($t, [ref]$n) -or $n -lt 0) { throw "Valor numérico no válido en '$($name.Substring(4) -replace '_',' > ')': '$t'" }
                    $new = $n
                } else { $new = $t }
            }
        }
        $parent.$leaf = $new
    }
    $i = 0
    foreach ($cb in $sync.BruteSourcesPanel.Children) { $cfg.BruteForce.Sources[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $i = 0
    foreach ($cb in $sync.IntrusionEventsPanel.Children) { $cfg.Intrusion.Events[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $i = 0
    foreach ($cb in $sync.FeedsPanel.Children) { $cfg.Feeds.Lists[$i].Enabled = [bool]$cb.IsChecked; $i++ }
    $cfg.Geo.Countries = @($sync.CountryPanel.Children | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
    return $cfg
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
            [void]$sync.TweaksPanel.Children.Add($cb)
            $sync.TweakStatusBlocks[$t.Key] = $st
        }
    }
}

function Get-SUTweakCheckBoxes {
    return @($sync.TweaksPanel.Children | Where-Object { $_ -is [System.Windows.Controls.CheckBox] })
}

function Update-SUGeoSelectedText {
    $sel = @($sync.CountryPanel.Children | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag })
    $sync.GeoSelectedText.Text = if ($sel.Count) { "Seleccionados ($($sel.Count)): $($sel -join ', ')" } else { 'Ningún país seleccionado.' }
}

# ------------------------------- Refresco de datos ----------------------------------------

function Update-SUDashboard {
    try {
        $st = Get-SUEngineStatus
        $sync.EngineBadgeText.Text = "Motor: $($st.Text)"
        $sync.EngineBadge.Background = if ($st.Alive) { '#15803D' } elseif ($st.Hung) { '#B91C1C' } elseif ($st.Installed) { '#B45309' } else { '#7F1D1D' }
        $state = Get-SUState
        $hb = if ($st.Heartbeat -ne [datetime]::MinValue) { $st.Heartbeat.ToString('yyyy-MM-dd HH:mm:ss') } else { 'nunca' }
        $lc = $state.LastCycle
        $lcText = if ($lc) { ($lc.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '  ' } else { '-' }
        $now = if ($st.Step) { "   |   Paso actual: $($st.Step)" } else { '' }
        $sync.EngineDetail.Text = "Motor: $($st.Text)   |   Último latido: $hb$now   |   Duración del ciclo: $($state.LastCycleMs) ms`nÚltimo ciclo: $lcText"
        if ($st.Hung) { $sync.EngineDetail.Text += "`nEl motor no responde: pulsa 'Iniciar / reiniciar' y revisa el Registro (verás qué paso tardó demasiado)." }
        $cfg = Get-SUConfig
        $sync.StatBlocked.Text = [string]@((Get-SUBlockList).Entries | Where-Object { $_ }).Count
        $sync.StatCountries.Text = if ($cfg.Geo.Enabled) { [string]@($cfg.Geo.Countries | Where-Object { $_ }).Count } else { '0' }
        $sync.StatWhitelist.Text = [string]@((Get-SUWhitelist).Entries | Where-Object { $_ }).Count
        $sync.StatRules.Text = [string]@(Get-SUFirewallRules).Count
        $since = (Get-Date).AddHours(-24).ToString('s')
        $alerts = @(Get-SUAlerts -Last 400)
        $sync.StatAlerts.Text = [string]@($alerts | Where-Object { [string]$_.Time -ge $since -and $_.Severity -ne 'Info' }).Count
        if ($sync.MainTabs.SelectedIndex -eq 0) {
            # Las alertas de procesos excluidos (también las anteriores a la exclusión) no se muestran
            $ex = Get-SUProcessExclusions
            if (@($ex.Entries | Where-Object { $_ }).Count) {
                $alerts = @($alerts | Where-Object { $pp = @(Get-SUAlertProcesses -Alert $_); $pp.Count -eq 0 -or -not (Find-SUExcludedProcess -Processes $pp -Exclusions $ex) })
            }
            $sync.AlertsGrid.ItemsSource = @($alerts | Select-Object -First 200 | ForEach-Object {
                    $sum = if ($_.PSObject.Properties['Summary'] -and $_.Summary) { [string]$_.Summary } else { Get-SUShortText ([string]$_.Message) }
                    [pscustomobject]@{ TimeText = (ConvertTo-SUDateText $_.Time); Severity = $_.Severity; Category = $_.Category; Title = $_.Title; SummaryText = $sum; Raw = $_ } })
        }
        $tips = @()
        if (-not $st.Installed) { $tips += 'El motor no está instalado: sin él no hay detección automática. Pulsa "Instalar / actualizar motor".' }
        if (-not (Test-SUFirewallLoggingEnabled)) { $tips += 'El log de paquetes descartados del Firewall está apagado (necesario para escaneos de puertos): actívalo en Hardening.' }
        if (@((Get-SUWhitelist).Entries | Where-Object { $_ }).Count -eq 0) { $tips += 'No tienes excepciones: añade tu IP de administración en Excepciones antes de activar el geobloqueo.' }
        $sync.PrereqText.Text = ($tips -join "`n")
    } catch {
        Set-SUStatus "Error actualizando el panel: $($_.Exception.Message)"
    }
}

function Update-SUBlocksGrid {
    $filter = $sync.BlockFilterBox.Text.Trim()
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
    if ($filter) { $rows = @($rows | Where-Object { $_.Ip -like "*$filter*" -or $_.Reason -like "*$filter*" -or $_.Source -like "*$filter*" -or $_.Origin -like "*$filter*" }) }
    $sync.BlocksGrid.ItemsSource = @($rows | Sort-Object Created -Descending)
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
    $sync["$($Prefix)DetailText"] = $copy -join "`r`n"
    $panel.Visibility = 'Visible'
}

function Update-SUWhitelistGrid {
    $sync.WhitelistGrid.ItemsSource = @((Get-SUWhitelist).Entries | Where-Object { $_ } | ForEach-Object {
            [pscustomobject]@{ Address = $_.Address; Comment = $_.Comment; Added = (ConvertTo-SUDateText $_.Added) } })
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
    $lines = Read-SUFileTail -Path (Get-SUPath 'Log') -MaxBytes 512KB
    if ($lines.Count -gt 600) { $lines = $lines[($lines.Count - 600)..($lines.Count - 1)] }
    $sync.LogText.Text = ($lines -join "`r`n")
    $sync.LogText.ScrollToEnd()
}

function Update-SUTweakStatus {
    Invoke-SUBackground -BusyText 'Comprobando estado del hardening...' -ScriptBlock { Get-SUTweakStatus } -OnComplete {
        param($result, $err)
        $h = @($result)[0]
        if (-not $h) { return }
        foreach ($k in $sync.TweakStatusBlocks.Keys) {
            $tb = $sync.TweakStatusBlocks[$k]
            switch ($h[$k]) {
                $true { $tb.Text = '[aplicado]'; $tb.Foreground = '#4ADE80' }
                $false { $tb.Text = '[no aplicado]'; $tb.Foreground = '#FBBF24' }
                default { $tb.Text = ''; }
            }
        }
    }
}

function Update-SUIntegrityInfo {
    $b = Read-SUJson -Path (Get-SUPath 'Baseline')
    $last = Get-SUStateDate 'LastIntegrity'
    $lastText = if ($last -ne [datetime]::MinValue) { $last.ToString('yyyy-MM-dd HH:mm') } else { 'nunca' }
    $sync.IntegrityInfo.Text = if ($b) { "Línea base del $(ConvertTo-SUDateText $b.Created). Última comprobación del motor: $lastText." } else { 'Aún no hay línea base: pulsa "Aceptar estado actual como línea base".' }
}

function Invoke-SURebuildListRules {
    # Tras cambiar excepciones: recorta de nuevo los rangos de países/listas (usa la caché, sin descargar)
    $cfg = Get-SUConfig
    if (-not $cfg.Geo.Enabled -and -not $cfg.Feeds.Enabled) { return }
    Invoke-SUBackground -BusyText 'Reaplicando excepciones a países y listas...' -ScriptBlock {
        $a = Update-SUGeoRules -UseCache
        $b = Update-SUFeedRules -UseCache
        "$a`n$b"
    } -OnComplete { param($r, $e) Update-SUDashboard; if ($r) { Set-SUStatus ((@($r) -join ' ') -replace "`n", ' | ') } }
}
