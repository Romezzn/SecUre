# ==========================================================================================
#  Actividad: los eventos de Windows (y de Sysmon) traducidos a frases claras, sin códigos.
#  Lo usan la pestaña Actividad, el informe de auditoría y el nivel de auditoría.
# ==========================================================================================

function ConvertFrom-SUEventXml {
    # Todos los campos de un evento en un hashtable (EventData y UserData)
    param([string]$Xml)
    $v = @{}
    foreach ($m in [regex]::Matches($Xml, "<Data Name=['""]([^'""]+)['""]>([^<]*)</Data>")) {
        $v[$m.Groups[1].Value] = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)
    }
    $i = $Xml.IndexOf('<UserData>')
    if ($i -ge 0) {
        foreach ($m in [regex]::Matches($Xml.Substring($i), '<(\w+)>([^<]+)</\1>')) {
            if (-not $v.ContainsKey($m.Groups[1].Value)) { $v[$m.Groups[1].Value] = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value) }
        }
    }
    return $v
}

function Get-SUActivityTypes {
    return @('Accesos', 'Cuentas y grupos', 'Programas y servicios', 'Cambios de seguridad', 'Red y Firewall', 'Antivirus y malware', 'Sistema', 'SecUre')
}

function Get-SUUserText {
    param($v, [string]$Prefix = 'Target')
    $u = [string]$v["$($Prefix)UserName"]
    $d = [string]$v["$($Prefix)DomainName"]
    if (-not $u -or $u -eq '-') { return '' }
    if ($d -and $d -ne '-' -and $d -ne $env:COMPUTERNAME -and $d -notmatch '^(NT AUTHORITY|NT-AUTORIT|AUTORIDAD NT|Window Manager|Font Driver Host)') { return "$d\$u" }
    return $u
}

function Test-SUNoiseUser {
    # Cuentas del propio sistema que generan ruido (servicios, equipo, gestor de ventanas)
    param([string]$User)
    if (-not $User) { return $true }
    return ($User -match '\$$|^(SYSTEM|SISTEMA|LOCAL SERVICE|NETWORK SERVICE|SERVICIO LOCAL|SERVICIO DE RED|ANONYMOUS LOGON|INICIO DE SESI.N AN.NIMO|DWM-\d+|UMFD-\d+|-)$')
}

function Get-SUFileName {
    param([string]$Path)
    if (-not $Path) { return '' }
    $p = $Path.Trim('"')
    $i = $p.LastIndexOf('\')
    if ($i -ge 0) { return $p.Substring($i + 1) }
    return $p
}

function Get-SUActivityCatalog {
    <#
      Qué eventos se muestran y cómo se cuentan. Cada entrada: Log, Ids, Type, Sev (Normal/Atención/Grave) y
      Text: scriptblock($v = campos, $id) que devuelve @{ Text; User; Ip } o $null para descartar el evento.
    #>
    return @(
        # ---------------- Accesos ----------------
        @{ Log = 'Security'; Ids = @(4624); Type = 'Accesos'; Sev = 'Normal'; Text = {
                param($v, $id)
                $logonKind = @{ '2' = 'en el propio servidor'; '3' = 'por red (carpetas compartidas, servicios)'; '7' = 'al desbloquear la sesión'; '10' = 'por Escritorio remoto'; '11' = 'con credenciales guardadas' }
                $lt = [string]$v.LogonType
                if (-not $logonKind.ContainsKey($lt)) { return $null }
                $u = Get-SUUserText $v
                if (Test-SUNoiseUser $v.TargetUserName) { return $null }
                $ip = ConvertTo-SUCleanIp ([string]$v.IpAddress)
                if ($lt -eq '3' -and (-not $ip -or $ip -in '127.0.0.1', '::1')) { return $null }
                $from = if ($ip) { " desde $ip" } elseif ($v.WorkstationName -and $v.WorkstationName -ne '-') { " desde el equipo $($v.WorkstationName)" } else { '' }
                @{ Text = "$u inició sesión $($logonKind[$lt])$from"; User = $u; Ip = $ip }
            }
        }
        @{ Log = 'Security'; Ids = @(4625); Type = 'Accesos'; Sev = 'Atención'; Aggregate = $true; Text = {
                param($v, $id)
                $ip = ConvertTo-SUCleanIp ([string]$v.IpAddress)
                @{ Text = 'Intento fallido de inicio de sesión'; User = (Get-SUUserText $v); Ip = $ip }
            }
        }
        @{ Log = 'Security'; Ids = @(4647); Type = 'Accesos'; Sev = 'Normal'; Text = {
                param($v, $id)
                $u = Get-SUUserText $v
                if (Test-SUNoiseUser $v.TargetUserName) { return $null }
                @{ Text = "$u cerró su sesión"; User = $u }
            }
        }
        @{ Log = 'Security'; Ids = @(4778, 4779); Type = 'Accesos'; Sev = 'Normal'; Text = {
                param($v, $id)
                $u = [string]$v.AccountName
                $ip = ConvertTo-SUCleanIp ([string]$v.ClientAddress)
                $what = if ($id -eq 4778) { 'se reconectó a' } else { 'se desconectó de' }
                @{ Text = "$u $what su sesión de Escritorio remoto$(if ($ip) { " (desde $ip)" })"; User = $u; Ip = $ip }
            }
        }
        @{ Log = 'Security'; Ids = @(4740); Type = 'Accesos'; Sev = 'Atención'; Text = {
                param($v, $id)
                $u = Get-SUUserText $v
                @{ Text = "La cuenta $u se bloqueó por demasiadas contraseñas incorrectas$(if ($v.TargetDomainName) { " (origen: $($v.TargetDomainName))" })"; User = $u }
            }
        }
        # ---------------- Cuentas y grupos ----------------
        @{ Log = 'Security'; Ids = @(4720, 4722, 4725, 4726, 4738, 4767); Type = 'Cuentas y grupos'; Sev = 'Atención'; Text = {
                param($v, $id)
                $t = Get-SUUserText $v; $by = Get-SUUserText $v 'Subject'
                if ($id -eq 4738 -and (Test-SUNoiseUser $v.SubjectUserName)) { return $null }
                $verb = switch ($id) { 4720 { 'Se creó la cuenta' } 4722 { 'Se activó la cuenta' } 4725 { 'Se desactivó la cuenta' } 4726 { 'Se eliminó la cuenta' } 4738 { 'Se modificó la cuenta' } 4767 { 'Se desbloqueó la cuenta' } }
                @{ Text = "$verb $t$(if ($by) { " (lo hizo $by)" })"; User = $by }
            }
        }
        @{ Log = 'Security'; Ids = @(4723, 4724); Type = 'Cuentas y grupos'; Sev = 'Atención'; Text = {
                param($v, $id)
                $t = Get-SUUserText $v; $by = Get-SUUserText $v 'Subject'
                $txt = if ($id -eq 4723) { "$t cambió su contraseña" } else { "Se restableció la contraseña de $t$(if ($by) { " (lo hizo $by)" })" }
                @{ Text = $txt; User = $by }
            }
        }
        @{ Log = 'Security'; Ids = @(4728, 4732, 4756, 4729, 4733, 4757); Type = 'Cuentas y grupos'; Sev = 'Atención'; Text = {
                param($v, $id)
                $m = [string]$v.MemberName
                if (-not $m -or $m -eq '-') { $m = [string]$v.MemberSid }
                if ($m -match '^CN=([^,]+)') { $m = $Matches[1] }
                if ($m -match '^S-1-') { try { $m = (New-Object Security.Principal.SecurityIdentifier($m)).Translate([Security.Principal.NTAccount]).Value } catch {} }
                $g = [string]$v.TargetUserName; $by = Get-SUUserText $v 'Subject'
                $txt = if ($id -in 4728, 4732, 4756) { "Se añadió $m al grupo «$g»" } else { "Se quitó $m del grupo «$g»" }
                @{ Text = "$txt$(if ($by) { " (lo hizo $by)" })"; User = $by }
            }
        }
        # ---------------- Programas y servicios ----------------
        @{ Log = 'System'; Ids = @(7045); Type = 'Programas y servicios'; Sev = 'Atención'; Text = {
                param($v, $id)
                @{ Text = "Se instaló el servicio «$($v.ServiceName)» ($($v.ImagePath)) que se ejecuta como $($v.AccountName)"; User = '' }
            }
        }
        @{ Log = 'System'; Ids = @(7040); Type = 'Programas y servicios'; Sev = 'Atención'; Text = {
                param($v, $id)
                # Windows cambia el inicio de sus servicios constantemente: solo importa cuando se deshabilita uno
                if ("$($v.param2) $($v.param3)" -notmatch '(?i)deshabilitad|disabled') { return $null }
                @{ Text = "El servicio «$($v.param1)» cambió su tipo de inicio de «$($v.param2)» a «$($v.param3)»" }
            }
        }
        @{ Log = 'Security'; Ids = @(4698, 4699, 4700, 4701, 4702); Type = 'Programas y servicios'; Sev = 'Atención'; Text = {
                param($v, $id)
                $by = Get-SUUserText $v 'Subject'
                $verb = switch ($id) { 4698 { 'Se creó' } 4699 { 'Se eliminó' } 4700 { 'Se activó' } 4701 { 'Se desactivó' } 4702 { 'Se modificó' } }
                $cmd = ''
                if ($v.TaskContent -and $v.TaskContent -match '<Command>([^<]+)</Command>') { $cmd = " (ejecuta $([System.Net.WebUtility]::HtmlDecode($Matches[1])))" }
                if ($id -eq 4702 -and (Test-SUNoiseUser $v.SubjectUserName)) { return $null }
                @{ Text = "$verb la tarea programada «$($v.TaskName)»$cmd$(if ($by) { " - $by" })"; User = $by }
            }
        }
        @{ Log = 'Security'; Ids = @(4688); Type = 'Programas y servicios'; Sev = 'Normal'; Text = {
                param($v, $id)
                $by = Get-SUUserText $v 'Subject'
                if (Test-SUNoiseUser $v.SubjectUserName) { return $null }
                $cl = [string]$v.CommandLine
                @{ Text = "$by ejecutó $(Get-SUFileName $v.NewProcessName)$(if ($v.ParentProcessName) { " (abierto desde $(Get-SUFileName $v.ParentProcessName))" })$(if ($cl) { ": $cl" })"; User = $by }
            }
        }
        # ---------------- Cambios de seguridad ----------------
        @{ Log = 'Security'; Ids = @(1102); Type = 'Cambios de seguridad'; Sev = 'Grave'; Text = {
                param($v, $id)
                $by = Get-SUUserText $v 'Subject'
                @{ Text = "Se borró el registro de seguridad de Windows$(if ($by) { " (lo hizo $by)" })"; User = $by }
            }
        }
        @{ Log = 'Security'; Ids = @(4719); Type = 'Cambios de seguridad'; Sev = 'Grave'; Text = {
                param($v, $id)
                $by = Get-SUUserText $v 'Subject'
                @{ Text = "Se cambió qué audita Windows (directiva de auditoría)$(if ($by -and -not (Test-SUNoiseUser $v.SubjectUserName)) { " - $by" })"; User = $by }
            }
        }
        # ---------------- Red y Firewall ----------------
        @{ Log = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Ids = @(2004, 2005, 2006, 2097, 2099, 2033); Type = 'Red y Firewall'; Sev = 'Normal'; Text = {
                param($v, $id)
                $n = [string]$v.RuleName
                if ($n -like 'SecUre-*') { return $null }
                $app = Get-SUFileName $v.ModifyingApplication
                $verb = switch ($id) { { $_ -in 2004, 2097 } { 'Se añadió la regla del Firewall' } { $_ -in 2005, 2099 } { 'Se modificó la regla del Firewall' } 2006 { 'Se eliminó la regla del Firewall' } 2033 { 'Se eliminaron todas las reglas del Firewall' } }
                @{ Text = "$verb$(if ($n) { " «$n»" })$(if ($app) { " (programa: $app)" })"; User = '' }
            }
        }
        @{ Log = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Ids = @(2003, 2082); Type = 'Red y Firewall'; Sev = 'Grave'; Text = {
                param($v, $id)
                @{ Text = "Se cambió la configuración de un perfil del Firewall ($((@($v.SettingType, $v.SettingValueString, $v.SettingValueDisplay) | Where-Object { $_ }) -join ': '))" }
            }
        }
        # ---------------- Antivirus ----------------
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(1116, 1117); Type = 'Antivirus y malware'; Sev = 'Grave'; Text = {
                param($v, $id)
                $txt = if ($id -eq 1116) { "Defender detectó «$($v.'Threat Name')» en $($v.Path)" } else { "Defender actuó contra «$($v.'Threat Name')»: $($v.'Action Name')" }
                @{ Text = $txt; User = [string]$v.'Detection User' }
            }
        }
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(5001, 5010, 5012); Type = 'Antivirus y malware'; Sev = 'Grave'; Text = {
                param($v, $id)
                @{ Text = 'Se desactivó una protección de Microsoft Defender' }
            }
        }
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(5007); Type = 'Antivirus y malware'; Sev = 'Atención'; Text = {
                param($v, $id)
                $n = [string]$v.'New Value'
                if ($n -notmatch 'Exclusions|Disable|Real-Time|SpyNet|MAPS') { return $null }
                @{ Text = "Se cambió la configuración de Defender: $n" }
            }
        }
        # ---------------- Sistema ----------------
        @{ Log = 'System'; Ids = @(1074); Type = 'Sistema'; Sev = 'Normal'; Text = {
                param($v, $id)
                $u = [string]$v.param7
                @{ Text = "$u pidió $([string]$v.param5) el servidor ($(Get-SUFileName $v.param1)$(if ($v.param3) { ": $($v.param3)" }))"; User = $u }
            }
        }
        @{ Log = 'System'; Ids = @(6005, 6008); Type = 'Sistema'; Sev = 'Normal'; Text = {
                param($v, $id)
                @{ Text = $(if ($id -eq 6005) { 'El servidor arrancó' } else { 'El servidor se apagó de forma inesperada (corte de luz, cuelgue o reinicio forzado)' }) }
            }
        }
        # ---------------- Sysmon (si está instalado) ----------------
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(1); Type = 'Programas y servicios'; Sev = 'Normal'; Text = {
                param($v, $id)
                if (Test-SUNoiseUser ((([string]$v.User) -split '\\')[-1])) { if ([string]$v.User -match 'SYSTEM|SISTEMA|SERVICE|SERVICIO') { return $null } }
                @{ Text = "$($v.User) ejecutó $(Get-SUFileName $v.Image) (abierto desde $(Get-SUFileName $v.ParentImage)): $($v.CommandLine)"; User = [string]$v.User }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(3); Type = 'Red y Firewall'; Sev = 'Normal'; Text = {
                param($v, $id)
                $ip = ConvertTo-SUCleanIp ([string]$v.DestinationIp)
                $h = if ($v.DestinationHostname -and $v.DestinationHostname -ne '-') { " ($($v.DestinationHostname))" } else { '' }
                @{ Text = "$(Get-SUFileName $v.Image) se conectó a $ip`:$($v.DestinationPort)$h"; User = [string]$v.User; Ip = $ip }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(6); Type = 'Programas y servicios'; Sev = 'Atención'; Text = {
                param($v, $id)
                @{ Text = "Se cargó el controlador $($v.ImageLoaded) (firma: $($v.Signature) - $($v.SignatureStatus))" }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(8); Type = 'Antivirus y malware'; Sev = 'Grave'; Text = {
                param($v, $id)
                @{ Text = "$(Get-SUFileName $v.SourceImage) inyectó código en $(Get-SUFileName $v.TargetImage) (técnica típica de malware)"; User = [string]$v.SourceUser }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(10); Type = 'Antivirus y malware'; Sev = 'Grave'; Text = {
                param($v, $id)
                @{ Text = "$($v.SourceImage) leyó la memoria de $(Get-SUFileName $v.TargetImage) (posible robo de contraseñas)"; User = [string]$v.SourceUser }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(11); Type = 'Programas y servicios'; Sev = 'Normal'; Text = {
                param($v, $id)
                @{ Text = "$(Get-SUFileName $v.Image) creó el archivo $($v.TargetFilename)"; User = [string]$v.User }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(12, 13, 14); Type = 'Programas y servicios'; Sev = 'Atención'; Text = {
                param($v, $id)
                $d = if ($v.Details) { " = $($v.Details)" } else { '' }
                @{ Text = "$(Get-SUFileName $v.Image) cambió un punto de arranque del registro: $($v.TargetObject)$d"; User = [string]$v.User }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(19, 20, 21); Type = 'Antivirus y malware'; Sev = 'Grave'; Text = {
                param($v, $id)
                @{ Text = "Se creó una suscripción WMI permanente ($((@($v.Name, $v.Destination, $v.Consumer) | Where-Object { $_ }) -join ' - ')): forma de persistencia usada por malware"; User = [string]$v.User }
            }
        }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(25); Type = 'Antivirus y malware'; Sev = 'Grave'; Text = {
                param($v, $id)
                @{ Text = "El proceso $($v.Image) fue manipulado en memoria ($($v.Type))"; User = [string]$v.User }
            }
        }
    )
}

function Get-SUActivity {
    <#
      Actividad entre Start y End en frases claras. Devuelve filas con Time, TimeText, Type, Sev, Text, User, Ip, Origin, Data.
      Los intentos fallidos se agrupan por IP y hora para no inundar la lista.
    #>
    param([datetime]$Start = (Get-Date).AddDays(-1), [datetime]$End = (Get-Date), [string[]]$Types, [int]$MaxPerLog = 3000)
    $rows = New-Object System.Collections.Generic.List[object]
    $fails = @{}
    $catalog = Get-SUActivityCatalog
    $logs = $catalog | Group-Object { $_.Log }
    foreach ($g in $logs) {
        $defs = @($g.Group | Where-Object { -not $Types -or $Types -contains $_.Type })
        if ($defs.Count -eq 0) { continue }
        $byId = @{}
        foreach ($d in $defs) { foreach ($i in $d.Ids) { $byId[[int]$i] = $d } }
        # Get-WinEvent admite unas 20 ids por consulta: se agrupan
        $ids = @($byId.Keys | Sort-Object)
        $events = @()
        for ($k = 0; $k -lt $ids.Count; $k += 20) {
            $filter = @{ LogName = $g.Name; Id = @($ids[$k..([Math]::Min($k + 19, $ids.Count - 1))]); StartTime = $Start; EndTime = $End }
            try { $events += @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxPerLog -ErrorAction Stop) } catch {}
        }
        foreach ($e in $events) {
            $d = $byId[[int]$e.Id]
            if (-not $d) { continue }
            $v = ConvertFrom-SUEventXml $e.ToXml()
            $r = $null
            try { $r = & $d.Text $v ([int]$e.Id) } catch {}
            if (-not $r) { continue }
            if ($d.Aggregate) {
                $key = '{0}|{1:yyyyMMddHH}' -f $r.Ip, $e.TimeCreated
                $a = $fails[$key]
                if (-not $a) { $a = @{ Ip = $r.Ip; First = $e.TimeCreated; Last = $e.TimeCreated; Count = 0; Users = New-Object 'System.Collections.Generic.HashSet[string]' }; $fails[$key] = $a }
                $a.Count++
                if ($e.TimeCreated -lt $a.First) { $a.First = $e.TimeCreated }
                if ($e.TimeCreated -gt $a.Last) { $a.Last = $e.TimeCreated }
                if ($r.User -and $a.Users.Count -lt 8) { [void]$a.Users.Add([string]$r.User) }
                continue
            }
            $tech = @("Registro: $($g.Name)", "Evento: $($e.Id) ($($e.ProviderName))") + @($v.Keys | Sort-Object | Where-Object { $v[$_] -and $v[$_] -ne '-' } | ForEach-Object { "$_ = $($v[$_])" })
            $rows.Add([pscustomobject]@{
                    Time = $e.TimeCreated; TimeText = $e.TimeCreated.ToString('dd/MM HH:mm:ss'); Type = $d.Type; Sev = $d.Sev
                    Text = [string]$r.Text; User = [string]$r.User; Ip = [string]$r.Ip; Origin = ''; Data = ($tech -join "`n")
                })
        }
    }
    foreach ($a in $fails.Values) {
        $who = if ($a.Users.Count) { " contra: $((@($a.Users)) -join ', ')" } else { '' }
        $src = if ($a.Ip) { " desde $($a.Ip)" } else { '' }
        $span = if ($a.Count -gt 1) { " entre $($a.First.ToString('HH:mm')) y $($a.Last.ToString('HH:mm'))" } else { '' }
        $rows.Add([pscustomobject]@{
                Time = $a.Last; TimeText = $a.Last.ToString('dd/MM HH:mm:ss'); Type = 'Accesos'; Sev = $(if ($a.Count -ge 10) { 'Grave' } else { 'Atención' })
                Text = "$($a.Count) intento(s) fallido(s) de inicio de sesión$src$who$span"; User = ''; Ip = [string]$a.Ip; Origin = ''
                Data = "Evento 4625 (inicio de sesión fallido) agrupado por IP y hora.`nPrimer intento: $($a.First)`nÚltimo intento: $($a.Last)"
            })
    }
    # Lo que ha hecho SecUre (bloqueos y alertas propias)
    if (-not $Types -or $Types -contains 'SecUre') {
        foreach ($al in @(Get-SUAlerts -Last 5000)) {
            $t = [datetime]::MinValue
            if (-not [datetime]::TryParse([string]$al.Time, [ref]$t) -or $t -lt $Start -or $t -gt $End) { continue }
            if ($al.Category -eq 'Motor') { continue }
            $sev = switch ([string]$al.Severity) { 'Critical' { 'Grave' } 'Warning' { 'Atención' } default { 'Normal' } }
            $sum = if ($al.PSObject.Properties['Summary'] -and $al.Summary) { ": $($al.Summary)" } else { '' }
            $rows.Add([pscustomobject]@{
                    Time = $t; TimeText = $t.ToString('dd/MM HH:mm:ss'); Type = 'SecUre'; Sev = $sev
                    Text = "[$($al.Category)] $($al.Title)$sum"; User = ''; Ip = [string]$al.Ip; Origin = ''; Data = [string]$al.Message
                })
        }
    }
    foreach ($r in $rows) {
        if ($r.Ip) { $r.Origin = Get-SUCountryLabel (Find-SUIpCountry -Ip $r.Ip -NoDownload) }
    }
    return , @($rows | Sort-Object Time -Descending)
}

# ------------------------------------ Nivel de auditoría ------------------------------------

function Get-SUAuditLevels {
    # GUID de subcategoría, aciertos, errores. Cada nivel incluye los anteriores.
    $basic = @(
        @('{0CCE9215-69AE-11D9-BED3-505054503030}', 1, 1, 'Inicio de sesión'),
        @('{0CCE9216-69AE-11D9-BED3-505054503030}', 1, 0, 'Cierre de sesión'),
        @('{0CCE9217-69AE-11D9-BED3-505054503030}', 1, 1, 'Bloqueo de cuenta'),
        @('{0CCE921B-69AE-11D9-BED3-505054503030}', 1, 0, 'Inicio de sesión especial'),
        @('{0CCE923F-69AE-11D9-BED3-505054503030}', 1, 1, 'Validación de credenciales'),
        @('{0CCE9235-69AE-11D9-BED3-505054503030}', 1, 1, 'Administración de cuentas de usuario'),
        @('{0CCE9237-69AE-11D9-BED3-505054503030}', 1, 1, 'Administración de grupos de seguridad'),
        @('{0CCE922F-69AE-11D9-BED3-505054503030}', 1, 1, 'Cambio en la directiva de auditoría'),
        @('{0CCE9210-69AE-11D9-BED3-505054503030}', 1, 1, 'Cambio de estado de seguridad')
    )
    $recommended = $basic + @(
        @('{0CCE921C-69AE-11D9-BED3-505054503030}', 1, 1, 'Otros eventos de inicio y cierre de sesión'),
        @('{0CCE923A-69AE-11D9-BED3-505054503030}', 1, 1, 'Otros eventos de administración de cuentas'),
        @('{0CCE9236-69AE-11D9-BED3-505054503030}', 1, 0, 'Administración de cuentas de equipo'),
        @('{0CCE9230-69AE-11D9-BED3-505054503030}', 1, 0, 'Cambio de directiva de autenticación'),
        @('{0CCE9232-69AE-11D9-BED3-505054503030}', 1, 1, 'Cambio de directiva de reglas del Firewall'),
        @('{0CCE9234-69AE-11D9-BED3-505054503030}', 0, 1, 'Otros cambios de directiva'),
        @('{0CCE9211-69AE-11D9-BED3-505054503030}', 1, 1, 'Extensión del sistema de seguridad (servicios)'),
        @('{0CCE9212-69AE-11D9-BED3-505054503030}', 1, 1, 'Integridad del sistema'),
        @('{0CCE9227-69AE-11D9-BED3-505054503030}', 1, 1, 'Otros accesos a objetos (tareas programadas)')
    )
    $full = $recommended + @(
        @('{0CCE922B-69AE-11D9-BED3-505054503030}', 1, 0, 'Creación de procesos'),
        @('{0CCE9228-69AE-11D9-BED3-505054503030}', 1, 1, 'Uso de privilegios confidenciales'),
        @('{0CCE9245-69AE-11D9-BED3-505054503030}', 1, 1, 'Almacenamiento extraíble (USB)'),
        @('{0CCE9248-69AE-11D9-BED3-505054503030}', 1, 0, 'Dispositivos conectados'),
        @('{0CCE9224-69AE-11D9-BED3-505054503030}', 1, 1, 'Recursos compartidos'),
        @('{0CCE9214-69AE-11D9-BED3-505054503030}', 1, 1, 'Otros eventos del sistema')
    )
    return [ordered]@{
        'Básico'      = @{ Items = $basic; LogMB = 256; Text = 'Accesos (correctos y fallidos), cuentas, grupos y cambios en la auditoría. Lo mínimo para detectar fuerza bruta.' }
        'Recomendado' = @{ Items = $recommended; LogMB = 512; Text = 'Lo básico más servicios y tareas nuevas, reglas del Firewall, sesiones de Escritorio remoto y cambios de directivas. Lo que necesita la detección de intrusiones.' }
        'Completo'    = @{ Items = $full; LogMB = 1024; Text = 'Lo recomendado más cada programa que se ejecuta (con su línea de comandos), USB, recursos compartidos y scripts de PowerShell. Genera muchos más eventos.' }
    }
}

function Get-SUCurrentAuditLevel {
    param($Current)
    if (-not $Current) { $Current = Get-SUAuditSettings }
    if ($Current.Count -eq 0) { return '' }
    $found = 'Ninguno'
    $levels = Get-SUAuditLevels
    foreach ($name in $levels.Keys) {
        $ok = $true
        foreach ($it in $levels[$name].Items) {
            $want = [int]$it[1] -bor (2 * [int]$it[2])
            $have = if ($Current.ContainsKey($it[0])) { [int]$Current[$it[0]] } else { 0 }
            if (($have -band $want) -ne $want) { $ok = $false; break }
        }
        if ($ok) { $found = $name } else { break }
    }
    return $found
}

function Set-SUAuditLevel {
    # Configura todas las subcategorías del nivel; las que solo están en niveles superiores se desactivan.
    param([Parameter(Mandatory)][string]$Level)
    $levels = Get-SUAuditLevels
    if (-not $levels.Contains($Level)) { throw "Nivel de auditoría desconocido: $Level" }
    $target = $levels[$Level]
    $want = @{}
    foreach ($it in $target.Items) { $want[$it[0]] = $it }
    $all = @{}
    foreach ($n in $levels.Keys) { foreach ($it in $levels[$n].Items) { $all[$it[0]] = $it } }
    $errs = @(Invoke-SUWithBaselineDelta -Reason "nivel de auditoría '$Level' aplicado desde SecUre" -Action {
            foreach ($g in $all.Keys) {
                $it = $want[$g]
                $s = if ($it -and $it[1]) { 'enable' } else { 'disable' }
                $f = if ($it -and $it[2]) { 'enable' } else { 'disable' }
                $out = auditpol.exe /set /subcategory:"$g" /success:$s /failure:$f 2>&1
                if ($LASTEXITCODE -ne 0) { "$($all[$g][3]): $(($out | Out-String).Trim())" }
            }
            # Línea de comandos en el evento de creación de procesos y registro de scripts de PowerShell (solo Completo)
            $isFull = ($Level -eq 'Completo')
            $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
            if ($isFull) { Set-SURegistryValue -Path $k -Name 'ProcessCreationIncludeCmdLine_Enabled' -Type DWord -Value '1' }
            else { Set-SURegistryValue -Path $k -Name 'ProcessCreationIncludeCmdLine_Enabled' -Type DWord -Value '<RemoveEntry>' }
            if ($isFull) { Set-SURegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Type DWord -Value '1' }
            # Registro de seguridad más grande para que quepa el historial (nunca se reduce)
            try {
                $lc = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration('Security')
                $bytes = [long]$target.LogMB * 1MB
                if ($lc.MaximumSizeInBytes -lt $bytes) { $lc.MaximumSizeInBytes = $bytes; $lc.SaveChanges() }
            } catch { "Tamaño del registro de seguridad: $($_.Exception.Message)" }
        } | Where-Object { $_ -is [string] })
    Write-SULog "Nivel de auditoría '$Level' aplicado."
    return , $errs
}

# ------------------------------------ Informe de auditoría ------------------------------------

function ConvertTo-SUHtml {
    param([string]$Text)
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function New-SUAuditReport {
    <#
      Informe HTML (para imprimir o guardar como PDF desde el navegador) de lo ocurrido entre Start y End:
      resumen, accesos, intentos fallidos, cambios de cuentas, programas/servicios, seguridad, malware, bloqueos y alertas.
    #>
    param([datetime]$Start, [datetime]$End, [string]$Path)
    $rows = @(Get-SUActivity -Start $Start -End $End -MaxPerLog 20000 | ForEach-Object { $_ })
    $blocks = @((Get-SUBlockList).Entries | Where-Object { $_ } | Where-Object {
            $t = [datetime]::MinValue; [datetime]::TryParse([string]$_.Created, [ref]$t) -and $t -ge $Start -and $t -le $End })
    $sevColor = @{ 'Grave' = '#b91c1c'; 'Atención' = '#b45309'; 'Normal' = '#334155' }
    $sb = New-Object Text.StringBuilder
    $h = { param($t) ConvertTo-SUHtml $t }
    [void]$sb.Append(@"
<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Informe de auditor&iacute;a - $env:COMPUTERNAME</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#0f172a;max-width:1100px}
h1{margin:0 0 4px}h2{margin-top:32px;border-bottom:2px solid #e2e8f0;padding-bottom:4px}
.sub{color:#64748b}.cards{display:flex;flex-wrap:wrap;gap:12px;margin-top:16px}
.card{border:1px solid #e2e8f0;border-radius:8px;padding:12px 16px;min-width:150px}
.card b{display:block;font-size:26px}table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}
th,td{border-bottom:1px solid #e2e8f0;text-align:left;padding:6px 8px;vertical-align:top}th{background:#f8fafc}
.none{color:#64748b;font-style:italic}@media print{body{margin:0}}
</style></head><body>
<h1>Informe de auditor&iacute;a de seguridad</h1>
<div class="sub">Servidor <b>$(& $h $env:COMPUTERNAME)</b> - del $($Start.ToString('dd/MM/yyyy HH:mm')) al $($End.ToString('dd/MM/yyyy HH:mm')) - generado por SecUre $(& $h $sync.Version) el $((Get-Date).ToString('dd/MM/yyyy HH:mm'))</div>
"@)
    $count = { param($type) @($rows | Where-Object { $_.Type -eq $type }).Count }
    $failRows = @($rows | Where-Object { $_.Type -eq 'Accesos' -and $_.Text -like '*intento(s) fallido(s)*' })
    $failTotal = 0; foreach ($f in $failRows) { if ($f.Text -match '^(\d+)') { $failTotal += [int]$Matches[1] } }
    $okLogons = @($rows | Where-Object { $_.Type -eq 'Accesos' -and $_.Text -like '*inició sesión*' })
    [void]$sb.Append('<div class="cards">')
    foreach ($c in @(
            @('Inicios de sesión', $okLogons.Count), @('Intentos fallidos', $failTotal), @('IPs bloqueadas', $blocks.Count),
            @('Cambios de cuentas', (& $count 'Cuentas y grupos')), @('Programas y servicios', (& $count 'Programas y servicios')),
            @('Cambios de seguridad', (& $count 'Cambios de seguridad')), @('Malware', (& $count 'Antivirus y malware')),
            @('Graves', @($rows | Where-Object { $_.Sev -eq 'Grave' }).Count))) {
        [void]$sb.Append("<div class=""card"">$(& $h $c[0])<b>$($c[1])</b></div>")
    }
    [void]$sb.Append('</div>')
    $section = {
        param($title, $items, [string]$intro)
        [void]$sb.Append("<h2>$(& $h $title)</h2>")
        if ($intro) { [void]$sb.Append("<p class=""sub"">$(& $h $intro)</p>") }
        if (@($items).Count -eq 0) { [void]$sb.Append('<p class="none">Nada en este periodo.</p>'); return }
        [void]$sb.Append('<table><tr><th style="width:120px">Cuándo</th><th>Qué ha pasado</th><th style="width:170px">Origen</th></tr>')
        foreach ($r in (@($items) | Select-Object -First 500)) {
            $col = $sevColor[[string]$r.Sev]; if (-not $col) { $col = '#334155' }
            $orig = if ($r.Ip) { "$($r.Ip)<br><span class=""sub"">$(& $h $r.Origin)</span>" } else { '' }
            [void]$sb.Append("<tr><td>$($r.Time.ToString('dd/MM HH:mm:ss'))</td><td style=""color:$col"">$(& $h $r.Text)</td><td>$orig</td></tr>")
        }
        if (@($items).Count -gt 500) { [void]$sb.Append("<tr><td colspan=""3"" class=""none"">... y $(@($items).Count - 500) más (consulta la pestaña Actividad).</td></tr>") }
        [void]$sb.Append('</table>')
    }
    & $section 'Lo más importante' @($rows | Where-Object { $_.Sev -eq 'Grave' }) 'Eventos graves de cualquier tipo: revísalos primero.'
    & $section 'Quién ha entrado' $okLogons 'Inicios de sesión correctos (en el servidor, por red o por Escritorio remoto).'
    # Intentos fallidos por IP
    [void]$sb.Append('<h2>Intentos de acceso fallidos por IP</h2>')
    $byIp = @{}
    foreach ($f in $failRows) { if ($f.Text -match '^(\d+)') { $k = if ($f.Ip) { $f.Ip } else { '(sin IP)' }; if (-not $byIp[$k]) { $byIp[$k] = @{ N = 0; O = $f.Origin } }; $byIp[$k].N += [int]$Matches[1] } }
    if ($byIp.Count -eq 0) { [void]$sb.Append('<p class="none">Ningún intento fallido.</p>') }
    else {
        $bl = Get-SUBlockedSet
        [void]$sb.Append('<table><tr><th>IP</th><th>País</th><th>Intentos</th><th>¿Bloqueada?</th></tr>')
        foreach ($k in ($byIp.Keys | Sort-Object { $byIp[$_].N } -Descending | Select-Object -First 100)) {
            [void]$sb.Append("<tr><td>$(& $h $k)</td><td>$(& $h $byIp[$k].O)</td><td>$($byIp[$k].N)</td><td>$(if ($bl.Contains($k)) { 'S&iacute;' } else { 'No' })</td></tr>")
        }
        [void]$sb.Append('</table>')
    }
    & $section 'Cuentas y grupos' @($rows | Where-Object { $_.Type -eq 'Cuentas y grupos' }) 'Altas, bajas, cambios de contraseña y de grupos (Administradores, etc.).'
    & $section 'Programas, servicios y tareas' @($rows | Where-Object { $_.Type -eq 'Programas y servicios' -and $_.Sev -ne 'Normal' }) 'Servicios instalados, tareas programadas y puntos de arranque modificados.'
    & $section 'Cambios de seguridad, Firewall y sistema' @($rows | Where-Object { $_.Type -in 'Cambios de seguridad', 'Red y Firewall', 'Sistema' -and $_.Text -notlike '*se conectó a*' }) ''
    & $section 'Antivirus y malware' @($rows | Where-Object { $_.Type -eq 'Antivirus y malware' }) 'Detecciones de Defender, VirusTotal y Sysmon.'
    # Bloqueos
    [void]$sb.Append('<h2>IPs bloqueadas en el periodo</h2>')
    if ($blocks.Count -eq 0) { [void]$sb.Append('<p class="none">Ninguna.</p>') }
    else {
        [void]$sb.Append('<table><tr><th>IP</th><th>País</th><th>Tipo</th><th>Cuándo</th><th>Motivo</th></tr>')
        foreach ($b in ($blocks | Select-Object -First 500)) {
            $sumB = if ($b.PSObject.Properties['Summary'] -and $b.Summary) { $b.Summary } else { $b.Reason }
            [void]$sb.Append("<tr><td>$(& $h $b.Ip)</td><td>$(& $h (Get-SUCountryLabel $b.Country))</td><td>$(& $h $b.Source)</td><td>$(& $h (ConvertTo-SUDateText $b.Created))</td><td>$(& $h $sumB)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }
    & $section 'Alertas de SecUre' @($rows | Where-Object { $_.Type -eq 'SecUre' }) ''
    [void]$sb.Append('<p class="sub" style="margin-top:40px">Para guardarlo como PDF: Imprimir &gt; Microsoft Print to PDF.</p></body></html>')
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
    return $Path
}
