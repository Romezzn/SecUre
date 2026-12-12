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

function Get-SUEventExplanation {
    # Por qué importa cada evento y qué hacer. Devuelve @(porqué, recomendación)
    param([int]$Id)
    switch ($Id) {
        1102 { return @('Borrar el registro de seguridad es una técnica típica para ocultar las huellas de una intrusión.', 'Comprueba quién lo hizo y si era un mantenimiento previsto; si no, trata el servidor como comprometido.') }
        4719 { return @('Cambiar la auditoría puede servir para que dejen de registrarse acciones de un atacante.', 'Verifica el cambio con quien administra el servidor y restaura la auditoría en Hardening.') }
        4720 { return @('Crear cuentas nuevas es una forma habitual de dejar una puerta trasera.', 'Si nadie la ha creado a propósito, desactiva la cuenta y revisa cómo entraron.') }
        4724 { return @('Cambiar la contraseña de otra cuenta puede ser una toma de control de esa cuenta.', 'Confirma con el dueño de la cuenta; si no lo pidió, vuelve a cambiarla y revisa el acceso.') }
        { $_ -in 4728, 4732, 4756 } { return @('Añadir miembros a un grupo de seguridad (p. ej. Administradores) da privilegios nuevos.', 'Si el cambio no estaba previsto, quita al miembro del grupo inmediatamente.') }
        4740 { return @('La cuenta se ha bloqueado por demasiadas contraseñas erróneas: alguien la está atacando o hay credenciales viejas guardadas.', 'Revisa en Bloqueos de IP qué IP lo provocó.') }
        4698 { return @('Las tareas programadas se usan para mantener el acceso o ejecutar código malicioso.', 'Revisa qué ejecuta la tarea; elimínala si no la reconoces.') }
        7045 { return @('Instalar un servicio nuevo es una técnica común de persistencia y de malware.', 'Comprueba la ruta del ejecutable; si no lo reconoces, detén y elimina el servicio.') }
        4624 { return @('Inicio de sesión por Escritorio remoto.', 'Si la IP o el usuario no son conocidos, cambia la contraseña y bloquea la IP.') }
        { $_ -in 2003, 2082 } { return @('Cambiar o desactivar el perfil del Firewall deja el servidor expuesto.', 'Comprueba que el Firewall sigue activo en todos los perfiles.') }
        { $_ -in 2004, 2005, 2006, 2033, 2052, 2097, 2099 } { return @('Se ha cambiado una regla del Firewall; una regla nueva puede abrir un puerto a un atacante.', 'Comprueba que el cambio lo hizo un administrador o una aplicación conocida.') }
        { $_ -in 1116, 1117 } { return @('Microsoft Defender ha encontrado software malicioso.', 'Comprueba que la amenaza se ha eliminado y analiza el servidor completo.') }
        5001 { return @('Sin protección en tiempo real el malware puede ejecutarse sin ser detectado.', 'Vuelve a activar la protección (SecUre la reactiva si está activada la auto-corrección).') }
        5007 { return @('Cambiar la configuración de Defender puede servir para crear exclusiones para malware.', 'Revisa los valores antiguo y nuevo.') }
        4104 { return @('Script de PowerShell con instrucciones típicas de herramientas de ataque.', 'Revisa el script y quién lo ejecutó.') }
    }
    return @('Evento de seguridad vigilado por SecUre.', '')
}

function Invoke-SUIntrusionScan {
    $cfg = Get-SUConfig
    $int = $cfg.Intrusion
    if (-not $int.Enabled) { return 0 }
    $now = Get-Date
    $since = Get-SUStateDate 'LastIntrusionScan'
    if ($since -eq [datetime]::MinValue -or ($now - $since).TotalHours -gt 24) { $since = $now.AddMinutes(-5) }
    $protected = $null
    $exclusions = $null
    $learned = @()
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
            $v = @{}
            foreach ($f in 'SubjectUserName', 'SubjectDomainName', 'TargetUserName', 'TargetDomainName', 'MemberName', 'AccountName', 'ModifyingUser', 'ModifyingApplication', 'TaskName', 'ServiceName', 'ImagePath', 'RuleName', 'RuleId', 'Threat Name', 'Path', 'Action Name', 'Old Value', 'New Value', 'WorkstationName', 'ProcessName', 'NewProcessName', 'Application') {
                $x = Get-SUEventDataValue -Xml $xml -Field $f
                if ($x -and $x -ne '-') { $v[$f] = $x }
            }
            # Procesos que hicieron el cambio (no la ruta de una amenaza de Defender: esa no se puede excluir desde aquí)
            $procs = @(@($v.ModifyingApplication, $v.ProcessName, $v.NewProcessName, $v.Application, $v.ImagePath) | ForEach-Object { ConvertTo-SUProcessPath $_ } | Where-Object { $_ } | Select-Object -Unique)
            if (-not $exclusions) { $exclusions = Get-SUProcessExclusions }
            if ($procs.Count -and (Find-SUExcludedProcess -Processes $procs -Exclusions $exclusions)) {
                # Proceso de confianza: sin alerta. Si tocó una regla del Firewall, integridad también la ignorará.
                if ($v.RuleId -or $v.RuleName) { $learned += @($v.RuleId, $v.RuleName) }
                continue
            }
            $total++
            if ($sent -ge [int]$int.MaxAlertsPerRule) { $skipped++; continue }
            $details = Get-SUEventFields -Xml $xml -Fields @($rule.Fields)
            $msg = "Evento $($e.Id) en $($rule.LogName) a las $($e.TimeCreated.ToString('HH:mm:ss')). $details"
            # Desglose: quién lo hizo, sobre qué, dónde, cómo y por qué importa
            $who = @()
            if ($v.SubjectUserName) { $who += "Hecho por: $(if ($v.SubjectDomainName) { "$($v.SubjectDomainName)\" })$($v.SubjectUserName)" }
            if ($v.ModifyingUser) { $who += "Hecho por: $($v.ModifyingUser)" }
            if ($v.TargetUserName) { $who += "Cuenta afectada: $(if ($v.TargetDomainName) { "$($v.TargetDomainName)\" })$($v.TargetUserName)" }
            if ($v.MemberName) { $who += "Miembro añadido: $($v.MemberName)" }
            if ($v.AccountName) { $who += "Cuenta del servicio: $($v.AccountName)" }
            if ($ip) { $who += "Desde la IP: $ip ($(Get-SUCountryLabel (Find-SUIpCountry -Ip $ip -NoDownload)))" }
            if ($v.WorkstationName) { $who += "Equipo de origen: $($v.WorkstationName)" }
            $what = @()
            foreach ($f in 'TaskName', 'ServiceName', 'ImagePath', 'RuleName', 'Threat Name', 'Path', 'Action Name', 'ModifyingApplication', 'ProcessName', 'Old Value', 'New Value') {
                if ($v[$f]) { $what += "$f = $($v[$f])" }
            }
            $exp = Get-SUEventExplanation -Id $e.Id
            $sum = (@($rule.Name) + @($v.TargetUserName, $v.ServiceName, $v.TaskName, $v['Threat Name'], $v.RuleName, $ip | Where-Object { $_ } | Select-Object -First 2)) -join ' - '
            $det = [ordered]@{
                Que           = "$title (evento $($e.Id))."
                Quien         = $(if ($who) { $who -join "`n" } else { 'El evento no indica el usuario.' })
                Donde         = "Servidor $env:COMPUTERNAME - registro '$($rule.LogName)'"
                Cuando        = $e.TimeCreated.ToString('dd/MM/yyyy HH:mm:ss')
                Como          = $(if ($what) { $what -join "`n" } else { $details })
                PorQue        = $exp[0]
                Accion        = 'Solo aviso: SecUre no cambia nada ante este evento.'
                Recomendacion = $exp[1]
                Datos         = (Get-SUEventFields -Xml $xml -Fields @())
            }
            Send-SUAlert -Severity $severity -Category 'Intrusión' -Title $title -Message $msg -Ip ([string]$ip) -Summary (Get-SUShortText $sum) -Details $det -Processes $procs
            $sent++
        }
        if ($skipped -gt 0) {
            Send-SUAlert -Severity $rule.Severity -Category 'Intrusión' -Title "$($rule.Name) (resumen)" -Message "Se omitieron $skipped eventos adicionales de este tipo en este ciclo."
        }
    }
    if ($learned.Count) { Add-SULearnedRules -Rules $learned }
    Update-SUState @{ LastIntrusionScan = $now.ToString('s') }
    return $total
}
