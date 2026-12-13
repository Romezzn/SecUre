# ==========================================================================================
#  Sysmon (Microsoft Sysinternals): registro detallado de procesos, conexiones, registro y WMI.
#  SecUre lo instala con una configuración propia orientada a servidores y analiza sus eventos.
# ==========================================================================================

function Get-SUSysmonConfigXml {
    # Configuración propia: todo proceso nuevo, conexiones de programas sospechosos, accesos a LSASS,
    # inyecciones, puntos de arranque del registro, archivos ejecutables nuevos y WMI. Sin DNS ni carga de DLLs (ruido).
    return @'
<Sysmon schemaversion="4.50">
  <HashAlgorithms>SHA256</HashAlgorithms>
  <CheckRevocation/>
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <NetworkConnect onmatch="include">
        <Image condition="contains any">\AppData\;\Temp\;\Users\Public\;\ProgramData\;\Downloads\;\PerfLogs\</Image>
        <Image condition="end with">\powershell.exe</Image>
        <Image condition="end with">\pwsh.exe</Image>
        <Image condition="end with">\cmd.exe</Image>
        <Image condition="end with">\rundll32.exe</Image>
        <Image condition="end with">\regsvr32.exe</Image>
        <Image condition="end with">\mshta.exe</Image>
        <Image condition="end with">\certutil.exe</Image>
        <Image condition="end with">\bitsadmin.exe</Image>
        <Image condition="end with">\wscript.exe</Image>
        <Image condition="end with">\cscript.exe</Image>
        <Image condition="end with">\msbuild.exe</Image>
        <Image condition="end with">\installutil.exe</Image>
        <Image condition="end with">\regasm.exe</Image>
        <Image condition="end with">\regsvcs.exe</Image>
        <Image condition="end with">\msiexec.exe</Image>
        <Image condition="end with">\wmic.exe</Image>
        <Image condition="end with">\curl.exe</Image>
        <DestinationPort condition="is any">4444;1337;31337;6667;8888;9001;9050</DestinationPort>
      </NetworkConnect>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessTerminate onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <DriverLoad onmatch="exclude"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ImageLoad onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <CreateRemoteThread onmatch="exclude">
        <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\wininit.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\winlogon.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\services.exe</SourceImage>
        <SourceImage condition="is">C:\Windows\System32\dwm.exe</SourceImage>
      </CreateRemoteThread>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <RawAccessRead onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessAccess onmatch="include">
        <Rule groupRelation="and">
          <TargetImage condition="end with">\lsass.exe</TargetImage>
          <GrantedAccess condition="is any">0x1010;0x1410;0x1438;0x143a;0x1418;0x1fffff;0x1f3fff;0x1f1fff;0x40</GrantedAccess>
        </Rule>
      </ProcessAccess>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="contains">\Start Menu\Programs\Startup\</TargetFilename>
        <TargetFilename condition="contains">\Windows\System32\Tasks\</TargetFilename>
        <TargetFilename condition="contains">\Windows\Tasks\</TargetFilename>
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.dll</TargetFilename>
        <TargetFilename condition="end with">.sys</TargetFilename>
        <TargetFilename condition="end with">.scr</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.vbe</TargetFilename>
        <TargetFilename condition="end with">.js</TargetFilename>
        <TargetFilename condition="end with">.jse</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.cmd</TargetFilename>
        <TargetFilename condition="end with">.wsf</TargetFilename>
        <TargetFilename condition="end with">.lnk</TargetFilename>
        <TargetFilename condition="end with">.jar</TargetFilename>
        <TargetFilename condition="end with">.cpl</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains any">\CurrentVersion\Run;\CurrentVersion\Policies\Explorer\Run;\Winlogon\Shell;\Winlogon\Userinit;\Winlogon\Notify;\Image File Execution Options\;\SilentProcessExit\;\AppInit_DLLs;\AppCertDlls;\Control\Lsa\;\Print\Monitors\;\Microsoft\NetSh;\Active Setup\Installed Components\;\Command Processor\AutoRun;\Session Manager\BootExecute;\Environment\UserInitMprLogonScript</TargetObject>
        <TargetObject condition="end with">\ImagePath</TargetObject>
        <TargetObject condition="end with">\ServiceDll</TargetObject>
        <TargetObject condition="end with">\FailureCommand</TargetObject>
      </RegistryEvent>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <FileCreateStreamHash onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <PipeEvent onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <WmiEvent onmatch="exclude"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <DnsQuery onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <FileDelete onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ClipboardChange onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessTampering onmatch="exclude"/>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
'@
}

function Get-SUSysmonStatus {
    $svc = $null
    foreach ($n in 'Sysmon64', 'Sysmon') { $svc = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue; if ($svc) { break } }
    if (-not $svc) { return [pscustomobject]@{ Installed = $false; Running = $false; Version = ''; Path = ''; Text = 'No instalado' } }
    $exe = Resolve-SUCommandPath ([string]$svc.PathName)
    $ver = ''
    try { $ver = (Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.FileVersion } catch {}
    $running = [string]$svc.State -eq 'Running'
    $ours = ([string](Get-SUState).SysmonConfigHash) -eq (Get-SUSysmonConfigHash)
    $cfgText = if ($ours) { ' con la configuración de SecUre' } else { ' con otra configuración' }
    $text = if ($running) { "Instalado y activo (versión $ver)$cfgText" } else { "Instalado pero detenido ($($svc.State))" }
    return [pscustomobject]@{ Installed = $true; Running = $running; Version = $ver; Path = $exe; Ours = $ours; Text = $text }
}

function Get-SUSysmonConfigHash {
    $b = [Text.Encoding]::UTF8.GetBytes((Get-SUSysmonConfigXml))
    return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').Substring(0, 16)
}

function Install-SUSysmon {
    <#
      Descarga Sysmon de la web oficial de Microsoft (download.sysinternals.com), comprueba que está firmado por
      Microsoft y lo instala (o actualiza su configuración si ya estaba). Al instalar se acepta la licencia de Sysinternals.
    #>
    Initialize-SUEnvironment
    $dir = Join-Path (Get-SUPath 'Bin') 'sysmon'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $cfgPath = Join-Path $dir 'secure-sysmon.xml'
    [IO.File]::WriteAllText($cfgPath, (Get-SUSysmonConfigXml), (New-Object Text.UTF8Encoding($false)))
    $st = Get-SUSysmonStatus
    $exe = Join-Path $dir 'Sysmon64.exe'
    if (-not $st.Installed -or -not (Test-Path $exe)) {
        $tmp = Join-Path $env:TEMP ("secure-sysmon-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            $zip = Join-Path $tmp 'Sysmon.zip'
            Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
            Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
            $new = Join-Path $tmp 'Sysmon64.exe'
            if (-not (Test-Path $new)) { throw 'El paquete descargado no contiene Sysmon64.exe.' }
            $sig = Get-AuthenticodeSignature -LiteralPath $new
            if ([string]$sig.Status -ne 'Valid' -or [string]$sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
                throw "La firma de Sysmon64.exe no es válida o no es de Microsoft ($($sig.Status)). No se instala."
            }
            Copy-Item -LiteralPath $new -Destination $exe -Force
        } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($st.Installed) {
        $runExe = if ($st.Path -and (Test-Path $st.Path)) { $st.Path } else { $exe }
        $out = & $runExe -c $cfgPath 2>&1 | Out-String
    } else {
        $out = & $exe -accepteula -i $cfgPath 2>&1 | Out-String
    }
    if ($LASTEXITCODE -ne 0) { throw "Sysmon devolvió el código $LASTEXITCODE`n$($out.Trim())" }
    # El registro de Sysmon por defecto es pequeño (64 MB): se amplía a 256 MB
    try {
        $lc = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration('Microsoft-Windows-Sysmon/Operational')
        if ($lc.MaximumSizeInBytes -lt 256MB) { $lc.MaximumSizeInBytes = 256MB; $lc.SaveChanges() }
    } catch {}
    Update-SUState @{ SysmonConfigHash = (Get-SUSysmonConfigHash); LastSysmonScan = (Get-SUNowText) }
    Write-SULog 'Sysmon instalado/actualizado con la configuración de SecUre.'
    return (Get-SUSysmonStatus).Text
}

function Uninstall-SUSysmon {
    $st = Get-SUSysmonStatus
    if (-not $st.Installed) { return 'Sysmon no estaba instalado.' }
    $out = & $st.Path -u 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "Sysmon devolvió el código $LASTEXITCODE`n$($out.Trim())" }
    Update-SUState @{ SysmonConfigHash = '' }
    Write-SULog 'Sysmon desinstalado.'
    return 'Sysmon desinstalado.'
}

function Invoke-SUSysmonResponse {
    <#
      Respuesta automática a las reglas de Sysmon más fiables (configurable en Sysmon.Response: Avisar, Detener, Cuarentena).
        Child -> un servicio web/SQL/Office abrió una consola: se mata ESA consola (por PID) y sus hijos; el servicio sigue.
        File  -> un programa hizo algo de malware (LSASS, inyección, vaciado): se contiene el programa, solo si NO tiene
                 firma válida. Nunca se tocan archivos de Windows, del propio SecUre, permitidos o excluidos.
      Devuelve el texto de lo que se ha hecho (para la alerta) o '' si la respuesta está en "Avisar".
    #>
    param([Parameter(Mandatory)][ValidateSet('Child', 'File')][string]$Kind, [Parameter(Mandatory)]$Event, [string]$Rule)
    $action = [string](Get-SUConfig).Sysmon.Response
    if ($action -notin 'Detener', 'Cuarentena') { return '' }
    $v = $Event
    if ($Kind -eq 'Child') {
        $procId = 0
        if (-not [int]::TryParse([string]$v.ProcessId, [ref]$procId) -or $procId -le 4) { return 'Solo aviso: el evento no indica qué proceso detener.' }
        $killed = @(Stop-SUProcessById -ProcessId $procId -Image ([string]$v.Image) | ForEach-Object { $_ })
        $parentName = Get-SUFileName $v.ParentImage
        if ($killed.Count) {
            Write-SULog "Sysmon ($Rule): detenido $($killed -join ', ')" -Level Warning
            return "Detenida la consola abierta por el ataque y lo que lanzó: $($killed -join ', '). $parentName sigue funcionando."
        }
        return 'La consola ya había terminado cuando SecUre la analizó (no había nada que detener).'
    }
    $path = [string]$(if ($v.SourceImage) { $v.SourceImage } else { $v.Image })
    $info = Get-SUFileInfo -Path $path
    if (-not $info -or -not $info.Sha256) { return 'Solo aviso: el programa ya no existe.' }
    $name = Get-SUFileName $path
    if ($info.Signed) { return "Solo aviso: $name tiene firma digital válida ($($info.Signer)). SecUre solo actúa por su cuenta con programas sin firma." }
    $crit = Test-SUCriticalFile $info
    if ($crit) { return "Solo aviso: $name $crit." }
    $vt = (Get-SUVtCache)[$info.Sha256]
    if ($vt -and $vt.Allowed) { return "Solo aviso: $name está permitido (lo restauraste de la cuarentena)." }
    $c = Invoke-SUContainFile -Info $info -Action $action -Source "Sysmon: $Rule" -Detections 'Comportamiento' -Label $Rule
    Write-SULog "Sysmon ($Rule): $action sobre $path. $(@($c.Done) -join '. ')" -Level Warning
    if (@($c.Done).Count) { return (@($c.Done) -join "`n") }
    return "$name no se estaba ejecutando; no había nada que detener."
}

function Invoke-SUSysmonScan {
    <#
      Analiza los eventos nuevos de Sysmon: procesos nuevos (a VirusTotal, y servicios web o de Office que abren
      consolas), lectura de la memoria de LSASS, inyección de código, suscripciones WMI, manipulación de procesos,
      controladores sin firma, cambios en puntos de arranque y ejecutables nuevos en carpetas de inicio.
    #>
    $log = 'Microsoft-Windows-Sysmon/Operational'
    $now = Get-Date
    $since = Get-SUStateDate 'LastSysmonScan'
    if ($since -eq [datetime]::MinValue -or ($now - $since).TotalHours -gt 24) { $since = $now.AddMinutes(-5) }
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = @(1, 6, 8, 10, 11, 12, 13, 14, 19, 20, 21, 25); StartTime = $since; EndTime = $now } -MaxEvents 5000 -ErrorAction SilentlyContinue)
    Update-SUState @{ LastSysmonScan = $now.ToString('s') }
    if ($events.Count -eq 0) { return 0 }
    $cfg = Get-SUConfig
    $alertsOn = $cfg.Sysmon.Alerts
    $ex = Get-SUProcessExclusions
    $sent = @{}
    $max = [Math]::Max(1, [int]$cfg.Intrusion.MaxAlertsPerRule)
    $alert = {
        param($id, $sev, $title, $v, $what, $why, $rec, $procs, $acc)
        if (-not $alertsOn) { return }
        if (-not $sent[$id]) { $sent[$id] = 0 }
        if ($sent[$id] -ge $max) { return }
        $sent[$id]++
        Send-SUAlert -Severity $sev -Category 'Malware' -Title $title -Message "$what (Sysmon, evento $id)" -Processes $procs -Summary (Get-SUShortText $what) -Details ([ordered]@{
                Que           = $what
                Quien         = $(if ($v.User) { "Usuario: $($v.User)" } elseif ($v.SourceUser) { "Usuario: $($v.SourceUser)" } else { '' })
                Donde         = "Servidor $env:COMPUTERNAME"
                Cuando        = [string]$v.UtcTime + ' (UTC)'
                Como          = ((@('Image', 'CommandLine', 'ParentImage', 'ParentCommandLine', 'SourceImage', 'TargetImage', 'GrantedAccess', 'TargetObject', 'Details', 'TargetFilename', 'Hashes', 'ImageLoaded', 'Signature', 'Destination', 'Consumer') | Where-Object { $v[$_] } | ForEach-Object { "$_ = $($v[$_])" }) -join "`n")
                PorQue        = $why
                Accion        = $(if ($acc) { $acc } else { 'Solo aviso (los ejecutables implicados se comprueban en VirusTotal si está activado).' })
                Recomendacion = $rec
            })
    }
    $n = 0
    foreach ($e in ($events | Sort-Object TimeCreated)) {
        $v = ConvertFrom-SUEventXml $e.ToXml()
        $img = [string]$(if ($v.Image) { $v.Image } elseif ($v.SourceImage) { $v.SourceImage } else { '' })
        $procs = @(@($img, $v.ParentImage) | ForEach-Object { ConvertTo-SUProcessPath $_ } | Where-Object { $_ })
        if ($procs.Count -and (Find-SUExcludedProcess -Processes $procs -Exclusions $ex)) { continue }
        $n++
        switch ([int]$e.Id) {
            1 {
                Add-SUVtQueue -Path $img -Source 'Proceso nuevo (Sysmon)'
                $parent = (Get-SUFileName $v.ParentImage).ToLowerInvariant()
                $child = (Get-SUFileName $img).ToLowerInvariant()
                $shells = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'whoami.exe', 'net.exe', 'net1.exe'
                if ($parent -in 'w3wp.exe', 'httpd.exe', 'nginx.exe', 'tomcat.exe', 'php-cgi.exe', 'sqlservr.exe', 'java.exe' -and $child -in $shells) {
                    $acc = Invoke-SUSysmonResponse -Kind Child -Event $v -Rule 'Servicio web o SQL abrió una consola'
                    & $alert 1 'Critical' "Un servicio web o de base de datos abrió $child" $v "$parent ejecutó $child`: $($v.CommandLine)" 'Un servidor web o SQL no debería abrir consolas: es la señal típica de una web shell o de una inyección que permite ejecutar órdenes.' 'Revisa los archivos subidos recientemente a la web y los registros del servicio; bloquea la IP de origen.' $procs $acc
                } elseif ($parent -in 'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'acrord32.exe' -and $child -in $shells) {
                    $acc = Invoke-SUSysmonResponse -Kind Child -Event $v -Rule 'Office abrió una consola'
                    & $alert 1 'Critical' "Un documento de Office abrió $child" $v "$parent ejecutó $child`: $($v.CommandLine)" 'Los documentos con macros maliciosas abren consolas para descargar malware.' 'Cierra el documento, no habilites macros y analiza el equipo.' $procs $acc
                } elseif ($child -in 'powershell.exe', 'pwsh.exe' -and ([string]$v.CommandLine) -match '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|download(string|file)|iex\s*\(|invoke-expression.*http|frombase64string)') {
                    & $alert 1 'Warning' 'PowerShell con instrucciones ofuscadas o de descarga' $v "$child`: $($v.CommandLine)" 'Las órdenes codificadas o que descargan y ejecutan código son típicas de malware y herramientas de ataque.' 'Comprueba quién lo ejecutó y desde qué programa.' $procs
                }
            }
            6 {
                if ([string]$v.SignatureStatus -ne 'Valid' -or [string]$v.Signed -eq 'false') {
                    Add-SUVtQueue -Path $v.ImageLoaded -Source 'Controlador (Sysmon)'
                    & $alert 6 'Warning' 'Controlador sin firma válida cargado' $v "Se cargó el controlador $($v.ImageLoaded) (firma: $($v.SignatureStatus))" 'Un controlador funciona con el máximo privilegio; los rootkits se instalan así.' 'Comprueba qué programa lo instaló.' $procs
                }
            }
            8 {
                Add-SUVtQueue -Path $img -Source 'Inyección de código (Sysmon)'
                $acc = Invoke-SUSysmonResponse -Kind File -Event $v -Rule 'Inyección de código'
                & $alert 8 'Critical' "Inyección de código en $(Get-SUFileName $v.TargetImage)" $v "$(Get-SUFileName $img) creó un hilo dentro de $(Get-SUFileName $v.TargetImage)" 'Inyectar código en otro proceso es una técnica de malware para esconderse dentro de programas legítimos.' 'Si el programa de origen no es un antivirus o herramienta conocida, trata el servidor como comprometido.' $procs $acc
            }
            10 {
                $src = Get-SUFileInfo -Path $img
                if ($src -and $src.IsMicrosoft -and $img -match '(?i)\\Windows\\(System32|SysWOW64)\\') { continue }
                Add-SUVtQueue -Path $img -Source 'Acceso a LSASS (Sysmon)'
                $acc = Invoke-SUSysmonResponse -Kind File -Event $v -Rule 'Acceso a las contraseñas de LSASS'
                & $alert 10 'Critical' 'Posible robo de contraseñas (acceso a LSASS)' $v "$img leyó la memoria de LSASS (acceso $($v.GrantedAccess))" 'LSASS guarda las credenciales de los usuarios conectados; leer su memoria es como funcionan Mimikatz y similares.' 'Si no es tu antivirus o una herramienta de copias, cambia las contraseñas de todos los administradores.' $procs $acc
            }
            11 {
                $t = [string]$v.TargetFilename
                if ($t -match '(?i)\\Start Menu\\Programs\\Startup\\|\\Windows\\(System32\\)?Tasks\\') {
                    Add-SUVtQueue -Path $t -Source 'Archivo de arranque (Sysmon)'
                    & $alert 11 'Warning' 'Archivo nuevo en una ubicación de arranque' $v "$(Get-SUFileName $img) creó $t" 'Los archivos en la carpeta Inicio o en Tareas se ejecutan solos.' 'Comprueba qué es y quién lo creó.' $procs
                } elseif ($t -match '\.(exe|dll|sys|scr|ps1|vbs|js|hta|bat|cmd)$' -and (Test-SUUserWritablePath $t)) {
                    Add-SUVtQueue -Path $t -Source 'Ejecutable nuevo (Sysmon)'
                }
            }
            { $_ -in 12, 13, 14 } {
                # Copias del registro montadas desde una imagen (HKLM\{GUID}\..., p. ej. dismhost.exe al actualizar
                # el entorno de recuperación de Windows): no son el arranque real del sistema
                if ([string]$v.TargetObject -match '^HKLM\\\{[0-9A-Fa-f-]{36}\}\\' -or [string]$v.Details -match '\$WinREAgent') { $n--; continue }
                $target = Resolve-SUCommandPath ([string]$v.Details)
                if ($target) { Add-SUVtQueue -Path $target -Source 'Punto de arranque (Sysmon)' }
                if ($img -match '(?i)\\Windows\\(System32|servicing|WinSxS)\\|\\msiexec\.exe$|TrustedInstaller') { continue }
                & $alert 13 'Warning' 'Cambio en un punto de arranque del registro' $v "$(Get-SUFileName $img) cambió $($v.TargetObject)$(if ($v.Details) { " = $($v.Details)" })" 'Estas claves deciden qué se ejecuta al arrancar Windows o un programa: el malware las usa para persistir.' 'Si no estabas instalando nada, revisa el valor y el programa que lo cambió.' $procs
            }
            { $_ -in 19, 20, 21 } {
                & $alert 19 'Critical' 'Suscripción WMI permanente creada' $v "Se creó una suscripción WMI ($((@($v.Name, $v.Destination, $v.Consumer) | Where-Object { $_ }) -join ' - '))" 'Las suscripciones WMI ejecutan código ante eventos del sistema sin dejar archivos: persistencia típica de malware avanzado.' 'Revísala en Malware > Ubicaciones de arranque y elimínala si no la reconoces.' $procs
            }
            25 {
                Add-SUVtQueue -Path $img -Source 'Proceso manipulado (Sysmon)'
                $acc = Invoke-SUSysmonResponse -Kind File -Event $v -Rule 'Proceso vaciado en memoria'
                & $alert 25 'Critical' "Proceso manipulado en memoria: $(Get-SUFileName $img)" $v "$img fue modificado en memoria ($($v.Type))" 'Vaciar un proceso legítimo y llenarlo con otro código (process hollowing) es una técnica de malware.' 'Trata el servidor como comprometido si no es un programa de protección.' $procs $acc
            }
        }
    }
    return $n
}
