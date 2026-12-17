# SecUre — Seguridad todo-en-uno para Windows Server

Herramienta en PowerShell con interfaz gráfica (WPF) construida con el mismo sistema que **WinUtil de Chris Titus**:
código modular (`functions/`, `config/*.json`, `xaml/`, `scripts/`) que `Compile.ps1` une en un único `secure.ps1`
que se puede lanzar con `irm ... | iex`.

## Ejecutar

Abre **PowerShell como administrador** en el servidor y pega:

```powershell
irm https://github.com/Romezzn/SecUre/releases/latest/download/secure.ps1 | iex
```

Cada cambio en `main` lo compila GitHub Actions y lo publica como una release nueva; el comando siempre descarga la última.
El `secure.ps1` compilado es 100 % ASCII (las tildes van escapadas), así que funciona igual descargado con `irm` que ejecutado con `-File`.

## Qué hace

| Módulo | Cómo funciona |
|---|---|
| **Tiempo real** | El motor se suscribe a los registros de eventos de Windows (Seguridad, Sistema, Firewall, Defender, Sysmon, RDP, SQL, OpenSSH): Windows le avisa en el momento y bloquea la fuerza bruta o lanza la alerta en 1-2 segundos. DDoS y escaneo de puertos cada 10 s. La vuelta de 30 s queda como red de seguridad. |
| **Actividad** | Pestaña con todo lo ocurrido en castellano y sin códigos de evento: quién entró y desde dónde (con país), intentos fallidos agrupados por IP, cuentas y grupos, servicios y tareas nuevas, cambios de seguridad, Firewall, antivirus, reinicios y lo que ha hecho SecUre. Filtros por periodo, tipo, importancia y texto. |
| **Informe de auditoría** | Informe HTML de un periodo (para imprimir o guardar como PDF): resumen, lo más grave, quién ha entrado, intentos fallidos por IP, cuentas, programas y servicios, cambios de seguridad, malware, IPs bloqueadas y alertas. |
| **Nivel de auditoría** | Un selector (Básico / Recomendado / Completo) configura todas las subcategorías de auditoría de Windows y el tamaño del registro de seguridad. |
| **Sysmon** | Instalación con un botón desde la web oficial de Microsoft (se verifica la firma) con una configuración propia para servidores. SecUre analiza sus eventos: servicios web o Office que abren consolas (web shells, macros), PowerShell ofuscado, lectura de la memoria de LSASS (robo de contraseñas), inyección de código, suscripciones WMI, procesos manipulados, controladores sin firma y cambios en el arranque. **Respuesta automática** sin esperar a VirusTotal (Avisar / Detener / Cuarentena, por defecto Detener) en lo más fiable: si un servicio web, SQL u Office abre una consola, se detiene esa consola concreta; si un programa sin firma lee LSASS, inyecta código o vacía otro proceso, se detiene, se aísla y (con Cuarentena) se aparta. Nunca toca programas con firma válida, archivos de Windows ni excepciones. |
| **Programas de arranque** | Analiza todos los sitios donde un programa puede arrancar solo: Run/RunOnce (máquina y cada usuario), carpetas Inicio, servicios y controladores, tareas programadas, Winlogon, IFEO y SilentProcessExit, AppInit/AppCert, paquetes LSA, monitores de impresión, netsh, Active Setup, BootExecute, AutoRun de cmd y suscripciones WMI. Calcula el riesgo (firma, carpeta, ubicación) y avisa de los nuevos de riesgo alto. |
| **VirusTotal** | Comprueba la huella SHA256 de los programas que se ejecutan y de los de arranque (si VirusTotal no conoce un archivo sospechoso, sin firma o en carpetas de usuario, lo sube para analizarlo). Respuesta automática configurable a partir de N detecciones: avisar, detener (mata el proceso y sus hijos, lo aísla de la red y desactiva su arranque) o cuarentena (además mueve el archivo). Todo se puede restaurar. Nunca toca archivos de Windows firmados por Microsoft. Respeta el límite de la API gratuita (4/min, 500/día). La clave se guarda cifrada. |
| **Bloqueo automático de IPs** | Reglas `SecUre-Block-In-NNN` del Firewall de Windows (1000 direcciones por regla), con expiración y **reincidencia progresiva** (1 día, después 7 días… y permanente tras N bloqueos). Opcional: ejecutar un programa al bloquear o desbloquear (`{ip}`, `{source}`). |
| **Bloqueos existentes** | Detecta las IPs que ya estaban bloqueadas por otras reglas del Firewall (manuales, IPBan, RdpGuard...) y las muestra con su país y el motivo real (descripción de la regla + intentos fallidos encontrados en los registros). Al desbloquearlas desde SecUre se quitan también de esa regla. |
| **País de origen** | Base IP → país sin conexión (ip-location-db, CC0), se descarga una vez y se actualiza cada 7 días; búsqueda en milisegundos. |
| **VirusTotal desde las alertas** | Botón derecho en una alerta → *Analizar en VirusTotal* (cada programa de la alerta o todos) y *Abrir informe en virustotal.com*. El resultado aparece en la sección VIRUSTOTAL del detalle. |
| **Posibles autores** | En los cambios de integridad, SecUre busca quién lo hizo en los eventos de Windows del periodo (cuentas, grupos, servicios, tareas, Firewall, auditoría, Defender, Sysmon); los que nombran el elemento cambiado van primero. Si ningún evento lo dice, indica quién tenía sesión abierta. Columna *Posible autor* en Integridad y apartado *Quién* en la alerta. |
| **Detalle de alertas y bloqueos** | La tabla muestra un resumen de una línea; al pulsar una fila se abre a la derecha el desglose: qué ha pasado, quién, dónde, cuándo, cómo, por qué, qué ha hecho SecUre y qué puedes hacer. |
| **Fuerza bruta (sustituye a IPBan)** | Visor de eventos en tiempo real: 4625 (RDP/SMB/Windows), 4771 y 4768 (Kerberos en DC), RdpCoreTS 140 (RDP con NLA), 6273 (VPN/NPS/RADIUS), 4653 (IPsec), RRAS, SQL Server 18456, MySQL/MariaDB, PostgreSQL, Exchange, VNC, VisualSVN, OpenSSH (nuevo y antiguo) y el formato personalizado de IPBan (`ipban failed login, ip address: …`). **Archivos de log** (solo las líneas nuevas): Exchange, SmarterMail, MailEnable, Apache/Tomcat, RD Web Access y logs propios en `C:\IPBanCustomLogs`. Dos límites: rápido (10 en 10 min) y **ataques lentos** (20 en 24 h). **Usuarios trampa** (admin, root, test…) y lista opcional de **usuarios permitidos**: probar uno que no es tuyo bloquea al primer intento. El mismo intento anotado en dos registros cuenta una vez. Opción para olvidar los fallos tras un inicio de sesión correcto. |
| **Migrar desde IPBan** | Si IPBan está instalado, *Bloqueos de IP → Importar de IPBan* trae sus IPs bloqueadas (con su duración), su lista blanca y negra y, si quieres, sus ajustes (intentos, periodo, duraciones, usuarios permitidos, programa al bloquear). *Desactivar IPBan* detiene su servicio y quita sus reglas; después se puede desinstalar. |
| **DDoS / inundación** | Cuenta conexiones TCP entrantes y SYN medio abiertas por IP; alerta de SYN flood global. |
| **Escaneo de puertos + puertos trampa** | Analiza `pfirewall.log` (paquetes descartados): N puertos distintos en X minutos → bloqueo. Puertos trampa → bloqueo al primer intento. |
| **Geobloqueo por países** | Rangos de ipdeny.com (IPv4 y opcional IPv6), se refrescan solos cada 24 h. |
| **Listas de reputación** | FireHOL L1, Spamhaus DROP, Emerging Threats, CINS Army, blocklist.de (ampliables). |
| **Intrusiones** | Alertas por: borrado del log de auditoría, cambio de directiva de auditoría, usuarios creados, miembros añadidos a grupos, cuentas bloqueadas, tareas programadas y servicios nuevos, inicios RDP (aviso fuerte si la IP no está en excepciones), cambios en el Firewall, detecciones y desactivación de Defender. |
| **Integridad** | Línea base y comparación de: perfiles/reglas del Firewall, administradores, usuarios, servicios, tareas, autoarranques, `hosts`, puertos en escucha, recursos compartidos, claves de seguridad del registro (RDP, UAC, LSA, WDigest, puertas traseras `sethc`/`utilman`), auditoría y exclusiones de Defender. Reactiva automáticamente el Firewall y Defender si alguien los apaga. |
| **Anti-manipulación** | Si alguien borra o desactiva reglas de SecUre, el motor las restaura y avisa. La carpeta de datos solo es modificable por Administradores/SYSTEM. |
| **Excepciones** | IPs/CIDR/rangos y **nombres DNS** (para una IP dinámica, p. ej. DuckDNS; se resuelven cada 5 min) que nunca se bloquean. Se **recortan** de los rangos de países y listas (no te quedas fuera aunque tu país esté bloqueado). Botones para añadir tu IP de sesión RDP y las redes locales. |
| **Hardening** | 23 ajustes con aplicar/deshacer/estado (`config/tweaks.json`, mismo formato que los tweaks de WinUtil). La selección se guarda, los que ya están aplicados se saltan y los aplicados desde SecUre se **mantienen**: si alguien los deshace, el motor los vuelve a aplicar y avisa. |
| **Instalación y actualizaciones** | *Instalar / actualizar SecUre* lo deja en `C:\ProgramData\SecUre\bin` con accesos directos en el menú Inicio y el escritorio. El motor busca una release nueva en GitHub cada 6 h, comprueba la descarga (huella SHA256 publicada por GitHub y que sea un SecUre válido), la instala guardando la anterior como `secure.ps1.bak` y se reinicia. La ventana avisa al abrirse y se reabre con la versión nueva. |
| **Segundo plano y bandeja** | Al cerrar con la X, SecUre se queda en la bandeja del sistema (junto al reloj) con avisos emergentes de las alertas importantes; clic para abrirlo, clic derecho → *Salir* para cerrarlo del todo. Arranca solo en la bandeja al iniciar sesión un administrador (tarea `SecUre Bandeja`). El motor protege el servidor aunque la ventana esté cerrada. Configurable en *Ajustes*. |
| **Errores** | Todos los errores y avisos de la ventana se guardan en el registro (pestaña *Registro*, filtro *Solo errores y avisos*) y se muestran en una ventana con botón **Copiar**. |
| **Notificaciones** | Visor de eventos (Aplicación, origen `SecUre`) + webhook Discord / Slack / Teams / Telegram / genérico. |

## Arquitectura

```
SecUre/
├─ Compile.ps1              -> genera secure.ps1 (UTF-8 con BOM) y valida la sintaxis
├─ scripts/start.ps1        -> parámetros, auto-elevación, $sync
├─ scripts/main.ps1         -> modo motor / CLI / GUI y eventos de los botones
├─ functions/private/*.ps1  -> núcleo, red, firewall, listas, detección, intrusión, integridad, hardening, motor
├─ functions/public/Gui.ps1 -> utilidades de la interfaz (runspaces, enlace config <-> controles)
├─ config/settings.json     -> configuración por defecto (umbrales, fuentes, eventos, listas)
├─ config/countries.json    -> países
├─ config/tweaks.json       -> ajustes de hardening
└─ xaml/inputXML.xaml       -> ventana
```

- **GUI**: para configurar y ver el estado. Las tareas largas corren en runspaces para no congelar la ventana.
- **Motor**: tarea programada `SecUre Engine` como **SYSTEM** que ejecuta `secure.ps1 -Engine` en bucle (cada 30 s por defecto),
  arranca con Windows y se relanza sola cada 5 minutos si muere.
- **Datos**: `C:\ProgramData\SecUre\` (`config.json`, `whitelist.json`, `blocked.json`, `baseline.json`, `events.jsonl`, `virustotal.json`, `secrets.json` (clave cifrada, no se exporta), `quarantine\`, `logs\`).
  GUI y motor se coordinan con un mutex global.

## Uso

```powershell
.\Compile.ps1           # genera secure.ps1
.\secure.ps1            # abre la interfaz (se auto-eleva)
```

Línea de comandos:

```powershell
.\secure.ps1 -Status
.\secure.ps1 -RunOnce
.\secure.ps1 -Block 203.0.113.7 -Minutes 60 -Comment "Ataque web"
.\secure.ps1 -Unblock 203.0.113.7
.\secure.ps1 -Allow 198.51.100.0/24 -Comment "Oficina"
```

`$SU_SourceUrl` en `scripts/start.ps1` apunta a la última release; se usa para relanzar elevado y para instalar el motor cuando se ejecuta con `irm | iex`.

## Primer arranque recomendado

1. **Excepciones** → *Añadir mi(s) IP(s) de sesión RDP actual* y las IPs fijas de administración.
2. **Hardening** → *Nivel de auditoría: Recomendado* → *Aplicar nivel*, y luego *Marcar recomendados* → *Aplicar* (log del Firewall y resto de ajustes).
3. **Panel** → *Instalar / actualizar SecUre* (a partir de ahí se abre desde el acceso directo y se actualiza solo).
4. **Integridad** → *Aceptar estado actual como línea base*.
5. **Malware** → *Instalar Sysmon* y, si quieres VirusTotal, tu clave gratuita de virustotal.com.
6. Opcional: **Países y listas** y **Ajustes → Notificaciones**.

Si algo legítimo queda bloqueado: **Panel → EMERGENCIA: quitar todas las reglas** (detiene el motor y quita todas las reglas de SecUre, conservando las listas),
o desde consola `Get-NetFirewallRule -Group SecUre | Remove-NetFirewallRule`.

## Límites

- Un DDoS volumétrico distribuido satura el enlace antes de llegar a Windows: necesita mitigación aguas arriba (proveedor, Cloudflare...).
  SecUre cubre inundaciones de conexiones desde pocas IPs.
- La detección de escaneos depende del log de paquetes descartados del Firewall.
- Las excepciones IPv6 no se recortan de los rangos IPv6 de países (sí de los IPv4).
- La API gratuita de VirusTotal (4 consultas/min, 500/día) es para uso no comercial: cada usuario pone su propia clave. Integrarla en un producto de pago requiere la licencia comercial de VirusTotal.
- Lo que se sube a VirusTotal queda disponible para la comunidad de seguridad: SecUre solo sube ejecutables y scripts sospechosos, nunca documentos.
- VirusTotal reconoce malware conocido por su huella; para lo nuevo o hecho a medida están Sysmon, las alertas de comportamiento y Defender.
- Requiere Windows Server 2016 o posterior (PowerShell 5.1).
