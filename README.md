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
| **Bloqueo automático de IPs** | Reglas `SecUre-Block-In-NNN` del Firewall de Windows (1000 direcciones por regla), con expiración y **reincidencia** (tras N bloqueos → permanente). |
| **Bloqueos existentes** | Detecta las IPs que ya estaban bloqueadas por otras reglas del Firewall (manuales, IPBan, RdpGuard...) y las muestra con su país y el motivo real (descripción de la regla + intentos fallidos encontrados en los registros). Al desbloquearlas desde SecUre se quitan también de esa regla. |
| **País de origen** | Base IP → país sin conexión (ip-location-db, CC0), se descarga una vez y se actualiza cada 7 días; búsqueda en milisegundos. |
| **Detalle de alertas y bloqueos** | La tabla muestra un resumen de una línea; al pulsar una fila se abre a la derecha el desglose: qué ha pasado, quién, dónde, cuándo, cómo, por qué, qué ha hecho SecUre y qué puedes hacer. |
| **Fuerza bruta** | Lee el Visor de eventos: 4625 (RDP/SMB/Windows), 4771 (Kerberos en DC), RdpCoreTS 140 (RDP con NLA), SQL Server 18456, OpenSSH. Las fuentes se definen en `config/settings.json` y se pueden ampliar. |
| **DDoS / inundación** | Cuenta conexiones TCP entrantes y SYN medio abiertas por IP; alerta de SYN flood global. |
| **Escaneo de puertos + puertos trampa** | Analiza `pfirewall.log` (paquetes descartados): N puertos distintos en X minutos → bloqueo. Puertos trampa → bloqueo al primer intento. |
| **Geobloqueo por países** | Rangos de ipdeny.com (IPv4 y opcional IPv6), se refrescan solos cada 24 h. |
| **Listas de reputación** | FireHOL L1, Spamhaus DROP, Emerging Threats, CINS Army, blocklist.de (ampliables). |
| **Intrusiones** | Alertas por: borrado del log de auditoría, cambio de directiva de auditoría, usuarios creados, miembros añadidos a grupos, cuentas bloqueadas, tareas programadas y servicios nuevos, inicios RDP (aviso fuerte si la IP no está en excepciones), cambios en el Firewall, detecciones y desactivación de Defender. |
| **Integridad** | Línea base y comparación de: perfiles/reglas del Firewall, administradores, usuarios, servicios, tareas, autoarranques, `hosts`, puertos en escucha, recursos compartidos, claves de seguridad del registro (RDP, UAC, LSA, WDigest, puertas traseras `sethc`/`utilman`), auditoría y exclusiones de Defender. Reactiva automáticamente el Firewall y Defender si alguien los apaga. |
| **Anti-manipulación** | Si alguien borra o desactiva reglas de SecUre, el motor las restaura y avisa. La carpeta de datos solo es modificable por Administradores/SYSTEM. |
| **Excepciones** | IPs/CIDR/rangos que nunca se bloquean. Se **recortan** de los rangos de países y listas (no te quedas fuera aunque tu país esté bloqueado). Botones para añadir tu IP de sesión RDP y las redes locales. |
| **Hardening** | 23 ajustes con aplicar/deshacer/estado (`config/tweaks.json`, mismo formato que los tweaks de WinUtil). |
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
- **Datos**: `C:\ProgramData\SecUre\` (`config.json`, `whitelist.json`, `blocked.json`, `baseline.json`, `events.jsonl`, `logs\`).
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
2. **Hardening** → *Marcar recomendados* → *Aplicar* (activa la auditoría y el log del Firewall que la detección necesita).
3. **Panel** → *Instalar / actualizar motor*.
4. **Integridad** → *Aceptar estado actual como línea base*.
5. Opcional: **Países y listas** y **Ajustes → Notificaciones**.

Si algo legítimo queda bloqueado: **Panel → EMERGENCIA: quitar todas las reglas** (detiene el motor y quita todas las reglas de SecUre, conservando las listas),
o desde consola `Get-NetFirewallRule -Group SecUre | Remove-NetFirewallRule`.

## Límites

- Un DDoS volumétrico distribuido satura el enlace antes de llegar a Windows: necesita mitigación aguas arriba (proveedor, Cloudflare...).
  SecUre cubre inundaciones de conexiones desde pocas IPs.
- La detección de escaneos depende del log de paquetes descartados del Firewall.
- Las excepciones IPv6 no se recortan de los rangos IPv6 de países (sí de los IPv4).
- Requiere Windows Server 2016 o posterior (PowerShell 5.1).
