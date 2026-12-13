<#
.SYNOPSIS
    SecUre - Suite de seguridad todo-en-uno para Windows Server.
.DESCRIPTION
    Bloqueo automático de IPs, geobloqueo por países, listas de reputación, detección de fuerza bruta,
    DDoS, escaneo de puertos, intrusiones y cambios no autorizados de configuración, con lista de excepciones.

    Uso:
      irm <URL>/secure.ps1 | iex            -> abre la interfaz gráfica
      .\secure.ps1                          -> abre la interfaz gráfica
      .\secure.ps1 -Tray                    -> arranca oculto en la bandeja del sistema (junto al reloj)
      .\secure.ps1 -Engine                  -> motor de vigilancia (lo usa la tarea programada)
      .\secure.ps1 -RunOnce                 -> ejecuta un ciclo de detección y sale
      .\secure.ps1 -Status                  -> muestra el estado en consola
      .\secure.ps1 -Block 1.2.3.4 [-Minutes 60]
      .\secure.ps1 -Unblock 1.2.3.4
      .\secure.ps1 -Allow 1.2.3.4 [-Comment "oficina"]
.NOTES
    Archivo generado por Compile.ps1. No editar a mano: edita los archivos de functions/, config/, xaml/ y scripts/.
#>
param (
    [switch]$Engine,
    [switch]$Tray,
    [switch]$RunOnce,
    [switch]$Status,
    [string]$Block,
    [string]$Unblock,
    [string]$Allow,
    [string]$Comment = 'Agregado desde la línea de comandos',
    [int]$Minutes = 0
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

# URL pública desde la que se descarga secure.ps1 (para "irm | iex" y para instalar el motor).
# Apunta siempre a la última release que publica GitHub Actions (igual que WinUtil).
$SU_SourceUrl = 'https://github.com/Romezzn/SecUre/releases/latest/download/secure.ps1'

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

# ---- Elevación (igual que WinUtil: si no es administrador, se relanza elevado) ----
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SecUre necesita permisos de administrador. Relanzando elevado...' -ForegroundColor Yellow
    $passArgs = @()
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { if ($v) { $passArgs += "-$k" } } else { $passArgs += "-$k"; $passArgs += "`"$v`"" }
    }
    if ($PSCommandPath) {
        $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" " + ($passArgs -join ' ')
    } else {
        $argList = "-NoProfile -ExecutionPolicy Bypass -Command `"irm '$SU_SourceUrl' | iex`""
    }
    Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argList -Verb RunAs
    return
}

# ---- Estado compartido (mismo patrón $sync que WinUtil) ----
$sync = [Hashtable]::Synchronized(@{})
$sync.Version    = '#{replaceme}'
# Release de GitHub (la graba el flujo de publicación; en una compilación local queda sin poner)
$sync.Release = '#{release}'
$sync.ScriptPath = $PSCommandPath
$sync.SourceUrl  = $SU_SourceUrl
$sync.Mode       = if ($Engine) { 'Engine' } elseif ($RunOnce -or $Status -or $Block -or $Unblock -or $Allow) { 'Cli' } else { 'Gui' }
$sync.configJson = @{}
