<#
.SYNOPSIS
    Compila SecUre en un unico archivo secure.ps1 (mismo enfoque que Compile.ps1 de WinUtil).
.DESCRIPTION
    El resultado es 100% ASCII: las tildes se escapan ($([char]0x00E1) en PowerShell, á en JSON,
    &#xE1; en XAML). Asi funciona igual con "powershell -File secure.ps1" que con "irm ... | iex",
    sin depender del BOM ni de como sirva GitHub el archivo.
    Este archivo se mantiene en ASCII a proposito.
.EXAMPLE
    .\Compile.ps1            # genera secure.ps1
    .\Compile.ps1 -Run       # genera y ejecuta
#>
param([switch]$Run, [string]$Output = 'secure.ps1')

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding($false)
function Read-Src([string]$p) { [IO.File]::ReadAllText($p, $utf8) }

function Get-CharEscaped([string]$Text, [string]$Format) {
    $sb = New-Object Text.StringBuilder
    foreach ($c in $Text.ToCharArray()) {
        if ([int]$c -lt 128) { [void]$sb.Append($c) } else { [void]$sb.Append(($Format -f [int]$c)) }
    }
    return $sb.ToString()
}

function ConvertTo-AsciiComment([string]$Text) {
    $n = $Text.Normalize([Text.NormalizationForm]::FormD)
    $sb = New-Object Text.StringBuilder
    foreach ($c in $n.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -eq 'NonSpacingMark') { continue }
        if ([int]$c -lt 128) { [void]$sb.Append($c) } else { [void]$sb.Append('?') }
    }
    return $sb.ToString()
}

function ConvertTo-AsciiPowerShell([string]$Code) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "Errores de sintaxis antes de escapar: $($errors[0].Message) (linea $($errors[0].Extent.StartLineNumber))" }
    $reps = New-Object System.Collections.Generic.List[object]
    foreach ($t in $tokens) {
        if ($t.Text -notmatch '[^\x00-\x7F]') { continue }
        switch ($t.Kind) {
            'Comment' { $new = ConvertTo-AsciiComment $t.Text }
            'StringLiteral' {
                # 'texto' -> "texto" con $ ` y " escapados, y los no-ASCII como subexpresiones
                $v = $t.Value.Replace('`', '``').Replace('$', '`$').Replace('"', '`"')
                $new = '"' + (Get-CharEscaped $v '$([char]0x{0:X4})') + '"'
            }
            'StringExpandable' {
                # Una cadena '...' con tildes dentro de "...$( )..." no se puede escapar asi: hay que sacarla a una variable
                $bad = @($t.NestedTokens | Where-Object { $_.Kind -eq 'StringLiteral' -and $_.Text -match '[^\x00-\x7F]' })
                if ($bad.Count) { throw "Cadena '...' con tildes dentro de una cadena con comillas dobles (linea $($bad[0].Extent.StartLineNumber)): $($bad[0].Text). Sacala a una variable." }
                $new = Get-CharEscaped $t.Text '$([char]0x{0:X4})'
            }
            default { throw "Caracter no ASCII en un token '$($t.Kind)' (linea $($t.Extent.StartLineNumber)): $($t.Text)" }
        }
        $reps.Add(@($t.Extent.StartOffset, $t.Extent.EndOffset, $new))
    }
    $sb = New-Object Text.StringBuilder($Code)
    foreach ($r in ($reps | Sort-Object { $_[0] } -Descending)) {
        [void]$sb.Remove($r[0], $r[1] - $r[0])
        [void]$sb.Insert($r[0], $r[2])
    }
    return $sb.ToString()
}

$version = (Read-Src (Join-Path $root 'config\settings.json') | ConvertFrom-Json).Version + '.' + (Get-Date -Format 'yy.MM.dd')
$sb = New-Object Text.StringBuilder

# 1. Arranque (param, elevacion, $sync)
[void]$sb.AppendLine((Read-Src (Join-Path $root 'scripts\start.ps1')).Replace('#{replaceme}', $version))

# 2. Funciones
foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $root 'functions') -Recurse -Filter '*.ps1' | Sort-Object FullName)) {
    [void]$sb.AppendLine("#region $($f.FullName.Substring($root.Length + 1))")
    [void]$sb.AppendLine((Read-Src $f.FullName))
    [void]$sb.AppendLine('#endregion')
}

# 3. Configuracion JSON embebida (validada y escapada a \uXXXX)
foreach ($j in (Get-ChildItem -LiteralPath (Join-Path $root 'config') -Filter '*.json')) {
    $txt = Read-Src $j.FullName
    $null = $txt | ConvertFrom-Json
    $txt = Get-CharEscaped $txt.TrimEnd() '\u{0:x4}'
    if ($txt -match "(?m)^'@") { throw "$($j.Name) contiene una linea que empieza por '@" }
    [void]$sb.AppendLine("`$sync.configJson['$($j.BaseName)'] = @'")
    [void]$sb.AppendLine($txt)
    [void]$sb.AppendLine("'@")
}

# 4. Interfaz XAML (escapada a entidades &#x...;)
$xamlText = Get-CharEscaped (Read-Src (Join-Path $root 'xaml\inputXML.xaml')).TrimEnd() '&#x{0:X};'
[void]([xml]$xamlText)
[void]$sb.AppendLine("`$inputXML = @'")
[void]$sb.AppendLine($xamlText)
[void]$sb.AppendLine("'@")

# 5. Punto de entrada
[void]$sb.AppendLine((Read-Src (Join-Path $root 'scripts\main.ps1')))

$final = ConvertTo-AsciiPowerShell $sb.ToString()
if ($final -match '[^\x00-\x7F]') { throw 'Quedan caracteres no ASCII en el resultado.' }

$outPath = Join-Path $root $Output
[IO.File]::WriteAllText($outPath, $final, [Text.Encoding]::ASCII)

$tokens = $null; $errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($outPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) {
    $errors | ForEach-Object { Write-Host ("Linea {0}: {1}" -f $_.Extent.StartLineNumber, $_.Message) -ForegroundColor Red }
    throw "Errores de sintaxis en $Output"
}
Write-Host "Compilado $Output (version $version, $([Math]::Round((Get-Item -LiteralPath $outPath).Length / 1KB)) KB, ASCII)" -ForegroundColor Green

if ($Run) { & $outPath }
