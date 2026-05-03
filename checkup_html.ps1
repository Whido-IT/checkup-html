<#
	checkup_html.ps1
	03/05/2026 - 14:43
	Yuri
#>

$timestamp = Get-Date

# ==========================
# FUNÇÃO: DETECTAR SUSPEITO
# ==========================
function Test-SuspiciousPath {
    param ($path)

    if (!$path) { return $false }

    $badPatterns = @(
        "AppData",
        "Temp",
        "Downloads",
        ".ps1",
        ".vbs",
        ".js",
        ".bat"
    )

    foreach ($p in $badPatterns) {
        if ($path -match $p) {
            return $true
        }
    }

    return $false
}

# ==================================
# PROGRAMAS INICIADOS COM O SISTEMA
# ==================================
$startup = Get-CimInstance Win32_StartupCommand | ForEach-Object {
    $sus = Test-SuspiciousPath $_.Command

    [PSCustomObject]@{
        Name      = $_.Name
        Command   = $_.Command
        Location  = $_.Location
        User      = $_.User
        Suspicious = $sus
    }
}

# ==========================
# SERVIÇOS
# ==========================
$services = Get-CimInstance Win32_Service | ForEach-Object {

    $sus = Test-SuspiciousPath $_.PathName

    # heurística adicional
    if ($_.StartMode -eq "Auto" -and $sus) {
        $sus = $true
    }

    [PSCustomObject]@{
        Name        = $_.Name
        DisplayName = $_.DisplayName
        State       = $_.State
        StartMode   = $_.StartMode
        Path        = $_.PathName
        Suspicious  = $sus
    }
}

# ==========================
# TAREFAS (PERSISTÊNCIA FORTE)
# ==========================
$tasks = Get-ScheduledTask | ForEach-Object {

    $actions = $_.Actions | ForEach-Object { $_.Execute + " " + $_.Arguments }
    $cmd = $actions -join " "

    $sus = Test-SuspiciousPath $cmd

    [PSCustomObject]@{
        Name       = $_.TaskName
        Path       = $_.TaskPath
        Command    = $cmd
        Suspicious = $sus
    }
}

# ==========================
# RESUMO DE SUSPEITOS 
# ==========================
$allSuspicious =
    @($startup | Where-Object {$_.Suspicious}) +
    @($services | Where-Object {$_.Suspicious}) +
    @($tasks | Where-Object {$_.Suspicious})

# ==========================
# DASHBOARD HTML
# ==========================
$htmlPath = "$env:USERPROFILE\Desktop\system_dashboard.html"

$html = @"
<html>
<head>
<title>Dashboard de Persistência</title>
<style>
body { font-family: Arial; background:#111; color:#eee; }
h1 { color:#00ff99; }
table { border-collapse: collapse; width: 100%; margin-bottom: 30px; }
th, td { border: 1px solid #333; padding: 6px; }
th { background: #222; }
.suspicious { background: #5a1a1a; color: #ff6666; }
.ok { background: #1a5a2a; }
</style>
</head>
<body>

<h1>System Persistence Dashboard</h1>
<p>Generated: $timestamp</p>

<h2>Programas iniciados com o sistema</h2>
<table>
<tr><th>Nome</th><th>Comando</th><th>Local</th><th>Usuário</th><th>Flag</th></tr>
"@

foreach ($s in $startup) {
    $class = if ($s.Suspicious) { "suspeito" } else { "ok" }

    $html += "<tr class='$class'>
    <td>$($s.Name)</td>
    <td>$($s.Command)</td>
    <td>$($s.Location)</td>
    <td>$($s.User)</td>
    <td>$($s.Suspicious)</td>
    </tr>"
}

$html += "</table><h2>Serviços</h2><table>
<tr><th>Nome</th><th>Status</th><th>Modo</th><th>Path</th><th>Flag</th></tr>"

foreach ($s in $services) {
    $class = if ($s.Suspicious) { "suspicious" } else { "ok" }

    $html += "<tr class='$class'>
    <td>$($s.DisplayName)</td>
    <td>$($s.State)</td>
    <td>$($s.StartMode)</td>
    <td>$($s.Path)</td>
    <td>$($s.Suspicious)</td>
    </tr>"
}

$html += "</table><h2>Tarefas Agendadas</h2><table>
<tr><th>Nome</th><th>Path</th><th>Comando</th><th>Flag</th></tr>"

foreach ($t in $tasks) {
    $class = if ($t.Suspicious) { "suspeito" } else { "ok" }

    $html += "<tr class='$class'>
    <td>$($t.Name)</td>
    <td>$($t.Path)</td>
    <td>$($t.Command)</td>
    <td>$($t.Suspicious)</td>
    </tr>"
}

$html += "</table>

<h2>Resumo</h2>
<p>Total de detectados: $($allSuspicious.Count)</p>

</body>
</html>
"

$html | Out-File -Encoding UTF8 $htmlPath

Write-Host "`nDashboard gerado em:`n$htmlPath`n" -ForegroundColor Green