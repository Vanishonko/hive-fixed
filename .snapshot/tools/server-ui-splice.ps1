# Splices tools/server-ui-body.txt over the server_ui function region in
# hive-gui/src/main.rs. ASCII-only script (Windows PowerShell 5.1 reads a BOM-less
# script as ANSI); the Rust lives in a UTF-8 file read with [IO.File].

$ErrorActionPreference = 'Stop'

$path = 'clients\rust\hive-gui\src\main.rs'
$bodyPath = 'tools\server-ui-body.txt'

$text = [System.IO.File]::ReadAllText($path)
$body = [System.IO.File]::ReadAllText($bodyPath)

$startMarker = '    fn server_ui(&mut self, ui: &mut egui::Ui) {'
$endMarker = '    fn servers_window(&mut self, ui: &mut egui::Ui) {'

$start = $text.IndexOf($startMarker)
$end = $text.IndexOf($endMarker)

if ($start -lt 0 -or $end -lt 0 -or $end -le $start) {
    Write-Host "markers not found (start=$start end=$end)"
    exit 1
}

$updated = $text.Substring(0, $start) + $body + $text.Substring($end)
[System.IO.File]::WriteAllText($path, $updated, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ("spliced: {0} -> {1} chars" -f $text.Length, $updated.Length)
