# Splices tools/landing-body.txt into hive-gui/src/main.rs.
# ASCII-only on purpose: Windows PowerShell 5.1 reads a BOM-less script as ANSI,
# which mangled UTF-8 characters in an earlier version of this file. The Rust
# code lives in a separate UTF-8 file read with [IO.File]::ReadAllText.

$ErrorActionPreference = 'Stop'

$path = 'clients\rust\hive-gui\src\main.rs'
$bodyPath = 'tools\landing-body.txt'

$text = [System.IO.File]::ReadAllText($path)
$body = [System.IO.File]::ReadAllText($bodyPath)

$startMarker = '    fn landing(&mut self, ui: &mut egui::Ui) {'
$endMarker = '    fn server_ui(&mut self, ui: &mut egui::Ui) {'

$start = $text.IndexOf($startMarker)
$end = $text.IndexOf($endMarker)

if ($start -lt 0 -or $end -lt 0 -or $end -le $start) {
    Write-Host "markers not found (start=$start end=$end)"
    exit 1
}

$updated = $text.Substring(0, $start) + $body + $text.Substring($end)
[System.IO.File]::WriteAllText($path, $updated, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ("spliced: {0} -> {1} chars" -f $text.Length, $updated.Length)
