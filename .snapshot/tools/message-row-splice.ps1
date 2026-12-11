# Splices tools/message-row-body.txt over message_row in hive-gui/src/main.rs.

$ErrorActionPreference = 'Stop'

$path = 'clients\rust\hive-gui\src\main.rs'
$body = [System.IO.File]::ReadAllText('tools\message-row-body.txt')
$text = [System.IO.File]::ReadAllText($path)

$startMarker = '    fn message_row('
$endMarker = '    /// The composer bar at the bottom of the chat.'

$start = $text.IndexOf($startMarker)
$end = $text.IndexOf($endMarker)

if ($start -lt 0 -or $end -lt 0 -or $end -le $start) {
    Write-Host "markers not found (start=$start end=$end)"
    exit 1
}

$updated = $text.Substring(0, $start) + $body + $text.Substring($end)
[System.IO.File]::WriteAllText($path, $updated, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ("spliced: {0} -> {1} chars" -f $text.Length, $updated.Length)
