# Launch Hive Lite and capture its window with PrintWindow.
# Earlier attempts failed by looking up the window by title; this enumerates
# top-level windows and matches the process id instead.

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class Win {
  public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);

  public struct RECT { public int Left, Top, Right, Bottom; }

  public static List<IntPtr> ForProcess(uint wanted) {
    var found = new List<IntPtr>();
    EnumWindows((h, l) => {
      uint pid; GetWindowThreadProcessId(h, out pid);
      if (pid == wanted && IsWindowVisible(h)) found.Add(h);
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
"@

$exe = (Resolve-Path 'clients\rust\target\release\hivelite.exe').Path
Get-Process hivelite -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

$p = Start-Process -FilePath $exe -ArgumentList '--selftest' -PassThru -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400
if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force }

$env:HIVE_SUPABASE_URL = 'https://kkdoytehcvnjefuibvdj.supabase.co'
$env:HIVE_SUPABASE_KEY = 'sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_'

# Launch through cmd: Start-Process fails here with "operation cancelled by the
# user" for this binary, while the shell's own start path works.
& cmd /c start "" "$exe" | Out-Null

$proc = $null
for ($i = 0; $i -lt 60 -and -not $proc; $i++) {
  Start-Sleep -Milliseconds 250
  $proc = Get-Process hivelite -ErrorAction SilentlyContinue | Select-Object -First 1
}

if (-not $proc) {
  Write-Host "app did not start"
  exit 1
}

Start-Sleep -Seconds 4

$handles = [Win]::ForProcess([uint32]$proc.Id)
Write-Host ("windows for pid {0}: {1}" -f $proc.Id, $handles.Count)

if ($handles.Count -gt 0) {
  $h = $handles[0]
  $r = New-Object Win+RECT
  [Win]::GetWindowRect($h, [ref]$r) | Out-Null
  $w = $r.Right - $r.Left
  $ht = $r.Bottom - $r.Top
  Write-Host ("size: {0}x{1}" -f $w, $ht)

  if ($w -gt 50 -and $ht -gt 50) {
    $bmp = New-Object System.Drawing.Bitmap $w, $ht
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $dc = $g.GetHdc()
    [Win]::PrintWindow($h, $dc, 2) | Out-Null
    $g.ReleaseHdc($dc)
    $out = Join-Path (Get-Location) 'docs\hive-lite.png'
    $bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    Write-Host ("saved {0} ({1} bytes)" -f $out, (Get-Item $out).Length)
  }
}

Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
