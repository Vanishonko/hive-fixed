# Captures an already-running Hive Lite window (no launching, no pipelines).

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class Win2 {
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

$proc = Get-Process hivelite -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $proc) {
  Write-Host "hivelite is not running"
  exit 1
}

$handles = [Win2]::ForProcess([uint32]$proc.Id)
Write-Host ("windows for pid {0}: {1}" -f $proc.Id, $handles.Count)
if ($handles.Count -eq 0) { exit 1 }

$h = $handles[0]
$r = New-Object Win2+RECT
[Win2]::GetWindowRect($h, [ref]$r) | Out-Null
$w = $r.Right - $r.Left
$ht = $r.Bottom - $r.Top
Write-Host ("size: {0}x{1}" -f $w, $ht)
if ($w -lt 50 -or $ht -lt 50) { exit 1 }

$bmp = New-Object System.Drawing.Bitmap $w, $ht
$g = [System.Drawing.Graphics]::FromImage($bmp)
$dc = $g.GetHdc()
[Win2]::PrintWindow($h, $dc, 2) | Out-Null
$g.ReleaseHdc($dc)

$out = Join-Path (Get-Location) 'docs\hive-lite.png'
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
Write-Host ("saved {0} ({1} bytes)" -f $out, (Get-Item $out).Length)
