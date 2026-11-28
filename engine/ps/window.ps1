# K Guard's own window: the dashboard in Microsoft's WebView2 (the engine Windows itself uses in Teams, Outlook,
# Widgets), so K Guard opens like any installed program: its own title, icon and taskbar button, no browser menu,
# no "translate this page", no tabs. Only Microsoft-signed parts: powershell.exe, the WebView2 runtime that comes
# with Windows 11, and the WebView2 SDK DLLs in bin\webview2.
# Exit codes: 0 closed normally, 2 a window was already open (brought to front), 3 WebView2 not available
# (the agent then falls back to Edge's app window).
param([Parameter(Mandatory)][string]$Url)
$ErrorActionPreference = 'Stop'
if (-not $Url.StartsWith('http://127.0.0.1:17660/')) { exit 1 }
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$wv = Join-Path $root 'bin\webview2'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KgWin {
  [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern int SetCurrentProcessExplicitAppUserModelID(string id);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern bool SetDllDirectory(string path);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int val, int size);
}
'@

# One window: a second "open" brings the first one to the front.
$created = $false
$mutex = New-Object Threading.Mutex($true, 'Local\KGuardDashboardWindow', [ref]$created)
if (-not $created) {
  $h = [KgWin]::FindWindow([NullString]::Value, 'K Guard')
  if ($h -ne [IntPtr]::Zero) { if ([KgWin]::IsIconic($h)) { [void][KgWin]::ShowWindow($h, 9) }; [void][KgWin]::SetForegroundWindow($h) }
  exit 2
}

try {
  [void][KgWin]::SetCurrentProcessExplicitAppUserModelID('KGuard.Dashboard')
  [void][KgWin]::SetDllDirectory($wv)
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  Add-Type -Path (Join-Path $wv 'Microsoft.Web.WebView2.Core.dll')
  Add-Type -Path (Join-Path $wv 'Microsoft.Web.WebView2.WinForms.dll')
  $null = [Microsoft.Web.WebView2.Core.CoreWebView2Environment]::GetAvailableBrowserVersionString()
} catch { exit 3 }

function New-KgIcon {
  $s = 64; $bmp = New-Object Drawing.Bitmap $s, $s
  $g = [Drawing.Graphics]::FromImage($bmp); $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
  $f = $s / 32.0
  $pts = [Drawing.PointF[]]@(@(16, 2), @(29, 7), @(27, 19), @(16, 30), @(5, 19), @(3, 7) | ForEach-Object { New-Object Drawing.PointF ($_[0] * $f), ($_[1] * $f) })
  $g.FillPolygon((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 0, 160, 120))), $pts)
  $font = New-Object Drawing.Font 'Segoe UI', (13 * $f), ([Drawing.FontStyle]::Bold), ([Drawing.GraphicsUnit]::Pixel)
  $sf = New-Object Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
  $g.DrawString('K', $font, [Drawing.Brushes]::White, (New-Object Drawing.RectangleF (3 * $f), (2 * $f), (26 * $f), (26 * $f)), $sf)
  $g.Dispose(); [Drawing.Icon]::FromHandle($bmp.GetHicon())
}

[Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object Windows.Forms.Form
$form.Text = 'K Guard'
$form.Icon = New-KgIcon
$form.StartPosition = 'CenterScreen'
$wa = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$form.Size = New-Object Drawing.Size ([Math]::Min(1240, $wa.Width - 40)), ([Math]::Min(860, $wa.Height - 40))
$form.MinimumSize = New-Object Drawing.Size 820, 600
$form.BackColor = [Drawing.Color]::FromArgb(17, 18, 19)
# Dark title bar to match the app (Windows 11: DWMWA_USE_IMMERSIVE_DARK_MODE = 20).
$form.Add_HandleCreated({ $on = 1; [void][KgWin]::DwmSetWindowAttribute($form.Handle, 20, [ref]$on, 4) })

$web = New-Object Microsoft.Web.WebView2.WinForms.WebView2
$web.Dock = 'Fill'
$web.DefaultBackgroundColor = [Drawing.Color]::FromArgb(17, 18, 19)
$props = New-Object Microsoft.Web.WebView2.WinForms.CoreWebView2CreationProperties
$props.UserDataFolder = Join-Path $env:LOCALAPPDATA 'K Guard\window'
$props.AdditionalBrowserArguments = '--disable-features=Translate --lang=ar'
$web.CreationProperties = $props
$form.Controls.Add($web)

$isLocal = { param($u) $u -like 'http://127.0.0.1:17660/*' }
$openOutside = { param($u) if ($u -match '^https?://') { Start-Process $u } }
$web.Add_CoreWebView2InitializationCompleted({
  param($s, $e)
  if (-not $e.IsSuccess) { $form.Close(); return }
  $c = $web.CoreWebView2
  $c.Settings.AreDevToolsEnabled = $false
  $c.Settings.AreDefaultContextMenusEnabled = $false
  $c.Settings.IsStatusBarEnabled = $false
  $c.Settings.AreBrowserAcceleratorKeysEnabled = $false
  $c.Settings.IsGeneralAutofillEnabled = $false
  $c.Settings.IsPasswordAutosaveEnabled = $false
  # Links to the web (a site in K Vault, Have I Been Pwned...) open in the user's browser, never inside K Guard.
  $c.Add_NewWindowRequested({ param($x, $a) $a.Handled = $true; & $openOutside $a.Uri })
  $c.Add_NavigationStarting({ param($x, $a) if (-not (& $isLocal $a.Uri)) { $a.Cancel = $true; & $openOutside $a.Uri } })
  $c.Add_DocumentTitleChanged({ $form.Text = 'K Guard' })
})
# Started from a hidden PowerShell, Windows applies "hidden" to the first window the process shows: show it again
# explicitly and bring it to the front.
$form.Add_Shown({
  $on = 1; [void][KgWin]::DwmSetWindowAttribute($form.Handle, 20, [ref]$on, 4); [void][KgWin]::DwmSetWindowAttribute($form.Handle, 19, [ref]$on, 4)
  [void][KgWin]::ShowWindow($form.Handle, 5); [void][KgWin]::SetForegroundWindow($form.Handle); $form.Activate()
  $web.Source = New-Object Uri $Url
})
$form.Add_FormClosed({ try { $web.Dispose() } catch { } })
[void]$form.ShowDialog()
$mutex.ReleaseMutex()
exit 0
