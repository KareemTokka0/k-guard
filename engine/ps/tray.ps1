# K Guard tray icon. Prints a command on stdout when the user picks a menu item: open | scan | quit.
# Exits by itself when the agent that started it is gone.
param([int]$Port = 17660, [int]$ParentPid = 0)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

function New-ShieldIcon {
  $bmp = New-Object Drawing.Bitmap 32, 32
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'
  $pts = [Drawing.Point[]]@((New-Object Drawing.Point 16, 2), (New-Object Drawing.Point 29, 7), (New-Object Drawing.Point 27, 19), (New-Object Drawing.Point 16, 30), (New-Object Drawing.Point 5, 19), (New-Object Drawing.Point 3, 7))
  $g.FillPolygon((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 21, 101, 192))), $pts)
  $font = New-Object Drawing.Font 'Segoe UI', 13, ([Drawing.FontStyle]::Bold), ([Drawing.GraphicsUnit]::Pixel)
  $sf = New-Object Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
  $g.DrawString('K', $font, [Drawing.Brushes]::White, (New-Object Drawing.RectangleF 3, 2, 26, 26), $sf)
  $g.Dispose()
  [Drawing.Icon]::FromHandle($bmp.GetHicon())
}

$icon = New-Object Windows.Forms.NotifyIcon
$icon.Icon = New-ShieldIcon
$icon.Text = 'K Guard: الحماية شغالة'
$menu = New-Object Windows.Forms.ContextMenuStrip
$menu.RightToLeft = 'Yes'
$say = { param($c) [Console]::Out.WriteLine($c); [Console]::Out.Flush() }
[void]$menu.Items.Add('افتح K Guard', $null, { & $say 'open' })
[void]$menu.Items.Add('افحص الجهاز دلوقتي', $null, { & $say 'scan' })
[void]$menu.Items.Add('-')
[void]$menu.Items.Add('اقفل K Guard', $null, { & $say 'quit' })
$icon.ContextMenuStrip = $menu
$icon.Add_MouseClick({ param($s, $e) if ($e.Button -eq 'Left') { & $say 'open' } })
$icon.Visible = $true

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 3000
$script:wasLocked = $false
$timer.Add_Tick({
  if ($ParentPid -and -not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue)) { $icon.Visible = $false; $icon.Dispose(); [Windows.Forms.Application]::Exit() }
  # The lock screen (LogonUI) in this session means the PC was locked: tell the agent so it locks K Vault.
  $sid = [Diagnostics.Process]::GetCurrentProcess().SessionId
  $locked = [bool](Get-Process -Name LogonUI -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $sid })
  if ($locked -and -not $script:wasLocked) { & $say 'locked' }
  $script:wasLocked = $locked
})
$timer.Start()
[Windows.Forms.Application]::Run()
