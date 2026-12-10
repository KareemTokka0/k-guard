# K Guard setup window: installs (or with -Uninstall removes) K Guard with one Windows approval, a progress bar and
# no console. Started hidden by "Install K Guard.cmd" / "Uninstall K Guard.cmd", or by Apps & features.
#   1. Started as the user: remembers the user's folders, then asks Windows for administrator rights once and starts
#      itself again, elevated (an uninstall first copies itself to %TEMP%, because it removes Program Files\K Guard).
#   2. Elevated: shows the K Guard window (Arabic, with an English switch); install.ps1 / uninstall.ps1 do the work,
#      hidden, and report each step into a status file this window follows.
# Until K Guard is code-signed, Windows' prompt names "Windows PowerShell" (Microsoft) as the program asking.
param(
  [switch]$Uninstall,
  [switch]$Elevated,
  [string]$UserHome = $env:USERPROFILE,
  [string]$LocalAppData = $env:LOCALAPPDATA,
  [string]$UserName = $env:USERNAME,
  [string]$Source = '',
  [string]$Lang = '',
  # Tests: draw the window (page welcome|work|end) into a PNG and exit, without installing anything.
  [string]$Preview = '',
  [string]$PreviewPage = 'welcome'
)
$ErrorActionPreference = 'Stop'
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not $Source) { $Source = Split-Path -Parent $PSScriptRoot }
$q = { param($s) '"' + ($s -replace '"', '\"') + '"' }

# ---------- 1. not elevated yet: one Windows prompt ----------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $Elevated -and -not $Preview) {
  $script = $PSCommandPath
  if ($Uninstall) {
    # The uninstaller removes the folder it runs from: run a copy from %TEMP% (with the icon and fonts it shows).
    $tmp = Join-Path $env:TEMP ('kguard-setup-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'setup'), (Join-Path $tmp 'ui\fonts') | Out-Null
    Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $tmp 'setup\setup.ps1') -Force
    foreach ($f in 'ui\kguard.ico', 'ui\fonts\IBMPlexSansArabic-Regular.ttf', 'ui\fonts\IBMPlexSansArabic-SemiBold.ttf', 'ui\fonts\IBMPlexSansArabic-Bold.ttf', 'ui\fonts\Changa-Bold.ttf') {
      $from = Join-Path $Source $f; if (Test-Path -LiteralPath $from) { Copy-Item -LiteralPath $from -Destination (Join-Path $tmp $f) -Force }
    }
    $script = Join-Path $tmp 'setup\setup.ps1'
  }
  $argLine = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', (& $q $script), '-Elevated',
    '-UserHome', (& $q $UserHome), '-LocalAppData', (& $q $LocalAppData), '-UserName', (& $q $UserName), '-Source', (& $q $Source)) -join ' '
  if ($Uninstall) { $argLine += ' -Uninstall' }
  if ($Lang) { $argLine += " -Lang $Lang" }
  try { Start-Process -FilePath $psExe -Verb RunAs -WindowStyle Hidden -ArgumentList $argLine -ErrorAction Stop | Out-Null; exit 0 }
  catch {
    Add-Type -AssemblyName PresentationFramework
    [void][Windows.MessageBox]::Show('ما اتعملش حاجة: الويندوز محتاج موافقتك عشان يسطّب K Guard (أو يشيله). شغّل التسطيب تاني ودوس "Yes".', 'K Guard', 'OK', 'Information')
    exit 99
  }
}

# ---------- 2. the window ----------
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$uiDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'ui'
$fontsUri = ([Uri](Join-Path $uiDir 'fonts\')).AbsoluteUri
$version = '?'
try { $version = (Get-Content -LiteralPath (Join-Path $Source 'engine\lib\core.js') -Raw | Select-String "VERSION = '([^']+)'").Matches[0].Groups[1].Value } catch { }
if (-not $Lang) { $Lang = 'ar' }

$T = @{
  ar = @{
    title = 'تسطيب K Guard'; utitle = 'إزالة K Guard'
    lead = 'حارس أمان فوق Microsoft Defender. بيشغّل أقوى حماية في الويندوز، وبيوقف برامج سرقة الباسوردات والفدية قبل ما تعمل حاجة.'
    ulead = 'K Guard هيتشال، وإعدادات حماية الويندوز هترجع زي ما كانت قبله.'
    b1 = 'حماية Defender المتقدمة (قواعد ASR والحماية من الفدية والشبكة)'; b2 = 'حارس الباسوردات: أي برنامج غريب يقرا ملفات المتصفح بيتقفل فورًا'
    b3 = 'تحذير بالعربي قبل ما تشغّل حاجة خطر، والاختيار الآمن هو الأساسي'; b4 = 'بيحدّث نفسه لوحده، والتحديث لازم يكون موقّع بمفتاح K Guard'
    keep = 'امسح كمان الملفات المحجوزة وسجل K Guard'
    install = 'سطّب'; remove = 'شيل K Guard'; cancel = 'إلغاء'; close = 'إغلاق'; open = 'افتح K Guard'; other = 'English'
    working = 'جاري التسطيب...'; uworking = 'جاري الإزالة...'
    done = 'K Guard اتسطّب وشغال'; donesub = 'الاختبار الذاتي نجح: الحماية شغالة والحارس وقف برنامج تجربة حاول يقرا الباسوردات.'
    udone = 'K Guard اتشال'; udonesub = 'إعدادات حماية الويندوز رجعت زي ما كانت.'
    warn = 'K Guard اتسطّب، بس فيه خطوة ما نجحتش'; uwarn = 'K Guard اتشال، بس فيه حاجة ما رجعتش'
    fail = 'التسطيب ما كملش'; ufail = 'الإزالة ما كملتش'
    details = 'التفاصيل في'; ver = 'الإصدار'
    steps = @{ start = 'بيجهّز'; files = 'بينسخ ملفات K Guard'; data = 'بيجهّز فولدر البيانات'; hardening = 'بيشغّل حماية Defender المتقدمة'
      'task:System' = 'بيسجّل خدمة النظام'; 'task:Agent' = 'بيسجّل الحارس'; shortcut = 'بيعمل اختصار في قايمة ابدأ'; 'apps-and-features' = 'بيسجّل K Guard في البرامج المتسطّبة'
      'self-test' = 'اختبار ذاتي (بيجرّب إن الحماية شغالة)'; stop = 'بيوقف K Guard'; restore = 'بيرجّع إعدادات الويندوز'; remove = 'بيمسح الملفات'; finish = 'خلاص' }
  }
  en = @{
    title = 'Install K Guard'; utitle = 'Remove K Guard'
    lead = 'A security guardian on top of Microsoft Defender. It turns on Windows'' strongest protections and stops password stealers and ransomware before they act.'
    ulead = 'K Guard will be removed and Windows'' protection settings put back as they were before it.'
    b1 = 'Defender''s advanced protection (ASR rules, ransomware and network protection)'; b2 = 'Password guard: an unknown program reading browser files is stopped at once'
    b3 = 'A clear warning before you run something dangerous, with the safe choice first'; b4 = 'Updates itself, and only accepts updates signed with K Guard''s key'
    keep = 'Also delete quarantined files and K Guard''s log'
    install = 'Install'; remove = 'Remove K Guard'; cancel = 'Cancel'; close = 'Close'; open = 'Open K Guard'; other = 'عربي'
    working = 'Installing...'; uworking = 'Removing...'
    done = 'K Guard is installed and running'; donesub = 'Self-test passed: protection is on, and the guard stopped a test program that tried to read passwords.'
    udone = 'K Guard was removed'; udonesub = 'Windows'' protection settings are back as they were.'
    warn = 'K Guard is installed, but one step failed'; uwarn = 'K Guard was removed, but something was not put back'
    fail = 'Setup did not finish'; ufail = 'Removal did not finish'
    details = 'Details in'; ver = 'Version'
    steps = @{ start = 'Preparing'; files = 'Copying K Guard'; data = 'Preparing the data folder'; hardening = 'Turning on Defender''s advanced protection'
      'task:System' = 'Registering the system service'; 'task:Agent' = 'Registering the guard'; shortcut = 'Start menu shortcut'; 'apps-and-features' = 'Registering in installed apps'
      'self-test' = 'Self-test (checking protection works)'; stop = 'Stopping K Guard'; restore = 'Putting Windows settings back'; remove = 'Removing files'; finish = 'Done' }
  }
}

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
  Width="620" SizeToContent="Height" ResizeMode="CanMinimize" WindowStartupLocation="CenterScreen" Background="#111213"
  FontFamily="$fontsUri#IBM Plex Sans Arabic, Segoe UI" FontSize="14" Foreground="#ECECEC" TextOptions.TextFormattingMode="Display" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="#ECECEC"/><Setter Property="Background" Value="#212225"/><Setter Property="BorderBrush" Value="#383B40"/>
      <Setter Property="Padding" Value="22,9"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="FontSize" Value="14"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button">
        <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="10" Padding="{TemplateBinding Padding}">
          <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.88"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger></ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#00B386"/><Setter Property="BorderBrush" Value="#00B386"/><Setter Property="Foreground" Value="#FFFFFF"/><Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
  </Window.Resources>
  <Grid Margin="30,26,30,24">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <DockPanel Grid.Row="0" LastChildFill="True">
      <Viewbox Width="54" Height="54" DockPanel.Dock="Left" Margin="0,0,16,0" FlowDirection="LeftToRight">
        <Canvas Width="64" Height="64">
          <Path Data="M32 3 58 13 55 38C52 50 43 57 32 61 21 57 12 50 9 38L6 13Z" Fill="#1D1F21" Stroke="#00B386" StrokeThickness="3.5" StrokeLineJoin="Round"/>
          <Path Data="M24 18v28M24 33l13-15M29 28l10 18" Stroke="#00B386" StrokeThickness="5.5" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
        </Canvas>
      </Viewbox>
      <TextBlock x:Name="LangBtn" DockPanel.Dock="Right" VerticalAlignment="Top" Foreground="#8B8E94" Cursor="Hand" FontSize="13" TextDecorations="Underline"/>
      <StackPanel VerticalAlignment="Center">
        <TextBlock x:Name="Title" FontFamily="$fontsUri#Changa, $fontsUri#IBM Plex Sans Arabic" FontSize="25" FontWeight="Bold"/>
        <TextBlock x:Name="Ver" Foreground="#8B8E94" FontSize="12.5" Margin="0,2,0,0"/>
      </StackPanel>
    </DockPanel>
    <StackPanel Grid.Row="1" Margin="0,20,0,0">
      <StackPanel x:Name="PageWelcome">
        <TextBlock x:Name="Lead" TextWrapping="Wrap" Foreground="#C2C4C8" LineHeight="23"/>
        <ItemsControl x:Name="Bullets" Margin="0,14,0,0"/>
        <CheckBox x:Name="RemoveData" Margin="0,14,0,0" Foreground="#C2C4C8" Visibility="Collapsed"/>
      </StackPanel>
      <StackPanel x:Name="PageWork" Visibility="Collapsed">
        <TextBlock x:Name="WorkTitle" FontSize="16" FontWeight="SemiBold"/>
        <ProgressBar x:Name="Bar" Height="8" Margin="0,14,0,0" Minimum="0" Maximum="100" Foreground="#00B386" Background="#212225" BorderThickness="0"/>
        <TextBlock x:Name="Now" Foreground="#C2C4C8" Margin="0,12,0,0"/>
        <ItemsControl x:Name="Done" Margin="0,10,0,0"/>
      </StackPanel>
      <StackPanel x:Name="PageEnd" Visibility="Collapsed">
        <DockPanel>
          <Border x:Name="EndBadge" Width="40" Height="40" CornerRadius="20" Background="#1F3B33" DockPanel.Dock="Left" Margin="0,0,14,0" VerticalAlignment="Top">
            <TextBlock x:Name="EndMark" Text="✓" FontFamily="Segoe UI Symbol" FontSize="22" Foreground="#34D399" HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <StackPanel>
            <TextBlock x:Name="EndTitle" FontSize="18" FontWeight="SemiBold" TextWrapping="Wrap"/>
            <TextBlock x:Name="EndSub" Foreground="#C2C4C8" TextWrapping="Wrap" Margin="0,6,0,0" LineHeight="22"/>
          </StackPanel>
        </DockPanel>
        <ItemsControl x:Name="Problems" Margin="54,10,0,0"/>
      </StackPanel>
    </StackPanel>
    <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,24,0,0">
      <Button x:Name="Cancel" Style="{StaticResource Btn}" IsCancel="True"/>
      <Button x:Name="Go" Style="{StaticResource Primary}" IsDefault="True"/>
    </StackPanel>
  </Grid>
</Window>
"@
$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$el = @{}; foreach ($n in 'LangBtn', 'Title', 'Ver', 'PageWelcome', 'Lead', 'Bullets', 'RemoveData', 'PageWork', 'WorkTitle', 'Bar', 'Now', 'Done', 'PageEnd', 'EndBadge', 'EndMark', 'EndTitle', 'EndSub', 'Problems', 'Cancel', 'Go') { $el[$n] = $win.FindName($n) }
$ico = Join-Path $uiDir 'kguard.ico'
if (Test-Path -LiteralPath $ico) { try { $win.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([Uri]$ico) } catch { } }

$state = @{ page = 'welcome'; result = $null; proc = $null; status = $null; seen = 0; steps = New-Object System.Collections.ArrayList; log = '' }
function S($k) { $T[$Lang][$k] }
function StepText($n) { $m = $T[$Lang].steps; if ($m.ContainsKey($n)) { $m[$n] } else { $n } }
# One line of a list: a mark (drawn with Segoe UI Symbol: the Arabic font has no check mark) and the text.
function Line($text, $color, $mark = '•') {
  $tb = New-Object Windows.Controls.TextBlock; $tb.TextWrapping = 'Wrap'; $tb.Margin = '0,4,0,0'
  $tb.Foreground = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($color))
  $m = New-Object Windows.Documents.Run ($mark + '  '); $m.FontFamily = 'Segoe UI Symbol'
  [void]$tb.Inlines.Add($m); [void]$tb.Inlines.Add((New-Object Windows.Documents.Run $text)); $tb
}
function Render {
  $rtl = $Lang -eq 'ar'
  $win.FlowDirection = if ($rtl) { 'RightToLeft' } else { 'LeftToRight' }
  $win.Title = if ($Uninstall) { S 'utitle' } else { S 'title' }
  $el.Title.Text = $win.Title
  $el.Ver.Text = "$(S 'ver') $version"
  $el.LangBtn.Text = S 'other'; $el.LangBtn.Visibility = if ($state.page -eq 'welcome') { 'Visible' } else { 'Collapsed' }
  $el.Lead.Text = if ($Uninstall) { S 'ulead' } else { S 'lead' }
  $el.Bullets.Items.Clear()
  if (-not $Uninstall) { foreach ($b in 'b1', 'b2', 'b3', 'b4') { [void]$el.Bullets.Items.Add((Line (S $b) '#C2C4C8')) } }
  $el.RemoveData.Content = S 'keep'; $el.RemoveData.Visibility = if ($Uninstall) { 'Visible' } else { 'Collapsed' }
  $el.PageWelcome.Visibility = if ($state.page -eq 'welcome') { 'Visible' } else { 'Collapsed' }
  $el.PageWork.Visibility = if ($state.page -eq 'work') { 'Visible' } else { 'Collapsed' }
  $el.PageEnd.Visibility = if ($state.page -eq 'end') { 'Visible' } else { 'Collapsed' }
  $el.WorkTitle.Text = if ($Uninstall) { S 'uworking' } else { S 'working' }
  switch ($state.page) {
    'welcome' { $el.Go.Content = if ($Uninstall) { S 'remove' } else { S 'install' }; $el.Cancel.Content = S 'cancel'; $el.Cancel.Visibility = 'Visible'; $el.Go.IsEnabled = $true }
    'work' { $el.Go.Content = if ($Uninstall) { S 'remove' } else { S 'install' }; $el.Go.IsEnabled = $false; $el.Cancel.Visibility = 'Collapsed' }
    'end' {
      $ok = $state.result -eq 'ok'; $partial = $state.result -eq 'partial'
      $el.EndTitle.Text = if ($Uninstall) { if ($ok) { S 'udone' } elseif ($partial) { S 'uwarn' } else { S 'ufail' } } else { if ($ok) { S 'done' } elseif ($partial) { S 'warn' } else { S 'fail' } }
      $el.EndSub.Text = if ($ok) { if ($Uninstall) { S 'udonesub' } else { S 'donesub' } } else { "$(S 'details') $($state.log)" }
      $el.EndMark.Text = if ($ok) { '✓' } else { '!' }
      $el.EndMark.Foreground = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($(if ($ok) { '#34D399' } else { '#FBBF24' })))
      $el.EndBadge.Background = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($(if ($ok) { '#1F3B33' } else { '#3B3320' })))
      $el.Problems.Items.Clear()
      foreach ($s in $state.steps) { if (-not $s.ok) { [void]$el.Problems.Items.Add((Line ((StepText $s.step) + ': ' + $s.detail) '#FB7C4A')) } }
      $el.Go.IsEnabled = $true
      if (-not $Uninstall -and ($ok -or $partial)) { $el.Go.Content = S 'open'; $el.Cancel.Content = S 'close'; $el.Cancel.Visibility = 'Visible' }
      else { $el.Go.Content = S 'close'; $el.Cancel.Visibility = 'Collapsed' }
    }
  }
}

$expected = if ($Uninstall) { 4 } else { 9 }
function Start-Work {
  $state.page = 'work'; Render
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $state.status = Join-Path $env:TEMP "kguard-setup-$stamp.status"
  $state.log = Join-Path $env:TEMP $(if ($Uninstall) { 'kguard-uninstall.log' } else { 'kguard-install.log' })
  Remove-Item -LiteralPath $state.status, $state.log -Force -ErrorAction SilentlyContinue
  if ($Uninstall) {
    $script = Join-Path $Source 'uninstall.ps1'
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (& $q $script), '-StatusFile', (& $q $state.status), '-LogFile', (& $q $state.log))
    if ($el.RemoveData.IsChecked) { $a += '-RemoveData' }
  } else {
    $script = Join-Path $Source 'install.ps1'
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (& $q $script), '-UserHome', (& $q $UserHome), '-LocalAppData', (& $q $LocalAppData), '-UserName', (& $q $UserName),
      '-StatusFile', (& $q $state.status), '-LogFile', (& $q $state.log))
  }
  $state.proc = Start-Process -FilePath $psExe -ArgumentList ($a -join ' ') -WindowStyle Hidden -PassThru
  $null = $state.proc.Handle # without it PowerShell 5.1 may report no exit code
  $timer.Start()
}
function Read-Status {
  if (-not (Test-Path -LiteralPath $state.status)) { return }
  $lines = @(Get-Content -LiteralPath $state.status -Encoding UTF8 -ErrorAction SilentlyContinue)
  for ($i = $state.seen; $i -lt $lines.Count; $i++) {
    try { $s = $lines[$i] | ConvertFrom-Json } catch { continue }
    [void]$state.steps.Add($s)
    $mark = if ($s.ok) { '✓' } else { '⚠' }
    $color = if ($s.ok) { '#8B8E94' } else { '#FB7C4A' }
    if ($s.step -ne 'start') { [void]$el.Done.Items.Add((Line (StepText $s.step) $color $mark)) }
  }
  $state.seen = $lines.Count
  $el.Bar.Value = [Math]::Min(96, [int](100 * $state.steps.Count / ($expected + 1)))
  $next = if ($Uninstall) { @('stop', 'restore', 'remove', 'finish') } else { @('files', 'data', 'hardening', 'task:System', 'task:Agent', 'shortcut', 'apps-and-features', 'self-test') }
  $doneNames = @($state.steps | ForEach-Object { $_.step })
  $pending = @($next | Where-Object { $doneNames -notcontains $_ } | Select-Object -First 1)
  if ($pending.Count) { $el.Now.Text = (StepText $pending[0]) + '...' }
}
$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(400)
$timer.Add_Tick({
  Read-Status
  if ($state.proc -and $state.proc.HasExited) {
    $timer.Stop(); Read-Status
    $code = $state.proc.ExitCode
    $bad = @($state.steps | Where-Object { -not $_.ok }).Count
    $state.result = if ($code -eq 0 -and -not $bad) { 'ok' } elseif ($state.steps.Count -ge 3) { 'partial' } else { 'fail' }
    $el.Bar.Value = 100
    $state.page = 'end'; Render
  }
})
$el.LangBtn.Add_MouseLeftButtonUp({ $script:Lang = if ($Lang -eq 'ar') { 'en' } else { 'ar' }; Render })
$el.Cancel.Add_Click({ $win.Close() })
$el.Go.Add_Click({
  if ($state.page -eq 'welcome') { Start-Work; return }
  if ($state.page -eq 'end') {
    if (-not $Uninstall -and $state.result -ne 'fail') {
      # Opened through Explorer, so the dashboard runs as the signed-in user, not as administrator.
      $lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\K Guard.lnk'
      if (Test-Path -LiteralPath $lnk) { Start-Process explorer.exe -ArgumentList "`"$lnk`"" }
    }
    $win.Close()
  }
})
$win.Add_Closing({ param($s, $e) if ($state.page -eq 'work') { $e.Cancel = $true } })
if ($Preview) {
  $state.page = $PreviewPage
  if ($PreviewPage -ne 'welcome') { foreach ($n in 'files', 'data', 'hardening') { [void]$state.steps.Add([pscustomobject]@{ step = $n; ok = $true; detail = '' }); [void]$el.Done.Items.Add((Line (StepText $n) '#8B8E94' '✓')) }; $el.Bar.Value = 40; $el.Now.Text = (StepText 'task:System') + '...'; $state.result = 'ok'; $state.log = 'C:\x.log' }
  Render
  $win.WindowStartupLocation = 'Manual'; $win.Left = -3000; $win.ShowActivated = $false
  $win.Add_ContentRendered({
    $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap ([int]$win.ActualWidth), ([int]$win.ActualHeight), 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $bmp.Render($win)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
    $fs = [IO.File]::Create($Preview); $enc.Save($fs); $fs.Close(); $win.Close()
  })
  $state.page = 'preview-closing'; [void]$win.ShowDialog(); exit 0
}
Render
[void]$win.ShowDialog()
if ($Uninstall -and $PSScriptRoot -like "$env:TEMP*") { Start-Process -FilePath $psExe -ArgumentList "-NoProfile -WindowStyle Hidden -Command `"Start-Sleep 3; Remove-Item -LiteralPath '$(Split-Path -Parent $PSScriptRoot)' -Recurse -Force`"" -WindowStyle Hidden }
