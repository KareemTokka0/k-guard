# K Guard alert window (Arabic, right-to-left, always on top). Reads the alert from a JSON file and prints the
# user's answer on stdout: block | allow | sandbox | timeout. "Block" is the default button; "allow" stays
# disabled for a few seconds so the choice is deliberate.
param([Parameter(Mandatory)][string]$AlertFile, [string]$Snapshot)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$a = Get-Content -LiteralPath $AlertFile -Raw -Encoding UTF8 | ConvertFrom-Json
$allowDelay = [int]$a.allowDelay
$timeout = [int]$a.timeout
$critical = $a.severity -eq 'critical'

$accent = if ($critical) { '#C62828' } else { '#E65100' }
$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="K Guard" Width="600" SizeToContent="Height" WindowStartupLocation="CenterScreen"
        Topmost="True" ResizeMode="NoResize" FlowDirection="RightToLeft" FontFamily="Segoe UI" FontSize="15"
        Background="#FFFFFF" ShowInTaskbar="True">
  <Border BorderBrush="$accent" BorderThickness="0,6,0,0">
    <StackPanel Margin="26,20,26,22">
      <StackPanel Orientation="Horizontal">
        <Border Background="$accent" CornerRadius="20" Width="40" Height="40" VerticalAlignment="Top">
          <TextBlock Text="!" Foreground="White" FontSize="24" FontWeight="Bold" HorizontalAlignment="Center" VerticalAlignment="Center"/>
        </Border>
        <StackPanel Margin="14,0,0,0" Width="480">
          <TextBlock x:Name="Title" FontSize="21" FontWeight="SemiBold" Foreground="#1A1A1A" TextWrapping="Wrap"/>
          <TextBlock x:Name="Sub" FontSize="13" Foreground="#666" Margin="0,4,0,0" TextWrapping="Wrap"/>
        </StackPanel>
      </StackPanel>
      <Border Background="#F6F7F9" CornerRadius="8" Padding="14,10" Margin="0,18,0,0">
        <StackPanel>
          <TextBlock Text="الملف" FontSize="12" Foreground="#777"/>
          <TextBlock x:Name="FileName" FontWeight="SemiBold" FlowDirection="LeftToRight" TextAlignment="Right" TextWrapping="Wrap" Margin="0,2,0,0"/>
          <TextBlock x:Name="FilePath" FontSize="12" Foreground="#666" FlowDirection="LeftToRight" TextAlignment="Right" TextWrapping="Wrap" Margin="0,2,0,0"/>
        </StackPanel>
      </Border>
      <TextBlock Text="ليه ده خطر:" FontWeight="SemiBold" Margin="0,16,0,6"/>
      <ItemsControl x:Name="Reasons">
        <ItemsControl.ItemTemplate>
          <DataTemplate>
            <DockPanel Margin="0,0,0,8">
              <Ellipse Width="7" Height="7" Fill="$accent" Margin="0,8,10,0" VerticalAlignment="Top" DockPanel.Dock="Left"/>
              <TextBlock Text="{Binding}" TextWrapping="Wrap" Foreground="#222" LineHeight="23"/>
            </DockPanel>
          </DataTemplate>
        </ItemsControl.ItemTemplate>
      </ItemsControl>
      <TextBlock x:Name="Advice" TextWrapping="Wrap" Foreground="#444" Margin="0,6,0,0" FontSize="14"/>
      <DockPanel Margin="0,22,0,0" LastChildFill="False">
        <Button x:Name="Block" DockPanel.Dock="Left" Padding="22,10" Background="$accent" Foreground="White" BorderThickness="0" FontWeight="SemiBold" IsDefault="True" Cursor="Hand"/>
        <Button x:Name="Sandbox" DockPanel.Dock="Left" Margin="10,0,0,0" Padding="16,10" Background="#EEF1F5" BorderThickness="0" Cursor="Hand" Visibility="Collapsed"/>
        <Button x:Name="Allow" DockPanel.Dock="Right" Padding="14,10" Background="Transparent" Foreground="#555" BorderThickness="1" BorderBrush="#CCC" IsEnabled="False" Cursor="Hand"/>
      </DockPanel>
      <TextBlock x:Name="Countdown" FontSize="12" Foreground="#888" Margin="0,10,0,0" HorizontalAlignment="Left"/>
    </StackPanel>
  </Border>
</Window>
"@

$win = [Windows.Markup.XamlReader]::Parse($xaml)
$get = { param($n) $win.FindName($n) }
# K Guard's shield in the title bar and taskbar (the worker draws it once into the data folder).
try {
  $ico = Join-Path $env:LOCALAPPDATA 'K Guard\kguard-icon2.png'
  if (Test-Path -LiteralPath $ico) { $win.Icon = [Windows.Media.Imaging.BitmapFrame]::Create((New-Object Uri $ico)) }
} catch { }
(& $get 'Title').Text = $a.title
(& $get 'Sub').Text = if ($a.subtitle) { $a.subtitle } else { 'البرنامج متجمد دلوقتي ومش بيعمل أي حاجة لحد ما تختار' }
(& $get 'FileName').Text = $a.name
(& $get 'FilePath').Text = $a.file
(& $get 'Reasons').ItemsSource = @($a.reasons)
(& $get 'Advice').Text = if ($a.advice) { $a.advice } else { 'لو مش متأكد 100% إن البرنامج ده من مصدر رسمي، دوس "امنعه". لو محتاجه فعلًا، نزّله من الموقع الرسمي للشركة.' }
(& $get 'Block').Content = if ($a.blockLabel) { $a.blockLabel } else { 'امنعه (موصى به)' }
$allowBtn = & $get 'Allow'
$allowLabel = if ($a.allowLabel) { $a.allowLabel } else { 'أنا متأكد، شغّله' }
$allowBtn.Content = "$allowLabel ($allowDelay)"
if ($a.noAllow) { $allowBtn.Visibility = 'Collapsed' }
if ($a.sandbox) { $sb = & $get 'Sandbox'; $sb.Content = 'جرّبه في Sandbox'; $sb.Visibility = 'Visible'; $sb.Add_Click({ $script:answer = 'sandbox'; $win.Close() }) }

$script:answer = 'timeout'
(& $get 'Block').Add_Click({ $script:answer = 'block'; $win.Close() })
$allowBtn.Add_Click({ $script:answer = 'allow'; $win.Close() })

$start = Get-Date
$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(250)
$timer.Add_Tick({
  $el = ((Get-Date) - $start).TotalSeconds
  $left = [math]::Ceiling($allowDelay - $el)
  if ($left -gt 0) { $allowBtn.Content = "$allowLabel ($left)" } else { $allowBtn.Content = $allowLabel; $allowBtn.IsEnabled = $true }
  $rest = [math]::Ceiling($timeout - $el)
  if ($timeout -gt 0) { (& $get 'Countdown').Text = "لو ما اخترتش خلال $rest ثانية، K Guard هيمنعه لوحده" }
  if ($timeout -gt 0 -and $el -ge $timeout) { $script:answer = 'timeout'; $win.Close() }
})
$timer.Start()
$win.Add_ContentRendered({
  $win.Activate() | Out-Null; (& $get 'Block').Focus() | Out-Null
  if ($Snapshot) {
    # Test hook: copy the window from the screen to a PNG and close, so the layout can be checked without a
    # person. (Rendering the visual directly would mirror right-to-left text.)
    $script:snap = New-Object Windows.Threading.DispatcherTimer
    $script:snap.Interval = [TimeSpan]::FromMilliseconds(1300)
    $script:snap.Add_Tick({
      $script:snap.Stop()
      Add-Type -AssemblyName System.Drawing
      $src = [Windows.PresentationSource]::FromVisual($win); $scale = $src.CompositionTarget.TransformToDevice.M11
      $x = [int]($win.Left * $scale); $y = [int]($win.Top * $scale); $w = [int]($win.ActualWidth * $scale); $h = [int]($win.ActualHeight * $scale)
      $bmp = New-Object Drawing.Bitmap $w, $h
      $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($x, $y, 0, 0, (New-Object Drawing.Size $w, $h)); $g.Dispose()
      $bmp.Save($Snapshot, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
      $script:answer = 'snapshot'; $win.Close()
    })
    $script:snap.Start()
  }
})
[void]$win.ShowDialog()
[Console]::Out.WriteLine($script:answer)
