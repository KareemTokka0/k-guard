# One Windows notification from K Guard, for helpers that run without the agent (Explorer's "افحص بـ K Guard"
# when the agent cannot be reached). Title and body are plain arguments: data, never code.
param([string]$Title, [string]$Body)
$ErrorActionPreference = 'Stop'
$app = 'KGuard.Shield'
if (-not (Test-Path "HKCU:\Software\Classes\AppUserModelId\$app")) { $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe' }
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$esc = { param($s) [Security.SecurityElement]::Escape([string]$s) }
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$(& $esc $Title)</text><text>$(& $esc $Body)</text></binding></visual></toast>")
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
