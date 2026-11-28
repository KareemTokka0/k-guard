# Windows' own "choose a folder" / "choose a file" window, so the user never types a path. Prints the chosen path
# (nothing if cancelled). Runs in the user's session from the agent; the dashboard only receives the path back.
param([ValidateSet('folder', 'file')][string]$Mode = 'folder', [string]$Title = 'K Guard')
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
// The modern folder picker (IFileOpenDialog with FOS_PICKFOLDERS), the same one Explorer and Office use.
public static class KgPick {
  [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")] class FileOpenDialogRCW { }
  [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IFileDialog {
    [PreserveSig] int Show(IntPtr parent);
    void SetFileTypes(uint c, IntPtr f); void SetFileTypeIndex(uint i); void GetFileTypeIndex(out uint i);
    void Advise(IntPtr e, out uint c); void Unadvise(uint c);
    void SetOptions(uint o); void GetOptions(out uint o);
    void SetDefaultFolder(IShellItem i); void SetFolder(IShellItem i); void GetFolder(out IShellItem i); void GetCurrentSelection(out IShellItem i);
    void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string n); void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string n);
    void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string t); void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string t);
    void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string t); void GetResult(out IShellItem i);
  }
  [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IShellItem { void BindToHandler(IntPtr a, ref Guid b, ref Guid c, out IntPtr d); void GetParent(out IShellItem i); void GetDisplayName(uint s, [MarshalAs(UnmanagedType.LPWStr)] out string n); }
  public static string Folder(IntPtr owner, string title) {
    var d = (IFileDialog)new FileOpenDialogRCW();
    uint o; d.GetOptions(out o); d.SetOptions(o | 0x20 | 0x40 | 0x800); // PICKFOLDERS | FORCEFILESYSTEM | PATHMUSTEXIST
    d.SetTitle(title);
    if (d.Show(owner) != 0) return null;
    IShellItem r; d.GetResult(out r); string p; r.GetDisplayName(0x80058000, out p); return p; // SIGDN_FILESYSPATH
  }
}
'@
# An invisible top-most owner so the picker opens in front of K Guard's window.
$owner = New-Object Windows.Forms.Form
$owner.TopMost = $true; $owner.ShowInTaskbar = $false; $owner.Opacity = 0; $owner.StartPosition = 'CenterScreen'; $owner.Size = New-Object Drawing.Size 1, 1
$owner.Show(); $owner.Activate()
$path = $null
try {
  if ($Mode -eq 'folder') { $path = [KgPick]::Folder($owner.Handle, $Title) }
  else {
    $d = New-Object Windows.Forms.OpenFileDialog
    $d.Title = $Title; $d.Filter = 'Programs (*.exe)|*.exe|All files (*.*)|*.*'; $d.CheckFileExists = $true
    if ($d.ShowDialog($owner) -eq 'OK') { $path = $d.FileName }
  }
} catch {
  if ($Mode -eq 'folder') { $f = New-Object Windows.Forms.FolderBrowserDialog; $f.Description = $Title; if ($f.ShowDialog($owner) -eq 'OK') { $path = $f.SelectedPath } }
}
$owner.Close()
if ($path) { [Console]::Out.Write($path) }
