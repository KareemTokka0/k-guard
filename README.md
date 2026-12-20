# K Guard

A Windows security guardian that sits **on top of Microsoft Defender**. It turns on Windows' strongest built-in
protections, watches for the infostealer chains that ordinary antivirus misses, and stops you *before* a risky
action (running `Setup.exe` from a cracked-games archive). Part of the **K family** by
[Kareem Waheed](https://www.linkedin.com/in/kareemtokka/), next to [K Downloader](https://github.com/KareemTokka0/k-downloader).

> Arabic interface (Egyptian Arabic) with an English switch. Built for internal use first: tested on the author's
> and colleagues' PCs, not a commercial product.

## What it does
- **Defender, hardened.** Attack Surface Reduction rules, Controlled Folder Access (ransomware folders you pick in
  the app), Network Protection, PUA blocking, and a keeper that puts them back if something switches them off.
- **Process guard.** Watches program starts and suspends chains such as *archive temp folder → script engine →
  LOLBin → credential read → persistence*; asks you in plain Arabic, safe choice first.
- **Download and archive guard.** Inspects files the moment they finish downloading, including inside archives,
  and recognises cracked-software marks.
- **Credential guard.** A SYSTEM service watches who reads browser password and cookie files.
- **Smart firewall.** Blocks unknown programs from user-writable folders that talk to raw IP addresses.
- **Camera and microphone guard, USB guard, game mode, password vault (with change-password helper),
  browser shield (uBlock Origin Lite via policy), full uninstaller, updater, exceptions center.**
- **K family trust.** Recognises the official K Downloader by the SHA-256 checksums its GitHub releases publish
  (`latest.json`, `files.json`), never by name.

## Design rules
- **No unsigned binaries.** The engine is Node.js (`bin/node.exe`, signed by the OpenJS Foundation) plus
  PowerShell scripts. No npm dependencies.
- **Defender stays the antivirus.** K Guard never registers with Security Center.
- **Weakening needs UAC.** Allowing an app, adding an exclusion or turning a layer off always goes through an
  administrator prompt, so malware running as the user cannot do it. Strengthening (re-apply the profile, protect
  one more folder, take an exception back) needs no prompt: the agent asks the SYSTEM service through
  `%ProgramData%\K Guard\requests`, and the service re-checks every request against a fixed strengthening list.
- **Rare, specific alerts** that name the exact file, where it came from and why it is dangerous.

## Install
Download `K-Guard-Setup-<version>.zip` from the latest release, unzip it and run `Install K Guard.cmd`. It opens the
setup window (Arabic or English, no console), asks for administrator rights once, shows the progress and runs a
self-test. K Guard then appears in Apps & features; uninstalling from there (or `Uninstall K Guard.cmd`) removes
everything and restores Windows' previous settings.

Right-click any file, folder or drive and choose **افحص بـ K Guard** to have Defender scan it; K Guard shows the
progress on its scan page and a notification with the result. On Windows 11 the entry is under "Show more options":
the new top-level menu only accepts signed, packaged extensions, so it waits for code signing.

From a clone of the repository, put Node.js (`node.exe`, official build signed by the OpenJS Foundation) in `bin\`
first.

## Updates
The SYSTEM service checks the latest GitHub release every 6 hours. `kguard-update.json` must carry a valid Ed25519
signature from the key pinned in `engine/data/update-key.pub`, name a newer version and list the SHA-256 of every
file. The service downloads the small app package (or the full one when Node.js itself changed), checks every file,
and hands over to `engine/update-apply.js`, which swaps the folders, starts the new version and rolls back to the
old one if it does not report in. A version that failed is never tried again.

Releasing (the private key never leaves Karim's PC; it is protected with Windows DPAPI):
```
powershell -ExecutionPolicy Bypass -File tools\release-key.ps1 Backup   # once: password-protected copy for a USB stick
powershell -ExecutionPolicy Bypass -File tools\release.ps1               # dist\v<version>: signed manifest, packages, setup zip
```
Upload everything in `dist\v<version>` (except the unzipped folder) to a GitHub release.

## Tests
```
bin\node.exe tests\run.js
bin\node.exe tests\update-test.js
bin\node.exe tests\folders-test.js    # a folder taken out of protection stays out: install, update, keeper, dashboard
bin\node.exe tests\property-test.js   # contracts of the sensitive functions, thousands of random inputs, seed printed
bin\node.exe tests\sim\incident.js
```
The simulator replays a real infostealer chain with harmless stand-ins. **No real malware is ever used.**

## License
MIT © 2026 Kareem Waheed. Fonts in `ui/fonts` are under the SIL Open Font License; the WebView2 libraries in
`bin/webview2` are Microsoft's (see their `LICENSE.txt`).
